//! `nai-gpu`: Apple `ParavirtualizedGraphics.framework` + `Metal.framework` vGPU subsystem
//! for `vmapple` ARM64 macOS guests with or without a display.
//!
//! Exposes the two native Apple Silicon paravirtualized MMIO devices:
//! - `/arm-io/gfx` (`0x3020_0000`, 64 KiB, SPI `32 + 0x11 = 49`) -> `PGDevice` and optional `PGDisplay`
//! - `/arm-io/iosurface-mapper` (`0x3021_0000`, 64 KiB, SPI `32 + 0x10 = 48`) -> `PGIOSurfaceHostDevice`
//!
//! Both share a single `PGMemoryMapDescriptor` mapped directly to `CanonicalMemory`'s contiguous
//! host virtual address (`0x1_0000_0000+`), preserving full COW fork & incremental snapshot support
//! via `PGDevice::willSuspend`/`finishSuspend`/`willResumeWithSuspendState:` and
//! `PGIOSurfaceHostDevice::saveState`/`restoreWithSavedState:error:`.
//!
//! Zero-copy live display:
//! `PGDisplay` encodes frames directly into a triple-buffered ring of global `IOSurface`s
//! wrapped as `MTLTexture`s (`DisplayFrameInfo`). External native Metal viewer windows
//! (`window::MetalWindow`) import those `IOSurfaceID`s once per epoch via `IOSurfaceLookup`
//! and render straight to `CAMetalLayer` with zero CPU pixel copies.

pub(crate) mod boot_log;
pub mod recorder;
pub mod software_display;
pub mod streamer;
pub mod window;

pub use software_display::{SoftwareDisplayRing, SoftwareViewerGuard};

/// Apple PVG register block sizes used by both the device and its bus mappings.
pub const APV_GFX_SIZE: u64 = 0x1_0000;
pub const APV_IOSFC_SIZE: u64 = 0x1_0000;

use anyhow::{bail, Result};
use nai_devices::{GpuSnapshotState, IrqSink, MmioDevice};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::ffi::{c_char, c_void, CStr, CString};
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::watch;

pub const PVG_RING_SLOTS: usize = 3;

#[repr(C)]
struct NaiPvgHandle {
    _private: [u8; 0],
}

type NaiIrqCallback = extern "C" fn(ctx: *mut c_void, vector: u32);
type NaiFrameCallback = extern "C" fn(ctx: *mut c_void, info: *const DisplayFrameInfo);
type NaiCursorCallback = extern "C" fn(ctx: *mut c_void, info: *const RawCursorInfo);

fn default_scale_factor() -> u32 {
    1
}

/// Convert logical display dimensions (points) to aligned physical framebuffer pixels.
///
/// - When `hidpi == false` (1x): clamped to `[640..=3840] x [400..=2400]`, even-aligned.
/// - When `hidpi == true` (2x): scaled by 2, clamped to `[1280..=5120] x [800..=3200]`,
///   width aligned down to a multiple of 16 and height even-aligned for macOS Retina modes.
pub fn logical_to_physical_dims(logical_w: u32, logical_h: u32, hidpi: bool) -> (u32, u32) {
    logical_to_physical_dims_scaled(logical_w, logical_h, if hidpi { 2 } else { 1 })
}

/// Convert logical display dimensions (points) to aligned physical framebuffer pixels
/// for an explicit backing scale factor (`1..=3`).
///
/// - `1`: clamped to `[640..=3840] x [400..=2400]`, even-aligned.
/// - `2`: scaled by 2, clamped to `[1280..=5120] x [800..=3200]`, 16px-aligned width, even height.
/// - `3`: scaled by 3, clamped to `[320..=5120] x [320..=4096]`, even-aligned (supports portrait & foldable mobile layouts).
pub fn logical_to_physical_dims_scaled(logical_w: u32, logical_h: u32, scale: u32) -> (u32, u32) {
    match scale.clamp(1, 3) {
        3 => {
            let w = logical_w.saturating_mul(3).clamp(320, 5120) & !1;
            let h = logical_h.saturating_mul(3).clamp(320, 4096) & !1;
            (w, h)
        }
        2 => {
            let w = logical_w.saturating_mul(2).clamp(1280, 5120) & !15;
            let h = logical_h.saturating_mul(2).clamp(800, 3200) & !1;
            (w, h)
        }
        _ => {
            let w = logical_w.clamp(640, 3840) & !1;
            let h = logical_h.clamp(400, 2400) & !1;
            (w, h)
        }
    }
}

/// Zero-copy triple-buffered `IOSurface` frame ring descriptor published by `nai-vmm`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayFrameInfo {
    pub width: u32,
    pub height: u32,
    pub epoch: u64,
    pub frame_seq: u64,
    #[serde(default)]
    pub pts_ns: u64,
    pub active_slot: u32,
    pub surface_ids: [u32; PVG_RING_SLOTS],
    #[serde(default = "default_scale_factor")]
    pub scale_factor: u32,
}

#[repr(C)]
struct RawCursorInfo {
    seq: u64,
    visible: bool,
    has_glyph: bool,
    non_premultiplied: bool,
    width: u32,
    height: u32,
    hot_x: u32,
    hot_y: u32,
    glyph_hash: u64,
    rgba_data: *const u8,
    rgba_len: usize,
}

/// Hardware cursor glyph & visibility state pushed over `display_subscribe`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CursorState {
    pub seq: u64,
    pub visible: bool,
    pub has_glyph: bool,
    pub non_premultiplied: bool,
    pub width: u32,
    pub height: u32,
    pub hot_x: u32,
    pub hot_y: u32,
    pub glyph_hash: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rgba_b64: String,
}

pub(crate) fn b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub(crate) fn b64_decode(input: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for chunk in bytes.as_chunks::<4>().0 {
        let v0 = val(chunk[0])?;
        let v1 = val(chunk[1])?;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        let v2 = if pad2 { 0 } else { val(chunk[2])? };
        let v3 = if pad3 { 0 } else { val(chunk[3])? };
        let n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(((n >> 16) & 0xff) as u8);
        if !pad2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if !pad3 {
            out.push((n & 0xff) as u8);
        }
    }
    Some(out)
}

#[repr(C)]
struct NaiPvgConfig {
    ram_gpa: u64,
    ram_len: u64,
    ram_hva: *mut c_void,
    gfx_mmio_len: u64,
    iosfc_mmio_len: u64,
    display_width: u32,
    display_height: u32,
    display_refresh_hz: u32,
    display_hidpi: bool,
    display_enabled: bool,
    display_scale: u32,
    gfx_irq_cb: NaiIrqCallback,
    iosfc_irq_cb: NaiIrqCallback,
    irq_ctx: *mut c_void,
    frame_cb: NaiFrameCallback,
    frame_ctx: *mut c_void,
    cursor_cb: NaiCursorCallback,
    cursor_ctx: *mut c_void,
    restore_pg_state: *const u8,
    restore_pg_state_len: usize,
    restore_iosfc_state: *const u8,
    restore_iosfc_state_len: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct GpuDisplayStats {
    pub width: u32,
    pub height: u32,
    #[serde(default = "default_scale_factor")]
    pub scale_factor: u32,
    pub guest_present_count: u64,
    pub host_present_count: u64,
    pub gfx_irq_count: u64,
    pub iosfc_irq_count: u64,
    pub frame_seq: u64,
    pub epoch: u64,
}

unsafe extern "C" {
    fn nai_pvg_create(
        cfg: *const NaiPvgConfig,
        err_buf: *mut c_char,
        err_buf_len: usize,
    ) -> *mut NaiPvgHandle;
    fn nai_pvg_destroy(h: *mut NaiPvgHandle);
    fn nai_pvg_gfx_read(h: *mut NaiPvgHandle, offset: u64) -> u32;
    fn nai_pvg_gfx_write(h: *mut NaiPvgHandle, offset: u64, value: u32);
    fn nai_pvg_iosfc_read(h: *mut NaiPvgHandle, offset: u64) -> u64;
    fn nai_pvg_iosfc_write(h: *mut NaiPvgHandle, offset: u64, value: u64);
    fn nai_pvg_pause(h: *mut NaiPvgHandle);
    fn nai_pvg_unpause(h: *mut NaiPvgHandle);
    fn nai_pvg_suspend_and_save(
        h: *mut NaiPvgHandle,
        recreate_for_live_resume: bool,
        out_pg_buf: *mut *mut u8,
        out_pg_len: *mut usize,
        out_iosfc_buf: *mut *mut u8,
        out_iosfc_len: *mut usize,
        err_buf: *mut c_char,
        err_buf_len: usize,
    ) -> bool;
    fn nai_pvg_free_buf(buf: *mut u8);
    fn nai_pvg_capture_png(
        h: *mut NaiPvgHandle,
        path_utf8: *const c_char,
        out_width: *mut u32,
        out_height: *mut u32,
        err_buf: *mut c_char,
        err_buf_len: usize,
    ) -> bool;
    fn nai_pvg_get_display_info(h: *mut NaiPvgHandle, out_info: *mut DisplayFrameInfo) -> bool;
    fn nai_pvg_get_stats(h: *mut NaiPvgHandle, out_stats: *mut GpuDisplayStats);
    fn nai_pvg_process_isolation_enabled(h: *const NaiPvgHandle) -> bool;
    fn nai_pvg_remote_gpu_mappings_possible(h: *const NaiPvgHandle) -> bool;
    fn nai_pvg_viewer_attach(h: *mut NaiPvgHandle);
    fn nai_pvg_viewer_detach(h: *mut NaiPvgHandle);
    fn nai_pvg_set_min_frame_interval_ns(h: *mut NaiPvgHandle, min_interval_ns: u64);
    fn nai_pvg_set_display_mode(
        h: *mut NaiPvgHandle,
        width: u32,
        height: u32,
        refresh_hz: u32,
    ) -> bool;
    fn nai_pvg_reconfigure_display(
        h: *mut NaiPvgHandle,
        width: u32,
        height: u32,
        refresh_hz: u32,
        scale_mode: u32,
        err_buf: *mut c_char,
        err_buf_len: usize,
    ) -> bool;
}

struct IrqBridgeCtx {
    sink: Arc<dyn IrqSink>,
    gfx_spi_intid: u32,
    iosfc_spi_intid: u32,
}

struct FrameBridgeCtx {
    tx: watch::Sender<DisplayFrameInfo>,
}

struct CursorBridgeCtx {
    tx: watch::Sender<CursorState>,
}

extern "C" fn on_gfx_irq(ctx: *mut c_void, _vector: u32) {
    let ctx = unsafe { &*(ctx as *const IrqBridgeCtx) };
    // Edge-triggered pulse matching QEMU apple-gfx-mmio.m `qemu_irq_pulse(s->irq_gfx)`.
    ctx.sink.set_spi(ctx.gfx_spi_intid, true);
    ctx.sink.set_spi(ctx.gfx_spi_intid, false);
}

extern "C" fn on_iosfc_irq(ctx: *mut c_void, _vector: u32) {
    let ctx = unsafe { &*(ctx as *const IrqBridgeCtx) };
    ctx.sink.set_spi(ctx.iosfc_spi_intid, true);
    ctx.sink.set_spi(ctx.iosfc_spi_intid, false);
}

extern "C" fn on_frame_ready(ctx: *mut c_void, info: *const DisplayFrameInfo) {
    if ctx.is_null() || info.is_null() {
        return;
    }
    let ctx = unsafe { &*(ctx as *const FrameBridgeCtx) };
    let info = unsafe { *info };
    let _ = ctx.tx.send(info);
}

extern "C" fn on_cursor_update(ctx: *mut c_void, info: *const RawCursorInfo) {
    if ctx.is_null() || info.is_null() {
        return;
    }
    let ctx = unsafe { &*(ctx as *const CursorBridgeCtx) };
    let raw = unsafe { &*info };
    let rgba_b64 = if raw.has_glyph && !raw.rgba_data.is_null() && raw.rgba_len > 0 {
        let bytes = unsafe { std::slice::from_raw_parts(raw.rgba_data, raw.rgba_len) };
        b64_encode(bytes)
    } else {
        String::new()
    };
    let state = CursorState {
        seq: raw.seq,
        visible: raw.visible,
        has_glyph: raw.has_glyph,
        non_premultiplied: raw.non_premultiplied,
        width: raw.width,
        height: raw.height,
        hot_x: raw.hot_x,
        hot_y: raw.hot_y,
        glyph_hash: raw.glyph_hash,
        rgba_b64,
    };
    let _ = ctx.tx.send(state);
}

/// RAII guard for an attached live display viewer or recorder.
///
/// While at least one guard is held, `PGDisplay` encodes frames into the
/// zero-copy `IOSurface` ring on guest present (paced to the fastest attached
/// subscriber's requested rate). When zero viewers are attached, per-frame
/// Metal encoding is skipped automatically until the next subscriber attaches.
pub struct DisplayViewerGuard {
    gpu: Arc<ParavirtGpuSubsystem>,
    viewer_id: u64,
}

impl Drop for DisplayViewerGuard {
    fn drop(&mut self) {
        self.gpu.detach_viewer_id(self.viewer_id);
    }
}

/// Owns the live `PGDevice`, `PGIOSurfaceHostDevice`, and `PGDisplay` instances for one VM.
pub struct ParavirtGpuSubsystem {
    handle: *mut NaiPvgHandle,
    // Kept alive until after `nai_pvg_destroy` completes so C callbacks never dangle.
    irq_ctx: *mut IrqBridgeCtx,
    frame_ctx: *mut FrameBridgeCtx,
    cursor_ctx: *mut CursorBridgeCtx,
    frame_rx: watch::Receiver<DisplayFrameInfo>,
    cursor_rx: watch::Receiver<CursorState>,
    viewer_pacing: Mutex<Vec<(u64, u64)>>,
    next_viewer_id: AtomicU64,
    display_width: u32,
    display_height: u32,
}

unsafe impl Send for ParavirtGpuSubsystem {}
unsafe impl Sync for ParavirtGpuSubsystem {}

impl ParavirtGpuSubsystem {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        ram_gpa: u64,
        ram_len: u64,
        ram_hva: *mut c_void,
        irq_sink: Arc<dyn IrqSink>,
        gfx_spi_intid: u32,
        iosfc_spi_intid: u32,
        display_width: u32,
        display_height: u32,
        display_hidpi: bool,
        restore_state: Option<&GpuSnapshotState>,
    ) -> Result<Arc<Self>> {
        let scale = if !display_hidpi {
            1
        } else if restore_state.is_some_and(|s| s.effective_display_scale() == 3) {
            3
        } else {
            2
        };
        Self::new_with_scale(
            ram_gpa,
            ram_len,
            ram_hva,
            irq_sink,
            gfx_spi_intid,
            iosfc_spi_intid,
            display_width,
            display_height,
            scale,
            restore_state,
        )
    }

    /// Create a `ParavirtGpuSubsystem` with an explicit backing scale factor (`1..=3`).
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_scale(
        ram_gpa: u64,
        ram_len: u64,
        ram_hva: *mut c_void,
        irq_sink: Arc<dyn IrqSink>,
        gfx_spi_intid: u32,
        iosfc_spi_intid: u32,
        display_width: u32,
        display_height: u32,
        display_scale: u32,
        restore_state: Option<&GpuSnapshotState>,
    ) -> Result<Arc<Self>> {
        Self::new_with_optional_display(
            ram_gpa,
            ram_len,
            ram_hva,
            irq_sink,
            gfx_spi_intid,
            iosfc_spi_intid,
            Some((display_width, display_height, display_scale)),
            restore_state,
        )
    }

    /// None keeps the accelerator and IOSurface mapper, without a PGDisplay.
    /// The display tuple is physical width, physical height and backing scale.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_optional_display(
        ram_gpa: u64,
        ram_len: u64,
        ram_hva: *mut c_void,
        irq_sink: Arc<dyn IrqSink>,
        gfx_spi_intid: u32,
        iosfc_spi_intid: u32,
        display: Option<(u32, u32, u32)>,
        restore_state: Option<&GpuSnapshotState>,
    ) -> Result<Arc<Self>> {
        let display_enabled = display.is_some();
        let (display_width, display_height, display_scale) = display.unwrap_or((0, 0, 1));
        let scale_factor = display_scale.clamp(1, 3);
        let display_hidpi = scale_factor >= 2;
        let width = if display_enabled && display_width == 0 {
            match scale_factor {
                3 => 1178,
                2 => 2560,
                _ => 1280,
            }
        } else {
            display_width
        };
        let height = if display_enabled && display_height == 0 {
            match scale_factor {
                3 => 2556,
                2 => 1600,
                _ => 800,
            }
        } else {
            display_height
        };
        let irq_ctx = Box::into_raw(Box::new(IrqBridgeCtx {
            sink: irq_sink,
            gfx_spi_intid,
            iosfc_spi_intid,
        }));
        let (frame_tx, frame_rx) = watch::channel(DisplayFrameInfo {
            width,
            height,
            scale_factor,
            ..Default::default()
        });
        let frame_ctx = Box::into_raw(Box::new(FrameBridgeCtx { tx: frame_tx }));
        let (cursor_tx, cursor_rx) = watch::channel(CursorState {
            visible: true,
            ..Default::default()
        });
        let cursor_ctx = Box::into_raw(Box::new(CursorBridgeCtx { tx: cursor_tx }));

        let (pg_ptr, pg_len, io_ptr, io_len) = match restore_state {
            Some(s) => (
                s.pg_device_state.as_ptr(),
                s.pg_device_state.len(),
                s.iosurface_state.as_ptr(),
                s.iosurface_state.len(),
            ),
            None => (ptr::null(), 0, ptr::null(), 0),
        };

        let cfg = NaiPvgConfig {
            ram_gpa,
            ram_len,
            ram_hva,
            gfx_mmio_len: APV_GFX_SIZE,
            iosfc_mmio_len: APV_IOSFC_SIZE,
            display_width: width,
            display_height: height,
            display_refresh_hz: 60,
            display_hidpi,
            display_enabled,
            display_scale: scale_factor,
            gfx_irq_cb: on_gfx_irq,
            iosfc_irq_cb: on_iosfc_irq,
            irq_ctx: irq_ctx as *mut c_void,
            frame_cb: on_frame_ready,
            frame_ctx: frame_ctx as *mut c_void,
            cursor_cb: on_cursor_update,
            cursor_ctx: cursor_ctx as *mut c_void,
            restore_pg_state: pg_ptr,
            restore_pg_state_len: pg_len,
            restore_iosfc_state: io_ptr,
            restore_iosfc_state_len: io_len,
        };

        let mut err_buf = [0 as c_char; 512];
        let handle = unsafe { nai_pvg_create(&cfg, err_buf.as_mut_ptr(), err_buf.len()) };
        if handle.is_null() {
            unsafe {
                drop(Box::from_raw(irq_ctx));
                drop(Box::from_raw(frame_ctx));
                drop(Box::from_raw(cursor_ctx));
            }
            let msg = unsafe { CStr::from_ptr(err_buf.as_ptr()) }.to_string_lossy();
            bail!("ParavirtualizedGraphics init failed: {msg}");
        }

        // Seed watch channel with initial ring IOSurface IDs.
        let mut initial = DisplayFrameInfo::default();
        if unsafe { nai_pvg_get_display_info(handle, &mut initial) } {
            let ctx = unsafe { &*frame_ctx };
            let _ = ctx.tx.send(initial);
        }

        tracing::info!(
            width,
            height,
            epoch = initial.epoch,
            surface_ids = ?initial.surface_ids,
            restored = restore_state.is_some(),
            "initialized Apple ParavirtualizedGraphics with zero-copy IOSurface ring"
        );

        Ok(Arc::new(Self {
            handle,
            irq_ctx,
            frame_ctx,
            cursor_ctx,
            frame_rx,
            cursor_rx,
            viewer_pacing: Mutex::new(Vec::new()),
            next_viewer_id: AtomicU64::new(1),
            display_width: width,
            display_height: height,
        }))
    }

    /// Create the MMIO device adapter for `/arm-io/gfx` (`0x3020_0000`).
    pub fn gfx_mmio(self: &Arc<Self>) -> Arc<dyn MmioDevice> {
        Arc::new(ParavirtGfxMmio {
            gpu: Arc::clone(self),
        })
    }

    /// Create the MMIO device adapter for `/arm-io/iosurface-mapper` (`0x3021_0000`).
    pub fn iosfc_mmio(self: &Arc<Self>) -> Arc<dyn MmioDevice> {
        Arc::new(ParavirtIosfcMmio {
            gpu: Arc::clone(self),
        })
    }

    pub fn pause(&self) {
        unsafe { nai_pvg_pause(self.handle) };
    }

    pub fn unpause(&self) {
        unsafe { nai_pvg_unpause(self.handle) };
    }

    /// Current zero-copy `IOSurface` ring metadata (`width`, `height`, `epoch`, `active_slot`, `surface_ids`).
    pub fn display_info(&self) -> Result<DisplayFrameInfo> {
        let mut info = DisplayFrameInfo::default();
        if !unsafe { nai_pvg_get_display_info(self.handle, &mut info) } {
            bail!("GPU display not active");
        }
        Ok(info)
    }

    /// Subscribe to real-time zero-copy frame-ready notifications (zero polling).
    pub fn subscribe_frames(&self) -> watch::Receiver<DisplayFrameInfo> {
        self.frame_rx.clone()
    }

    /// Subscribe to separate hardware cursor glyph & visibility updates.
    pub fn subscribe_cursor(&self) -> watch::Receiver<CursorState> {
        self.cursor_rx.clone()
    }

    /// Register an attached live viewer (uncapped refresh rate) and trigger an immediate frame encode.
    pub fn attach_viewer(self: &Arc<Self>) -> DisplayViewerGuard {
        self.attach_viewer_paced(None)
    }

    /// Register an attached live subscriber with an optional maximum frame rate (`None` or `Some(0)` = uncapped).
    ///
    /// Source-side GPU frame encoding runs at the fastest active subscriber's rate:
    /// if an interactive viewer (`None`) is attached alongside a 30fps recorder, the
    /// source stays uncapped; when only paced recorders are attached, `PGDisplay`
    /// paces Metal blits with trailing-frame coalescing to save GPU & memory bandwidth.
    pub fn attach_viewer_paced(self: &Arc<Self>, max_fps: Option<u32>) -> DisplayViewerGuard {
        let viewer_id = self.next_viewer_id.fetch_add(1, Ordering::Relaxed);
        let interval_ns = match max_fps {
            Some(fps) if fps > 0 => 1_000_000_000u64 / u64::from(fps),
            _ => 0,
        };
        {
            let mut pacing = self.viewer_pacing.lock();
            pacing.push((viewer_id, interval_ns));
            let effective = pacing.iter().map(|&(_, iv)| iv).min().unwrap_or(0);
            unsafe { nai_pvg_set_min_frame_interval_ns(self.handle, effective) };
        }
        unsafe { nai_pvg_viewer_attach(self.handle) };
        DisplayViewerGuard {
            gpu: Arc::clone(self),
            viewer_id,
        }
    }

    fn detach_viewer_id(&self, viewer_id: u64) {
        {
            let mut pacing = self.viewer_pacing.lock();
            if let Some(pos) = pacing.iter().position(|&(id, _)| id == viewer_id) {
                pacing.swap_remove(pos);
            }
            let effective = pacing.iter().map(|&(_, iv)| iv).min().unwrap_or(0);
            unsafe { nai_pvg_set_min_frame_interval_ns(self.handle, effective) };
        }
        unsafe { nai_pvg_viewer_detach(self.handle) };
    }

    /// Propose a new primary guest display resolution via `PGDisplay.modeList`.
    pub fn set_display_mode(&self, width: u32, height: u32, refresh_hz: u32) -> Result<()> {
        if !unsafe { nai_pvg_set_display_mode(self.handle, width, height, refresh_hz) } {
            bail!("failed to set PGDisplay mode to {width}x{height}@{refresh_hz}Hz");
        }
        Ok(())
    }

    /// Reconfigure guest display physical pixel dimensions and optionally toggle 2x HiDPI scaling.
    ///
    /// When `hidpi` is `None` or matches the current scale, only `PGDisplay.modeList` is updated
    /// (flicker-free). When `hidpi` toggles, `PGDisplay` is hot-rebuilt with updated
    /// `sizeInMillimeters` and `scaleFactor`.
    pub fn reconfigure_display(
        &self,
        phys_width: u32,
        phys_height: u32,
        refresh_hz: u32,
        hidpi: Option<bool>,
    ) -> Result<()> {
        let scale = hidpi.map(|h| if h { 2 } else { 1 });
        self.reconfigure_display_scaled(phys_width, phys_height, refresh_hz, scale)
    }

    /// Reconfigure guest display physical pixel dimensions and optionally change scale factor (`1..=3`).
    pub fn reconfigure_display_scaled(
        &self,
        phys_width: u32,
        phys_height: u32,
        refresh_hz: u32,
        scale: Option<u32>,
    ) -> Result<()> {
        let scale_mode = scale.map(|s| s.clamp(1, 3)).unwrap_or(0);
        let mut err_buf = [0 as c_char; 512];
        let ok = unsafe {
            nai_pvg_reconfigure_display(
                self.handle,
                phys_width,
                phys_height,
                refresh_hz,
                scale_mode,
                err_buf.as_mut_ptr(),
                err_buf.len(),
            )
        };
        if !ok {
            let msg = unsafe { CStr::from_ptr(err_buf.as_ptr()) }.to_string_lossy();
            bail!(
                "failed to reconfigure PGDisplay to {phys_width}x{phys_height}@{refresh_hz}Hz (scale={scale:?}): {msg}"
            );
        }
        Ok(())
    }

    /// Current display backing scale factor (`1..=3`).
    pub fn display_scale(&self) -> u32 {
        self.stats().scale_factor.clamp(1, 3)
    }

    /// Whether HiDPI scaling (`>= 2x`) is currently enabled on the virtual display.
    pub fn display_hidpi(&self) -> bool {
        self.display_scale() >= 2
    }

    /// Capture serializable GPU + IOSurface state while all vCPUs are paused.
    ///
    /// When `recreate_for_live_resume` is `true`, fresh `PGDevice` + `PGIOSurfaceHostDevice`
    /// instances are immediately restored from the saved state so the source VM can resume
    /// cleanly (Apple's `PGDevice` cannot be reused after `finishSuspend`).
    pub fn suspend_and_save(&self, recreate_for_live_resume: bool) -> Result<GpuSnapshotState> {
        let mut pg_ptr: *mut u8 = ptr::null_mut();
        let mut pg_len: usize = 0;
        let mut io_ptr: *mut u8 = ptr::null_mut();
        let mut io_len: usize = 0;
        let mut err_buf = [0 as c_char; 512];

        let ok = unsafe {
            nai_pvg_suspend_and_save(
                self.handle,
                recreate_for_live_resume,
                &mut pg_ptr,
                &mut pg_len,
                &mut io_ptr,
                &mut io_len,
                err_buf.as_mut_ptr(),
                err_buf.len(),
            )
        };
        if !ok {
            let msg = unsafe { CStr::from_ptr(err_buf.as_ptr()) }.to_string_lossy();
            bail!("ParavirtualizedGraphics suspend/save failed: {msg}");
        }

        let pg_device_state = if pg_ptr.is_null() || pg_len == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(pg_ptr, pg_len) }.to_vec()
        };
        let iosurface_state = if io_ptr.is_null() || io_len == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(io_ptr, io_len) }.to_vec()
        };

        unsafe {
            nai_pvg_free_buf(pg_ptr);
            nai_pvg_free_buf(io_ptr);
        }

        let stats = self.stats();
        Ok(GpuSnapshotState {
            pg_device_state,
            iosurface_state,
            display_width: if stats.width > 0 {
                stats.width
            } else {
                self.display_width
            },
            display_height: if stats.height > 0 {
                stats.height
            } else {
                self.display_height
            },
            display_hidpi: stats.scale_factor >= 2,
            display_scale: stats.scale_factor.clamp(1, 3),
        })
    }

    /// Capture the current guest compositor frame as a PNG file on the host.
    pub fn capture_png(&self, path: &Path) -> Result<(u32, u32)> {
        let cpath = CString::new(path.to_string_lossy().as_bytes())?;
        let mut w: u32 = 0;
        let mut h: u32 = 0;
        let mut err_buf = [0 as c_char; 512];
        let ok = unsafe {
            nai_pvg_capture_png(
                self.handle,
                cpath.as_ptr(),
                &mut w,
                &mut h,
                err_buf.as_mut_ptr(),
                err_buf.len(),
            )
        };
        if !ok {
            let msg = unsafe { CStr::from_ptr(err_buf.as_ptr()) }.to_string_lossy();
            bail!("PNG screenshot capture failed: {msg}");
        }
        Ok((w, h))
    }

    pub fn stats(&self) -> GpuDisplayStats {
        let mut stats = GpuDisplayStats::default();
        unsafe { nai_pvg_get_stats(self.handle, &mut stats) };
        stats
    }

    pub fn process_isolation_enabled(&self) -> bool {
        unsafe { nai_pvg_process_isolation_enabled(self.handle) }
    }

    pub fn remote_gpu_mappings_possible(&self) -> bool {
        unsafe { nai_pvg_remote_gpu_mappings_possible(self.handle) }
    }
}

impl Drop for ParavirtGpuSubsystem {
    fn drop(&mut self) {
        unsafe {
            nai_pvg_destroy(self.handle);
            drop(Box::from_raw(self.irq_ctx));
            drop(Box::from_raw(self.frame_ctx));
            drop(Box::from_raw(self.cursor_ctx));
        }
    }
}

struct ParavirtGfxMmio {
    gpu: Arc<ParavirtGpuSubsystem>,
}

impl MmioDevice for ParavirtGfxMmio {
    fn name(&self) -> &'static str {
        "apple-paravirt-gfx"
    }

    fn read(&self, offset: u64, _size: u8) -> u64 {
        unsafe { nai_pvg_gfx_read(self.gpu.handle, offset) as u64 }
    }

    fn write(&self, offset: u64, _size: u8, value: u64) {
        unsafe { nai_pvg_gfx_write(self.gpu.handle, offset, value as u32) };
    }
}

struct ParavirtIosfcMmio {
    gpu: Arc<ParavirtGpuSubsystem>,
}

impl MmioDevice for ParavirtIosfcMmio {
    fn name(&self) -> &'static str {
        "apple-paravirt-iosfc"
    }

    fn read(&self, offset: u64, _size: u8) -> u64 {
        unsafe { nai_pvg_iosfc_read(self.gpu.handle, offset) }
    }

    fn write(&self, offset: u64, _size: u8, value: u64) {
        unsafe { nai_pvg_iosfc_write(self.gpu.handle, offset, value) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nai_devices::NullIrqSink;

    #[test]
    fn headless_gpu_stays_displayless_across_live_recreate_and_restore() {
        let ram_len: usize = 64 * 1024 * 1024;
        let ram_hva = unsafe {
            libc::mmap(
                ptr::null_mut(),
                ram_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        assert_ne!(ram_hva, libc::MAP_FAILED);

        let create = |saved| {
            ParavirtGpuSubsystem::new_with_optional_display(
                0x1_0000_0000,
                ram_len as u64,
                ram_hva,
                Arc::new(NullIrqSink),
                32 + 0x11,
                32 + 0x10,
                None,
                saved,
            )
            .unwrap()
        };
        let gpu = create(None);
        assert!(gpu.display_info().is_err());
        assert!(gpu.reconfigure_display(1440, 900, 60, Some(true)).is_err());
        let saved = gpu.suspend_and_save(true).unwrap();
        assert!(gpu.display_info().is_err());
        assert!(!saved.pg_device_state.is_empty());
        drop(gpu);
        let restored = create(Some(&saved));
        assert!(restored.display_info().is_err());
        drop(restored);
        unsafe {
            libc::munmap(ram_hva, ram_len);
        }
    }

    #[test]
    fn pvg_create_suspend_restore_and_live_recreate_roundtrip() {
        let ram_len: usize = 64 * 1024 * 1024;
        let ram_hva = unsafe {
            libc::mmap(
                ptr::null_mut(),
                ram_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        assert_ne!(ram_hva, libc::MAP_FAILED);

        let gpu = ParavirtGpuSubsystem::new(
            0x1_0000_0000,
            ram_len as u64,
            ram_hva,
            Arc::new(NullIrqSink),
            32 + 0x11,
            32 + 0x10,
            1280,
            800,
            false,
            None,
        )
        .expect("create PGDevice + PGIOSurfaceHostDevice");

        // Verify triple-buffered zero-copy IOSurface ring is deferred while no viewer is attached.
        let dinfo = gpu.display_info().expect("display_info");
        assert_eq!(dinfo.width, 1280);
        assert_eq!(dinfo.height, 800);
        assert_eq!(dinfo.scale_factor, 1);
        assert_eq!(dinfo.epoch, 0);
        assert!(dinfo.surface_ids.iter().all(|&id| id == 0));

        // Verify viewer attach allocates the 3-slot ring on demand, and detach releases it back.
        {
            let _viewer = gpu.attach_viewer();
            let active_info = gpu.display_info().expect("display_info while attached");
            assert!(active_info.epoch >= 1);
            assert!(active_info.surface_ids.iter().all(|&id| id != 0));
            gpu.set_display_mode(1440, 900, 60)
                .expect("set_display_mode");
            let cursor_rx = gpu.subscribe_cursor();
            assert!(cursor_rx.borrow().visible);
        }
        let detached_info = gpu.display_info().expect("display_info after detach");
        assert!(detached_info.surface_ids.iter().all(|&id| id == 0));

        // Live suspend + recreate (source VM stays alive after snapshot)
        let saved = gpu.suspend_and_save(true).expect("live suspend_and_save");
        assert!(!saved.pg_device_state.is_empty());
        assert!(!saved.iosurface_state.is_empty());
        assert!(!saved.display_hidpi);
        let live_stats = gpu.stats();
        assert_eq!(live_stats.width, 1440);
        assert_eq!(live_stats.height, 900);
        assert_eq!(live_stats.scale_factor, 1);

        drop(gpu);

        // Restore into a second independent instance (COW fork child)
        let gpu_child = ParavirtGpuSubsystem::new(
            0x1_0000_0000,
            ram_len as u64,
            ram_hva,
            Arc::new(NullIrqSink),
            32 + 0x11,
            32 + 0x10,
            saved.display_width,
            saved.display_height,
            saved.display_hidpi,
            Some(&saved),
        )
        .expect("restore PGDevice + PGIOSurfaceHostDevice");

        let child_info = gpu_child.display_info().expect("child display_info");
        assert_eq!(child_info.width, 1440);
        assert_eq!(child_info.height, 900);
        assert_eq!(child_info.scale_factor, 1);
        assert!(child_info.surface_ids.iter().all(|&id| id == 0));
        {
            let _child_viewer = gpu_child.attach_viewer();
            let active_child = gpu_child
                .display_info()
                .expect("child display_info while attached");
            assert!(active_child.surface_ids.iter().all(|&id| id != 0));
        }
        let detached_child = gpu_child
            .display_info()
            .expect("child display_info after detach");
        assert!(detached_child.surface_ids.iter().all(|&id| id == 0));

        drop(gpu_child);
        unsafe {
            libc::munmap(ram_hva, ram_len);
        }
    }

    #[test]
    fn pvg_hidpi_and_reconfigure_roundtrip() {
        let ram_len: usize = 64 * 1024 * 1024;
        let ram_hva = unsafe {
            libc::mmap(
                ptr::null_mut(),
                ram_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        assert_ne!(ram_hva, libc::MAP_FAILED);

        let (phys_w, phys_h) = logical_to_physical_dims(1280, 800, true);
        assert_eq!((phys_w, phys_h), (2560, 1600));

        let gpu = ParavirtGpuSubsystem::new(
            0x1_0000_0000,
            ram_len as u64,
            ram_hva,
            Arc::new(NullIrqSink),
            32 + 0x11,
            32 + 0x10,
            phys_w,
            phys_h,
            true,
            None,
        )
        .expect("create HiDPI PGDevice");

        let dinfo = gpu.display_info().expect("hidpi display_info");
        assert_eq!(dinfo.width, 2560);
        assert_eq!(dinfo.height, 1600);
        assert_eq!(dinfo.scale_factor, 2);
        assert!(gpu.display_hidpi());

        // Flicker-free resize within HiDPI mode.
        let (rw, rh) = logical_to_physical_dims(1440, 900, true);
        assert_eq!((rw, rh), (2880, 1800));
        gpu.reconfigure_display(rw, rh, 60, None)
            .expect("resize while HiDPI");
        assert!(gpu.display_hidpi());

        // Dynamic toggle from 2x HiDPI down to 1x standard.
        let (lw, lh) = logical_to_physical_dims(1280, 800, false);
        gpu.reconfigure_display(lw, lh, 60, Some(false))
            .expect("toggle HiDPI off");
        assert!(!gpu.display_hidpi());
        let stats = gpu.stats();
        assert_eq!(stats.width, 1280);
        assert_eq!(stats.height, 800);
        assert_eq!(stats.scale_factor, 1);

        // Dynamic toggle back to 2x HiDPI and verify snapshot preserves display_hidpi.
        gpu.reconfigure_display(2560, 1600, 60, Some(true))
            .expect("toggle HiDPI on");
        assert!(gpu.display_hidpi());
        let saved = gpu.suspend_and_save(false).expect("suspend HiDPI");
        assert!(saved.display_hidpi);
        assert_eq!(saved.display_width, 2560);
        assert_eq!(saved.display_height, 1600);

        drop(gpu);
        unsafe {
            libc::munmap(ram_hva, ram_len);
        }
    }

    #[test]
    fn pvg_3x_portrait_and_foldable_reconfigure_roundtrip() {
        let ram_len: usize = 64 * 1024 * 1024;
        let ram_hva = unsafe {
            libc::mmap(
                ptr::null_mut(),
                ram_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        assert_ne!(ram_hva, libc::MAP_FAILED);

        // 3x portrait mobile display (393x852 pt -> 1178x2556 px even-aligned)
        let (pw, ph) = logical_to_physical_dims_scaled(393, 852, 3);
        assert_eq!((pw, ph), (1178, 2556));

        let gpu = ParavirtGpuSubsystem::new_with_scale(
            0x1_0000_0000,
            ram_len as u64,
            ram_hva,
            Arc::new(NullIrqSink),
            32 + 0x11,
            32 + 0x10,
            pw,
            ph,
            3,
            None,
        )
        .expect("create 3x portrait PGDevice");

        let dinfo = gpu.display_info().expect("3x display_info");
        assert_eq!(dinfo.width, 1178);
        assert_eq!(dinfo.height, 2556);
        assert_eq!(dinfo.scale_factor, 3);
        assert_eq!(gpu.display_scale(), 3);
        assert!(gpu.display_hidpi());

        // Dynamic unfold to foldable 3x layout (466x678 pt -> 1398x2034 px)
        let (fw, fh) = logical_to_physical_dims_scaled(466, 678, 3);
        assert_eq!((fw, fh), (1398, 2034));
        gpu.reconfigure_display_scaled(fw, fh, 60, None)
            .expect("unfold to 1398x2034 @ 3x");
        assert_eq!(gpu.display_scale(), 3);
        assert_eq!(gpu.stats().width, 1398);
        assert_eq!(gpu.stats().height, 2034);

        // Snapshot preserves display_scale = 3
        let saved = gpu.suspend_and_save(false).expect("suspend 3x");
        assert_eq!(saved.display_scale, 3);
        assert_eq!(saved.effective_display_scale(), 3);
        assert!(saved.display_hidpi);

        drop(gpu);

        // Restore round-trip preserves 3x scale and foldable geometry.
        let gpu_restored = ParavirtGpuSubsystem::new_with_scale(
            0x1_0000_0000,
            ram_len as u64,
            ram_hva,
            Arc::new(NullIrqSink),
            32 + 0x11,
            32 + 0x10,
            saved.display_width,
            saved.display_height,
            saved.effective_display_scale(),
            Some(&saved),
        )
        .expect("restore 3x foldable PGDevice");
        let rinfo = gpu_restored
            .display_info()
            .expect("restored 3x display_info");
        assert_eq!(rinfo.width, 1398);
        assert_eq!(rinfo.height, 2034);
        assert_eq!(rinfo.scale_factor, 3);
        assert_eq!(gpu_restored.display_scale(), 3);
        drop(gpu_restored);
        unsafe {
            libc::munmap(ram_hva, ram_len);
        }
    }

    #[test]
    fn base64_roundtrip_cursor_payloads() {
        for len in [0usize, 1, 2, 3, 4, 5, 15, 16, 64, 4096] {
            let raw: Vec<u8> = (0..len).map(|i| ((i * 37 + 13) & 0xff) as u8).collect();
            let enc = b64_encode(&raw);
            let dec = b64_decode(&enc).expect("valid base64");
            assert_eq!(dec, raw, "mismatch for len={len}");
        }
        assert!(b64_decode("abc").is_none());
        assert!(b64_decode("!!!!").is_none());
    }
}
