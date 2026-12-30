//! Safe RAII Rust wrappers around `objc/shim.m` (`libvphone_hv` and global `IOSurface` export).

use anyhow::{bail, Result};
use std::ffi::{c_void, CStr, CString};
use std::os::raw::{c_char, c_int};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

#[repr(C)]
pub struct VphoneHvWrapOpaque {
    _priv: [u8; 0],
}

pub type VphoneExitCb =
    Option<unsafe extern "C" fn(exit_code: c_int, reason: *const c_char, ctx: *mut c_void)>;

pub type VphoneFrameCb = extern "C" fn(frame_seq: u64, width: u32, height: u32, ctx: *mut c_void);

pub type VphoneHostDiskTransferCb = Option<
    unsafe extern "C" fn(
        ctx: *mut c_void,
        op: u8,
        offset: u64,
        data: *mut c_void,
        len: u32,
    ) -> c_int,
>;

#[repr(C)]
pub struct NaiVphoneHvParams {
    pub fw_dir: *const c_char,
    pub disk_path: *const c_char,
    pub nvram_path: *const c_char,
    pub sep_rom_path: *const c_char,
    pub sep_storage_path: *const c_char,
    pub vsock_control_sock: *const c_char,
    pub mac_address: *const c_char,
    pub boot_args: *const c_char,
    pub snapshot_load_dir: *const c_char,
    pub ecid: u64,
    pub cpu_count: u32,
    pub memory_bytes: u64,
    pub min_memory_bytes: u64,
    pub disable_balloon: bool,
    pub screen_width: u32,
    pub screen_height: u32,
    pub screen_ppi: u32,
    pub screen_scale: u32,
    pub net_fd: c_int,
    pub headless: bool,
    pub external_ram_ptr: *mut c_void,
    pub external_ram_size: u64,
    pub external_ram_prepopulated: bool,
    pub external_disk_snapshot: bool,
    pub on_exit: VphoneExitCb,
    pub on_exit_ctx: *mut c_void,
    pub host_disk_ctx: *mut c_void,
    pub host_disk_size: u64,
    pub host_disk_transfer: VphoneHostDiskTransferCb,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct ExportedFrameInfo {
    pub iosurface_id: u32,
    pub active_slot: u32,
    pub surface_ids: [u32; 3],
    pub width: u32,
    pub height: u32,
    pub frame_seq: u64,
    pub epoch: u64,
}

extern "C" {
    pub fn nai_vphone_sep_worker_entry(argc: c_int, argv: *mut *mut c_char) -> c_int;
    pub fn nai_vphone_prime_metal();
    fn nai_vphone_hv_note_preview();
    pub fn nai_vphone_hv_create(
        params: *const NaiVphoneHvParams,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> *mut VphoneHvWrapOpaque;
    pub fn nai_vphone_hv_start(s: *mut VphoneHvWrapOpaque) -> c_int;
    fn nai_vphone_hv_is_running(s: *mut VphoneHvWrapOpaque) -> bool;
    fn vphone_hv_last_disk_error() -> c_int;
    pub fn nai_vphone_hv_stop(s: *mut VphoneHvWrapOpaque);
    pub fn nai_vphone_hv_destroy(s: *mut VphoneHvWrapOpaque);
    pub fn nai_vphone_hv_pause(s: *mut VphoneHvWrapOpaque) -> c_int;
    pub fn nai_vphone_hv_resume(s: *mut VphoneHvWrapOpaque) -> c_int;
    pub fn nai_vphone_hv_is_paused(s: *mut VphoneHvWrapOpaque) -> bool;
    pub fn nai_vphone_hv_snapshot_save(
        s: *mut VphoneHvWrapOpaque,
        snap_dir: *const c_char,
        overwrite: bool,
        keep_paused: bool,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> c_int;
    fn nai_vphone_hv_release_frame_ring(s: *mut VphoneHvWrapOpaque);
    pub fn nai_vphone_hv_export_frame(
        s: *mut VphoneHvWrapOpaque,
        out: *mut ExportedFrameInfo,
    ) -> c_int;
    pub fn nai_vphone_hv_get_display_size(s: *mut VphoneHvWrapOpaque, w: *mut u32, h: *mut u32);
    fn nai_vphone_hv_frame_events(s: *mut VphoneHvWrapOpaque, cb: VphoneFrameCb);
    pub fn nai_vphone_hv_get_frame_count(s: *mut VphoneHvWrapOpaque) -> u64;
    pub fn nai_vphone_hv_balloon_configure(
        s: *mut VphoneHvWrapOpaque,
        target_mb: i64,
        min_mb: i64,
        auto_mode: c_int,
    ) -> c_int;
    pub fn nai_vphone_hv_balloon_query(
        s: *mut VphoneHvWrapOpaque,
        cur_mb: *mut u64,
        tgt_mb: *mut u64,
        min_mb: *mut u64,
        reclaimed_16k: *mut u64,
    );
    pub fn nai_vphone_run_main_runloop();
    pub fn nai_vphone_stop_main_runloop();
    pub fn nai_vphone_self_phys_footprint() -> u64;
    pub fn nai_vphone_hv_capture_frame_bgra(
        w: *mut VphoneHvWrapOpaque,
        out_w: *mut usize,
        out_h: *mut usize,
        out_bpr: *mut usize,
    ) -> *mut u8;
    pub fn nai_vphone_encode_bgra_png(
        buf: *mut u8,
        w: usize,
        h: usize,
        bpr: usize,
        out_path: *const c_char,
        out_w: *mut u32,
        out_h: *mut u32,
    ) -> c_int;
    pub fn nai_vphone_free_buffer(buf: *mut u8);
    pub fn nai_vphone_save_surface_png(
        surface_id: u32,
        out_path: *const c_char,
        out_w: *mut u32,
        out_h: *mut u32,
    ) -> c_int;
    #[cfg(test)]
    pub fn nai_vphone_test_ring_reset_after_release() -> c_int;
    pub fn nai_vphone_test_create_global_surface(
        width: u32,
        height: u32,
        fill_byte: u8,
        out_sid: *mut u32,
    ) -> *mut c_void;
    pub fn nai_vphone_release_iosurface(sfc: *mut c_void);
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct BalloonStats {
    pub current_mb: u64,
    pub target_mb: u64,
    pub min_mb: u64,
    pub reclaimed_16k_pages: u64,
}

/// Safe RAII handle owning a running `vphone_hv_session_t` and its global `IOSurface` export ring.
pub struct HvSession {
    ptr: *mut VphoneHvWrapOpaque,
}

unsafe impl Send for HvSession {}
unsafe impl Sync for HvSession {}

impl HvSession {
    pub fn create_and_start(params: &NaiVphoneHvParams) -> Result<Self> {
        Self::create_and_start_when(params, || Ok(()))
    }

    pub fn create_and_start_when(
        params: &NaiVphoneHvParams,
        before_start: impl FnOnce() -> Result<()>,
    ) -> Result<Self> {
        let mut err_buf = vec![0 as c_char; 512];
        let raw = unsafe { nai_vphone_hv_create(params, err_buf.as_mut_ptr(), err_buf.len()) };
        if raw.is_null() {
            let msg = unsafe {
                CStr::from_ptr(err_buf.as_ptr())
                    .to_string_lossy()
                    .into_owned()
            };
            bail!("nai_vphone_hv_create failed: {msg}");
        }
        if let Err(err) = before_start() {
            unsafe { nai_vphone_hv_destroy(raw) };
            return Err(err);
        }
        let rc = unsafe { nai_vphone_hv_start(raw) };
        if rc != 0 {
            unsafe { nai_vphone_hv_destroy(raw) };
            bail!("nai_vphone_hv_start failed with rc={rc}");
        }
        Ok(Self { ptr: raw })
    }

    pub fn stop(&self) {
        if !self.ptr.is_null() {
            unsafe { nai_vphone_hv_stop(self.ptr) };
        }
    }

    pub fn pause(&self) -> Result<()> {
        let rc = unsafe { nai_vphone_hv_pause(self.ptr) };
        if rc != 0 {
            bail!("nai_vphone_hv_pause failed (rc={rc})");
        }
        Ok(())
    }

    pub fn resume(&self) -> Result<()> {
        let rc = unsafe { nai_vphone_hv_resume(self.ptr) };
        if rc != 0 {
            bail!("nai_vphone_hv_resume failed (rc={rc})");
        }
        Ok(())
    }

    pub fn is_running(&self) -> bool {
        unsafe { nai_vphone_hv_is_running(self.ptr) }
    }

    pub fn check_disk_after_destroy() -> Result<()> {
        let errno = unsafe { vphone_hv_last_disk_error() };
        if errno != 0 {
            bail!(
                "vPhone disk writeback failed: {}",
                std::io::Error::from_raw_os_error(errno)
            );
        }
        Ok(())
    }

    pub fn is_paused(&self) -> bool {
        unsafe { nai_vphone_hv_is_paused(self.ptr) }
    }

    pub fn snapshot_save_platform(&self, platform_dir: &Path, keep_paused: bool) -> Result<()> {
        let c_dir = CString::new(platform_dir.as_os_str().as_bytes())?;
        let mut err_buf = vec![0 as c_char; 512];
        let rc = unsafe {
            nai_vphone_hv_snapshot_save(
                self.ptr,
                c_dir.as_ptr(),
                true,
                keep_paused,
                err_buf.as_mut_ptr(),
                err_buf.len(),
            )
        };
        if rc != 0 {
            let msg = unsafe {
                CStr::from_ptr(err_buf.as_ptr())
                    .to_string_lossy()
                    .into_owned()
            };
            bail!("nai_vphone_hv_snapshot_save failed: {msg}");
        }
        Ok(())
    }

    pub fn release_frame_ring(&mut self) {
        unsafe { nai_vphone_hv_release_frame_ring(self.ptr) };
    }

    pub fn capture_frame_bgra(&self) -> Result<CapturedFrameBgra> {
        let mut w = 0usize;
        let mut h = 0usize;
        let mut bpr = 0usize;
        let ptr = unsafe { nai_vphone_hv_capture_frame_bgra(self.ptr, &mut w, &mut h, &mut bpr) };
        if ptr.is_null() {
            bail!("display_unavailable");
        }
        Ok(CapturedFrameBgra {
            ptr,
            width: w,
            height: h,
            bytes_per_row: bpr,
        })
    }

    pub fn export_frame(&self) -> Option<ExportedFrameInfo> {
        let mut out = ExportedFrameInfo::default();
        let rc = unsafe { nai_vphone_hv_export_frame(self.ptr, &mut out) };
        if rc == 0 && out.iosurface_id != 0 {
            Some(out)
        } else {
            None
        }
    }

    pub fn display_size(&self, default_w: u32, default_h: u32) -> (u32, u32) {
        let (mut w, mut h) = (default_w, default_h);
        unsafe { nai_vphone_hv_get_display_size(self.ptr, &mut w, &mut h) };
        if w > 0 && h > 0 {
            (w, h)
        } else {
            (default_w.max(1), default_h.max(1))
        }
    }

    pub fn frame_count(&self) -> u64 {
        unsafe { nai_vphone_hv_get_frame_count(self.ptr) }
    }

    pub fn watch_frames(&self, cb: VphoneFrameCb) {
        unsafe { nai_vphone_hv_frame_events(self.ptr, cb) };
    }

    pub fn balloon_configure(&self, target_mb: i64, min_mb: i64, auto_mode: i32) -> bool {
        unsafe { nai_vphone_hv_balloon_configure(self.ptr, target_mb, min_mb, auto_mode) == 0 }
    }

    pub fn balloon_query(&self) -> BalloonStats {
        let mut s = BalloonStats::default();
        unsafe {
            nai_vphone_hv_balloon_query(
                self.ptr,
                &mut s.current_mb,
                &mut s.target_mb,
                &mut s.min_mb,
                &mut s.reclaimed_16k_pages,
            );
        }
        s
    }
}

impl Drop for HvSession {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                nai_vphone_hv_stop(self.ptr);
                nai_vphone_hv_destroy(self.ptr);
            }
            self.ptr = std::ptr::null_mut();
        }
    }
}

pub fn save_surface_png(surface_id: u32, path: &Path) -> Result<(u32, u32)> {
    if surface_id == 0 {
        bail!("display_unavailable");
    }
    let c_path = CString::new(path.to_string_lossy().as_bytes())?;
    let mut w = 0u32;
    let mut h = 0u32;
    let rc = unsafe { nai_vphone_save_surface_png(surface_id, c_path.as_ptr(), &mut w, &mut h) };
    if rc != 0 {
        bail!("failed to capture PNG from IOSurface {surface_id}");
    }
    Ok((w, h))
}

pub struct RetainedIoSurface(pub *mut c_void);
unsafe impl Send for RetainedIoSurface {}
unsafe impl Sync for RetainedIoSurface {}

impl RetainedIoSurface {
    pub fn create_test_global_bgra(width: u32, height: u32, fill_byte: u8) -> Result<(Self, u32)> {
        let mut sid = 0u32;
        let ptr =
            unsafe { nai_vphone_test_create_global_surface(width, height, fill_byte, &mut sid) };
        if ptr.is_null() || sid == 0 {
            bail!("IOSurfaceCreate(global) failed");
        }
        Ok((Self(ptr), sid))
    }
}

impl Drop for RetainedIoSurface {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { nai_vphone_release_iosurface(self.0) };
            self.0 = std::ptr::null_mut();
        }
    }
}

pub fn self_phys_footprint() -> u64 {
    unsafe { nai_vphone_self_phys_footprint() }
}

pub fn run_main_runloop() {
    unsafe { nai_vphone_run_main_runloop() };
}

pub fn stop_main_runloop() {
    unsafe { nai_vphone_stop_main_runloop() };
}

pub fn note_preview() {
    unsafe { nai_vphone_hv_note_preview() };
}

/// Temporarily elevates the calling thread to QOS_CLASS_USER_INITIATED while restoring a warm snapshot.
pub struct RestoreBoost {
    prev_class: libc::qos_class_t,
    prev_rel: c_int,
}

impl RestoreBoost {
    pub fn begin() -> Option<Self> {
        let mut prev_class = libc::qos_class_t::QOS_CLASS_DEFAULT;
        let mut prev_rel: c_int = 0;
        let get_rc = unsafe {
            libc::pthread_get_qos_class_np(libc::pthread_self(), &mut prev_class, &mut prev_rel)
        };
        if get_rc != 0 {
            return None;
        }
        let set_rc = unsafe {
            libc::pthread_set_qos_class_self_np(libc::qos_class_t::QOS_CLASS_USER_INITIATED, 0)
        };
        (set_rc == 0).then_some(Self {
            prev_class,
            prev_rel,
        })
    }
}

impl Drop for RestoreBoost {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::pthread_set_qos_class_self_np(self.prev_class, self.prev_rel);
        }
    }
}

pub struct CapturedFrameBgra {
    ptr: *mut u8,
    width: usize,
    height: usize,
    bytes_per_row: usize,
}

unsafe impl Send for CapturedFrameBgra {}

impl CapturedFrameBgra {
    pub fn save_png(mut self, path: &Path) -> Result<(u32, u32)> {
        let c_path = CString::new(path.to_string_lossy().as_bytes())?;
        let ptr = std::mem::replace(&mut self.ptr, std::ptr::null_mut());
        let mut w = 0u32;
        let mut h = 0u32;
        // Ownership of `ptr` transfers into `nai_vphone_encode_bgra_png`.
        let rc = unsafe {
            nai_vphone_encode_bgra_png(
                ptr,
                self.width,
                self.height,
                self.bytes_per_row,
                c_path.as_ptr(),
                &mut w,
                &mut h,
            )
        };
        if rc != 0 {
            bail!("failed to encode screenshot PNG");
        }
        Ok((w, h))
    }
}

impl Drop for CapturedFrameBgra {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { nai_vphone_free_buffer(self.ptr) };
            self.ptr = std::ptr::null_mut();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_ring_resets_exported_seq_and_active_slot_across_idle_release() {
        let rc = unsafe { nai_vphone_test_ring_reset_after_release() };
        assert_eq!(rc, 0, "ring reset state check failed with rc={rc}");
    }
}
