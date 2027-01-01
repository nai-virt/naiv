//! Live warm snapshot capture and `SnapshotStore` (`ram.base` / `ram.delta` + `ram.ranges`)
//! export for `nai-vmm-vphone`.

use crate::ffi::HvSession;
use crate::state::{RuntimeState, SnapshotRuntimeContext};
use anyhow::{ensure, Context, Result};
use nai_protocol::{
    current_host_abi, DiskBackendKind, DiskSnapshotArtifact, MachineConfig, MachineType,
    SnapshotCommitMode, SnapshotManifest, APPLE_SILICON_PAGE_SIZE, MAX_SNAPSHOT_LAYERS,
    SNAPSHOT_SCHEMA_VERSION,
};
use nai_snapshot::{
    ComposeOptions, CowMappingStrategy, RamRange, RamRangeTable, SnapshotStore, PAGE_SIZE,
};
use nai_storage::{apfs_clonefile, BlockBackend};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const PLATFORM_VMSTATE_REL_PATH: &str = "platform/ap.bin";

pub trait PlatformSnapshotDriver {
    fn is_paused(&self) -> bool;
    fn pause(&self) -> Result<()>;
    fn resume(&self) -> Result<()>;
    fn save_platform(&self, platform_dir: &Path) -> Result<()>;
}

impl PlatformSnapshotDriver for HvSession {
    fn is_paused(&self) -> bool {
        HvSession::is_paused(self)
    }

    fn pause(&self) -> Result<()> {
        HvSession::pause(self)
    }

    fn resume(&self) -> Result<()> {
        HvSession::resume(self)
    }

    fn save_platform(&self, platform_dir: &Path) -> Result<()> {
        HvSession::snapshot_save_platform(self, platform_dir, false)
    }
}

fn scan_page_runs(
    extents: &[(u64, u64)],
    mut include_page: impl FnMut(usize) -> bool,
    mut emit_run: impl FnMut(usize, usize) -> Result<()>,
) -> Result<()> {
    let page_sz = PAGE_SIZE as usize;
    for &(ext_s, ext_e) in extents {
        let mut run_start: Option<usize> = None;
        for page_off in (ext_s as usize..ext_e as usize).step_by(page_sz) {
            match (include_page(page_off), run_start) {
                (true, None) => run_start = Some(page_off),
                (false, Some(start)) => {
                    emit_run(start, page_off)?;
                    run_start = None;
                }
                _ => {}
            }
        }
        if let Some(start) = run_start {
            emit_run(start, ext_e as usize)?;
        }
    }
    Ok(())
}

/// Return a conservative cover of the data. None means the filesystem did
/// not supply usable extent information, so fall back to checking the bytes.
fn base_data_extents(file: &File, ram_bytes: u64) -> Option<Vec<(u64, u64)>> {
    let fd = file.as_raw_fd();
    let mut extents: Vec<(u64, u64)> = Vec::new();
    let mut pos = 0u64;
    while pos < ram_bytes {
        let d = unsafe { libc::lseek(fd, pos as libc::off_t, libc::SEEK_DATA) };
        if d < 0 {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err == libc::ENXIO {
                break;
            }
            return None;
        }
        let d_u = (d as u64).min(ram_bytes);
        if d_u >= ram_bytes {
            break;
        }
        let h = unsafe { libc::lseek(fd, d, libc::SEEK_HOLE) };
        if h <= d || d_u < pos {
            return None;
        }
        let h_u = (h as u64).min(ram_bytes);
        let s_al = d_u & !(PAGE_SIZE - 1);
        let e_al = h_u
            .div_ceil(PAGE_SIZE)
            .saturating_mul(PAGE_SIZE)
            .min(ram_bytes);
        if e_al > s_al {
            if let Some(last) = extents.last_mut().filter(|last| s_al <= last.1) {
                last.1 = last.1.max(e_al);
            } else {
                extents.push((s_al, e_al));
            }
        }
        // Resume at the end of the *covered* page. Advancing one whole
        // page from an unaligned data offset can skip the next extent.
        pos = e_al;
    }
    Some(extents)
}

fn collect_nonzero_base_ranges(file: &File, slice: &[u8], ram_bytes: u64) -> Result<Vec<RamRange>> {
    let extents = base_data_extents(file, ram_bytes).unwrap_or_else(|| vec![(0, ram_bytes)]);
    let page_sz = PAGE_SIZE as usize;
    let mut ranges = Vec::new();
    scan_page_runs(
        &extents,
        |off| {
            static ZERO_PAGE: [u8; PAGE_SIZE as usize] = [0; PAGE_SIZE as usize];
            &slice[off..off + page_sz] != ZERO_PAGE.as_slice()
        },
        |start, end| {
            ranges.push(RamRange {
                guest_offset: start as u64,
                file_offset: start as u64,
                len: (end - start) as u64,
            });
            Ok(())
        },
    )?;
    Ok(ranges)
}

/// Only valid for an unmodified full-length root dump, where file offsets
/// equal guest offsets and every gap is known to read as zero. A warm iOS
/// image can be >97% nonzero yet fragmented into thousands of runs. Avoid a
/// Mach remap per run in both the VM and the device mappings. Bound the extra
/// mapped zeros to 1/16 of RAM and retain sparse tables for sparse roots.
fn compact_dense_root(ranges: Vec<RamRange>, ram_bytes: u64) -> Vec<RamRange> {
    if ranges.len() >= 1024
        && ranges.iter().map(|r| r.len).sum::<u64>() >= ram_bytes - ram_bytes / 16
    {
        vec![RamRange {
            guest_offset: 0,
            file_offset: 0,
            len: ram_bytes,
        }]
    } else {
        ranges
    }
}

struct ReadOnlyMmap {
    ptr: *mut libc::c_void,
    len: usize,
    file: File,
}

impl ReadOnlyMmap {
    fn open(path: &Path, expected_len: usize) -> Result<Self> {
        let file = File::open(path)?;
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                expected_len,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        ensure!(
            ptr != libc::MAP_FAILED,
            "mmap quiesced RAM {} failed: {}",
            path.display(),
            std::io::Error::last_os_error()
        );
        Ok(Self {
            ptr,
            len: expected_len,
            file,
        })
    }

    fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr.cast::<u8>(), self.len) }
    }
}

impl Drop for ReadOnlyMmap {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::munmap(self.ptr, self.len);
        }
    }
}

/// libvphone_hv already skips zero pages in its full-length, identity-offset
/// sparse dump. A filesystem may report allocated zeroes as data; including
/// those is byte-exact. This shortcut is never valid for a packed delta:
/// holes in a child can mask non-zero parent bytes.
fn base_ranges(path: &Path, ram_bytes: u64, native_dump: bool) -> Result<Vec<RamRange>> {
    if native_dump {
        if let Some(extents) = base_data_extents(&File::open(path)?, ram_bytes) {
            return Ok(extents
                .into_iter()
                .map(|(start, end)| RamRange {
                    guest_offset: start,
                    file_offset: start,
                    len: end - start,
                })
                .collect());
        }
    }
    let mmap = ReadOnlyMmap::open(path, ram_bytes as usize)?;
    collect_nonzero_base_ranges(&mmap.file, mmap.as_slice(), ram_bytes)
}

/// Converts a quiesced `platform/ram.base` dump into `SnapshotStore` format:
/// - Root: O(1) rename to `snap_dir/ram.base` with sparse or contiguous ranges.
/// - Child snapshot (`parent_id == Some(pid)`): compares 16 KiB pages against the parent chain's
///   composed `CanonicalMemory`, writes dirty runs into `ram.delta` + `ram.ranges`, and unlinks
///   `platform/ram.base`.
pub fn export_ram_artifact(
    store: &SnapshotStore,
    quiesced_ram_base: &Path,
    snap_dir: &Path,
    ram_bytes: u64,
    parent_id: Option<&str>,
) -> Result<(String, u32)> {
    export_ram_layer(
        store,
        quiesced_ram_base,
        snap_dir,
        ram_bytes,
        parent_id,
        RamExport::Delta,
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RamExport {
    ColdBase,
    Delta,
    FullDelta,
}

fn export_ram_layer(
    store: &SnapshotStore,
    quiesced_ram_base: &Path,
    snap_dir: &Path,
    ram_bytes: u64,
    parent_id: Option<&str>,
    export: RamExport,
) -> Result<(String, u32)> {
    ensure!(
        ram_bytes.is_multiple_of(PAGE_SIZE),
        "ram_bytes ({ram_bytes}) must be 16 KiB-aligned"
    );
    let meta = std::fs::metadata(quiesced_ram_base)
        .with_context(|| format!("stat quiesced RAM {}", quiesced_ram_base.display()))?;
    ensure!(
        meta.len() == ram_bytes,
        "quiesced RAM {} size {} != expected {}",
        quiesced_ram_base.display(),
        meta.len(),
        ram_bytes
    );

    let map_len = ram_bytes as usize;
    // The disk chain still owns the parent and counts towards the depth limit.
    let parent_chain = parent_id
        .map(|pid| store.resolve_ancestor_chain(pid))
        .transpose()?
        .unwrap_or_default();
    let layer_depth = parent_chain.len() as u32;
    ensure!(
        (layer_depth as usize) < MAX_SNAPSHOT_LAYERS,
        "snapshot chain depth {layer_depth} reaches limit ({MAX_SNAPSHOT_LAYERS})"
    );

    // As in nai-machine, a cold boot can inherit a disk without inheriting RAM.
    // Only compare against a parent whose in-memory state was actually restored.
    let Some(pid) = parent_id.filter(|_| export != RamExport::ColdBase) else {
        let dst_base = snap_dir.join("ram.base");
        std::fs::rename(quiesced_ram_base, &dst_base).with_context(|| {
            format!(
                "move {} -> {}",
                quiesced_ram_base.display(),
                dst_base.display()
            )
        })?;
        let ranges = base_ranges(&dst_base, ram_bytes, export == RamExport::ColdBase)?;
        RamRangeTable::new(ram_bytes, compact_dense_root(ranges, ram_bytes))?
            .write_to_file(&snap_dir.join("ram.ranges"))?;
        return Ok(("ram.base".to_string(), layer_depth));
    };

    // A template forked hundreds of times may justify a larger delta on disk.
    // Validate the parent chain without allocating/remapping parent RAM, since
    // the quiesced dump is complete (including zero pages masking the parent).
    if export == RamExport::FullDelta {
        let parent_ram_bytes = store.validate_memory_chain(&parent_chain)?;
        ensure!(
            parent_ram_bytes == ram_bytes,
            "parent snapshot '{}' RAM size {} != {}",
            pid,
            parent_ram_bytes,
            ram_bytes
        );
        let table = RamRangeTable::new(
            ram_bytes,
            vec![RamRange {
                guest_offset: 0,
                file_offset: 0,
                len: ram_bytes,
            }],
        )?;
        std::fs::rename(quiesced_ram_base, snap_dir.join("ram.delta"))?;
        table.write_to_file(&snap_dir.join("ram.ranges"))?;
        return Ok(("ram.delta".to_string(), layer_depth));
    }
    let parent_mem = store.compose_memory_with_options(
        0,
        &parent_chain,
        ComposeOptions {
            cow_mapping: CowMappingStrategy::Contiguous,
        },
    )?;
    ensure!(
        parent_mem.size() == ram_bytes,
        "parent snapshot '{}' RAM size {} != {}",
        pid,
        parent_mem.size(),
        ram_bytes
    );
    let parent_slice =
        unsafe { std::slice::from_raw_parts(parent_mem.hva_ptr(), parent_mem.size() as usize) };

    let mmap = ReadOnlyMmap::open(quiesced_ram_base, map_len)?;
    let cur_slice = mmap.as_slice();

    let delta_path = snap_dir.join("ram.delta");
    let mut delta_out = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&delta_path)?;

    let page_sz = PAGE_SIZE as usize;
    let mut ranges: Vec<RamRange> = Vec::new();
    let mut file_off = 0u64;

    scan_page_runs(
        &[(0, ram_bytes)],
        |off| cur_slice[off..off + page_sz] != parent_slice[off..off + page_sz],
        |start, end| {
            let len = end - start;
            delta_out.write_all(&cur_slice[start..end])?;
            ranges.push(RamRange {
                guest_offset: start as u64,
                file_offset: file_off,
                len: len as u64,
            });
            file_off += len as u64;
            Ok(())
        },
    )?;
    delta_out.sync_all()?;
    drop(delta_out);
    drop(mmap);
    let _ = std::fs::remove_file(quiesced_ram_base);

    RamRangeTable::new(ram_bytes, ranges)?.write_to_file(&snap_dir.join("ram.ranges"))?;
    Ok(("ram.delta".to_string(), layer_depth))
}

pub fn save_vphone_snapshot(state: &RuntimeState, params: &Value) -> Result<SnapshotManifest> {
    let ctx = state
        .snapshot_ctx
        .as_ref()
        .context("snapshot context is not initialized on this VMM instance")?;
    let _permit = Arc::clone(&ctx.save_permits)
        .try_acquire_owned()
        .ok()
        .context("snapshot save already in progress")?;
    save_vphone_snapshot_guarded(state, ctx, params)
}

pub(crate) fn save_vphone_snapshot_guarded(
    state: &RuntimeState,
    ctx: &SnapshotRuntimeContext,
    params: &Value,
) -> Result<SnapshotManifest> {
    save_vphone_snapshot_with_session(
        ctx,
        &state.vm_id,
        state.cpus,
        state.memory_mib,
        params,
        |platform_dir, snap_dir| {
            let sess_guard = state.session.lock();
            let sess = sess_guard.as_ref().context("VMM session is not active")?;
            pause_save_and_export(sess, ctx.root_disk.as_ref(), platform_dir, snap_dir, || {
                use nai_devices::NetFrameChannel;
                state.nat.next_ephemeral_port()
            })
        },
    )
}

/// Execute `op` while `driver` is paused, preserving an already-paused VM's state, failing
/// immediately if `pause()` fails, and always attempting `resume()` (propagating `resume()`
/// errors both on success and alongside `op` failures).
pub fn run_while_paused<D: PlatformSnapshotDriver + ?Sized, T>(
    driver: &D,
    action_label: &str,
    op: impl FnOnce(&D) -> Result<T>,
) -> Result<T> {
    let was_paused = driver.is_paused();
    if !was_paused {
        driver
            .pause()
            .with_context(|| format!("pause VMM before {action_label}"))?;
    }
    let res = op(driver);
    if !was_paused {
        if let Err(resume_err) = driver.resume() {
            return match res {
                Ok(_) => Err(resume_err.context(format!("resume VMM after {action_label}"))),
                Err(op_err) => Err(op_err.context(format!(
                    "also failed to resume VMM after {action_label} failure: {resume_err:#}"
                ))),
            };
        }
    }
    res
}

pub fn pause_save_and_export<D: PlatformSnapshotDriver + ?Sized>(
    driver: &D,
    root_disk: &dyn BlockBackend,
    platform_dir: &Path,
    snap_dir: &Path,
    read_nat_port_while_paused: impl FnOnce() -> Option<u16>,
) -> Result<Option<u16>> {
    run_while_paused(driver, "snapshot", |drv| {
        drv.save_platform(platform_dir)?;
        root_disk
            .export_snapshot_layer(&snap_dir.join("disk.obd"))
            .context("export OverlayBD snapshot layer")?;
        Ok(read_nat_port_while_paused())
    })
}

fn save_vphone_snapshot_with_session(
    ctx: &SnapshotRuntimeContext,
    vm_id: &str,
    cpus: u32,
    memory_mib: u64,
    params: &Value,
    capture_quiesced: impl FnOnce(&Path, &Path) -> Result<Option<u16>>,
) -> Result<SnapshotManifest> {
    let warm_export = match std::env::var("NAI_VPHONE_RAM_LAYER").as_deref() {
        Ok("delta") | Err(std::env::VarError::NotPresent) => RamExport::Delta,
        Ok("full") => RamExport::FullDelta,
        _ => anyhow::bail!("NAI_VPHONE_RAM_LAYER must be delta or full"),
    };
    let snap_id = params
        .get("snapshot_id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("snap-live")
        .to_string();
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&snap_id)
        .to_string();

    if let Some(v) = params.get("parent_id").filter(|v| !v.is_null()) {
        let req_parent = v.as_str().filter(|s| !s.trim().is_empty());
        ensure!(
            req_parent == ctx.parent_snapshot_id.as_deref(),
            "requested parent_id {:?} does not match VM disk lineage {:?}",
            req_parent,
            ctx.parent_snapshot_id
        );
    }
    let parent_id = ctx.parent_snapshot_id.clone();

    let mode = params
        .get("commit_mode")
        .filter(|v| !v.is_null())
        .cloned()
        .map(serde_json::from_value::<SnapshotCommitMode>)
        .transpose()
        .context("invalid commit_mode")?
        .unwrap_or(SnapshotCommitMode::Sealed);

    ctx.store.create_snapshot(&snap_id, mode, |snap_dir| {
        let platform_dir = snap_dir.join("platform");
        let nat_port = capture_quiesced(&platform_dir, snap_dir)?;
        // The hypervisor requires PCI state on restore, but only ap.bin is named in the manifest.
        ensure!(
            platform_dir.join("pci.bin").is_file(),
            "missing platform/pci.bin after snapshot capture"
        );
        if let Some(port) = nat_port {
            std::fs::write(snap_dir.join("nat_port"), port.to_string())?;
        }

        let ram_bytes = memory_mib * 1024 * 1024;
        let (ram_file, layer_depth) = export_ram_layer(
            &ctx.store,
            &platform_dir.join("ram.base"),
            snap_dir,
            ram_bytes,
            parent_id.as_deref(),
            if ctx.restored_from_snapshot {
                warm_export
            } else {
                RamExport::ColdBase
            },
        )?;

        let aux_file = match ctx.aux_source.as_ref().filter(|p| p.is_file()) {
            Some(aux_src) => {
                let dst = snap_dir.join("aux.img");
                apfs_clonefile(&aux_src.canonicalize()?, &dst)?;
                Some("aux.img".to_string())
            }
            None => None,
        };

        let mut machine = ctx.machine.clone();
        if let MachineConfig::Vphone600apV1 {
            aux_disk,
            template_dir,
            ..
        } = &mut machine
        {
            if aux_file.is_some() {
                *aux_disk = None;
                *template_dir = None;
            }
        }

        let created_at_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        Ok(SnapshotManifest {
            machine,
            balloon: ctx.balloon_enabled,
            image: ctx.image.clone(),
            warm_version: ctx.labels.get("nai.warm.version").cloned(),
            schema_version: SNAPSHOT_SCHEMA_VERSION,
            network_interfaces: ctx.network_interfaces.clone(),
            snapshot_id: snap_id.clone(),
            name,
            parent_id,
            layer_depth,
            commit_state: SnapshotCommitMode::Sealed,
            published: true,
            durable: false,
            boot_session_uuid: vm_id.to_string(),
            created_at_unix_ms,
            devices: ctx.devices.clone(),
            cpus,
            memory_bytes: ram_bytes,
            page_size: APPLE_SILICON_PAGE_SIZE,
            ram_file,
            ranges_file: Some("ram.ranges".to_string()),
            aux_file,
            vmstate_file: PLATFORM_VMSTATE_REL_PATH.to_string(),
            disk_artifact: DiskSnapshotArtifact {
                backend: DiskBackendKind::OverlayBd,
                relative_path: "disk.obd".to_string(),
                virtual_size: ctx.root_disk.capacity_bytes(),
                logical_block_size: ctx.root_disk.sector_size(),
                sha256: None,
                base_lower_layers: ctx.base_lower_layers.clone(),
            },
            sha256_digests: BTreeMap::new(),
            data_disks: Vec::new(),
            mount_slots: Vec::new(),
            host_abi: Some(current_host_abi()),
            kernel_digest: None,
            tools_digest: None,
            dax: None,
            machine_type: MachineType::Vphone600apV1,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use nai_devices::GuestMemory;
    use nai_protocol::{default_network_interfaces, Devices};
    use nai_storage::OverlayBdBackend;
    use serde_json::json;
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Barrier};
    use tempfile::tempdir;
    use tokio::sync::Semaphore;

    fn make_test_ctx(
        dir: &Path,
        parent_snapshot_id: Option<String>,
        warm_version: Option<&str>,
    ) -> SnapshotRuntimeContext {
        let store = Arc::new(SnapshotStore::new(dir.join("snapshots")).unwrap());
        let upper = dir.join("upper");
        let root_disk = Arc::new(
            OverlayBdBackend::create_and_open(&upper, &[], 1 << 20, 4096, "zstd", None).unwrap(),
        );
        root_disk.write_at(0, &[0xAB; 4096]).unwrap();
        let mut labels = BTreeMap::new();
        if let Some(wv) = warm_version {
            labels.insert("nai.warm.version".to_string(), wv.to_string());
        }
        SnapshotRuntimeContext {
            store,
            root_disk,
            parent_snapshot_id,
            restored_from_snapshot: false,
            base_lower_layers: Vec::new(),
            aux_source: None,
            machine: MachineConfig::Vphone600apV1 {
                aux_disk: None,
                template_dir: Some(dir.join("tpl")),
                ecid: None,
                boot_args: None,
                screen_ppi: None,
                screen_scale: None,
            },
            devices: Devices::vphone().resolve(&[]).unwrap(),
            network_interfaces: default_network_interfaces(),
            image: None,
            labels,
            balloon_enabled: true,
            composed_ram: None,
            held_leases: None,
            save_permits: Arc::new(Semaphore::new(1)),
        }
    }

    #[test]
    fn cold_disk_child_owns_ram_and_warm_child_inherits_it() {
        const MIB: u64 = 1024 * 1024;
        let td = tempdir().unwrap();
        let mut ctx = make_test_ctx(td.path(), None, None);
        let save = |ctx: &SnapshotRuntimeContext, id: &str, mib: u64, fill: u8| {
            save_vphone_snapshot_with_session(
                ctx,
                "vm-1",
                2,
                mib,
                &json!({"snapshot_id": id}),
                |platform, dir| {
                    write_mock_platform_state(platform, mib * MIB, fill)?;
                    ctx.root_disk.export_snapshot_layer(&dir.join("disk.obd"))?;
                    Ok(None)
                },
            )
            .unwrap()
        };
        save(&ctx, "disk-parent", 4, 0x11);
        ctx.parent_snapshot_id = Some("disk-parent".into());
        // Disk-only cold starts can change the memory size. Equal sizes must not
        // accidentally reintroduce a dependency on the old boot's RAM either.
        for (id, mib) in [("resized", 3), ("same-size", 4)] {
            let cold = save(&ctx, id, mib, 0x22);
            assert_eq!(cold.ram_file, "ram.base");
            assert_eq!(cold.parent_id.as_deref(), Some("disk-parent"));
            assert_eq!(cold.layer_depth, 1);
            assert_eq!(cold.memory_bytes, mib * MIB);
            assert!(!ctx.store.snapshot_dir(id).join("ram.delta").exists());
        }
        ctx.parent_snapshot_id = Some("resized".into());
        ctx.restored_from_snapshot = true;
        let warm = save(&ctx, "warm", 3, 0x33);
        assert_eq!(warm.parent_id.as_deref(), Some("resized"));
        assert_eq!(warm.layer_depth, 2);
        assert_eq!(warm.ram_file, "ram.delta");
        let chain = ctx.store.resolve_ancestor_chain("warm").unwrap();
        assert_eq!(chain.len(), 3);
        let compose = |n| {
            ctx.store
                .compose_memory_with_options(
                    0,
                    &chain[..n],
                    ComposeOptions {
                        cow_mapping: CowMappingStrategy::Contiguous,
                    },
                )
                .unwrap()
        };
        let parent = compose(2);
        let child = compose(3);
        assert_eq!(child.size(), 3 * MIB);
        let mut byte = [0];
        child.read_bytes(0, &mut byte).unwrap();
        assert_eq!(byte, [0x33]);
        child.write_bytes(0, &[0x44]).unwrap();
        parent.read_bytes(0, &mut byte).unwrap();
        assert_eq!(byte, [0x22]);
        compose(3).read_bytes(0, &mut byte).unwrap();
        assert_eq!(byte, [0x33]);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn short_sparse_extents_across_a_page_boundary_survive_restore() {
        use std::os::unix::fs::FileExt;
        let dir = tempdir().unwrap();
        let path = dir.path().join("ram.base");
        let f = File::create_new(&path).unwrap();
        let size = 128 << 20;
        let base = 32 << 20;
        f.set_len(size).unwrap();
        f.write_all_at(&[0x51; 4096], base + 12288).unwrap();
        f.write_all_at(&[0x62; 4096], base + 20480).unwrap();
        f.sync_all().unwrap();
        // Expose two 4 KiB data fragments in adjacent 16 KiB guest pages.
        // On volumes without hole punching the same bytes must still round-trip.
        for (offset, len) in [(0, 12288), (16384, 4096), (24576, 8192)] {
            let hole = libc::fpunchhole_t {
                fp_flags: 0,
                reserved: 0,
                fp_offset: (base + offset) as _,
                fp_length: len,
            };
            // SAFETY: the open descriptor and input struct live through fcntl.
            unsafe {
                libc::fcntl(f.as_raw_fd(), libc::F_PUNCHHOLE, &hole);
            }
        }
        f.sync_all().unwrap();
        let mmap = ReadOnlyMmap::open(&path, size as usize).unwrap();
        let ranges = collect_nonzero_base_ranges(&mmap.file, mmap.as_slice(), size).unwrap();
        assert_eq!(
            ranges,
            vec![RamRange {
                guest_offset: base,
                file_offset: base,
                len: 2 * PAGE_SIZE
            }]
        );
        let table = RamRangeTable::new(size, base_ranges(&path, size, true).unwrap()).unwrap();
        let ranges_path = dir.path().join("ram.ranges");
        table.write_to_file(&ranges_path).unwrap();
        let mem = nai_snapshot::CanonicalMemory::compose_from_layers_with_options(
            0,
            size,
            &[nai_snapshot::MemoryLayerSpec {
                data_path: path,
                ranges_path,
            }],
            ComposeOptions {
                cow_mapping: CowMappingStrategy::Contiguous,
            },
        )
        .unwrap();
        let mut restored = [0; 2 * PAGE_SIZE as usize];
        mem.read_bytes(base, &mut restored).unwrap();
        assert_eq!(
            &restored[..],
            &mmap.as_slice()[base as usize..base as usize + restored.len()]
        );
    }

    fn write_mock_platform_state(platform_dir: &Path, ram_bytes: u64, fill: u8) -> Result<()> {
        std::fs::create_dir_all(platform_dir)?;
        std::fs::write(platform_dir.join("ap.bin"), b"VPSNP011-AP")?;
        std::fs::write(platform_dir.join("pci.bin"), b"VPSNP011-PCI-STATE")?;
        std::fs::write(platform_dir.join("sep.bin"), b"VPSNP011-SEP")?;
        std::fs::write(platform_dir.join("nvram.base"), b"NVRAM-DATA")?;
        let mut ram = vec![0u8; ram_bytes as usize];
        ram[0..(PAGE_SIZE as usize)].fill(fill);
        std::fs::write(platform_dir.join("ram.base"), &ram)?;
        Ok(())
    }

    #[test]
    fn only_dense_fragmented_roots_use_a_contiguous_mapping() {
        let runs = |count: u64, pages: u64| {
            (0..count)
                .map(|i| RamRange {
                    guest_offset: i * 16 * PAGE_SIZE,
                    file_offset: i * 16 * PAGE_SIZE,
                    len: pages * PAGE_SIZE,
                })
                .collect::<Vec<_>>()
        };
        let size = 1024 * 16 * PAGE_SIZE;
        let dense = compact_dense_root(runs(1024, 15), size);
        assert_eq!(dense.len(), 1);
        assert_eq!(dense[0].len, size);
        assert_eq!(dense[0].file_offset, 0);
        assert_eq!(dense[0].guest_offset, 0);
        assert_eq!(compact_dense_root(runs(1024, 14), size).len(), 1024);
        assert_eq!(compact_dense_root(runs(512, 15), size / 2).len(), 512);
    }

    fn check_private_mappings(mut root: SnapshotManifest) {
        let td = tempdir().unwrap();
        let store = SnapshotStore::new(td.path()).unwrap();
        let dir = store.snapshot_dir("root");
        std::fs::create_dir_all(&dir).unwrap();
        let size = 16 * PAGE_SIZE;
        let data = dir.join("ram.base");
        let file = File::create(&data).unwrap();
        file.set_len(size).unwrap();
        drop(file);
        let write_ranges = |file_offset| {
            RamRangeTable::new(
                size,
                vec![RamRange {
                    guest_offset: 0,
                    file_offset,
                    len: size,
                }],
            )
            .unwrap()
            .write_to_file(&dir.join("ram.ranges"))
            .unwrap();
        };
        write_ranges(0);
        root.memory_bytes = size;
        store
            .publish_snapshot(&root, SnapshotCommitMode::Sealed)
            .unwrap();
        let compose = || {
            store.compose_memory_with_options(
                0,
                std::slice::from_ref(&root),
                ComposeOptions {
                    cow_mapping: CowMappingStrategy::Contiguous,
                },
            )
        };
        let first = compose().unwrap();
        let second = compose().unwrap();
        // Both private mappings outlive the source mapping. Touch both sides of
        // a 64 KiB boundary and the last byte of the sparse file.
        for offset in [0, 65535, 65536, size as usize - 1] {
            // SAFETY: both arenas cover size bytes, with no other writers.
            unsafe {
                first.hva_ptr().add(offset).write(0x42);
                assert_eq!(second.hva_ptr().add(offset).read(), 0);
                second.hva_ptr().add(offset).write(0x91);
                assert_eq!(first.hva_ptr().add(offset).read(), 0x42);
            }
        }
        drop((first, second));
        assert_eq!(std::fs::read(&data).unwrap(), vec![0; size as usize]);
        for offset in [PAGE_SIZE, u64::MAX - PAGE_SIZE + 1] {
            write_ranges(offset);
            assert!(compose().is_err());
        }
    }

    #[test]
    fn sparse_base_and_multilayer_delta_compose_memory_exact() {
        let td = tempdir().unwrap();
        let ctx = make_test_ctx(td.path(), None, None);
        let store = &ctx.store;
        let page = PAGE_SIZE as usize;
        let ram_bytes = (page * 8) as u64;

        let root_dir = store.snapshot_dir("root");
        std::fs::create_dir_all(root_dir.join("platform")).unwrap();
        std::fs::write(root_dir.join("platform/ap.bin"), b"ap").unwrap();
        std::fs::write(root_dir.join("platform/pci.bin"), b"pci").unwrap();
        std::fs::write(root_dir.join("disk.obd"), b"root-disk").unwrap();
        let mut root_buf = vec![0u8; ram_bytes as usize];
        root_buf[0..page].fill(0x11);
        root_buf[page * 2..page * 4].fill(0x22);
        root_buf[page * 5..page * 6].fill(0x29);
        let root_dump = root_dir.join("platform/ram.base");
        std::fs::write(&root_dump, &root_buf).unwrap();
        let (rf0, d0) = export_ram_artifact(store, &root_dump, &root_dir, ram_bytes, None).unwrap();
        assert_eq!(rf0, "ram.base");
        assert_eq!(d0, 0);
        let rt0 = RamRangeTable::read_from_file(&root_dir.join("ram.ranges")).unwrap();
        assert_eq!(rt0.ranges.len(), 3);
        assert_eq!(rt0.total_delta_bytes(), (page * 4) as u64);

        let mut m0 = SnapshotManifest {
            machine: ctx.machine.clone(),
            balloon: true,
            image: None,
            warm_version: None,
            schema_version: SNAPSHOT_SCHEMA_VERSION,
            network_interfaces: default_network_interfaces(),
            snapshot_id: "root".to_string(),
            name: "root".to_string(),
            parent_id: None,
            layer_depth: 0,
            commit_state: SnapshotCommitMode::Sealed,
            published: true,
            durable: false,
            boot_session_uuid: "vm-0".to_string(),
            created_at_unix_ms: 0,
            devices: ctx.devices.clone(),
            cpus: 2,
            memory_bytes: ram_bytes,
            page_size: APPLE_SILICON_PAGE_SIZE,
            ram_file: rf0,
            ranges_file: Some("ram.ranges".to_string()),
            aux_file: None,
            vmstate_file: PLATFORM_VMSTATE_REL_PATH.to_string(),
            disk_artifact: DiskSnapshotArtifact {
                backend: DiskBackendKind::OverlayBd,
                relative_path: "disk.obd".to_string(),
                virtual_size: 1 << 20,
                logical_block_size: 4096,
                sha256: None,
                base_lower_layers: Vec::new(),
            },
            sha256_digests: BTreeMap::new(),
            data_disks: Vec::new(),
            mount_slots: Vec::new(),
            host_abi: Some(current_host_abi()),
            kernel_digest: None,
            tools_digest: None,
            dax: None,
            machine_type: MachineType::Vphone600apV1,
        };
        store
            .publish_snapshot(&m0, SnapshotCommitMode::Sealed)
            .unwrap();

        check_private_mappings(m0.clone());
        let d1_dir = store.snapshot_dir("d1");
        std::fs::create_dir_all(d1_dir.join("platform")).unwrap();
        let mut d1_buf = root_buf.clone();
        d1_buf[page..page * 2].fill(0x33);
        d1_buf[page * 3..page * 4].fill(0x00);
        let d1_dump = d1_dir.join("platform/ram.base");
        std::fs::write(&d1_dump, &d1_buf).unwrap();
        let (rf1, d1) =
            export_ram_artifact(store, &d1_dump, &d1_dir, ram_bytes, Some("root")).unwrap();
        assert_eq!(rf1, "ram.delta");
        assert_eq!(d1, 1);
        m0.snapshot_id = "d1".to_string();
        m0.name = "d1".to_string();
        m0.parent_id = Some("root".to_string());
        m0.layer_depth = 1;
        m0.ram_file = rf1;
        store
            .publish_snapshot(&m0, SnapshotCommitMode::Sealed)
            .unwrap();

        let chain1 = store.resolve_ancestor_chain("d1").unwrap();
        let mem1 = store
            .compose_memory_with_options(
                0,
                &chain1,
                ComposeOptions {
                    cow_mapping: CowMappingStrategy::Contiguous,
                },
            )
            .unwrap();
        let slice1 = unsafe { std::slice::from_raw_parts(mem1.hva_ptr(), mem1.size() as usize) };
        assert_eq!(slice1, d1_buf.as_slice());

        let fast = store.snapshot_dir("fast");
        std::fs::create_dir_all(&fast).unwrap();
        let dump = fast.join("quiesced.bin");
        // Replace the entire delta with the original bytes. This also
        // exercises formerly dirty pages that have since been zeroed.
        std::fs::write(&dump, &root_buf).unwrap();
        let (file, depth) = export_ram_layer(
            store,
            &dump,
            &fast,
            ram_bytes,
            Some("d1"),
            RamExport::FullDelta,
        )
        .unwrap();
        assert_eq!(file, "ram.delta");
        assert_eq!(depth, 2);
        assert!(!dump.exists());
        let table = RamRangeTable::read_from_file(&fast.join("ram.ranges")).unwrap();
        assert_eq!(table.ranges.len(), 1);
        assert_eq!(table.total_delta_bytes(), ram_bytes);
        m0.snapshot_id = "fast".to_string();
        m0.name = m0.snapshot_id.clone();
        m0.parent_id = Some("d1".to_string());
        m0.layer_depth = depth;
        m0.ram_file = file;
        store
            .publish_snapshot(&m0, SnapshotCommitMode::Sealed)
            .unwrap();
        let chain = store.resolve_ancestor_chain("fast").unwrap();
        let mem = store
            .compose_memory_with_options(
                0,
                &chain,
                ComposeOptions {
                    cow_mapping: CowMappingStrategy::Contiguous,
                },
            )
            .unwrap();
        let bytes = unsafe { std::slice::from_raw_parts(mem.hva_ptr(), mem.size() as usize) };
        assert_eq!(bytes, root_buf.as_slice());
        assert_eq!(slice1, d1_buf.as_slice());

        // A complete intermediate layer still accepts subsequent sparse deltas.
        let leaf = store.snapshot_dir("leaf");
        std::fs::create_dir_all(&leaf).unwrap();
        let dump = leaf.join("quiesced.bin");
        let mut expected = root_buf.clone();
        expected[page * 4] = 0x5a;
        std::fs::write(&dump, &expected).unwrap();
        let (file, depth) =
            export_ram_artifact(store, &dump, &leaf, ram_bytes, Some("fast")).unwrap();
        m0.snapshot_id = "leaf".to_string();
        m0.name = m0.snapshot_id.clone();
        m0.parent_id = Some("fast".to_string());
        m0.layer_depth = depth;
        m0.ram_file = file;
        store
            .publish_snapshot(&m0, SnapshotCommitMode::Sealed)
            .unwrap();
        let chain = store.resolve_ancestor_chain("leaf").unwrap();
        let mixed = store
            .compose_memory_with_options(
                0,
                &chain,
                ComposeOptions {
                    cow_mapping: CowMappingStrategy::Contiguous,
                },
            )
            .unwrap();
        let actual = unsafe { std::slice::from_raw_parts(mixed.hva_ptr(), mixed.size() as usize) };
        assert_eq!(actual, expected);
        assert_eq!(bytes, root_buf.as_slice());

        // A masked ancestor must still pass file-offset validation.
        RamRangeTable::new(
            ram_bytes,
            vec![RamRange {
                guest_offset: 0,
                file_offset: u64::MAX - PAGE_SIZE + 1,
                len: PAGE_SIZE,
            }],
        )
        .unwrap()
        .write_to_file(&d1_dir.join("ram.ranges"))
        .unwrap();
        assert!(store
            .compose_memory_with_options(
                0,
                &chain,
                ComposeOptions {
                    cow_mapping: CowMappingStrategy::Contiguous
                }
            )
            .is_err());
        // Full-delta export must also reject a corrupted ancestor range table without mapping parent RAM.
        let bad_full = store.snapshot_dir("bad-full");
        std::fs::create_dir_all(&bad_full).unwrap();
        let bad_dump = bad_full.join("quiesced.bin");
        std::fs::write(&bad_dump, &expected).unwrap();
        assert!(export_ram_layer(
            store,
            &bad_dump,
            &bad_full,
            ram_bytes,
            Some("leaf"),
            RamExport::FullDelta
        )
        .is_err());
    }

    #[test]
    fn committed_mode_computes_digests_and_rejects_invalid_commit_mode() {
        let td = tempdir().unwrap();
        let ctx = make_test_ctx(td.path(), None, Some("v1-warm"));

        // Invalid `commit_mode` must fail explicitly instead of silently downgrading to Sealed.
        for bad_mode in [
            json!({"snapshot_id": "s-bad", "commit_mode": "comitted"}),
            json!({"snapshot_id": "s-bad", "commit_mode": 123}),
        ] {
            let err = save_vphone_snapshot_with_session(&ctx, "vm-1", 2, 1, &bad_mode, |_p, _s| {
                unreachable!("must fail before capture")
            })
            .unwrap_err();
            assert!(err.to_string().contains("invalid commit_mode"), "{err}");
            assert!(!ctx.store.snapshot_dir("s-bad").exists());
        }

        let manifest = save_vphone_snapshot_with_session(
            &ctx,
            "vm-1",
            2,
            1, // 1 MiB
            &json!({ "snapshot_id": "snap-c1", "commit_mode": "committed" }),
            |platform_dir, snap_dir| {
                write_mock_platform_state(platform_dir, 1024 * 1024, 0x5A)?;
                ctx.root_disk
                    .export_snapshot_layer(&snap_dir.join("disk.obd"))?;
                Ok(Some(42424))
            },
        )
        .unwrap();

        assert_eq!(manifest.commit_state, SnapshotCommitMode::Committed);
        assert!(manifest.durable);
        let pub_state = ctx.store.load_publish_state("snap-c1").unwrap();
        assert_eq!(pub_state.mode, SnapshotCommitMode::Committed);
        for key in [
            "disk.obd",
            "nat_port",
            "ram.base",
            "ram.ranges",
            "platform/ap.bin",
            "platform/pci.bin",
            "platform/sep.bin",
            "platform/nvram.base",
        ] {
            assert!(
                manifest.sha256_digests.contains_key(key),
                "missing digest for {key}"
            );
        }
        assert!(ctx.store.warm_files_intact(&manifest, true).unwrap());

        // Truncating `platform/pci.bin` must invalidate both fast and verified warm checks!
        let pci_path = ctx.store.snapshot_dir("snap-c1").join("platform/pci.bin");
        std::fs::write(&pci_path, b"trunc").unwrap();
        assert!(!ctx.store.warm_files_intact(&manifest, false).unwrap());
        assert!(!ctx.store.warm_files_intact(&manifest, true).unwrap());
    }

    #[test]
    fn incomplete_platform_capture_is_not_published() {
        let td = tempdir().unwrap();
        let ctx = make_test_ctx(td.path(), None, None);
        let err = save_vphone_snapshot_with_session(
            &ctx,
            "vm-1",
            2,
            1,
            &json!({"snapshot_id": "no-pci"}),
            |platform, _| {
                write_mock_platform_state(platform, 1024 * 1024, 0x5a)?;
                std::fs::remove_file(platform.join("pci.bin"))?;
                Ok(None)
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("pci.bin"));
        assert!(!ctx.store.snapshot_dir("no-pci").exists());
    }

    #[test]
    fn rejects_mismatched_parent_id_request() {
        let td = tempdir().unwrap();
        let ctx = make_test_ctx(td.path(), Some("real-parent".to_string()), None);

        for bad in [
            json!({"snapshot_id": "s1", "parent_id": "forged-parent"}),
            json!({"snapshot_id": "s1", "parent_id": ""}),
        ] {
            let err = save_vphone_snapshot_with_session(&ctx, "vm-1", 2, 1, &bad, |_p, _s| {
                unreachable!("must fail before capture")
            })
            .unwrap_err();
            assert!(err.to_string().contains("parent_id"), "{err}");
            assert!(!ctx.store.snapshot_dir("s1").exists());
        }
    }

    #[test]
    fn concurrent_same_id_and_gc_during_committed_save_are_protected() {
        let td = tempdir().unwrap();
        let ctx1 = Arc::new(make_test_ctx(td.path(), None, None));
        let mut ctx2 = make_test_ctx(td.path(), None, None);
        ctx2.store = Arc::clone(&ctx1.store);
        let ctx2 = Arc::new(ctx2);

        let store_for_gc = Arc::clone(&ctx1.store);
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let entered_w = Arc::clone(&entered);
        let release_w = Arc::clone(&release);
        let c1 = Arc::clone(&ctx1);
        let writer = std::thread::spawn(move || {
            save_vphone_snapshot_with_session(
                &c1,
                "vm-a",
                2,
                1,
                &json!({ "snapshot_id": "race-snap", "commit_mode": "committed" }),
                |platform_dir, snap_dir| {
                    write_mock_platform_state(platform_dir, 1024 * 1024, 0x33)?;
                    c1.root_disk
                        .export_snapshot_layer(&snap_dir.join("disk.obd"))?;
                    entered_w.wait();
                    release_w.wait();
                    Ok(None)
                },
            )
        });

        entered.wait();
        let dup_err = save_vphone_snapshot_with_session(
            &ctx2,
            "vm-b",
            2,
            1,
            &json!({ "snapshot_id": "race-snap" }),
            |_p, _s| Ok(None),
        )
        .unwrap_err();
        assert!(
            dup_err.to_string().contains("reserve snapshot"),
            "{dup_err}"
        );

        let gc = store_for_gc.run_gc(&HashSet::new()).unwrap();
        assert!(gc.live_leased.contains(&"race-snap".to_string()));
        assert!(!gc.reclaimed.contains(&"race-snap".to_string()));

        release.wait();
        let saved = writer.join().unwrap().unwrap();
        assert_eq!(saved.snapshot_id, "race-snap");
        assert_eq!(saved.commit_state, SnapshotCommitMode::Committed);
        assert!(ctx1
            .store
            .snapshot_dir("race-snap")
            .join("ram.base")
            .is_file());
    }

    struct MockDriver {
        paused: AtomicBool,
        fail_save: bool,
        fail_resume: bool,
    }

    impl PlatformSnapshotDriver for MockDriver {
        fn is_paused(&self) -> bool {
            self.paused.load(Ordering::SeqCst)
        }
        fn pause(&self) -> Result<()> {
            self.paused.store(true, Ordering::SeqCst);
            Ok(())
        }
        fn resume(&self) -> Result<()> {
            if self.fail_resume {
                anyhow::bail!("simulated resume failure");
            }
            self.paused.store(false, Ordering::SeqCst);
            Ok(())
        }
        fn save_platform(&self, platform_dir: &Path) -> Result<()> {
            if self.fail_save {
                anyhow::bail!("simulated platform save failure");
            }
            write_mock_platform_state(platform_dir, 1024 * 1024, 0x77)
        }
    }

    #[test]
    fn export_and_resume_failures_propagate_and_preserve_pause_semantics() {
        let td = tempdir().unwrap();
        let ctx = make_test_ctx(td.path(), None, None);

        // Case A: VM was running -> save fails -> resumed back to `false` and dir removed
        let drv_running = MockDriver {
            paused: AtomicBool::new(false),
            fail_save: true,
            fail_resume: false,
        };
        let err = save_vphone_snapshot_with_session(
            &ctx,
            "vm-run",
            2,
            1,
            &json!({ "snapshot_id": "fail-running" }),
            |p, s| pause_save_and_export(&drv_running, ctx.root_disk.as_ref(), p, s, || None),
        )
        .unwrap_err();
        assert!(err.to_string().contains("simulated platform save failure"));
        assert!(!drv_running.is_paused());
        assert!(!ctx.store.snapshot_dir("fail-running").exists());

        // Case B: VM was already paused -> save fails -> stays `paused == true` and dir removed
        let drv_paused = MockDriver {
            paused: AtomicBool::new(true),
            fail_save: true,
            fail_resume: false,
        };
        let _ = save_vphone_snapshot_with_session(
            &ctx,
            "vm-paused",
            2,
            1,
            &json!({ "snapshot_id": "fail-paused" }),
            |p, s| pause_save_and_export(&drv_paused, ctx.root_disk.as_ref(), p, s, || None),
        )
        .unwrap_err();
        assert!(drv_paused.is_paused());
        assert!(!ctx.store.snapshot_dir("fail-paused").exists());

        // Case C: Capture succeeds (and reads NAT port while `is_paused() == true`), but `resume()`
        // fails -> error MUST propagate and roll back the unpublished snapshot directory!
        let drv_resume_fail = MockDriver {
            paused: AtomicBool::new(false),
            fail_save: false,
            fail_resume: true,
        };
        let saw_paused = AtomicBool::new(false);
        let r_err = save_vphone_snapshot_with_session(
            &ctx,
            "vm-resume-err",
            2,
            1,
            &json!({ "snapshot_id": "fail-resume" }),
            |p, s| {
                pause_save_and_export(&drv_resume_fail, ctx.root_disk.as_ref(), p, s, || {
                    saw_paused.store(drv_resume_fail.is_paused(), Ordering::SeqCst);
                    Some(45000)
                })
            },
        )
        .unwrap_err();
        assert!(
            saw_paused.load(Ordering::SeqCst),
            "NAT port must be sampled while paused"
        );
        assert!(
            r_err.to_string().contains("resume VMM after snapshot"),
            "{r_err:#}"
        );
        assert!(!ctx.store.snapshot_dir("fail-resume").exists());
    }
}
