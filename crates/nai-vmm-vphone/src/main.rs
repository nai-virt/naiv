//! `nai-vmm-vphone` binary entrypoint.

use anyhow::{ensure, Context, Result};
use clap::Parser;
use nai_nbd::NbdServer;
use nai_net::VmUserspaceNat;
use nai_protocol::APPLE_SILICON_PAGE_SIZE;
use nai_storage::{is_remote_layer_uri, BlockBackend, OverlayBdBackend};
use nai_vmm_vphone::config::{
    bind_unix_listener_safe, export_updated_aux_bundle, prepare_sun_safe_path, CliArgs,
    ResolvedRuntimeConfig,
};
use nai_vmm_vphone::control_sock::serve_nai_control_sock;
use nai_vmm_vphone::ffi::{
    nai_vphone_sep_worker_entry, run_main_runloop, stop_main_runloop, HvSession, NaiVphoneHvParams,
};
use nai_vmm_vphone::net_bridge::{create_dgram_socketpair_4mb, spawn_dgram_nat_bridge};
use nai_vmm_vphone::state::{RuntimeState, SnapshotRuntimeContext, MAX_CONCURRENT_SCREENSHOTS};
use parking_lot::Mutex;
use std::ffi::{c_void, CStr, CString};
use std::os::raw::{c_char, c_int};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

// One session per process. The callback's reason pointer is borrowed from the session.
static SESSION_EXIT: OnceLock<(i32, String)> = OnceLock::new();

unsafe extern "C" fn on_vmm_exit(code: c_int, reason: *const c_char, _ctx: *mut c_void) {
    let r = if reason.is_null() {
        "unknown"
    } else {
        CStr::from_ptr(reason).to_str().unwrap_or("unknown")
    };
    eprintln!("[nai-vmm-vphone] VMM session exited: code={code} reason={r}");
    let _ = SESSION_EXIT.set((code, r.to_owned()));
    stop_main_runloop();
}

fn session_exit_code(code: i32, reason: &str, started: bool) -> Result<ExitCode> {
    ensure!(
        code == 0,
        "vPhone session exited with code {code} ({reason})"
    );
    Ok(if reason == "reboot" {
        ExitCode::from(nai_protocol::EXIT_GUEST_RESET)
    } else {
        ensure!(started, "vPhone session exited during startup");
        ExitCode::SUCCESS
    })
}

// The NBD disk geometry is independent of the registry cache block size.
const SECTOR_SIZE: u32 = 4096;

fn open_overlaybd_backend(
    cfg: &ResolvedRuntimeConfig,
    rt_handle: &tokio::runtime::Handle,
    known_local_capacity: Option<u64>,
) -> Result<OverlayBdBackend> {
    if cfg.layers.iter().any(|l| is_remote_layer_uri(l)) {
        if let Some(ref sock) = cfg.storaged_sock {
            return OverlayBdBackend::open_remote_via_daemon_with_options(
                sock,
                &cfg.layers,
                Some(&cfg.obd_upper_dir),
                false,
                SECTOR_SIZE,
                Some(rt_handle.clone()),
                Some(&cfg.vm_id),
                cfg.storage_block_size.map(u64::from),
                cfg.startup_manifest.as_deref().and_then(|p| p.to_str()),
            );
        }
        let cache_dir = cfg.run_dir.join("obd-cache");
        std::fs::create_dir_all(&cache_dir)?;
        OverlayBdBackend::open_remote(
            &cfg.layers,
            &cache_dir,
            Some(&cfg.obd_upper_dir),
            false,
            SECTOR_SIZE,
            Some(rt_handle.clone()),
        )
    } else {
        let lowers: Vec<PathBuf> = cfg.layers.iter().map(PathBuf::from).collect();
        let cap = match known_local_capacity {
            Some(c) => c,
            None => lowers
                .first()
                .map(|p| OverlayBdBackend::probe_layer_virtual_size(p))
                .transpose()?
                .unwrap_or(64 << 30),
        };
        OverlayBdBackend::create_and_open(
            &cfg.obd_upper_dir,
            &lowers,
            cap,
            SECTOR_SIZE,
            "zstd",
            Some(rt_handle.clone()),
        )
    }
}

// Drop this after the session, NBD export and Tokio runtime. The manager
// can also find the short directory via nbd.sock after a forced termination.
struct RuntimeSockets<'a> {
    short_dir: PathBuf,
    paths: [&'a Path; 4],
}

impl Drop for RuntimeSockets<'_> {
    fn drop(&mut self) {
        for path in self.paths {
            if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_socket())
                || std::fs::read_link(path)
                    .is_ok_and(|target| target.parent() == Some(&self.short_dir))
            {
                let _ = std::fs::remove_file(path);
            }
        }
        let _ = std::fs::remove_dir_all(&self.short_dir);
    }
}

fn vphone_fd_limit(current: libc::rlim_t, hard: libc::rlim_t) -> libc::rlim_t {
    current.max(hard.min(4096))
}

// The VMM owns the guest's NAT sockets and the NBD backend. On macOS a
// 256-fd soft limit lets a burst of connections prevent OverlayBD from
// opening upper.data / upper.index for FLUSH, failing the entire guest disk.
fn reserve_file_descriptors() -> std::io::Result<()> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: both calls use a live rlimit and only change this process's soft limit.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let target = vphone_fd_limit(limit.rlim_cur, limit.rlim_max);
    if limit.rlim_cur < target {
        limit.rlim_cur = target;
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

fn main() -> Result<ExitCode> {
    // Intercept `--sep-worker` immediately before ObjC / Tokio / tracing initialization!
    let raw_args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if let Err(err) = reserve_file_descriptors() {
        eprintln!("[nai-vmm-vphone] failed to raise RLIMIT_NOFILE: {err}");
    }
    if raw_args.iter().any(|a| a.as_os_str() == "--sep-worker") {
        let mut c_strs: Vec<CString> = raw_args
            .iter()
            .map(|s| CString::new(s.as_os_str().as_bytes()).expect("nul in argv"))
            .collect();
        let mut c_ptrs: Vec<*mut c_char> = c_strs
            .iter_mut()
            .map(|cs| cs.as_ptr() as *mut c_char)
            .collect();
        c_ptrs.push(std::ptr::null_mut());
        let rc = unsafe {
            nai_vphone_sep_worker_entry((c_ptrs.len() - 1) as c_int, c_ptrs.as_mut_ptr())
        };
        std::process::exit(rc);
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let _ = nai_snapshot::seal_inherited_fds_cloexec();
    if std::env::var_os("VPHONE_HV_VCPU_QOS").is_none() {
        std::env::set_var("VPHONE_HV_VCPU_QOS", "default");
    }
    let cli = CliArgs::parse();
    let (cfg, snapshot_store, held_leases) = ResolvedRuntimeConfig::resolve_with_store(cli)?;
    let restore_boost = if cfg.restore_snapshot_id.is_some() {
        let boost = nai_vmm_vphone::ffi::RestoreBoost::begin();
        // SAFETY: dispatches a one-shot background Metal device warm-up with no VM pointers.
        unsafe { nai_vmm_vphone::ffi::nai_vphone_prime_metal() };
        boost
    } else {
        None
    };

    let memory_bytes = cfg.memory_mb * 1024 * 1024;
    ensure!(
        memory_bytes.is_multiple_of(APPLE_SILICON_PAGE_SIZE),
        "memory_mb ({}) must be 16 KiB-aligned",
        cfg.memory_mb
    );

    ensure!(
        !cfg.layers.is_empty(),
        "no OverlayBD layers found in LaunchConfig or template Disk.obd"
    );

    let parent_platform_dir = cfg
        .disk_parent_id
        .as_deref()
        .map(|id| snapshot_store.snapshot_dir(id).join("platform"));
    let (composed_ram, snapshot_platform_dir) = if let Some(ref snap_id) = cfg.restore_snapshot_id {
        let ram = snapshot_store.compose_memory_with_options(
            0,
            &cfg.restore_chain,
            nai_snapshot::ComposeOptions {
                cow_mapping: nai_snapshot::CowMappingStrategy::Contiguous,
            },
        )?;
        ensure!(
            ram.size() == memory_bytes,
            "snapshot '{snap_id}' composed RAM {} != expected {memory_bytes}",
            ram.size()
        );
        let plat_dir = snapshot_store.snapshot_dir(snap_id).join("platform");
        ensure!(
            plat_dir.join("ap.bin").is_file(),
            "missing platform snapshot state at {}",
            plat_dir.display()
        );
        (Some(ram), Some(plat_dir))
    } else {
        (None, None)
    };

    // Stage per-instance firmware, isolated NVRAM & SEPStorage, and writable obd_upper
    let fw_dir = cfg.template_dir.join("hv-fw");
    let sep_rom = cfg.template_dir.join("OpenSEP.bin");
    ensure!(fw_dir.is_dir(), "missing fw_dir {}", fw_dir.display());
    ensure!(
        sep_rom.is_file(),
        "missing OpenSEP.bin {}",
        sep_rom.display()
    );

    let nvram_dst = cfg.run_dir.join("nvram.bin");
    let sep_storage_dst = cfg.run_dir.join("SEPStorage");
    // On warm restore (`snapshot_platform_dir.is_some()`), `libvphone_hv` transactionally stages
    // and swaps `nvram.base` / `sep_storage.base` into `run_dir`, so skip duplicate pre-cloning.
    if snapshot_platform_dir.is_none() {
        nai_vmm_vphone::config::initialize_private_state_with_snapshot(
            &cfg.template_dir,
            parent_platform_dir.as_deref(),
            &cfg.run_dir,
        )?;
    }
    std::fs::create_dir_all(&cfg.obd_upper_dir)?;

    // Short runtime fallback dir `/tmp/nai-vp-<pid>` so macOS 104-byte `SUN_LEN` never overflows!
    let short_dir = PathBuf::from(format!(
        "/tmp/nai-vp-{}-{}",
        std::process::id(),
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    ));
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&short_dir)?;
    }

    let nbd_link = cfg.run_dir.join("nbd.sock");
    let _cleanup = RuntimeSockets {
        short_dir: short_dir.clone(),
        paths: [
            &cfg.control_sock_requested,
            &cfg.dial_sock_requested,
            &cfg.vsock_sock_requested,
            &nbd_link,
        ],
    };
    let vsock_sock = prepare_sun_safe_path(&cfg.vsock_sock_requested, &short_dir, "vsock.sock")?;
    let dial_sock = prepare_sun_safe_path(&cfg.dial_sock_requested, &short_dir, "dial.sock")?;

    // Default to NBD for compatibility with external disk tools; opt into
    // in-process `host://root` with `NAI_VPHONE_DISK_TRANSPORT=direct`.
    let tokio_rt = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .context("build tokio runtime")?,
    );
    let rt_handle = tokio_rt.handle().clone();
    let direct = match std::env::var("NAI_VPHONE_DISK_TRANSPORT").as_deref() {
        Ok("direct") => true,
        Ok("nbd") | Ok("") | Err(std::env::VarError::NotPresent) => false,
        _ => anyhow::bail!("NAI_VPHONE_DISK_TRANSPORT must be nbd or direct"),
    };
    let local_capacity = if cfg.layers.iter().any(|l| is_remote_layer_uri(l)) {
        None
    } else {
        Some(OverlayBdBackend::probe_layer_virtual_size(Path::new(
            &cfg.layers[0],
        ))?)
    };
    let root_disk_slot = Arc::new(nai_vmm_vphone::host_disk::RootDisk::default());
    let open_disk = || open_overlaybd_backend(&cfg, &rt_handle, local_capacity);
    let overlap_open = local_capacity.filter(|_| direct && snapshot_platform_dir.is_some());
    let disk_capacity = if let Some(cap) = overlap_open {
        cap
    } else {
        root_disk_slot.open(open_disk);
        root_disk_slot.backend()?.capacity_bytes()
    };
    let nbd_session = if direct {
        None
    } else {
        let _enter = rt_handle.enter();
        let nbd_backend: Arc<dyn nai_nbd::NbdBackend> = Arc::clone(root_disk_slot.backend()?) as _;
        let srv = NbdServer::bind(&short_dir.join("nbd.sock"), "disk", nbd_backend)?;
        if nbd_link.is_symlink() {
            std::fs::remove_file(&nbd_link)?;
        }
        std::os::unix::fs::symlink(srv.socket_path(), &nbd_link)?;
        Some(srv)
    };
    let disk_url = nbd_session
        .as_ref()
        .map_or_else(|| "host://root".to_owned(), |s| s.nbd_url().to_string());

    // Bring up the policy and network bridge before the guest can send packets.
    let (host_net_fd, vmm_net_fd) = create_dgram_socketpair_4mb()?;
    let nat = VmUserspaceNat::with_snapshot(dial_sock, cfg.network.clone())?;
    if let Some(ref snap_id) = cfg.restore_snapshot_id {
        if let Ok(raw) =
            std::fs::read_to_string(snapshot_store.snapshot_dir(snap_id).join("nat_port"))
        {
            if let Ok(port) = raw.trim().parse::<u16>() {
                use nai_devices::NetFrameChannel;
                nat.restore_ephemeral_port(port);
            }
        }
    }
    nat.register_unix_http_localhost_override(1339, vsock_sock.clone());
    let (ctrl_listener, actual_ctrl_sock, _port_fwds) = tokio_rt.block_on(async {
        let _nat_task = nat.spawn()?;
        std::fs::set_permissions(nat.dial_sock_path(), std::fs::Permissions::from_mode(0o600))?;
        spawn_dgram_nat_bridge(host_net_fd, Arc::clone(&nat))?;
        let fwds =
            nai_net::spawn_port_forwards(nat.dial_sock_path().to_path_buf(), &cfg.ports).await?;
        let (listener, path) = bind_unix_listener_safe(
            &cfg.control_sock_requested,
            &short_dir,
            "control.sock",
            0o600,
        )?;
        Ok::<_, anyhow::Error>((listener, path, fwds))
    })?;

    if direct
        && std::fs::read_dir(&short_dir)
            .ok()
            .is_some_and(|mut d| d.next().is_none())
    {
        let _ = std::fs::remove_dir(&short_dir);
    }

    let c_fw = CString::new(fw_dir.as_os_str().as_bytes())?;
    let c_disk = CString::new(disk_url.as_str())?;
    let c_nvram = CString::new(nvram_dst.as_os_str().as_bytes())?;
    let c_seprom = CString::new(sep_rom.as_os_str().as_bytes())?;
    let c_sepstor = CString::new(sep_storage_dst.as_os_str().as_bytes())?;
    let c_vsock = CString::new(vsock_sock.as_os_str().as_bytes())?;
    let c_mac = CString::new(cfg.mac_address.as_str())?;
    let c_boot_args = cfg.boot_args.as_deref().map(CString::new).transpose()?;
    let c_snap_load = snapshot_platform_dir
        .as_ref()
        .map(|p| CString::new(p.as_os_str().as_bytes()))
        .transpose()?;
    let (ext_ram_ptr, ext_ram_size, ext_ram_prepopulated) = match composed_ram {
        Some(ref ram) => (ram.hva_ptr() as *mut c_void, ram.size(), true),
        None => (std::ptr::null_mut(), 0, false),
    };
    let disable_balloon = !cfg.reclaim.mode.attaches_balloon_on_cold_boot();

    let raw_vmm_fd = vmm_net_fd.as_raw_fd();
    let t_vmm = Instant::now();
    let params = NaiVphoneHvParams {
        fw_dir: c_fw.as_ptr(),
        disk_path: c_disk.as_ptr(),
        nvram_path: c_nvram.as_ptr(),
        sep_rom_path: c_seprom.as_ptr(),
        sep_storage_path: c_sepstor.as_ptr(),
        vsock_control_sock: c_vsock.as_ptr(),
        mac_address: c_mac.as_ptr(),
        boot_args: c_boot_args
            .as_ref()
            .map_or(std::ptr::null(), |c| c.as_ptr()),
        snapshot_load_dir: c_snap_load
            .as_ref()
            .map_or(std::ptr::null(), |c| c.as_ptr()),
        ecid: cfg.ecid,
        cpu_count: cfg.cpus,
        min_memory_bytes: cfg
            .reclaim
            .min_memory_mib
            .map(|m| m * 1024 * 1024)
            .unwrap_or(memory_bytes / 2),
        disable_balloon,
        memory_bytes,
        screen_width: cfg.width,
        screen_height: cfg.height,
        screen_ppi: cfg.ppi,
        screen_scale: cfg.scale,
        net_fd: raw_vmm_fd,
        headless: cfg.headless,
        external_ram_ptr: ext_ram_ptr,
        external_ram_size: ext_ram_size,
        external_ram_prepopulated: ext_ram_prepopulated,
        external_disk_snapshot: true,
        on_exit: Some(on_vmm_exit),
        on_exit_ctx: std::ptr::null_mut(),
        host_disk_ctx: if direct {
            Arc::as_ptr(&root_disk_slot).cast_mut().cast()
        } else {
            std::ptr::null_mut()
        },
        host_disk_size: disk_capacity,
        host_disk_transfer: if direct {
            Some(nai_vmm_vphone::host_disk::transfer)
        } else {
            None
        },
    };
    // session_create can already start SEP. Do not enter the library before GO.
    let manager = nai_protocol::wait_for_manager()?;
    let start_res = std::thread::scope(|scope| -> Result<_> {
        if overlap_open.is_some() {
            std::thread::Builder::new()
                .name("vphone-root".into())
                .spawn_scoped(scope, || {
                    root_disk_slot.open(|| {
                        let _boost = nai_vmm_vphone::ffi::RestoreBoost::begin();
                        open_disk()
                    });
                })
                .context("spawn root disk opener")?;
        }
        HvSession::create_and_start_when(&params, || root_disk_slot.backend().map(|_| ()))
    });
    let hv_session = match start_res {
        Ok(s) => s,
        Err(e) => {
            if let Some(nbd) = nbd_session {
                nbd.close_clean(&rt_handle);
            }
            return Err(e);
        }
    };
    let root_disk = Arc::clone(root_disk_slot.backend()?);
    drop(restore_boost);
    let vmm_init_ms = t_vmm.elapsed().as_secs_f64() * 1000.0;

    let state = Arc::new(RuntimeState {
        vm_id: cfg.vm_id.clone(),
        machine_type: cfg.machine_type,
        session: Mutex::new(Some(hv_session)),
        nbd_disk: Mutex::new(nbd_session),
        root_disk: Some(Arc::clone(&root_disk)),
        snapshot_ctx: Some(SnapshotRuntimeContext {
            store: snapshot_store,
            root_disk,
            parent_snapshot_id: cfg.disk_parent_id.clone(),
            restored_from_snapshot: cfg.restore_snapshot_id.is_some(),
            base_lower_layers: cfg.base_lower_layers.clone(),
            aux_source: cfg.aux_source.clone(),
            machine: cfg.machine,
            devices: cfg.devices,
            network_interfaces: cfg.network_interfaces,
            image: cfg.image,
            labels: cfg.labels,
            balloon_enabled: !disable_balloon,
            composed_ram,
            held_leases,
            save_permits: Arc::new(tokio::sync::Semaphore::new(1)),
        }),
        memory_mib: cfg.memory_mb,
        storaged_sock: cfg.storaged_sock.clone(),
        run_dir: cfg.run_dir.clone(),
        vsock_sock: vsock_sock.clone(),
        control_sock: actual_ctrl_sock,
        disk_path: PathBuf::from(&disk_url),
        cpus: cfg.cpus,
        screen_width: cfg.width,
        screen_height: cfg.height,
        screen_scale: cfg.scale,
        screen_ppi: cfg.ppi,
        vmm_init_ms,
        started_at: Instant::now(),
        mouse_dragging: AtomicBool::new(false),
        mock_surface_id: AtomicU32::new(0),
        mock_frame_seq: AtomicU64::new(0),
        screenshot_permits: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_SCREENSHOTS)),
        nat: Arc::clone(&nat),
    });

    // The engine can stop before the exit callback runs. Skip STARTED in
    // that case, then join the engine before inspecting its exit reason.
    let started = state
        .session
        .lock()
        .as_ref()
        .is_some_and(HvSession::is_running);
    if started {
        let _control = tokio_rt.spawn(serve_nai_control_sock(ctrl_listener, Arc::clone(&state)));
        if let Some(mut socket) = manager {
            use std::io::Write;
            socket.write_all(b"STARTED")?;
        }
        tracing::info!(
            vm_id = %state.vm_id,
            boot_mode = if cfg.restore_snapshot_id.is_some() { "warm" } else { "cold" },
            disk_url = %state.disk_path.display(),
            control_sock = %state.control_sock.display(),
            "vPhone control ready"
        );

        // Run macOS CFRunLoop on Thread 0 (required by ParavirtualizedGraphics PGDisplay)
        run_main_runloop();
    }

    // Stop and destroy HvSession BEFORE dropping `composed_ram` / `root_disk`!
    let s_opt = state.session.lock().take();
    drop(s_opt);
    if let Some(nbd) = state.nbd_disk.lock().take() {
        rt_handle.block_on(nbd.close())?;
    } else if let Some(ref disk) = state.root_disk {
        if let Err(error) = disk.flush() {
            tracing::warn!(%error, "final host disk flush failed");
        }
    }
    HvSession::check_disk_after_destroy()?;
    drop(root_disk_slot);
    let exit = match SESSION_EXIT.get() {
        Some((code, reason)) => session_exit_code(*code, reason, started)?,
        None => session_exit_code(0, "unknown", started)?,
    };
    if cfg.export_aux_on_exit {
        export_updated_aux_bundle(&cfg.template_dir, &cfg.run_dir)
            .context("export updated aux.raw bundle on exit")?;
    }
    Ok(exit)
}

#[test]
fn reboot_is_distinct_from_normal_stop_and_native_errors() {
    for started in [false, true] {
        assert_eq!(
            session_exit_code(0, "reboot", started).unwrap(),
            ExitCode::from(nai_protocol::EXIT_GUEST_RESET)
        );
    }
    for reason in ["stopped", "guest_exit"] {
        assert_eq!(
            session_exit_code(0, reason, true).unwrap(),
            ExitCode::SUCCESS
        );
        assert!(session_exit_code(0, reason, false).is_err());
    }
    assert!(session_exit_code(1, "gic_restore_failed", true).is_err());
    assert!(session_exit_code(10, "reboot", false).is_err());
}
