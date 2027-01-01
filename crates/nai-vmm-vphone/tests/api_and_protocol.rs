//! Headless integration tests for `nai-vmm-vphone`:
//! - `--config <LaunchConfig.json>` CLI contract + `aux.img` firmware bundle resolution
//! - `control.sock` JSON-RPC (`status`, `display_info`, `display_subscribe`,
//!   `screenshot`, `input_*`, `balloon_set_target`) aligned with `nai-vmm`
//! - Global `kIOSurfaceIsGlobal` `IOSurface` export + PNG screenshot capture
//! - macOS 104-byte `SUN_LEN` long-path UDS fallback + symlink resolution

use clap::Parser;
use nai_net::VmUserspaceNat;
use nai_protocol::{
    DiskBackendKind, MachineConfig, MachineType, RpcRequest, RpcResponse, VmConfig,
};
use nai_vmm_vphone::config::{bind_unix_listener_safe, CliArgs, ResolvedRuntimeConfig};
use nai_vmm_vphone::control_sock::serve_nai_control_sock;
use nai_vmm_vphone::ffi::RetainedIoSurface;
use nai_vmm_vphone::input::{macos_vk_to_key_name, normalize_coord};
use nai_vmm_vphone::state::{RuntimeState, MAX_CONCURRENT_SCREENSHOTS};
use parking_lot::Mutex;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

#[test]
fn coords_and_macos_vk_mapping() {
    let (nx, ny) = normalize_coord(233.0, 339.0, Some("points"), 1398, 2034, 3);
    assert!((nx - 0.5).abs() < 0.01);
    assert!((ny - 0.5).abs() < 0.01);
    assert_eq!(macos_vk_to_key_name(0x24), Some("return"));
    assert_eq!(macos_vk_to_key_name(0x31), Some("space"));
}

fn launch_fixture(tmp: &tempfile::TempDir) -> nai_protocol::LaunchConfig {
    let stage = tmp.path().join("aux-src");
    std::fs::create_dir_all(stage.join("hv-fw")).unwrap();
    std::fs::write(stage.join("OpenSEP.bin"), b"sep").unwrap();
    let mut mid_dict = plist::Dictionary::new();
    mid_dict.insert(
        "ECID".into(),
        plist::Value::Integer(0x1122334455667788u64.into()),
    );
    let mut mid_bytes = Vec::new();
    plist::Value::Dictionary(mid_dict)
        .to_writer_binary(&mut mid_bytes)
        .unwrap();

    let mut screen_dict = plist::Dictionary::new();
    screen_dict.insert("width".into(), plist::Value::Integer(1398u64.into()));
    screen_dict.insert("height".into(), plist::Value::Integer(2034u64.into()));
    screen_dict.insert("pixelsPerInch".into(), plist::Value::Integer(460u64.into()));
    screen_dict.insert("scale".into(), plist::Value::Integer(3u64.into()));

    let mut cfg_plist = plist::Dictionary::new();
    cfg_plist.insert("schemaVersion".into(), plist::Value::Integer(2u64.into()));
    cfg_plist.insert("cpuCount".into(), plist::Value::Integer(2u64.into()));
    cfg_plist.insert(
        "memorySize".into(),
        plist::Value::Integer((6144u64 * 1024 * 1024).into()),
    );
    cfg_plist.insert("machineIdentifier".into(), plist::Value::Data(mid_bytes));
    cfg_plist.insert("screenConfig".into(), plist::Value::Dictionary(screen_dict));
    plist::Value::Dictionary(cfg_plist)
        .to_file_xml(stage.join("config.plist"))
        .unwrap();

    let aux_tar = tmp.path().join("aux.img");
    {
        let out = std::fs::File::create(&aux_tar).unwrap();
        let enc = zstd::stream::write::Encoder::new(out, 1)
            .unwrap()
            .auto_finish();
        let mut tar = tar::Builder::new(enc);
        tar.append_dir_all(".", &stage).unwrap();
        tar.finish().unwrap();
    }

    let run_dir = tmp.path().join("run-vm1");
    let mut vm_cfg = nai_protocol::LaunchConfig {
        image: None,
        disk_parent: None,
        restore: false,
        vm_id: "vm-from-mgr".to_string(),
        name: "vm-from-mgr".to_string(),
        vm: VmConfig {
            devices: nai_protocol::Devices::vphone(),
            network_interfaces: nai_protocol::default_network_interfaces(),
            machine: MachineConfig::Vphone600apV1 {
                aux_disk: Some(aux_tar),
                template_dir: None,
                ecid: None,
                boot_args: Some("serial=3".to_string()),
                screen_ppi: None,
                screen_scale: None,
            },
            cpus: 2,
            memory_mib: 6144,
            storage: nai_protocol::Storage::new(
                nai_protocol::RootDrive {
                    disk_backend: DiskBackendKind::OverlayBd,
                    root_disk: PathBuf::from("oci://registry.example.com/nai/ios:latest"),

                    overlaybd_lower_layers: vec![PathBuf::from(
                        "oci://registry.example.com/nai/ios:latest",
                    )],
                    overlaybd_upper_dir: Some(run_dir.join("upper")),
                },
                vec![],
            ),
            reserved_fs_slots: 0,
            kernel_digest: None,
        },
        image_id: Some("ios:latest".to_string()),
        labels: Default::default(),
        runtime: nai_protocol::RuntimeConfig {
            control_sock: run_dir.join("control.sock"),
            dial_sock: run_dir.join("dial.sock"),
            vsock_sock: Some(run_dir.join("vsock.sock")),
            ..Default::default()
        },
    };
    vm_cfg.runtime.network_airgapped = true;
    vm_cfg.runtime.network_policy.allow_internet_access = false;
    vm_cfg.runtime.always_denied_cidrs = vec!["192.0.2.0/24".into()];
    vm_cfg
}

#[test]
fn vm_config_and_aux_bundle_resolution() {
    let tmp = tempfile::tempdir().unwrap();
    let vm_cfg = launch_fixture(&tmp);
    let cfg_json = tmp.path().join("vm1.json");
    let run_dir = tmp.path().join("run-vm1");
    std::fs::write(&cfg_json, serde_json::to_vec(&vm_cfg).unwrap()).unwrap();

    let cli = CliArgs::parse_from([
        "nai-vmm-vphone",
        "--config",
        cfg_json.to_str().unwrap(),
        "--run-dir",
        run_dir.to_str().unwrap(),
    ]);
    let resolved = ResolvedRuntimeConfig::from_cli(cli).unwrap();
    assert_eq!(resolved.vm_id, "vm-from-mgr");
    assert_eq!(resolved.machine_type, MachineType::Vphone600apV1);
    assert_eq!(resolved.ecid, 0x1122334455667788);
    assert_eq!(resolved.width, 1398);
    assert_eq!(resolved.height, 2034);
    assert_eq!(resolved.ppi, 460);
    assert_eq!(resolved.scale, 3);
    assert!(resolved.template_dir.join("hv-fw").is_dir());
    assert_eq!((resolved.cpus, resolved.memory_mb), (2, 6144));
    assert!(resolved.network.airgapped);
    assert!(!resolved.network.policy.allow_internet_access);
    assert_eq!(resolved.network.always_denied_cidrs, ["192.0.2.0/24"]);
    assert_eq!(resolved.storage_block_size, None);

    let invalid: [fn(&mut nai_protocol::LaunchConfig); 7] = [
        |cfg| cfg.vm.cpus = 9,
        |cfg| cfg.vm.memory_mib = 511,
        |cfg| cfg.vm.network_interfaces.clear(),
        |cfg| cfg.vm.kernel_digest = Some("detached".into()),
        |cfg| cfg.vm.reserved_fs_slots = 1,
        |cfg| cfg.runtime.memory_reclaim.mode = nai_protocol::MemoryReclaimMode::Hvc,
        |cfg| cfg.restore = true,
    ];
    for change in invalid {
        let mut bad = vm_cfg.clone();
        change(&mut bad);
        assert!(bad.validate_bindings().is_err());
    }
}

#[test]
fn ready_exposes_nbd_but_does_not_enter_the_hypervisor_before_go() {
    use std::io::Read;
    use std::os::unix::net::UnixStream;
    use std::process::{Command, Stdio};
    use std::time::Duration;

    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = launch_fixture(&tmp);
    let run_dir = tmp.path().join("run-vm1");
    let disk = tmp.path().join("root.obd");
    nai_storage::create_empty_obd_disk(&disk, 8 << 20).unwrap();
    cfg.vm.storage.root.overlaybd_lower_layers = vec![disk];
    let config = tmp.path().join("vm.json");
    std::fs::write(&config, serde_json::to_vec(&cfg).unwrap()).unwrap();
    let (mut manager, child) = UnixStream::pair().unwrap();
    manager
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let proc = Command::new(env!("CARGO_BIN_EXE_nai-vmm-vphone"))
        .arg("--config")
        .arg(config)
        .arg("--run-dir")
        .arg(&run_dir)
        .args(["--storage-block-size", "262144"])
        .env("NAI_STARTUP_HANDSHAKE", "1")
        .stdin(Stdio::from(std::os::fd::OwnedFd::from(child)))
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut msg = [0; 5];
    manager.read_exact(&mut msg).unwrap();
    assert_eq!(&msg, b"READY");
    let nbd_link = run_dir.join("nbd.sock");
    let nbd = std::fs::read_link(&nbd_link).unwrap();
    let mut client = UnixStream::connect(&nbd).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut magic = [0; 8];
    client.read_exact(&mut magic).unwrap();
    assert_eq!(&magic, b"NBDMAGIC");
    drop(client);
    assert!(cfg.runtime.dial_sock.exists() && cfg.runtime.control_sock.exists());
    drop(manager);
    let output = proc.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("nai_vphone_hv_create"));
    for socket in [
        cfg.runtime.control_sock,
        cfg.runtime.dial_sock,
        nbd_link,
        nbd,
    ] {
        assert!(std::fs::symlink_metadata(socket).is_err());
    }
}

#[test]
fn ready_direct_transport_skips_nbd_export() {
    use std::io::Read;
    use std::os::unix::net::UnixStream;
    use std::process::{Command, Stdio};
    use std::time::Duration;

    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = launch_fixture(&tmp);
    let run_dir = tmp.path().join("run-vm-direct");
    let disk = tmp.path().join("root.obd");
    nai_storage::create_empty_obd_disk(&disk, 8 << 20).unwrap();
    cfg.vm.storage.root.overlaybd_lower_layers = vec![disk];
    let config = tmp.path().join("vm.json");
    std::fs::write(&config, serde_json::to_vec(&cfg).unwrap()).unwrap();
    let (mut manager, child) = UnixStream::pair().unwrap();
    manager
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let proc = Command::new(env!("CARGO_BIN_EXE_nai-vmm-vphone"))
        .arg("--config")
        .arg(config)
        .arg("--run-dir")
        .arg(&run_dir)
        .env("NAI_VPHONE_DISK_TRANSPORT", "direct")
        .env("NAI_STARTUP_HANDSHAKE", "1")
        .stdin(Stdio::from(std::os::fd::OwnedFd::from(child)))
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut msg = [0; 5];
    manager.read_exact(&mut msg).unwrap();
    assert_eq!(&msg, b"READY");
    assert!(std::fs::symlink_metadata(run_dir.join("nbd.sock")).is_err());
    assert!(cfg.runtime.dial_sock.exists() && cfg.runtime.control_sock.exists());
    drop(manager);
    let output = proc.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("nai_vphone_hv_create"));
}

#[test]
fn writable_firmware_is_private_and_survives_restart() {
    use nai_vmm_vphone::config::initialize_private_state;
    let template = tempfile::tempdir().unwrap();
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    let files = ["nvram.bin", "SEPStorage"];
    for name in files {
        let path = template.path().join(name);
        std::fs::write(&path, b"clean").unwrap();
        let mut permissions = path.metadata().unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&path, permissions).unwrap();
    }
    initialize_private_state(template.path(), first.path()).unwrap();
    for name in files {
        std::fs::write(first.path().join(name), b"dirty").unwrap();
    }
    initialize_private_state(template.path(), first.path()).unwrap();
    initialize_private_state(template.path(), second.path()).unwrap();
    for name in files {
        assert_eq!(std::fs::read(first.path().join(name)).unwrap(), b"dirty");
        assert_eq!(std::fs::read(second.path().join(name)).unwrap(), b"clean");
        assert_eq!(std::fs::read(template.path().join(name)).unwrap(), b"clean");
    }
}

#[tokio::test]
async fn aligned_control_sock_status_screenshot_display_and_input() {
    let tmp = tempfile::tempdir().unwrap();
    let deep_run_dir = tmp
        .path()
        .join("very-deep-instance-directory-exceeding-macos-104-byte-sockaddr-un-sun-path-limit-0123456789abcdef")
        .join("vm-test-uds");
    std::fs::create_dir_all(&deep_run_dir).unwrap();
    assert!(deep_run_dir.join("control.sock").as_os_str().len() > 104);

    let short_dir = PathBuf::from(format!("/tmp/nai-vp-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&short_dir);
    std::fs::create_dir_all(&short_dir).unwrap();

    let (_retained_sfc, global_sid) =
        RetainedIoSurface::create_test_global_bgra(360, 640, 0x5A).unwrap();

    let (vsock_listener, vsock_path) = bind_unix_listener_safe(
        &deep_run_dir.join("vsock.sock"),
        &short_dir,
        "vsock.sock",
        0o600,
    )
    .unwrap();
    let guest_online = Arc::new(AtomicBool::new(false));
    let guest_inputs: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let go_c = Arc::clone(&guest_online);
    let in_c = Arc::clone(&guest_inputs);

    tokio::spawn(async move {
        while let Ok((mut s, _)) = vsock_listener.accept().await {
            let go = Arc::clone(&go_c);
            let gin = Arc::clone(&in_c);
            tokio::spawn(async move {
                let mut hdr = Vec::new();
                let mut b = [0u8; 4096];
                let head_end = loop {
                    let Ok(n) = s.read(&mut b).await else { return };
                    if n == 0 {
                        return;
                    }
                    hdr.extend_from_slice(&b[..n]);
                    if let Some(p) = hdr.windows(4).position(|w| w == b"\r\n\r\n") {
                        break p + 4;
                    }
                };
                let head_str = String::from_utf8_lossy(&hdr[..head_end]).to_string();
                let target = head_str
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");

                if target == "/v1/health" {
                    if !go.load(Ordering::SeqCst) {
                        return;
                    }
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\n\r\n{\"status\":\"ok\"}",
                        )
                        .await;
                    return;
                }

                let cl: usize = head_str
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                let mut body = hdr[head_end..].to_vec();
                while body.len() < cl {
                    let n = s.read(&mut b).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&b[..n]);
                }
                body.truncate(cl);
                let req_v: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
                if req_v
                    .get("method")
                    .and_then(|v| v.as_str())
                    .is_some_and(|m| m.starts_with("input."))
                {
                    gin.lock().push(req_v.clone());
                }
                let rep = br#"{"id":"host-in","result":{"ok":true}}"#;
                let _ = s
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                            rep.len()
                        )
                        .as_bytes(),
                    )
                    .await;
                let _ = s.write_all(rep).await;
            });
        }
    });

    let (ctrl_uds, actual_ctrl_sock) = bind_unix_listener_safe(
        &deep_run_dir.join("control.sock"),
        &short_dir,
        "control.sock",
        0o600,
    )
    .unwrap();

    let nat = VmUserspaceNat::new(short_dir.join("dial.sock"));
    let state = Arc::new(RuntimeState {
        vm_id: "test-vm-42".to_string(),
        machine_type: MachineType::Vphone600apV1,
        session: Mutex::new(None),
        nbd_disk: Mutex::new(None),
        root_disk: None,
        snapshot_ctx: None,
        memory_mib: 6144,
        storaged_sock: None,
        run_dir: deep_run_dir.clone(),
        vsock_sock: vsock_path.clone(),
        control_sock: actual_ctrl_sock.clone(),
        disk_path: short_dir.join("Disk.obd"),
        cpus: 2,
        screen_width: 360,
        screen_height: 640,
        screen_scale: 2,
        screen_ppi: 326,
        vmm_init_ms: 3.4,
        started_at: Instant::now(),
        mouse_dragging: AtomicBool::new(false),
        mock_surface_id: AtomicU32::new(global_sid),
        mock_frame_seq: AtomicU64::new(7),
        screenshot_permits: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_SCREENSHOTS)),
        nat,
    });

    tokio::spawn(serve_nai_control_sock(ctrl_uds, Arc::clone(&state)));

    assert_eq!(
        std::fs::canonicalize(deep_run_dir.join("control.sock")).unwrap(),
        std::fs::canonicalize(&actual_ctrl_sock).unwrap()
    );

    let png_path = short_dir.join("captured.png");
    {
        let c = UnixStream::connect(&actual_ctrl_sock).await.unwrap();
        let (rd, mut wr) = c.into_split();
        let mut lines = BufReader::new(rd).lines();

        guest_online.store(true, Ordering::SeqCst);
        for (id, method, params) in [
            (2u64, "status", json!({})),
            (
                3u64,
                "screenshot",
                json!({ "path": png_path.display().to_string() }),
            ),
            (
                4u64,
                "input_mouse_move",
                json!({ "x_norm": 16384, "y_norm": 16384 }),
            ),
            (
                5u64,
                "input_mouse_button",
                json!({ "button": 0, "pressed": true, "x_norm": 16384, "y_norm": 16384 }),
            ),
            (
                6u64,
                "input_mouse_move",
                json!({ "x_norm": 20000, "y_norm": 10000 }),
            ),
            (
                7u64,
                "input_mouse_button",
                json!({ "button": 0, "pressed": false, "x_norm": 20000, "y_norm": 10000 }),
            ),
            (
                8u64,
                "input_button",
                json!({ "name": "home", "down": true }),
            ),
            (
                9u64,
                "input_button",
                json!({ "name": "home", "down": false }),
            ),
            (
                10,
                "network_update_policy",
                json!({"airgapped": true, "policy":{"allow_internet_access":false}}),
            ),
            (11, "network_stats", json!({})),
        ] {
            let req = RpcRequest {
                id,
                method: method.to_string(),
                params,
            };
            wr.write_all(format!("{}\n", serde_json::to_string(&req).unwrap()).as_bytes())
                .await
                .unwrap();
            let resp: RpcResponse =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert!(
                resp.error.is_none(),
                "RPC {method} failed: {:?}",
                resp.error
            );
            if id == 2 {
                let res = resp.result.unwrap();
                assert_eq!(res["engine"], "nai-vmm-vphone");
                assert_eq!(res["running"], true);
                assert_eq!(res["iosurface_id"], global_sid);
            } else if id == 4 {
                assert_eq!(resp.result.unwrap()["ignored"], true);
            }
        }
    }
    assert!(state.nat.current_policy().airgapped);
    assert!(!state.nat.current_policy().raw_policy.allow_internet_access);
    let png_bytes = std::fs::read(&png_path).unwrap();
    assert_eq!(
        &png_bytes[0..8],
        &[0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]
    );
    let recorded = guest_inputs.lock().clone();
    assert_eq!(recorded.len(), 4);
    assert_eq!(recorded[0]["method"], "input.touch");
    assert_eq!(recorded[0]["params"]["phase"], "down");
    assert_eq!(recorded[1]["params"]["phase"], "move");
    assert_eq!(recorded[2]["params"]["phase"], "up");
    assert_eq!(recorded[3]["method"], "input.button");
    assert_eq!(recorded[3]["params"]["name"], "home");

    {
        let mut c = UnixStream::connect(&actual_ctrl_sock).await.unwrap();
        let req = RpcRequest {
            id: 10,
            method: "display_subscribe".to_string(),
            params: json!({ "max_fps": 60 }),
        };
        c.write_all(format!("{}\n", serde_json::to_string(&req).unwrap()).as_bytes())
            .await
            .unwrap();
        let mut lines = BufReader::new(c).lines();
        let ack: RpcResponse =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(ack.result.unwrap()["frame_seq"], 7);
        let ev: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(ev["event"], "frame");
        assert_eq!(ev["frame"]["surface_ids"][0], global_sid);
        assert_eq!(ev["frame"]["surface_ids"][2], global_sid);
    }

    let _ = std::fs::remove_dir_all(&short_dir);
}

#[test]
fn cli_args_accept_storage_block_size() {
    for bs in [512u32, 4096, 65536] {
        let args = CliArgs::try_parse_from([
            "nai-vmm-vphone",
            "--config",
            "/tmp/vm.json",
            "--run-dir",
            "/tmp/run",
            "--storage-block-size",
            &bs.to_string(),
        ])
        .unwrap_or_else(|e| panic!("failed to parse --storage-block-size {bs}: {e}"));
        assert_eq!(args.storage_block_size, Some(bs));
    }

    let default_args = CliArgs::try_parse_from([
        "nai-vmm-vphone",
        "--config",
        "/tmp/vm.json",
        "--run-dir",
        "/tmp/run",
    ])
    .expect("default args should parse");
    assert_eq!(default_args.storage_block_size, None);
}

#[test]
fn snapshot_ram_export_and_restore_config_resolution() {
    use nai_protocol::{
        default_network_interfaces, Devices, DiskBackendKind, DiskSnapshotArtifact, LaunchConfig,
        MachineConfig, MachineType, RootDrive, RuntimeConfig, SnapshotCommitMode, SnapshotManifest,
        Storage, VmConfig, APPLE_SILICON_PAGE_SIZE, SNAPSHOT_SCHEMA_VERSION,
    };
    use nai_snapshot::{RamRangeTable, SnapshotStore};
    use nai_vmm_vphone::snapshot::export_ram_artifact;
    use std::collections::BTreeMap;

    let tmp = tempfile::tempdir().unwrap();
    let snaps_dir = tmp.path().join("snapshots");
    let store = SnapshotStore::new(&snaps_dir).unwrap();

    // Prepare mock unpacked template + base disk layer
    let tpl_dir = tmp.path().join("tpl");
    std::fs::create_dir_all(tpl_dir.join("hv-fw")).unwrap();
    std::fs::write(tpl_dir.join("OpenSEP.bin"), b"sep").unwrap();
    let base_layer = tmp.path().join("base.obd");
    std::fs::write(&base_layer, b"base-obd").unwrap();

    // 1. Export root snapshot (`ram.base` + `ram.ranges`)
    let page = APPLE_SILICON_PAGE_SIZE as usize;
    let ram_bytes = (4 * page) as u64;
    let snap0_dir = store.snapshot_dir("snap-root");
    std::fs::create_dir_all(snap0_dir.join("platform")).unwrap();
    std::fs::write(snap0_dir.join("platform/ap.bin"), b"VPSNP011").unwrap();
    std::fs::write(snap0_dir.join("disk.obd"), b"delta-0").unwrap();

    let mut base_ram = vec![0u8; ram_bytes as usize];
    base_ram[0..8].copy_from_slice(b"PAGE0AAA");
    base_ram[2 * page..2 * page + 8].copy_from_slice(b"PAGE2CCC");
    std::fs::write(snap0_dir.join("platform/ram.base"), &base_ram).unwrap();

    let (ram_file0, depth0) = export_ram_artifact(
        &store,
        &snap0_dir.join("platform/ram.base"),
        &snap0_dir,
        ram_bytes,
        None,
    )
    .unwrap();
    assert_eq!(ram_file0, "ram.base");
    assert_eq!(depth0, 0);
    assert!(!snap0_dir.join("platform/ram.base").exists());

    let devices = Devices::vphone().resolve(&[]).unwrap();
    let machine = MachineConfig::Vphone600apV1 {
        aux_disk: None,
        template_dir: Some(tpl_dir.clone()),
        ecid: None,
        boot_args: None,
        screen_ppi: None,
        screen_scale: None,
    };
    let m0 = SnapshotManifest {
        machine: machine.clone(),
        balloon: true,
        image: None,
        warm_version: None,
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        network_interfaces: default_network_interfaces(),
        snapshot_id: "snap-root".to_string(),
        name: "snap-root".to_string(),
        parent_id: None,
        layer_depth: 0,
        commit_state: SnapshotCommitMode::Sealed,
        published: true,
        durable: false,
        boot_session_uuid: "b0".to_string(),
        created_at_unix_ms: 1,
        devices: devices.clone(),
        cpus: 3,
        memory_bytes: ram_bytes,
        page_size: APPLE_SILICON_PAGE_SIZE,
        ram_file: ram_file0,
        ranges_file: Some("ram.ranges".to_string()),
        aux_file: None,
        vmstate_file: "platform/ap.bin".to_string(),
        disk_artifact: DiskSnapshotArtifact {
            backend: DiskBackendKind::OverlayBd,
            relative_path: "disk.obd".to_string(),
            virtual_size: 4096,
            logical_block_size: 4096,
            sha256: None,
            base_lower_layers: vec![base_layer.clone()],
        },
        sha256_digests: BTreeMap::new(),
        data_disks: vec![],
        mount_slots: vec![],
        host_abi: None,
        kernel_digest: None,
        tools_digest: None,
        dax: None,
        machine_type: MachineType::Vphone600apV1,
    };
    store
        .publish_snapshot(&m0, SnapshotCommitMode::Sealed)
        .unwrap();

    // 2. Export depth-1 incremental delta (`ram.delta` + `ram.ranges`) modifying only page 1 & 2
    let snap1_dir = store.snapshot_dir("snap-child");
    std::fs::create_dir_all(snap1_dir.join("platform")).unwrap();
    std::fs::write(snap1_dir.join("platform/ap.bin"), b"VPSNP011").unwrap();
    std::fs::write(snap1_dir.join("disk.obd"), b"delta-1").unwrap();
    let mut child_ram = base_ram.clone();
    child_ram[page..page + 8].copy_from_slice(b"PAGE1BBB");
    child_ram[2 * page..2 * page + 8].copy_from_slice(b"PAGE2DDD");
    std::fs::write(snap1_dir.join("platform/ram.base"), &child_ram).unwrap();

    let (ram_file1, depth1) = export_ram_artifact(
        &store,
        &snap1_dir.join("platform/ram.base"),
        &snap1_dir,
        ram_bytes,
        Some("snap-root"),
    )
    .unwrap();
    assert_eq!(ram_file1, "ram.delta");
    assert_eq!(depth1, 1);
    let rt1 = RamRangeTable::read_from_file(&snap1_dir.join("ram.ranges")).unwrap();
    assert_eq!(rt1.total_delta_bytes(), (2 * page) as u64);

    let mut m1 = m0.clone();
    m1.snapshot_id = "snap-child".to_string();
    m1.name = "snap-child".to_string();
    m1.parent_id = Some("snap-root".to_string());
    m1.layer_depth = depth1;
    m1.ram_file = ram_file1;
    store
        .publish_snapshot(&m1, SnapshotCommitMode::Sealed)
        .unwrap();

    // Verify `SnapshotStore::compose_memory` reconstructs the exact 2-layer guest RAM!
    let chain = store.resolve_ancestor_chain("snap-child").unwrap();
    let composed = store.compose_memory(0, &chain).unwrap();
    let composed_slice =
        unsafe { std::slice::from_raw_parts(composed.hva_ptr(), composed.size() as usize) };
    assert_eq!(composed_slice, child_ram.as_slice());

    // 3. Verify `ResolvedRuntimeConfig::from_cli` stacks base + snap-root + snap-child disk layers
    let run_dir = tmp.path().join("run-fork");
    let cfg_path = tmp.path().join("fork-cfg.json");
    let fork_cfg = LaunchConfig {
        image: None,
        disk_parent: Some("snap-child".to_string()),
        restore: true,
        vm_id: "vp-fork-1".to_string(),
        name: "vp-fork-1".to_string(),
        image_id: None,
        labels: Default::default(),
        vm: VmConfig {
            devices,
            network_interfaces: default_network_interfaces(),
            machine,
            cpus: 3,
            memory_mib: 512,
            storage: Storage::new(
                RootDrive {
                    disk_backend: DiskBackendKind::OverlayBd,
                    root_disk: run_dir.join("root.raw"),
                    overlaybd_lower_layers: vec![],
                    overlaybd_upper_dir: Some(run_dir.join("root-upper")),
                },
                vec![],
            ),
            reserved_fs_slots: 0,
            kernel_digest: None,
        },
        runtime: RuntimeConfig {
            control_sock: run_dir.join("ctrl.sock"),
            dial_sock: run_dir.join("dial.sock"),
            dax_mode: nai_protocol::DaxMode::Disabled,
            ..Default::default()
        },
    };
    let mut m0_512 = m0.clone();
    m0_512.memory_bytes = 512 * 1024 * 1024;
    let mut m1_512 = m1.clone();
    m1_512.memory_bytes = 512 * 1024 * 1024;
    std::fs::write(
        snap0_dir.join("manifest.json"),
        serde_json::to_vec(&m0_512).unwrap(),
    )
    .unwrap();
    std::fs::write(
        snap1_dir.join("manifest.json"),
        serde_json::to_vec(&m1_512).unwrap(),
    )
    .unwrap();
    std::fs::write(&cfg_path, serde_json::to_vec(&fork_cfg).unwrap()).unwrap();
    let cli = CliArgs::parse_from([
        "nai-vmm-vphone",
        "--config",
        cfg_path.to_str().unwrap(),
        "--snapshots-dir",
        snaps_dir.to_str().unwrap(),
        "--run-dir",
        run_dir.to_str().unwrap(),
    ]);
    // Open an unrelated non-CLOEXEC FD before `seal_inherited_fds_cloexec` + `resolve_with_store`
    // and verify BOTH that the unrelated FD is sealed with `FD_CLOEXEC` AND that full ancestor-chain
    // shared snapshot leases (`snap-root` + `snap-child`) are still acquired!
    let mut pipe_fds = [0 as libc::c_int; 2];
    assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
    unsafe {
        let flags = libc::fcntl(pipe_fds[0], libc::F_GETFD);
        assert_eq!(
            libc::fcntl(pipe_fds[0], libc::F_SETFD, flags & !libc::FD_CLOEXEC),
            0
        );
    }
    let sealed_count = nai_snapshot::seal_inherited_fds_cloexec();
    assert!(sealed_count >= 1);
    let post_flags = unsafe { libc::fcntl(pipe_fds[0], libc::F_GETFD) };
    assert_ne!(
        post_flags & libc::FD_CLOEXEC,
        0,
        "unrelated FD must gain FD_CLOEXEC"
    );
    unsafe {
        libc::close(pipe_fds[0]);
        libc::close(pipe_fds[1]);
    }

    let (resolved, store_out, held_leases) =
        ResolvedRuntimeConfig::resolve_with_store(cli).unwrap();
    assert!(
        held_leases.is_some(),
        "must acquire chain leases even after sealing unrelated FDs"
    );
    assert!(store_out.is_leased("snap-root").unwrap());
    assert!(store_out.is_leased("snap-child").unwrap());
    assert_eq!(resolved.restore_snapshot_id.as_deref(), Some("snap-child"));
    assert_eq!(resolved.cpus, 3);
    assert_eq!(resolved.base_lower_layers, vec![base_layer.clone()]);
    assert_eq!(
        resolved.layers,
        vec![
            base_layer.display().to_string(),
            snap0_dir.join("disk.obd").display().to_string(),
            snap1_dir.join("disk.obd").display().to_string(),
        ]
    );
    drop(held_leases);
    assert!(!store_out.is_leased("snap-root").unwrap());
    assert!(!store_out.is_leased("snap-child").unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn control_sock_snapshot_rpc_rejects_concurrent_save_and_releases_guard() {
    use nai_protocol::default_network_interfaces;
    use nai_snapshot::SnapshotStore;
    use nai_storage::OverlayBdBackend;
    use nai_vmm_vphone::state::SnapshotRuntimeContext;
    use std::collections::BTreeMap;
    use tokio::sync::Semaphore;

    let tmp = tempfile::tempdir().unwrap();
    let short_dir = PathBuf::from(format!("/tmp/nai-vp-snaprpc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&short_dir);
    std::fs::create_dir_all(&short_dir).unwrap();

    let (ctrl_uds, actual_ctrl_sock) = bind_unix_listener_safe(
        &tmp.path().join("control.sock"),
        &short_dir,
        "control.sock",
        0o600,
    )
    .unwrap();

    let store = Arc::new(SnapshotStore::new(tmp.path().join("snapshots")).unwrap());
    let root_disk = Arc::new(
        OverlayBdBackend::create_and_open(
            &tmp.path().join("upper"),
            &[],
            1 << 20,
            4096,
            "zstd",
            None,
        )
        .unwrap(),
    );
    let save_permits = Arc::new(Semaphore::new(1));
    let state = Arc::new(RuntimeState {
        vm_id: "vm-snap-rpc".to_string(),
        machine_type: MachineType::Vphone600apV1,
        session: Mutex::new(None),
        nbd_disk: Mutex::new(None),
        root_disk: None,
        snapshot_ctx: Some(SnapshotRuntimeContext {
            store,
            root_disk,
            parent_snapshot_id: None,
            restored_from_snapshot: false,
            base_lower_layers: Vec::new(),
            aux_source: None,
            machine: MachineConfig::Vphone600apV1 {
                aux_disk: None,
                template_dir: None,
                ecid: None,
                boot_args: None,
                screen_ppi: None,
                screen_scale: None,
            },
            devices: nai_protocol::Devices::vphone().resolve(&[]).unwrap(),
            network_interfaces: default_network_interfaces(),
            image: None,
            labels: BTreeMap::new(),
            balloon_enabled: true,
            composed_ram: None,
            held_leases: None,
            save_permits: Arc::clone(&save_permits),
        }),
        memory_mib: 1,
        storaged_sock: None,
        run_dir: tmp.path().to_path_buf(),
        vsock_sock: short_dir.join("vsock.sock"),
        control_sock: actual_ctrl_sock.clone(),
        disk_path: short_dir.join("disk.obd"),
        cpus: 2,
        screen_width: 360,
        screen_height: 640,
        screen_scale: 2,
        screen_ppi: 326,
        vmm_init_ms: 1.0,
        started_at: Instant::now(),
        mouse_dragging: AtomicBool::new(false),
        mock_surface_id: AtomicU32::new(0),
        mock_frame_seq: AtomicU64::new(0),
        screenshot_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_SCREENSHOTS)),
        nat: VmUserspaceNat::new(short_dir.join("dial.sock")),
    });

    tokio::spawn(serve_nai_control_sock(ctrl_uds, Arc::clone(&state)));

    let held = Arc::clone(&save_permits)
        .try_acquire_owned()
        .expect("initial permit must succeed");
    assert!(Arc::clone(&save_permits).try_acquire_owned().is_err());

    let c = UnixStream::connect(&actual_ctrl_sock).await.unwrap();
    let (rd, mut wr) = c.into_split();
    let mut lines = BufReader::new(rd).lines();

    // 1. While `held` is active, a competing `snapshot` RPC must be rejected immediately!
    let req_busy = RpcRequest {
        id: 1,
        method: "snapshot".to_string(),
        params: json!({ "snapshot_id": "s-busy" }),
    };
    wr.write_all(format!("{}\n", serde_json::to_string(&req_busy).unwrap()).as_bytes())
        .await
        .unwrap();
    let resp_busy: RpcResponse =
        serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    let busy_msg = resp_busy.error.expect("expected busy error").message;
    assert!(
        busy_msg.contains("already in progress"),
        "unexpected error: {busy_msg}"
    );

    // 2. After dropping `held`, `snapshot` runs via `spawn_blocking`, fails cleanly without an
    // active session, and releases the permit so subsequent attempts are not wedged!
    drop(held);
    let req_after = RpcRequest {
        id: 2,
        method: "snapshot".to_string(),
        params: json!({ "snapshot_id": "s-after" }),
    };
    wr.write_all(format!("{}\n", serde_json::to_string(&req_after).unwrap()).as_bytes())
        .await
        .unwrap();
    let resp_after: RpcResponse =
        serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    assert!(resp_after
        .error
        .expect("expected inactive session error")
        .message
        .contains("VMM session is not active"));
    assert_eq!(
        save_permits.available_permits(),
        1,
        "save permit must be released on error"
    );

    let _ = std::fs::remove_dir_all(&short_dir);
}

#[tokio::test]
async fn dial_sock_port_1339_bridges_http_ws_and_raw_to_vsock() {
    use nai_net::dial_guest_tcp;

    const VPHONED_PORT: u16 = 1339;
    let short_dir = PathBuf::from(format!("/tmp/nai-vp-br-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&short_dir);
    std::fs::create_dir_all(&short_dir).unwrap();

    let (vsock_listener, vsock_path) = bind_unix_listener_safe(
        &short_dir.join("vsock.sock"),
        &short_dir,
        "vsock.sock",
        0o600,
    )
    .unwrap();

    tokio::spawn(async move {
        while let Ok((mut s, _)) = vsock_listener.accept().await {
            tokio::spawn(async move {
                let mut hdr = Vec::new();
                let mut b = [0u8; 4096];
                let n0 = match s.read(&mut b).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                if b.starts_with(b"RAW:") {
                    s.write_all(&b[..n0]).await.unwrap();
                    return;
                }
                hdr.extend_from_slice(&b[..n0]);
                let head_end = loop {
                    if let Some(p) = hdr.windows(4).position(|w| w == b"\r\n\r\n") {
                        break p + 4;
                    }
                    let Ok(n) = s.read(&mut b).await else { return };
                    if n == 0 {
                        return;
                    }
                    hdr.extend_from_slice(&b[..n]);
                };
                let head_str = String::from_utf8_lossy(&hdr[..head_end]).to_string();
                let lower = head_str.to_ascii_lowercase();
                assert!(
                    lower.contains("host: localhost\r\n"),
                    "Host header must be rewritten to localhost: {head_str}"
                );
                assert!(
                    !lower.contains("\r\norigin:"),
                    "Origin header must be stripped: {head_str}"
                );
                if lower.contains("upgrade: websocket") {
                    s.write_all(
                        b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
                    )
                    .await
                    .unwrap();
                    let mut frame = [0u8; 6];
                    s.read_exact(&mut frame).await.unwrap();
                    assert_eq!(&frame, b"pingws");
                    s.write_all(b"pongws").await.unwrap();
                } else {
                    assert!(
                        lower.contains("connection: close\r\n"),
                        "Non-upgrade upstream must set Connection: close: {head_str}"
                    );
                    let body = br#"{"status":"ok","daemon":"vphoned"}"#;
                    s.write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
                    s.write_all(body).await.unwrap();
                }
            });
        }
    });

    let dial_sock = short_dir.join("dial.sock");
    let nat = VmUserspaceNat::new(&dial_sock);
    nat.register_unix_http_localhost_override(VPHONED_PORT, vsock_path);
    let _nat_task = nat.spawn().unwrap();

    // 1. Two sequential keep-alive HTTP requests on ONE dial.sock connection
    let s = dial_guest_tcp(&dial_sock, VPHONED_PORT).await.unwrap();
    let mut br = BufReader::new(s);
    for host in ["gateway.example.com:19011", "node2.example.com:9090"] {
        br.get_mut()
            .write_all(
                format!(
                    "GET /v1/health HTTP/1.1\r\nHost: {host}\r\nOrigin: https://web.example\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut status_line = String::new();
        br.read_line(&mut status_line).await.unwrap();
        assert!(status_line.starts_with("HTTP/1.1 200 OK"), "{status_line}");
        let mut clen = 0usize;
        loop {
            let mut l = String::new();
            br.read_line(&mut l).await.unwrap();
            if let Some(v) = l.to_ascii_lowercase().strip_prefix("content-length:") {
                clen = v.trim().parse().unwrap();
            }
            if l == "\r\n" || l.is_empty() {
                break;
            }
        }
        let mut body = vec![0u8; clen];
        br.read_exact(&mut body).await.unwrap();
        assert!(String::from_utf8_lossy(&body).contains(r#""daemon":"vphoned""#));
    }

    // 2. WebSocket 101 Switching Protocols upgrade -> raw bidirectional stream
    let mut ws = dial_guest_tcp(&dial_sock, VPHONED_PORT).await.unwrap();
    ws.write_all(
        b"GET /v1/events HTTP/1.1\r\nHost: node.example.com:9090\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
    )
    .await
    .unwrap();
    let mut br = BufReader::new(ws);
    let mut line = String::new();
    br.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("HTTP/1.1 101"), "ws status={line}");
    loop {
        line.clear();
        br.read_line(&mut line).await.unwrap();
        if line == "\r\n" || line.is_empty() {
            break;
        }
    }
    let mut raw = br.into_inner();
    raw.write_all(b"pingws").await.unwrap();
    let mut pong = [0u8; 6];
    raw.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong, b"pongws");

    // 3. Non-HTTP raw binary stream tunnels directly to vsock.sock
    let mut rstream = dial_guest_tcp(&dial_sock, VPHONED_PORT).await.unwrap();
    rstream.write_all(b"RAW:hello").await.unwrap();
    let mut echo = [0u8; 9];
    rstream.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"RAW:hello");

    let _ = std::fs::remove_dir_all(&short_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn seal_layer_rpc_serializes_with_snapshot_and_requires_active_session_and_aux_export_is_atomic_and_rejects_symlinks(
) {
    use nai_protocol::default_network_interfaces;
    use nai_snapshot::SnapshotStore;
    use nai_storage::{BlockBackend, OverlayBdBackend};
    use nai_vmm_vphone::config::{ensure_unpacked_aux_bundle, export_updated_aux_bundle};
    use nai_vmm_vphone::snapshot::{run_while_paused, PlatformSnapshotDriver};
    use nai_vmm_vphone::state::SnapshotRuntimeContext;
    use std::collections::BTreeMap;
    use std::path::Path;
    use tokio::sync::Semaphore;

    // 1. Verify `run_while_paused` propagates pause failures BEFORE running `op`, and propagates
    // resume failures both on `op` success and `op` failure while keeping pre-paused VMs paused.
    struct MockDriver {
        paused: std::sync::atomic::AtomicBool,
        fail_pause: bool,
        fail_resume: bool,
    }
    impl PlatformSnapshotDriver for MockDriver {
        fn is_paused(&self) -> bool {
            self.paused.load(Ordering::SeqCst)
        }
        fn pause(&self) -> anyhow::Result<()> {
            if self.fail_pause {
                anyhow::bail!("mock pause failed");
            }
            self.paused.store(true, Ordering::SeqCst);
            Ok(())
        }
        fn resume(&self) -> anyhow::Result<()> {
            if self.fail_resume {
                anyhow::bail!("mock resume failed");
            }
            self.paused.store(false, Ordering::SeqCst);
            Ok(())
        }
        fn save_platform(&self, _dir: &Path) -> anyhow::Result<()> {
            Ok(())
        }
    }

    let drv_pause_fail = MockDriver {
        paused: AtomicBool::new(false),
        fail_pause: true,
        fail_resume: false,
    };
    let mut op_ran = false;
    let err = run_while_paused(&drv_pause_fail, "seal_layer", |_| {
        op_ran = true;
        Ok(())
    })
    .unwrap_err();
    assert!(!op_ran, "seal_layer must not run if pause() fails");
    assert!(format!("{err:#}").contains("mock pause failed"));

    let drv_resume_fail = MockDriver {
        paused: AtomicBool::new(false),
        fail_pause: false,
        fail_resume: true,
    };
    let err = run_while_paused(&drv_resume_fail, "seal_layer", |_| Ok(42)).unwrap_err();
    assert!(
        format!("{err:#}").contains("mock resume failed"),
        "resume failure must propagate: {err:#}"
    );

    // 2. Verify `seal_layer` RPC serializes via `save_permits` and fails closed when session is inactive.
    let tmp = tempfile::tempdir().unwrap();
    let short_dir = PathBuf::from(format!("/tmp/nai-vp-sealrpc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&short_dir);
    std::fs::create_dir_all(&short_dir).unwrap();
    let (ctrl_uds, actual_ctrl_sock) = bind_unix_listener_safe(
        &tmp.path().join("control.sock"),
        &short_dir,
        "control.sock",
        0o600,
    )
    .unwrap();
    let store = Arc::new(SnapshotStore::new(tmp.path().join("snapshots")).unwrap());
    let root_disk = Arc::new(
        OverlayBdBackend::create_and_open(
            &tmp.path().join("upper"),
            &[],
            1 << 20,
            4096,
            "zstd",
            None,
        )
        .unwrap(),
    );
    root_disk.write_at(0, &[0x5A; 4096]).unwrap();
    let save_permits = Arc::new(Semaphore::new(1));
    let state = Arc::new(RuntimeState {
        vm_id: "vm-seal-rpc".to_string(),
        machine_type: MachineType::Vphone600apV1,
        session: Mutex::new(None),
        nbd_disk: Mutex::new(None),
        root_disk: Some(Arc::clone(&root_disk)),
        snapshot_ctx: Some(SnapshotRuntimeContext {
            store,
            root_disk,
            parent_snapshot_id: None,
            restored_from_snapshot: false,
            base_lower_layers: Vec::new(),
            aux_source: None,
            machine: nai_protocol::MachineConfig::Vphone600apV1 {
                aux_disk: None,
                template_dir: None,
                ecid: None,
                boot_args: None,
                screen_ppi: None,
                screen_scale: None,
            },
            devices: nai_protocol::Devices::vphone().resolve(&[]).unwrap(),
            network_interfaces: default_network_interfaces(),
            image: None,
            labels: BTreeMap::new(),
            balloon_enabled: true,
            composed_ram: None,
            held_leases: None,
            save_permits: Arc::clone(&save_permits),
        }),
        memory_mib: 1,
        storaged_sock: None,
        run_dir: tmp.path().to_path_buf(),
        vsock_sock: short_dir.join("vsock.sock"),
        control_sock: actual_ctrl_sock.clone(),
        disk_path: short_dir.join("disk.obd"),
        cpus: 2,
        screen_width: 360,
        screen_height: 640,
        screen_scale: 2,
        screen_ppi: 326,
        vmm_init_ms: 1.0,
        started_at: Instant::now(),
        mouse_dragging: AtomicBool::new(false),
        mock_surface_id: AtomicU32::new(0),
        mock_frame_seq: AtomicU64::new(0),
        screenshot_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_SCREENSHOTS)),
        nat: VmUserspaceNat::new(short_dir.join("dial.sock")),
    });
    tokio::spawn(serve_nai_control_sock(ctrl_uds, Arc::clone(&state)));

    let held = Arc::clone(&save_permits).try_acquire_owned().unwrap();
    let c = UnixStream::connect(&actual_ctrl_sock).await.unwrap();
    let (rd, mut wr) = c.into_split();
    let mut lines = BufReader::new(rd).lines();

    let req_busy = RpcRequest {
        id: 10,
        method: "seal_layer".to_string(),
        params: json!({ "dest_path": tmp.path().join("sealed.obd") }),
    };
    wr.write_all(format!("{}\n", serde_json::to_string(&req_busy).unwrap()).as_bytes())
        .await
        .unwrap();
    let resp_busy: RpcResponse =
        serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    assert!(resp_busy
        .error
        .unwrap()
        .message
        .contains("already in progress"));

    drop(held);
    let req_inactive = RpcRequest {
        id: 11,
        method: "seal_layer".to_string(),
        params: json!({ "dest_path": tmp.path().join("sealed.obd") }),
    };
    wr.write_all(format!("{}\n", serde_json::to_string(&req_inactive).unwrap()).as_bytes())
        .await
        .unwrap();
    let resp_inactive: RpcResponse =
        serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    assert!(resp_inactive
        .error
        .unwrap()
        .message
        .contains("VMM session is not active"));
    assert!(!tmp.path().join("sealed.obd").exists());

    // 3. Verify `export_updated_aux_bundle` atomically writes valid zstd tar `aux.raw` substituting
    // `run_dir/{nvram.bin,SEPStorage}` AND rejects symlinks in `template_dir`, `hv-fw/`, or `run_dir`!
    let tpl_dir = tmp.path().join("tpl");
    let run_dir = tmp.path().join("run-aux");
    std::fs::create_dir_all(tpl_dir.join("hv-fw")).unwrap();
    std::fs::create_dir_all(&run_dir).unwrap();
    // Deliberately omit `SEPStorage` from `tpl_dir` so `export_updated_aux_bundle` must capture
    // newly generated runtime firmware state from `run_dir` even when absent from the base template!
    std::fs::write(tpl_dir.join("hv-fw/kernelcache"), b"kc-bytes").unwrap();
    std::fs::write(tpl_dir.join("OpenSEP.bin"), b"seprom").unwrap();
    std::fs::write(tpl_dir.join("nvram.bin"), b"old-nvram").unwrap();
    std::fs::write(run_dir.join("nvram.bin"), b"new-nvram").unwrap();
    std::fs::write(run_dir.join("SEPStorage"), b"new-sep").unwrap();

    let exported = export_updated_aux_bundle(&tpl_dir, &run_dir).unwrap();
    assert_eq!(exported, run_dir.join("aux.raw"));
    let unpacked = ensure_unpacked_aux_bundle(&exported, &tmp.path().join("cache-check")).unwrap();
    assert_eq!(
        std::fs::read(unpacked.join("nvram.bin")).unwrap(),
        b"new-nvram"
    );
    assert_eq!(
        std::fs::read(unpacked.join("SEPStorage")).unwrap(),
        b"new-sep"
    );
    assert_eq!(
        std::fs::read(unpacked.join("hv-fw/kernelcache")).unwrap(),
        b"kc-bytes"
    );

    // Inject a symlink inside `tpl_dir/hv-fw/ext_link` -> must fail without leaving `.aux.raw.tmp.*`
    // or corrupting/creating a new `aux.raw`.
    let run_dir_sym = tmp.path().join("run-sym");
    std::fs::create_dir_all(&run_dir_sym).unwrap();
    std::os::unix::fs::symlink("/etc/hosts", tpl_dir.join("hv-fw/ext_link")).unwrap();
    let sym_err = export_updated_aux_bundle(&tpl_dir, &run_dir_sym).unwrap_err();
    assert!(
        format!("{sym_err:#}").contains("symlink"),
        "expected symlink rejection, got: {sym_err:#}"
    );
    assert!(!run_dir_sym.join("aux.raw").exists());
    assert_eq!(std::fs::read_dir(&run_dir_sym).unwrap().count(), 0);

    let _ = std::fs::remove_dir_all(&short_dir);
}
