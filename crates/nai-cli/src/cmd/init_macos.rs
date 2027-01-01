//! `naiv image init`, `naiv image ipsw ls|prune`, and hidden `naiv __internal-mkrootfs` worker.
//!
//! Implements the single host-VZ IPSW bootstrap producing a local Stock macOS base image
//! (`macos:<ver>-base`). All minimal variants (`headless`, `apfs-builder`, `gui-base`,
//! `desktop-minimal`), custom GUI distros, custom kernels, and standalone data disks are built
//! declaratively afterwards via `naiv build` + Dockerfiles under `images/macos/`.

use super::{InitArgs, InternalMkrootfsCmd, IpswCmd};
use crate::client::{current_exe, find_internal_bin, percent_encode, NaiClient};
use crate::output::OutputCtx;
use crate::parse::{absolutize_path, parse_byte_size};
use anyhow::{anyhow, bail, Context, Result};
use futures_util::StreamExt;
use nai_mkrootfs::{prepare_stock_raw, StockPrepareArgs, StockPrepareResult};
use nai_net::{default_dial_sock_path, dial_guest_tcp};
use nai_protocol::{
    Devices, DiskBackendKind, DiskMountMode, DiskMountSpec, ImageDetail, ImageKind, ImageLineage,
    ImageRecord, LaunchConfig, LayerRef, MachineConfig, MachineType, MountSpec, NetworkMode,
    RootfsFsKind, VmRecord, NAI_AGENT_GUEST_PORT,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, IsTerminal, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader as AsyncBufReader};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecMode {
    HostDirect,
    HostSudo,
    BuilderVm { image: String },
}

/// Pure 4-rule privilege & execution mode selector (matching `image-init-and-distribution-design.md` §2.1):
/// 1. Explicit non-empty `--builder-image <IMAGE>` -> strictly `BuilderVm` (never host `sudo`).
/// 2. `is_root` -> `HostDirect`.
/// 3. Non-root with a matching local Stock base image -> automatic `BuilderVm` (rootless).
/// 4. Non-root without any local base image -> `HostSudo` on interactive TTY, else fail fast.
pub fn select_exec_mode(
    explicit_builder: Option<&str>,
    local_stock_base: Option<&str>,
    is_root: bool,
    is_tty: bool,
) -> Result<ExecMode> {
    if let Some(b) = explicit_builder.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(ExecMode::BuilderVm {
            image: b.to_string(),
        });
    }
    if is_root {
        return Ok(ExecMode::HostDirect);
    }
    if let Some(stock) = local_stock_base.filter(|s| !s.trim().is_empty()) {
        return Ok(ExecMode::BuilderVm {
            image: stock.to_string(),
        });
    }
    if is_tty {
        return Ok(ExecMode::HostSudo);
    }
    bail!("APFS offline preparation requires root privileges or a Builder VM; pass --builder-image <image> for rootless in-VM init, or run with sudo")
}

#[derive(Debug, Deserialize)]
struct HelperResolveOut {
    url: String,
    os_version: String,
    os_build: String,
}

#[derive(Debug, Deserialize)]
struct HelperInstallMeta {
    root_raw: PathBuf,
    aux_raw: PathBuf,
    ecid: u64,
    os_version: String,
    os_build: String,
}

#[derive(Debug, Deserialize)]
struct KernelMetadata {
    name: String,
    os_build: String,
    sha256: String,
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn sha256_file(path: &Path) -> Result<(String, u64)> {
    let mut f = File::open(path).with_context(|| format!("open '{}'", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((format!("sha256:{}", hex::encode(hasher.finalize())), total))
}

fn safe_dir_name(name: &str) -> String {
    name.chars()
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' | '.' => c,
            _ => '_',
        })
        .collect()
}

/// Content-addressed ingest of `src` into `<data_dir>/blobs/sha256/<hex>` with symlink at `link`,
/// caching `(src_path -> (digest, size, blob_path))` in `cache` so multi-tag registration hashes
/// every multi-GiB layer at most ONCE.
fn ingest_blob_and_symlink(
    data_dir: &Path,
    src: &Path,
    link: &Path,
    cache: &mut std::collections::HashMap<PathBuf, (String, u64, PathBuf)>,
) -> Result<(String, u64)> {
    let (digest, size, blob_path) = if let Some(hit) = cache.get(src) {
        hit.clone()
    } else {
        let (digest, size) = sha256_file(src)?;
        let hex_hash = digest.strip_prefix("sha256:").unwrap_or(&digest);
        let blobs_dir = data_dir.join("blobs").join("sha256");
        fs::create_dir_all(&blobs_dir)?;
        let blob_path = blobs_dir.join(hex_hash);
        if !blob_path.is_file() {
            let tmp = blobs_dir.join(format!(".{hex_hash}.tmp.{}", std::process::id()));
            nai_mkrootfs::fs::cow_clone_file(src, &tmp)?;
            fs::rename(&tmp, &blob_path)?;
        }
        cache.insert(src.to_path_buf(), (digest.clone(), size, blob_path.clone()));
        (digest, size, blob_path)
    };
    if let Some(parent) = link.parent() {
        fs::create_dir_all(parent)?;
    }
    if link.symlink_metadata().is_ok() {
        let _ = fs::remove_file(link);
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(&blob_path, link)
        .with_context(|| format!("symlink '{}' -> '{}'", link.display(), blob_path.display()))?;
    #[cfg(not(unix))]
    fs::copy(&blob_path, link)?;
    Ok((digest, size))
}

fn chown_if_requested(path: &Path, uid: Option<u32>, gid: Option<u32>) {
    if let (Some(u), Some(g)) = (uid, gid) {
        if let Ok(c) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) {
            unsafe {
                libc::chown(c.as_ptr(), u, g);
            }
        }
    }
}

/// Run the hidden `naiv __internal-mkrootfs` worker (executed either under `sudo` or inside Guest VM).
pub fn handle_internal_mkrootfs(cmd: InternalMkrootfsCmd) -> Result<()> {
    match cmd {
        InternalMkrootfsCmd::Stock {
            root_disk,
            is_block_dev,
            agent_bin,
            inject_agent,
            user,
            password,
            meta_out,
            chown_uid,
            chown_gid,
        } => {
            let res = prepare_stock_raw(&StockPrepareArgs {
                root_disk: root_disk.clone(),
                is_block_dev,
                agent_bin,
                inject_agent,
                user,
                password,
            })?;
            if let Some(p) = meta_out.parent() {
                fs::create_dir_all(p)?;
            }
            fs::write(&meta_out, serde_json::to_vec_pretty(&res)?)?;
            chown_if_requested(&meta_out, chown_uid, chown_gid);
            if !is_block_dev {
                chown_if_requested(&root_disk, chown_uid, chown_gid);
            }
            Ok(())
        }
    }
}

fn find_ipsw_helper() -> Result<PathBuf> {
    let bin = find_internal_bin("nai-ipsw-helper");
    if bin.is_file() {
        return Ok(bin);
    }
    bail!(
        "nai-ipsw-helper not found (looked at '{}'); run `scripts/build-ipsw-helper.sh` to build and sign it",
        bin.display()
    )
}

fn find_agent_bin() -> Result<PathBuf> {
    let bin = find_internal_bin("nai-agent");
    if bin.is_file() {
        return Ok(bin);
    }
    bail!(
        "nai-agent binary not found beside `naiv` (looked at '{}'); build with `cargo build --release -p nai-agent`",
        bin.display()
    )
}

fn run_helper_json<T: for<'de> Deserialize<'de>>(helper: &Path, args: &[&str]) -> Result<T> {
    let out = Command::new(helper)
        .args(args)
        .output()
        .with_context(|| format!("spawn {} {:?}", helper.display(), args))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("nai-ipsw-helper {:?} failed: {}", args, stderr.trim());
    }
    serde_json::from_slice(&out.stdout)
        .with_context(|| format!("parse nai-ipsw-helper {:?} JSON output", args))
}

async fn download_ipsw_resumable(url: &str, dest: &Path) -> Result<()> {
    if dest.is_file() {
        eprintln!("[init] reusing cached IPSW: {}", dest.display());
        return Ok(());
    }
    if let Some(p) = dest.parent() {
        fs::create_dir_all(p)?;
    }
    let part = dest.with_extension("ipsw.part");
    let existing_len = fs::metadata(&part).map(|m| m.len()).unwrap_or(0);

    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(30))
        .build()?;
    let mut req = client.get(url);
    if existing_len > 0 {
        req = req.header(reqwest::header::RANGE, format!("bytes={existing_len}-"));
    }
    let resp = req
        .send()
        .await
        .with_context(|| format!("download IPSW from {url}"))?;
    if !resp.status().is_success() && resp.status() != reqwest::StatusCode::PARTIAL_CONTENT {
        bail!("IPSW download failed: HTTP {}", resp.status());
    }
    let resuming = resp.status() == reqwest::StatusCode::PARTIAL_CONTENT && existing_len > 0;
    let total = resp
        .content_length()
        .map(|l| if resuming { l + existing_len } else { l });

    let mut file = if resuming {
        OpenOptions::new().create(true).append(true).open(&part)?
    } else {
        OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&part)?
    };

    let mut downloaded = if resuming { existing_len } else { 0 };
    let enabled =
        std::io::stderr().is_terminal() && std::env::var_os("TERM").is_none_or(|t| t != "dumb");
    let bar = crate::progress::TransferBar::new(enabled, "IPSW", total);
    bar.set_message(if resuming {
        "resuming download"
    } else {
        "downloading"
    });
    bar.set_bytes(downloaded);
    let mut last_report = std::time::Instant::now();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let bytes = chunk?;
        file.write_all(&bytes)?;
        downloaded += bytes.len() as u64;
        if last_report.elapsed() >= std::time::Duration::from_millis(100) {
            bar.set_bytes(downloaded);
            last_report = std::time::Instant::now();
        }
    }
    bar.set_bytes(downloaded);
    if enabled {
        bar.set_message("downloaded");
    }
    bar.finish_and_clear();
    file.sync_all()?;
    drop(file);
    fs::rename(&part, dest)?;
    Ok(())
}

fn run_ipsw_install(
    helper: &Path,
    ipsw_path: &Path,
    out_dir: &Path,
    disk_gb: u64,
) -> Result<HelperInstallMeta> {
    eprintln!(
        "[init] installing macOS IPSW via Virtualization.framework ({} -> {}, {} GiB)...",
        ipsw_path.display(),
        out_dir.display(),
        disk_gb
    );
    let mut child = Command::new(helper)
        .arg("install")
        .arg(ipsw_path)
        .arg(out_dir)
        .arg(disk_gb.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawn nai-ipsw-helper install")?;

    let stderr = child.stderr.take().unwrap();
    let reader = BufReader::new(stderr);
    let enabled =
        std::io::stderr().is_terminal() && std::env::var_os("TERM").is_none_or(|t| t != "dumb");
    let bar = crate::progress::TransferBar::new(enabled, "Installing macOS", None);
    bar.set_message("Virtualization.framework install");
    for line in reader.lines().map_while(Result::ok) {
        if let Ok(v) = serde_json::from_str::<Value>(&line) {
            if let Some(pct) = v.get("percent").and_then(|p| p.as_u64()) {
                bar.set_message(&format!("installing ({pct}%)"));
                continue;
            }
        }
        eprintln!("{line}");
    }
    bar.finish_and_clear();

    let output = child.wait_with_output()?;
    if !output.status.success() {
        bail!("nai-ipsw-helper install failed ({})", output.status);
    }
    let meta_path = out_dir.join("install-meta.json");
    let raw = fs::read(&meta_path).with_context(|| format!("read '{}'", meta_path.display()))?;
    serde_json::from_slice(&raw).context("parse install-meta.json")
}

/// Resolve `--kernel <NAME|PATH>` and enforce `os_build` match when using a registered kernel.
fn resolve_kernel_spec(
    data_dir: &Path,
    spec: &str,
    target_os_build: &str,
) -> Result<(PathBuf, String)> {
    let as_path = Path::new(spec);
    if as_path.is_file()
        || spec.contains('/')
        || spec.ends_with(".im4p")
        || spec.ends_with(".macho")
    {
        let abs = absolutize_path(as_path)?;
        if !abs.is_file() {
            bail!("kernel file not found: '{}'", abs.display());
        }
        let (digest, _) = sha256_file(&abs)?;
        return Ok((abs, digest));
    }

    // Look up registered kernel under `<data_dir>/kernels/<build>/<name>/`
    let kernels_root = data_dir.join("kernels");
    let exact_dir = kernels_root.join(target_os_build).join(spec);
    let exact_meta = exact_dir.join("metadata.json");
    let exact_kc = exact_dir.join("kernelcache.im4p");
    if exact_meta.is_file() && exact_kc.is_file() {
        let meta: KernelMetadata = serde_json::from_slice(&fs::read(&exact_meta)?)?;
        if !meta.os_build.eq_ignore_ascii_case(target_os_build) {
            bail!(
                "kernel '{}' is built for macOS Build '{}' which does not match target Build '{}'",
                meta.name,
                meta.os_build,
                target_os_build
            );
        }
        return Ok((exact_kc, meta.sha256));
    }

    // Check if the kernel exists for a *different* build so we can report an exact build-mismatch error!
    if let Ok(builds) = fs::read_dir(&kernels_root) {
        for ent in builds.flatten() {
            let b_name = ent.file_name().to_string_lossy().to_string();
            let cand = ent.path().join(spec).join("metadata.json");
            if cand.is_file() {
                bail!(
                    "kernel '{spec}' is registered for macOS build '{b_name}'. Pass `--kernel <path.im4p>` for target build '{target_os_build}'."
                );
            }
        }
    }

    bail!(
        "kernel '{spec}' not found for macOS build '{target_os_build}' under '{}'. Pass `--kernel <path.im4p>` for this build.",
        kernels_root.display()
    )
}

async fn find_matching_local_stock_base(client: &NaiClient, target: &str) -> Option<ImageDetail> {
    let imgs: Vec<ImageDetail> = client.get_typed("/v1/images").await.ok()?;
    let cleaned = target.strip_prefix("macos:").unwrap_or(target);
    // Exact name match first
    if let Some(hit) = imgs
        .iter()
        .find(|i| i.name == target || i.name == format!("macos:{cleaned}-base"))
    {
        return Some(hit.clone());
    }
    // Match by lineage (variant == "stock") & version/build
    imgs.into_iter().find(|i| {
        let is_stock = i.lineage.variant.as_deref() == Some("stock") || i.name.ends_with("-base");
        if !is_stock {
            return false;
        }
        if cleaned == "latest" || cleaned.is_empty() {
            return true;
        }
        let ver = i.lineage.os_version.as_deref().unwrap_or("");
        let bld = i.lineage.os_build.as_deref().unwrap_or("");
        ver == cleaned
            || bld.eq_ignore_ascii_case(cleaned)
            || format!("{ver}-{bld}").eq_ignore_ascii_case(cleaned)
    })
}

/// Export an existing local OverlayBD image's layer stack into a sparse raw disk file (`out_raw`)
/// so `--variant headless|gui` can derive offline from a local Stock base without re-installing IPSW.
fn export_image_to_raw(detail: &ImageDetail, out_raw: &Path) -> Result<()> {
    let layers: Vec<PathBuf> = detail
        .layers
        .iter()
        .map(|l| PathBuf::from(&l.path))
        .filter(|p| p.is_file())
        .collect();
    if layers.is_empty() {
        bail!(
            "source image '{}' has no local materialized OverlayBD layers (run `naiv image materialize {}` first)",
            detail.name,
            detail.name
        );
    }
    eprintln!(
        "[init] materializing sparse raw source disk from '{}' ({} layer(s))...",
        detail.name,
        layers.len()
    );
    let backend = nai_storage::OverlayBdBackend::open_read_only(&layers, 512, None)?;
    let vsize =
        <nai_storage::OverlayBdBackend as nai_storage::BlockBackend>::capacity_bytes(&backend);
    let mut dst = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(out_raw)?;
    dst.set_len(vsize)?;

    let chunk_sz: usize = 4 * 1024 * 1024;
    let mut buf = vec![0u8; chunk_sz];
    let mut off: u64 = 0;
    while off < vsize {
        let want = ((vsize - off) as usize).min(chunk_sz);
        <nai_storage::OverlayBdBackend as nai_storage::BlockBackend>::read_at(
            &backend,
            off,
            &mut buf[..want],
        )?;
        if buf[..want].iter().any(|&b| b != 0) {
            std::io::Seek::seek(&mut dst, std::io::SeekFrom::Start(off))?;
            dst.write_all(&buf[..want])?;
        }
        off += want as u64;
    }
    dst.sync_all()?;
    Ok(())
}

/// Send a single JSON-line RPC request directly to guest `nai-agent` over `dial_sock`.
async fn send_agent_rpc(dial_sock: &Path, payload: Value, timeout: Duration) -> Result<Value> {
    let stream = tokio::time::timeout(
        Duration::from_secs(10),
        dial_guest_tcp(dial_sock, NAI_AGENT_GUEST_PORT),
    )
    .await
    .context("timed out dialing guest nai-agent")??;
    let (r, mut w) = stream.into_split();
    let mut line = serde_json::to_vec(&payload)?;
    line.push(b'\n');
    w.write_all(&line).await?;
    w.flush().await?;
    let mut reader = AsyncBufReader::new(r);
    let mut resp_line = String::new();
    let n = tokio::time::timeout(timeout, reader.read_line(&mut resp_line))
        .await
        .context("timed out waiting for nai-agent response")??;
    if n == 0 {
        bail!("nai-agent closed connection without response");
    }
    let val: Value = serde_json::from_str(resp_line.trim())?;
    Ok(val)
}

async fn agent_exec_checked(
    dial_sock: &Path,
    shell_cmd: &str,
    timeout: Duration,
) -> Result<String> {
    let val = send_agent_rpc(
        dial_sock,
        json!({
            "op": "exec",
            "cmd": "/bin/sh",
            "args": ["-c", shell_cmd],
        }),
        timeout,
    )
    .await?;
    if !val.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        let err = val
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown agent exec error");
        let out = val.get("output").and_then(|v| v.as_str()).unwrap_or("");
        bail!(
            "in-VM command failed: {err}{}",
            if out.is_empty() {
                String::new()
            } else {
                format!("\n{out}")
            }
        );
    }
    Ok(val
        .get("output")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string())
}

/// Run an ephemeral Builder VM from `builder_image`, mount `naiv` + `nai-agent` RO via `virtio-fs`,
/// attach `source_raw` as RO `virtio-blk` (or RW `root.raw` for Stock), and run
/// `nai-mkrootfs` inside Guest root without ever invoking host `sudo`.
async fn run_in_builder_vm(
    client: &NaiClient,
    builder_image: &str,
    disk_mounts: Vec<MountSpec>,
    stage_dir: &Path,
    mkrootfs_args: Vec<String>,
) -> Result<()> {
    let self_exe = current_exe().context("resolve current naiv binary path")?;
    let self_name = self_exe
        .file_name()
        .ok_or_else(|| anyhow!("invalid naiv binary name"))?
        .to_string_lossy()
        .to_string();

    // Prefer lightweight standalone `nai-mkrootfs` (zero GUI frameworks -> runs in Headless VMs too!)
    let mut full_cmd = if find_internal_bin("nai-mkrootfs").is_file() {
        vec!["/tmp/nai-mkrootfs-work/bin/nai-mkrootfs".to_string()]
    } else {
        vec![
            format!("/tmp/nai-mkrootfs-work/bin/{self_name}"),
            "__internal-mkrootfs".to_string(),
        ]
    };
    full_cmd.extend(mkrootfs_args);
    let shell_cmd = full_cmd
        .iter()
        .map(|a| format!("'{}'", a.replace('\'', "'\\''")))
        .collect::<Vec<_>>()
        .join(" ");

    run_shell_in_builder_vm(
        client,
        builder_image,
        disk_mounts,
        stage_dir,
        stage_dir,
        &shell_cmd,
    )
    .await
}

const MAX_SERIAL_DISPLAY_BYTES: usize = 256 * 1024;
const MAX_MANAGER_LOG_READ_BYTES: usize = 256 * 1024;
const MAX_MANAGER_VM_LINES: usize = 15;
const MAX_VMM_LOG_READ_BYTES: usize = 16 * 1024;

fn is_terminal_vm_state(state: &str) -> bool {
    matches!(state, "stopped" | "error" | "failed")
}

/// Read at most the last `max_bytes` of `path` and decode lossily as UTF-8.
/// Returns `(decoded_tail, is_empty_file)` where `is_empty_file` is true when the
/// source file is 0 bytes or (when not truncated) contains only whitespace.
fn read_tail_lossy(path: &Path, max_bytes: usize) -> std::io::Result<(String, bool)> {
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    if len == 0 || max_bytes == 0 {
        return Ok((String::new(), len == 0));
    }
    let truncated = len > max_bytes as u64;
    if truncated {
        f.seek(SeekFrom::End(-(max_bytes as i64)))?;
    }
    let mut buf = Vec::with_capacity(len.min(max_bytes as u64) as usize);
    f.take(max_bytes as u64).read_to_end(&mut buf)?;
    let mut slice = buf.as_slice();
    if truncated {
        if let Some(pos) = slice.iter().position(|&b| b == b'\n') {
            slice = &slice[pos + 1..];
        }
    }
    let text = String::from_utf8_lossy(slice).into_owned();
    let is_empty = !truncated && text.trim().is_empty();
    Ok((text, is_empty))
}

struct PreservedSerialLog {
    saved_path: Option<PathBuf>,
    excerpt: String,
    is_empty: bool,
}

fn preserve_serial_log(data_dir: &Path, vm_id: &str) -> Option<PreservedSerialLog> {
    let serial_path = data_dir.join("run").join(vm_id).join("serial.log");
    let (excerpt, is_empty) = read_tail_lossy(&serial_path, MAX_SERIAL_DISPLAY_BYTES).ok()?;
    let logs_dir = data_dir.join("logs");
    let dest_path = logs_dir.join(format!("{vm_id}-serial.log"));
    let saved_path = fs::create_dir_all(&logs_dir)
        .and_then(|()| fs::copy(&serial_path, &dest_path))
        .ok()
        .map(|_| dest_path);
    Some(PreservedSerialLog {
        saved_path,
        excerpt,
        is_empty,
    })
}

fn format_serial_diagnostics(saved_path: Option<&Path>, content: &str) -> String {
    let key_lines: Vec<&str> = content
        .lines()
        .filter(|l| {
            let low = l.to_ascii_lowercase();
            low.contains("[nai")
                || low.contains("nai-agent")
                || low.contains("nai_agent")
                || low.contains("nai-firstboot")
                || low.contains("virtiofs")
                || low.contains("applevirtio")
                || low.contains("mount_virtiofs")
                || low.contains("nai-tools")
                || low.contains("operation not permitted")
                || low.contains("input/output error")
                || low.contains("mdmoverrides")
                || low.contains("tcc")
                || low.contains("panicked")
                || low.contains("9900")
        })
        .rev()
        .take(20)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let tail: Vec<&str> = content
        .lines()
        .rev()
        .take(30)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let mut out = String::new();
    if let Some(path) = saved_path {
        out.push_str(&format!("\nfull serial log saved to: {}", path.display()));
    }
    if !key_lines.is_empty() {
        out.push_str("\n[nai/virtiofs log lines]:\n  ");
        out.push_str(&key_lines.join("\n  "));
    }
    if !tail.is_empty() {
        out.push_str("\nserial.log tail:\n  ");
        out.push_str(&tail.join("\n  "));
    }
    out
}

fn format_vm_log_diagnostics(data_dir: &Path, vm_id: &str) -> String {
    let vmm_log = data_dir.join("run").join(vm_id).join("vmm.log");
    if let Ok((content, false)) = read_tail_lossy(&vmm_log, MAX_VMM_LOG_READ_BYTES) {
        return format!("\nvmm.log tail for {vm_id}:\n{content}");
    }

    // Older managers have no per-VM output. Only show explicitly attributed lines.
    let mgr_log = data_dir.join("manager.log");
    let Ok((content, _)) = read_tail_lossy(&mgr_log, MAX_MANAGER_LOG_READ_BYTES) else {
        return String::new();
    };
    let mut lines: Vec<_> = content
        .lines()
        .rev()
        .filter(|line| {
            line.split_ascii_whitespace().any(|field| {
                field
                    .strip_prefix("vm_id=")
                    .is_some_and(|id| id.trim_matches('"') == vm_id)
            })
        })
        .take(MAX_MANAGER_VM_LINES)
        .collect();
    if lines.is_empty() {
        return String::new();
    }
    lines.reverse();
    format!(
        "\nrecent manager.log lines for {vm_id} ({}):\n  {}",
        mgr_log.display(),
        lines.join("\n  ")
    )
}

async fn wait_vm_agent_ready(
    client: &NaiClient,
    vm_id: &str,
    dial_sock: &Path,
    timeout: Duration,
) -> Result<()> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last_rpc_err: Option<String> = None;
    loop {
        match send_agent_rpc(dial_sock, json!({ "op": "ping" }), Duration::from_secs(5)).await {
            Ok(val) if val.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) => {
                return Ok(());
            }
            Ok(val) => {
                let err = format!("unexpected agent ping response: {val}");
                if last_rpc_err.as_deref() != Some(err.as_str()) {
                    eprintln!("[init] waiting for nai-agent on {vm_id}: {err}");
                    last_rpc_err = Some(err);
                }
            }
            Err(e) => {
                let err = format!("{e:#}");
                if last_rpc_err.as_deref() != Some(err.as_str()) {
                    eprintln!("[init] waiting for nai-agent on {vm_id}: {err}");
                    last_rpc_err = Some(err);
                }
            }
        }
        // Fail fast if VM exited prematurely
        if let Ok(info) = client
            .get_json(&format!("/v1/vms/{}", percent_encode(vm_id)))
            .await
        {
            let state = info.get("state").and_then(|v| v.as_str()).unwrap_or("");
            if is_terminal_vm_state(state) {
                let diag = preserve_serial_log(client.data_dir(), vm_id)
                    .map(|preserved| {
                        let mut s = format_serial_diagnostics(
                            preserved.saved_path.as_deref(),
                            &preserved.excerpt,
                        );
                        if preserved.is_empty {
                            s.push_str("\nserial.log is empty (VMM likely failed before booting; re-sign nai-vmm with ./scripts/sign-vmm.sh if HV_DENIED)");
                        }
                        s
                    })
                    .unwrap_or_default();
                let vm_diag = format_vm_log_diagnostics(client.data_dir(), vm_id);
                let rpc_hint = last_rpc_err
                    .as_deref()
                    .map(|e| format!("\nlast agent RPC error: {e}"))
                    .unwrap_or_default();
                bail!(
                    "temporary VM '{vm_id}' exited prematurely (state={state}){rpc_hint}{diag}{vm_diag}"
                );
            }
        }
        if tokio::time::Instant::now() >= deadline {
            let diag = preserve_serial_log(client.data_dir(), vm_id)
                .map(|preserved| {
                    format_serial_diagnostics(preserved.saved_path.as_deref(), &preserved.excerpt)
                })
                .unwrap_or_default();
            let vm_diag = format_vm_log_diagnostics(client.data_dir(), vm_id);
            let rpc_hint = last_rpc_err
                .as_deref()
                .map(|e| format!("\nlast agent RPC error: {e}"))
                .unwrap_or_default();
            bail!(
                "VM '{vm_id}' did not reach nai-agent readiness within {timeout:?}{rpc_hint}{diag}{vm_diag}"
            );
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Boot Stock `root.raw` once with desktop devices (matching the unmodified SSV where
/// `WindowServer` is enabled, preventing `WindowServer` crash-loops during convergence) so
/// `firstboot.sh` creates the default user and disables Spotlight/Updates, extracts
/// `dyld_shared_cache_arm64e` UUID if not yet known, then cleanly `quiesce_fs` + `poweroff`
/// before OverlayBD sealing.
async fn converge_stock_firstboot(
    client: &NaiClient,
    root_raw: &Path,
    aux_raw: &Path,
    ecid: u64,
) -> Result<Option<String>> {
    let short = &uuid::Uuid::new_v4().to_string()[..8];
    let vm_id = format!("init-stock-{short}");
    let run_dir = client.data_dir().join("run").join(&vm_id);
    let cfg = LaunchConfig {
        disk_parent: None,
        restore: false,
        image: None,
        vm_id: vm_id.clone(),
        name: vm_id.clone(),
        image_id: None,

        labels: Default::default(),
        vm: nai_protocol::VmConfig {
            devices: Devices::desktop(),
            machine: MachineConfig::VmappleV1 {
                firmware_path: nai_protocol::default_firmware_path(),
                boot_args: Some("serial=3".to_string()),
                ecid: Some(ecid),
                assets: nai_protocol::VmappleAssets {
                    aux_disk: Some(aux_raw.to_path_buf()),
                    ..Default::default()
                },
            },
            cpus: 4,
            memory_mib: 4096,
            network_interfaces: nai_protocol::default_network_interfaces(),
            storage: nai_protocol::Storage::new(
                nai_protocol::RootDrive {
                    disk_backend: DiskBackendKind::RawApfs,
                    root_disk: root_raw.to_path_buf(),
                    overlaybd_lower_layers: vec![],
                    overlaybd_upper_dir: None,
                },
                vec![],
            ),
            reserved_fs_slots: 0,
            kernel_digest: None,
        },
        runtime: nai_protocol::RuntimeConfig {
            networks: vec![],
            network_mode: NetworkMode::DynamicProxy,
            network_policy: Default::default(),
            network_airgapped: false,
            always_denied_cidrs: vec![],
            serial_log: Some(run_dir.join("serial.log")),
            control_sock: run_dir.join(format!("vm-{vm_id}.ctrl.sock")),
            dial_sock: default_dial_sock_path(&run_dir, &vm_id),
            vsock_sock: None,
            inherited_lease_fds: vec![],
            ports: vec![],
            camera: None,
            camera_label: None,
            vcpu_scheduling: Default::default(),
            memory_reclaim: Default::default(),
            tools_dir: None,
            tools_digest: None,
            dax_mode: nai_protocol::DaxMode::Auto,
            dax_file: None,
        },
    };

    eprintln!("[init] running Stock first-boot convergence ({vm_id})...");
    let started: VmRecord = client
        .post_typed(
            "/v1/vms",
            &json!({ "config": cfg, "start": true, "cold": true }),
        )
        .await?;

    let conv_res = async {
        wait_vm_agent_ready(client, &vm_id, &started.dial_sock, Duration::from_secs(300)).await?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(180);
        loop {
            if agent_exec_checked(
                &started.dial_sock,
                "test -f /var/db/.nai-firstboot-done",
                Duration::from_secs(15),
            )
            .await
            .is_ok()
            {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                bail!("Stock firstboot.sh did not complete within 180s");
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        // Read the 16-byte dyld_shared_cache_arm64e UUID at header offset 0x58 while Cryptex is mounted.
        let probed_dyld_uuid = agent_exec_checked(
            &started.dial_sock,
            "for p in /System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e /System/Library/dyld/dyld_shared_cache_arm64e; do if [ -f \"$p\" ]; then dd if=\"$p\" bs=1 skip=88 count=16 2>/dev/null | xxd -p -c 16; break; fi; done",
            Duration::from_secs(15),
        )
        .await
        .ok()
        .and_then(|hex_str| {
            let clean = hex_str.trim();
            if clean.len() == 32 && clean.chars().all(|c| c.is_ascii_hexdigit()) {
                let u = clean.to_ascii_uppercase();
                Some(format!(
                    "{}-{}-{}-{}-{}",
                    &u[0..8],
                    &u[8..12],
                    &u[12..16],
                    &u[16..20],
                    &u[20..32]
                ))
            } else {
                None
            }
        });

        // Clean filesystem quiesce + graceful PSCI poweroff
        let _ = send_agent_rpc(
            &started.dial_sock,
            json!({
                "op": "quiesce_fs",
                "clean_caches": true,
                "trim": true,
                "trim_ubc": false,
            }),
            Duration::from_secs(60),
        )
        .await;
        let _ = send_agent_rpc(
            &started.dial_sock,
            json!({ "op": "poweroff", "timeout_secs": 30 }),
            Duration::from_secs(15),
        )
        .await;
        // Wait for clean VM exit (up to 45s) before stopping/deleting
        for _ in 0..45 {
            if let Ok(info) = client
                .get_json(&format!("/v1/vms/{}", percent_encode(&vm_id)))
                .await
            {
                if info.get("state").and_then(|v| v.as_str()) == Some("stopped") {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        Ok(probed_dyld_uuid)
    }
    .await;

    let _ = client
        .delete_json(&format!("/v1/vms/{}?force=true", percent_encode(&vm_id)))
        .await;
    conv_res
}

fn invoke_sudo_mkrootfs(args: &[String]) -> Result<()> {
    let self_exe = current_exe().context("resolve current naiv binary path")?;
    eprintln!("[init] requesting sudo ONLY for APFS offline disk preparation...");
    let status = Command::new("sudo")
        .arg(&self_exe)
        .arg("__internal-mkrootfs")
        .args(args)
        .status()
        .context("invoke sudo naiv __internal-mkrootfs")?;
    if !status.success() {
        bail!("sudo naiv __internal-mkrootfs exited with {status}");
    }
    Ok(())
}

/// Register one or more tags pointing to the same content-addressed blobs under `<data_dir>`.
#[allow(clippy::too_many_arguments)]
async fn register_image_tags(
    client: &NaiClient,
    tags: &[String],
    layer_src_paths: &[(&str, &Path)],
    aux_src: Option<&Path>,
    kernel_src: Option<&Path>,
    ecid: Option<u64>,
    boot_args: Option<String>,
    profile: Devices,
    lineage: ImageLineage,
    virtual_size: u64,
    blob_cache: &mut std::collections::HashMap<PathBuf, (String, u64, PathBuf)>,
) -> Result<Vec<ImageRecord>> {
    let data_dir = client.data_dir();
    let mut records = Vec::with_capacity(tags.len());
    for tag in tags {
        let img_dir = data_dir.join("images").join(safe_dir_name(tag));
        fs::create_dir_all(&img_dir)?;

        let mut layers = Vec::with_capacity(layer_src_paths.len());
        let mut layer_refs = Vec::with_capacity(layer_src_paths.len());
        for (title, src) in layer_src_paths {
            let link = img_dir.join(title);
            let (digest, size_bytes) = ingest_blob_and_symlink(data_dir, src, &link, blob_cache)?;
            layers.push(link.clone());
            layer_refs.push(LayerRef::Local {
                path: link,
                digest: Some(digest),
                size_bytes: Some(size_bytes),
            });
        }

        let (aux_path, aux_digest) = if let Some(a) = aux_src {
            let link = img_dir.join("aux.img");
            let (d, _) = ingest_blob_and_symlink(data_dir, a, &link, blob_cache)?;
            (Some(link), Some(d))
        } else {
            (None, None)
        };

        let mut eff_lineage = lineage.clone();
        let kernel_path = if let Some(k) = kernel_src {
            let link = img_dir.join("kernelcache.im4p");
            let (d, _) = ingest_blob_and_symlink(data_dir, k, &link, blob_cache)?;
            eff_lineage.kernel_digest = Some(d);
            if eff_lineage.kernel_type.is_none() {
                eff_lineage.kernel_type = Some("naios-xnu".to_string());
            }
            Some(link)
        } else {
            if eff_lineage.kernel_type.is_none() {
                eff_lineage.kernel_type = Some("stock".to_string());
            }
            None
        };

        let root_path = layers[0].clone();
        let rec = ImageRecord {
            content_version: None,
            name: tag.clone(),
            backend: DiskBackendKind::OverlayBd,
            root_path,
            layers,
            layer_refs,
            aux_path,
            aux_digest,
            storage_block_size: None,
            storage_prefetch: None,
            startup_manifest_path: None,
            startup_manifest_digest: None,
            ecid,
            kernel_path,
            lineage: eff_lineage,
            boot_args: boot_args.clone(),
            oci_reference: None,
            oci_digest: None,
            devices: profile.clone(),
            kind: ImageKind::System,
            rootfs_fs: RootfsFsKind::Apfs,
            machine_type: MachineType::VmappleV1,
            runtime_config: Default::default(),
            recommend: None,
            warm_snapshot_id: None,
            build_provenance: None,
            virtual_size,
            created_at_unix_ms: now_unix_ms(),
        };

        let _: Value = client
            .post_json("/v1/images/register", &json!({ "record": &rec }))
            .await
            .with_context(|| format!("register image '{tag}'"))?;
        records.push(rec);
    }
    Ok(records)
}

/// Main `naiv image init` orchestrator.
pub async fn handle_init(client: &NaiClient, args: InitArgs, out: OutputCtx) -> Result<()> {
    let data_dir = client.data_dir();
    let disk_bytes = parse_byte_size(&args.disk_size)?;
    let disk_gb = (disk_bytes / (1024 * 1024 * 1024)).max(32);

    let staging_root = data_dir
        .join("staging")
        .join(format!("init-{}", &uuid::Uuid::new_v4().to_string()[..8]));
    fs::create_dir_all(&staging_root)?;

    let result = run_init_inner(client, &args, &staging_root, disk_gb).await;
    let _ = fs::remove_dir_all(&staging_root);

    let summary = result?;
    if out.is_json() {
        out.print_value(&summary)
    } else if out.quiet {
        if let Some(arr) = summary.get("images").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(name) = item.as_str() {
                    out.print_id(name);
                }
            }
        }
        Ok(())
    } else {
        let ver = summary["os_version"].as_str().unwrap_or("26.5");
        println!(
            "Initialized Stock macOS {} ({})",
            ver,
            summary["os_build"].as_str().unwrap_or("?"),
        );
        if let Some(uuid) = summary["dyld_uuid"].as_str() {
            println!("  dyld.uuid : {uuid}");
        }
        if let Some(arr) = summary["images"].as_array() {
            let names: Vec<&str> = arr.iter().filter_map(|v| v.as_str()).collect();
            println!("  tags      : {}", names.join(", "));
        }
        if let Some(ws) = summary["warm_snapshot_id"].as_str() {
            println!("  warm snap : {ws}");
        }
        println!(
            "  next      : naiv build -f images/macos/layered.Dockerfile --target desktop-minimal -t macos:{ver}-desktop-minimal images/macos"
        );
        Ok(())
    }
}

async fn run_init_inner(
    client: &NaiClient,
    args: &InitArgs,
    staging_root: &Path,
    disk_gb: u64,
) -> Result<Value> {
    let data_dir = client.data_dir();
    let is_root = unsafe { libc::geteuid() } == 0;
    let is_tty = std::io::stdin().is_terminal();
    let cur_uid = unsafe { libc::getuid() };
    let cur_gid = unsafe { libc::getgid() };

    // 1. Discover whether a local matching Stock base image already exists
    let local_stock = find_matching_local_stock_base(client, &args.target).await;

    // 2. Resolve input source (existing local image vs local IPSW vs Apple CDN IPSW)
    let mut source_raw = staging_root.join("root.raw");
    let mut aux_raw = staging_root.join("aux.raw");
    let ecid: Option<u64>;
    let mut os_version: String;
    let mut os_build: String;
    let mut derived_from_local_image: Option<ImageDetail> = None;

    if let Some(ref from_spec) = args.from {
        if from_spec.starts_with("http://") || from_spec.starts_with("https://") {
            let helper = find_ipsw_helper()?;
            let fname = from_spec
                .rsplit('/')
                .next()
                .filter(|s| s.ends_with(".ipsw"))
                .unwrap_or("custom.ipsw");
            let ipsw_path = data_dir.join("cache/ipsw").join(fname);
            download_ipsw_resumable(from_spec, &ipsw_path).await?;
            let meta = run_ipsw_install(&helper, &ipsw_path, staging_root, disk_gb)?;
            source_raw = meta.root_raw;
            aux_raw = meta.aux_raw;
            ecid = Some(meta.ecid);
            os_version = meta.os_version;
            os_build = meta.os_build;
        } else if Path::new(from_spec).is_file() && from_spec.ends_with(".ipsw") {
            let helper = find_ipsw_helper()?;
            let abs_ipsw = absolutize_path(Path::new(from_spec))?;
            let meta = run_ipsw_install(&helper, &abs_ipsw, staging_root, disk_gb)?;
            source_raw = meta.root_raw;
            aux_raw = meta.aux_raw;
            ecid = Some(meta.ecid);
            os_version = meta.os_version;
            os_build = meta.os_build;
        } else {
            // Treat `--from` as a local registered image name
            let detail: ImageDetail = client
                .get_typed(&format!("/v1/images/{}", percent_encode(from_spec)))
                .await
                .with_context(|| {
                    format!("--from '{from_spec}' is neither an existing .ipsw file nor a registered local image")
                })?;
            if let Some(ref ap) = detail.aux_path {
                let p = PathBuf::from(ap);
                if p.is_file() {
                    nai_mkrootfs::fs::cow_clone_file(&p, &aux_raw)?;
                }
            }
            ecid = detail.ecid;
            os_version = detail
                .lineage
                .os_version
                .clone()
                .unwrap_or_else(|| "26.5".to_string());
            os_build = detail
                .lineage
                .os_build
                .clone()
                .unwrap_or_else(|| "unknown".to_string());
            derived_from_local_image = Some(detail);
        }
    } else {
        // Resolve & download official Apple IPSW into `<data_dir>/cache/ipsw/`
        let helper = find_ipsw_helper()?;
        let resolved: HelperResolveOut = run_helper_json(&helper, &["resolve", &args.target])?;
        let fname = format!(
            "UniversalMac_{}_{}_Restore.ipsw",
            resolved.os_version, resolved.os_build
        );
        let ipsw_path = data_dir.join("cache/ipsw").join(fname);
        download_ipsw_resumable(&resolved.url, &ipsw_path).await?;
        let meta = run_ipsw_install(&helper, &ipsw_path, staging_root, disk_gb)?;
        source_raw = meta.root_raw;
        aux_raw = meta.aux_raw;
        ecid = Some(meta.ecid);
        os_version = meta.os_version;
        os_build = meta.os_build;
    }

    // 3. Validate `--kernel` early (before slow APFS work!)
    let resolved_kernel = if let Some(ref kspec) = args.kernel {
        Some(resolve_kernel_spec(data_dir, kspec, &os_build)?)
    } else {
        None
    };

    // 4. Decide execution mode (4-rule matrix)
    let auto_builder_candidate = derived_from_local_image
        .as_ref()
        .map(|d| d.name.as_str())
        .or_else(|| local_stock.as_ref().map(|d| d.name.as_str()));
    let exec_mode = select_exec_mode(
        args.builder_image.as_deref(),
        auto_builder_candidate,
        is_root,
        is_tty,
    )?;

    let agent_bin = if args.no_agent {
        None
    } else {
        Some(find_agent_bin()?)
    };

    // 5. Execute Stock offline Data preparation + first-boot convergence + OverlayBD registration
    if let Some(ref detail) = derived_from_local_image {
        export_image_to_raw(detail, &source_raw)?;
    }
    let mut registered_names: Vec<String> = Vec::new();
    let mut blob_cache: std::collections::HashMap<PathBuf, (String, u64, PathBuf)> =
        std::collections::HashMap::new();
    let dyld_uuid: Option<String>;
    let primary_warm_target: String;

    {
        let meta_out = staging_root.join("stock-meta.json");
        let stock_res: StockPrepareResult = match &exec_mode {
            ExecMode::HostDirect => prepare_stock_raw(&StockPrepareArgs {
                root_disk: source_raw.clone(),
                is_block_dev: false,
                agent_bin: agent_bin.clone(),
                inject_agent: !args.no_agent,
                user: args.user.clone(),
                password: args.password.clone(),
            })?,
            ExecMode::HostSudo => {
                let mut sargs = vec![
                    "stock".to_string(),
                    "--root-disk".to_string(),
                    source_raw.display().to_string(),
                    "--user".to_string(),
                    args.user.clone(),
                    "--password".to_string(),
                    args.password.clone(),
                    "--meta-out".to_string(),
                    meta_out.display().to_string(),
                    "--chown-uid".to_string(),
                    cur_uid.to_string(),
                    "--chown-gid".to_string(),
                    cur_gid.to_string(),
                ];
                if !args.no_agent {
                    sargs.push("--inject-agent".to_string());
                    if let Some(ref ab) = agent_bin {
                        sargs.push("--agent-bin".to_string());
                        sargs.push(ab.display().to_string());
                    }
                }
                invoke_sudo_mkrootfs(&sargs)?;
                serde_json::from_slice(&fs::read(&meta_out)?)?
            }
            ExecMode::BuilderVm { image } => {
                let disk_mounts = vec![MountSpec::Disk(DiskMountSpec {
                    id: "stock-root".to_string(),
                    volume_name: None,
                    source_path: source_raw.clone(),
                    guest_path: None,
                    backend: Some(DiskBackendKind::RawApfs),
                    mode: DiskMountMode::Direct,
                    snapshot: false,
                    fs_type: None,
                    overlaybd_lower_layers: vec![],
                    copy_up: false,
                    uid: None,
                    gid: None,
                    no_owners: false,
                })];
                let mut vm_args = vec![
                    "stock".to_string(),
                    "--root-disk".to_string(),
                    "$NAI_DISK_DEV".to_string(),
                    "--is-block-dev".to_string(),
                    "--user".to_string(),
                    args.user.clone(),
                    "--password".to_string(),
                    args.password.clone(),
                    "--meta-out".to_string(),
                    "/tmp/nai-mkrootfs-work/out/stock-meta.json".to_string(),
                ];
                if !args.no_agent {
                    vm_args.push("--inject-agent".to_string());
                    vm_args.push("--agent-bin".to_string());
                    vm_args.push("/tmp/nai-mkrootfs-work/bin/nai-agent".to_string());
                }
                run_in_builder_vm(client, image, disk_mounts, staging_root, vm_args).await?;
                serde_json::from_slice(&fs::read(&meta_out)?)?
            }
        };
        let mut stock_dyld_uuid = stock_res.dyld_uuid;
        if let Some(v) = stock_res.os_version {
            os_version = v;
        }
        if let Some(b) = stock_res.os_build {
            os_build = b;
        }

        if !args.no_agent {
            if let Some(e) = ecid {
                let probed = converge_stock_firstboot(client, &source_raw, &aux_raw, e).await?;
                if stock_dyld_uuid.is_none() {
                    stock_dyld_uuid = probed;
                }
            }
        }
        dyld_uuid = stock_dyld_uuid;

        let max_layer_bytes = args
            .max_layer_size
            .as_deref()
            .map(|raw| {
                let sz = crate::parse::parse_byte_size(raw)?;
                if sz < 64 * 1024 * 1024 {
                    anyhow::bail!(
                        "invalid --max-layer-size '{raw}' ({sz} bytes): must be at least 64M"
                    );
                }
                Ok::<u64, anyhow::Error>(sz)
            })
            .transpose()?;
        let base_stem = format!("macos-{os_version}-{os_build}-base");
        eprintln!("[init] compressing Stock rootfs to OverlayBD Layer 0...");
        let (virtual_size, base_layer_paths) = if let Some(limit) = max_layer_bytes {
            nai_storage::import_raw_to_layers(&source_raw, &staging_root, &base_stem, "zstd", Some(limit))?
        } else {
            let obd_path = staging_root.join(format!("{base_stem}.zstd.obd"));
            let vs = nai_storage::import_raw_to_layer(&source_raw, &obd_path, "zstd")?;
            (vs, vec![obd_path])
        };

        let tags = if args.tags.is_empty() {
            vec![
                format!("macos:{os_version}-{os_build}-base"),
                format!("macos:{os_version}-base"),
            ]
        } else {
            args.tags.clone()
        };
        let lineage = ImageLineage {
            os_version: Some(os_version.clone()),
            os_build: Some(os_build.clone()),
            dyld_uuid: dyld_uuid.clone(),
            variant: Some("stock".to_string()),
            kernel_type: Some(if resolved_kernel.is_some() {
                "naios-xnu".to_string()
            } else {
                "stock".to_string()
            }),
            kernel_digest: resolved_kernel.as_ref().map(|(_, d)| d.clone()),
        };
        let boot_args = Some("serial=3".to_string());
        let named_layers: Vec<(String, PathBuf)> = if base_layer_paths.len() == 1 {
            vec![(
                format!("macos-{os_version}-base.zstd.obd"),
                base_layer_paths[0].clone(),
            )]
        } else {
            base_layer_paths
                .iter()
                .enumerate()
                .map(|(idx, p)| {
                    (
                        format!("macos-{os_version}-base-part{idx:02}.zstd.obd"),
                        p.clone(),
                    )
                })
                .collect()
        };
        let layer_slices: Vec<(&str, &Path)> = named_layers
            .iter()
            .map(|(name, path)| (name.as_str(), path.as_path()))
            .collect();
        let recs = register_image_tags(
            client,
            &tags,
            &layer_slices,
            aux_raw.is_file().then_some(aux_raw.as_path()),
            resolved_kernel.as_ref().map(|(p, _)| p.as_path()),
            ecid,
            boot_args,
            Devices::desktop(),
            lineage,
            virtual_size,
            &mut blob_cache,
        )
        .await?;
        for r in &recs {
            registered_names.push(r.name.clone());
        }
        primary_warm_target = tags[0].clone();
    }

    // 6. Optional default Warm Snapshot + Startup Manifest capture (unless `--no-snapshot` or `--no-agent`)
    let mut warm_snapshot_id: Option<String> = None;
    let mut startup_manifest_digest: Option<String> = None;
    if !args.no_snapshot && !args.no_agent {
        let t_warm = std::time::Instant::now();
        eprintln!("[init] capturing default APFS Warm Snapshot + Startup Manifest for '{primary_warm_target}'...");
        if let Ok(w) = client
            .post_json(
                &format!("/v1/images/{}/warm", percent_encode(&primary_warm_target)),
                &json!({ "timeout_secs": 180 }),
            )
            .await
        {
            warm_snapshot_id = w
                .get("warm_snapshot_id")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            startup_manifest_digest = w
                .get("startup_manifest_digest")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let ranges = w
                .get("startup_manifest_ranges")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let covered_mib = w
                .get("startup_manifest_covered_bytes")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as f64
                / (1024.0 * 1024.0);
            eprintln!(
                "[init] [timing] default warm snapshot + startup-manifest ({ranges} ranges, {covered_mib:.1} MiB): {:.2}s",
                t_warm.elapsed().as_secs_f64()
            );
        }
    }

    Ok(json!({
        "os_version": os_version,
        "os_build": os_build,
        "dyld_uuid": dyld_uuid,
        "variant": "stock",
        "images": registered_names,
        "warm_snapshot_id": warm_snapshot_id,
        "startup_manifest_digest": startup_manifest_digest,
    }))
}

async fn run_shell_in_builder_vm(
    client: &NaiClient,
    builder_image: &str,
    disk_mounts: Vec<MountSpec>,
    stage_dir: &Path,
    extract_out_dir: &Path,
    shell_cmd: &str,
) -> Result<()> {
    let self_exe = current_exe().context("resolve current naiv binary path")?;
    let short = &uuid::Uuid::new_v4().to_string()[..8];
    let vm_id = format!("init-builder-{short}");
    let run_dir = client.data_dir().join("run").join(&vm_id);

    // Stage helper binaries into a single bidirectional 16 GiB sparse `virtio-blk` transfer disk
    // (`xfer-tar.raw`, `id = "xfer-tar"`):
    //   1. Host packs helper binaries into `xfer-tar.raw` (~0.05s) and extends to 16 GiB sparse;
    //   2. Guest unpacks binaries from `/dev/rdiskN` (~0.05s, replacing 26s smoltcp upload!),
    //      runs `shell_cmd`, and writes `/tmp/nai-mkrootfs-work/out` back to `/dev/rdiskN` via DMA;
    //   3. Host unpacks `xfer-tar.raw` -> `extract_out_dir` (~4s, replacing 60s+ cp download!).
    let stage_bin_dir = stage_dir.join("bin");
    fs::create_dir_all(&stage_bin_dir)?;
    let copy_clean = |src: &Path, dst: &Path| -> Result<()> {
        let mut r = File::open(src)?;
        let mut w = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(dst)?;
        std::io::copy(&mut r, &mut w)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dst, fs::Permissions::from_mode(0o755));
        }
        Ok(())
    };
    // Nix puts guest tools in libexec/nai, while a Cargo build keeps them beside the CLI.
    let mkrootfs = find_internal_bin("nai-mkrootfs");
    if mkrootfs.is_file() {
        copy_clean(&mkrootfs, &stage_bin_dir.join("nai-mkrootfs"))?;
    } else if let Some(name) = self_exe.file_name() {
        copy_clean(&self_exe, &stage_bin_dir.join(name))?;
    }
    for name in ["nai-agent", "nai-netinit"] {
        let tool = find_internal_bin(name);
        if tool.is_file() {
            copy_clean(&tool, &stage_bin_dir.join(name))?;
        }
    }

    let xfer_tar_raw = stage_dir.join("xfer-tar.raw");
    let tar_pack = Command::new("/usr/bin/tar")
        .arg("-cf")
        .arg(&xfer_tar_raw)
        .arg("-C")
        .arg(&stage_bin_dir)
        .arg(".")
        .status()
        .context("pack helper binaries into xfer-tar.raw")?;
    if !tar_pack.success() {
        bail!("host tar pack of helper binaries failed ({tar_pack})");
    }
    {
        let f = OpenOptions::new().write(true).open(&xfer_tar_raw)?;
        f.set_len(16 * 1024 * 1024 * 1024)?;
    }

    let mut all_mounts = disk_mounts;
    all_mounts.push(MountSpec::Disk(DiskMountSpec {
        id: "xfer-tar".to_string(),
        volume_name: None,
        source_path: xfer_tar_raw.clone(),
        guest_path: None,
        backend: Some(DiskBackendKind::RawApfs),
        mode: DiskMountMode::Direct,
        snapshot: false,
        fs_type: None,
        overlaybd_lower_layers: vec![],
        copy_up: false,
        uid: None,
        gid: None,
        no_owners: false,
    }));

    // Size the Builder VM to 8 vCPUs (clamped to host_cpus - 2) and 8 GiB RAM so parallel
    // APFS staging, Fat Mach-O stripping, and OverlayBD zstd compression stay CPU- and UBC-fed.
    let host_cpus = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(8);
    let builder_cpus = host_cpus.saturating_sub(2).clamp(4, 8);
    let builder_mem_mib: u64 = 8192;

    let cfg = LaunchConfig {
        disk_parent: None,
        restore: false,
        image: None,
        vm_id: vm_id.clone(),
        name: vm_id.clone(),
        image_id: Some(builder_image.to_string()),

        labels: Default::default(),
        vm: nai_protocol::VmConfig {
            devices: Devices::default(),
            machine: MachineConfig::VmappleV1 {
                firmware_path: nai_protocol::default_firmware_path(),
                boot_args: None,
                ecid: None,
                assets: Default::default(),
            },
            cpus: builder_cpus,
            memory_mib: builder_mem_mib,
            network_interfaces: nai_protocol::default_network_interfaces(),
            storage: nai_protocol::Storage::new(
                nai_protocol::RootDrive {
                    disk_backend: DiskBackendKind::OverlayBd,
                    root_disk: run_dir.join("root.raw"),
                    overlaybd_lower_layers: vec![],
                    overlaybd_upper_dir: Some(run_dir.join("root-upper")),
                },
                all_mounts,
            ),
            reserved_fs_slots: 0,
            kernel_digest: None,
        },
        runtime: nai_protocol::RuntimeConfig {
            networks: vec![],
            network_mode: NetworkMode::DynamicProxy,
            network_policy: Default::default(),
            network_airgapped: false,
            always_denied_cidrs: vec![],
            serial_log: Some(run_dir.join("serial.log")),
            control_sock: run_dir.join(format!("vm-{vm_id}.ctrl.sock")),
            dial_sock: default_dial_sock_path(&run_dir, &vm_id),
            vsock_sock: None,
            inherited_lease_fds: vec![],
            ports: vec![],
            camera: None,
            camera_label: None,
            vcpu_scheduling: Default::default(),
            memory_reclaim: Default::default(),
            tools_dir: None,
            tools_digest: None,
            dax_mode: nai_protocol::DaxMode::Auto,
            dax_file: None,
        },
    };

    let t_bvm_boot = std::time::Instant::now();
    eprintln!(
        "[init] starting rootless Builder VM '{vm_id}' from '{builder_image}' ({builder_cpus}c / {}G)...",
        builder_mem_mib / 1024
    );
    let started: VmRecord = client
        .post_typed(
            "/v1/vms",
            &json!({
                "config": cfg,
                "start": true,
                "cold": true,
                "prefer_warm_snapshot": false,
            }),
        )
        .await
        .with_context(|| format!("start rootless Builder VM from '{builder_image}'"))?;

    let exec_res: Result<()> = async {
        wait_vm_agent_ready(client, &vm_id, &started.dial_sock, Duration::from_secs(180)).await?;
        eprintln!(
            "[init] [timing] builder VM boot + agent ready: {:.2}s",
            t_bvm_boot.elapsed().as_secs_f64()
        );

        let t_sync = std::time::Instant::now();
        let sync_res = client
            .post_json(
                &format!("/v1/vms/{}/mounts/sync", percent_encode(&vm_id)),
                &json!({}),
            )
            .await
            .context("sync VirtIO-BLK mounts inside Builder VM")?;
        let find_blk = |want_id: Option<&str>| -> Option<String> {
            sync_res
                .get("mounts")
                .and_then(|v| v.as_array())
                .and_then(|arr| {
                    arr.iter().find_map(|m| {
                        let kind = m.get("kind")?.as_str()?;
                        let id = kind.strip_prefix("virtio-blk:")?;
                        if let Some(w) = want_id {
                            if id != w {
                                return None;
                            }
                        } else if id == "xfer-tar" {
                            return None;
                        }
                        let detail = m.get("detail")?.as_str()?;
                        detail
                            .split_whitespace()
                            .find(|tok| tok.starts_with("/dev/disk"))
                            .map(str::to_string)
                    })
                })
        };
        let xfer_dev = find_blk(Some("xfer-tar")).ok_or_else(|| {
            anyhow!("failed to resolve xfer-tar VirtIO-BLK disk inside Builder VM: {sync_res}")
        })?;
        let xfer_rdev = xfer_dev.replacen("/dev/disk", "/dev/rdisk", 1);

        let mut resolved_cmd = shell_cmd.to_string();
        if resolved_cmd.contains("$NAI_DISK_DEV") {
            let dev = find_blk(None).ok_or_else(|| {
                anyhow!("failed to resolve source VirtIO-BLK disk inside Builder VM: {sync_res}")
            })?;
            resolved_cmd = resolved_cmd.replace("$NAI_DISK_DEV", &dev);
        }
        eprintln!(
            "[init] [timing] mounts/sync: {:.2}s",
            t_sync.elapsed().as_secs_f64()
        );

        // Single Guest exec: unpack helper binaries from `xfer_rdev` (~0.05s) -> run `nai-mkrootfs`
        // -> pack `/tmp/nai-mkrootfs-work/out` back to `xfer_rdev` (~15s DMA)!
        let full_guest_cmd = format!(
            "rm -rf /tmp/nai-mkrootfs-work && mkdir -p /tmp/nai-mkrootfs-work/bin /tmp/nai-mkrootfs-work/out \
             && /usr/bin/tar -xf '{xfer_rdev}' -C /tmp/nai-mkrootfs-work/bin \
             && chmod 755 /tmp/nai-mkrootfs-work/bin/* \
             && {resolved_cmd} \
             && T_TAR=$(date +%s) \
             && /usr/bin/tar -cf '{xfer_rdev}' -C /tmp/nai-mkrootfs-work/out . \
             && /bin/sync \
             && echo \"[nai-mkrootfs] [timing] guest out-tar write: $(($(date +%s) - T_TAR))s\""
        );
        let t_exec = std::time::Instant::now();
        let out = agent_exec_checked(&started.dial_sock, &full_guest_cmd, Duration::from_secs(1800))
            .await?;
        eprintln!(
            "[init] [timing] guest exec wall-clock: {:.2}s",
            t_exec.elapsed().as_secs_f64()
        );
        if !out.trim().is_empty() {
            eprintln!("{out}");
        }
        Ok(())
    }
    .await;

    let t_del = std::time::Instant::now();
    let _ = client
        .delete_json(&format!("/v1/vms/{}?force=true", percent_encode(&vm_id)))
        .await;
    eprintln!(
        "[init] [timing] delete Builder VM: {:.2}s",
        t_del.elapsed().as_secs_f64()
    );
    exec_res?;

    // Unpack output metadata + compressed `.zstd.obd` layers cleanly on host from `xfer-tar.raw`.
    let t_unpack = std::time::Instant::now();
    fs::create_dir_all(extract_out_dir)?;
    let tar_st = Command::new("/usr/bin/tar")
        .arg("-xf")
        .arg(&xfer_tar_raw)
        .arg("-C")
        .arg(extract_out_dir)
        .status()
        .context("extract xfer-tar.raw on host")?;
    let _ = fs::remove_file(&xfer_tar_raw);
    if !tar_st.success() {
        bail!("host tar extraction of xfer-tar.raw failed ({tar_st})");
    }
    eprintln!(
        "[init] [timing] host xfer-tar unpack: {:.2}s",
        t_unpack.elapsed().as_secs_f64()
    );
    Ok(())
}

/// Handle `naiv image ipsw ls|prune`.
pub async fn handle_ipsw(client: &NaiClient, sub: IpswCmd, out: OutputCtx) -> Result<()> {
    let cache_dir = client.data_dir().join("cache/ipsw");
    match sub {
        IpswCmd::Ls { remote } => {
            let mut local_entries = Vec::new();
            if cache_dir.is_dir() {
                for ent in fs::read_dir(&cache_dir)?.flatten() {
                    let p = ent.path();
                    if p.extension().and_then(|e| e.to_str()) == Some("ipsw") {
                        let sz = ent.metadata().map(|m| m.len()).unwrap_or(0);
                        local_entries.push(json!({
                            "file": ent.file_name().to_string_lossy(),
                            "path": p.display().to_string(),
                            "size_bytes": sz,
                        }));
                    }
                }
            }
            let remote_entries: Vec<Value> = if remote {
                let helper = find_ipsw_helper()?;
                run_helper_json(&helper, &["resolve", "catalog"]).unwrap_or_default()
            } else {
                Vec::new()
            };
            if out.is_json() {
                return out.print_value(&json!({
                    "cache_dir": cache_dir.display().to_string(),
                    "cached": local_entries,
                    "remote": remote_entries,
                }));
            }
            println!("Cached IPSWs ({}):", cache_dir.display());
            if local_entries.is_empty() {
                println!("  (none)");
            } else {
                for e in &local_entries {
                    let gib =
                        e["size_bytes"].as_u64().unwrap_or(0) as f64 / (1024.0 * 1024.0 * 1024.0);
                    println!("  {}  ({:.2} GiB)", e["file"].as_str().unwrap_or("-"), gib);
                }
            }
            if remote && !remote_entries.is_empty() {
                println!("\nApple Public macOS IPSW Catalog (VirtualMac2,1):");
                for e in remote_entries.iter().take(15) {
                    println!(
                        "  macos:{}-{}  {}",
                        e["os_version"].as_str().unwrap_or("?"),
                        e["os_build"].as_str().unwrap_or("?"),
                        e["url"].as_str().unwrap_or("")
                    );
                }
            }
            Ok(())
        }
        IpswCmd::Prune { keep_latest } => {
            if !cache_dir.is_dir() {
                if out.is_json() {
                    return out.print_value(&json!({ "removed": 0, "reclaimed_bytes": 0 }));
                }
                println!("IPSW cache is empty.");
                return Ok(());
            }
            let mut files: Vec<(PathBuf, u64, SystemTime)> = Vec::new();
            for ent in fs::read_dir(&cache_dir)?.flatten() {
                let p = ent.path();
                if let Ok(md) = ent.metadata() {
                    if md.is_file() {
                        let mtime = md.modified().unwrap_or(UNIX_EPOCH);
                        files.push((p, md.len(), mtime));
                    }
                }
            }
            files.sort_by_key(|a| std::cmp::Reverse(a.2));
            let skip = if keep_latest && !files.is_empty() {
                1
            } else {
                0
            };
            let mut removed = 0usize;
            let mut reclaimed = 0u64;
            for (p, sz, _) in files.into_iter().skip(skip) {
                if fs::remove_file(&p).is_ok() {
                    removed += 1;
                    reclaimed += sz;
                }
            }
            if out.is_json() {
                out.print_value(&json!({ "removed": removed, "reclaimed_bytes": reclaimed }))
            } else {
                println!(
                    "Pruned {removed} cached IPSW file(s), reclaimed {:.2} GiB.",
                    reclaimed as f64 / (1024.0 * 1024.0 * 1024.0)
                );
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_exec_mode_enforces_four_rule_privilege_matrix() {
        // 1. Explicit `--builder-image` ALWAYS uses BuilderVm, even as root or non-TTY.
        assert_eq!(
            select_exec_mode(Some("custom-builder:v1"), None, true, false).unwrap(),
            ExecMode::BuilderVm {
                image: "custom-builder:v1".to_string()
            }
        );
        // 2. Root without explicit `--builder-image` runs HostDirect.
        assert_eq!(
            select_exec_mode(None, Some("macos:26.5-base"), true, false).unwrap(),
            ExecMode::HostDirect
        );
        // 3. Non-root with local Stock base automatically reuses it as rootless BuilderVm.
        assert_eq!(
            select_exec_mode(None, Some("macos:26.5-base"), false, false).unwrap(),
            ExecMode::BuilderVm {
                image: "macos:26.5-base".to_string()
            }
        );
        // 4a. Non-root without any image on interactive TTY escalates to HostSudo.
        assert_eq!(
            select_exec_mode(None, None, false, true).unwrap(),
            ExecMode::HostSudo
        );
        // 4b. Non-root without any image in non-TTY (CI) fails fast with actionable message.
        let err = select_exec_mode(None, None, false, false).unwrap_err();
        assert!(err.to_string().contains("--builder-image"));
    }

    #[test]
    fn resolve_kernel_spec_rejects_mismatched_os_build() {
        let tmp = tempfile::tempdir().unwrap();
        let kdir = tmp.path().join("kernels/25F71/naios");
        fs::create_dir_all(&kdir).unwrap();
        fs::write(kdir.join("kernelcache.im4p"), b"\x30fake").unwrap();
        fs::write(
            kdir.join("metadata.json"),
            serde_json::to_vec(&json!({
                "name": "naios",
                "os_version": "26.5",
                "os_build": "25F71",
                "sha256": "sha256:1234",
            }))
            .unwrap(),
        )
        .unwrap();

        // Matching build succeeds
        let (p, d) = resolve_kernel_spec(tmp.path(), "naios", "25F71").unwrap();
        assert_eq!(p, kdir.join("kernelcache.im4p"));
        assert_eq!(d, "sha256:1234");

        // Mismatched build is rejected with exact diagnostic
        let err = resolve_kernel_spec(tmp.path(), "naios", "26B123").unwrap_err();
        assert!(err.to_string().contains("25F71") && err.to_string().contains("26B123"));
    }

    #[test]
    fn is_terminal_vm_state_includes_failed_stopped_and_error() {
        assert!(is_terminal_vm_state("failed"));
        assert!(is_terminal_vm_state("stopped"));
        assert!(is_terminal_vm_state("error"));
        assert!(!is_terminal_vm_state("running"));
        assert!(!is_terminal_vm_state("starting"));
        assert!(!is_terminal_vm_state(""));
    }

    #[test]
    fn format_serial_diagnostics_surfaces_tcc_and_virtiofs_errors() {
        let log = "\
normal boot line 1
[nai-agent-boot] attempt 1: mount_rc=0 but /opt/nai/bin/nai-agent is not executable (ls: Operation not permitted)
AppleVirtIOFS: read failed with Input/output error
normal boot line 2
";
        let out = format_serial_diagnostics(Some(Path::new("/tmp/test-serial.log")), log);
        assert!(out.contains("full serial log saved to: /tmp/test-serial.log"));
        assert!(out.contains("Operation not permitted"));
        assert!(out.contains("Input/output error"));
    }

    #[test]
    fn preserve_serial_log_copies_raw_invalid_utf8_and_decodes_lossy_excerpt() {
        let tmp = tempfile::tempdir().unwrap();
        let vm_id = "init-stock-utf8";
        let run_dir = tmp.path().join("run").join(vm_id);
        fs::create_dir_all(&run_dir).unwrap();
        let raw_bytes: &[u8] =
            b"early boot\xff\xfe\n[nai-agent-boot] attempt 1: Operation not permitted\n";
        fs::write(run_dir.join("serial.log"), raw_bytes).unwrap();

        let preserved = preserve_serial_log(tmp.path(), vm_id).expect("serial log should load");
        let saved = preserved
            .saved_path
            .as_deref()
            .expect("raw serial log should be copied");
        assert_eq!(
            saved,
            tmp.path().join("logs").join(format!("{vm_id}-serial.log"))
        );
        assert_eq!(fs::read(saved).unwrap(), raw_bytes);
        assert!(!preserved.is_empty);

        let diag = format_serial_diagnostics(preserved.saved_path.as_deref(), &preserved.excerpt);
        assert!(diag.contains(&format!("full serial log saved to: {}", saved.display())));
        assert!(diag.contains("Operation not permitted"));
    }

    #[test]
    fn preserve_serial_log_omits_saved_path_when_destination_is_unwritable() {
        let tmp = tempfile::tempdir().unwrap();
        let vm_id = "init-stock-unwritable";
        let run_dir = tmp.path().join("run").join(vm_id);
        fs::create_dir_all(&run_dir).unwrap();
        let temp_serial = run_dir.join("serial.log");
        fs::write(
            &temp_serial,
            b"boot line\nAppleVirtIOFS: Input/output error\n",
        )
        .unwrap();
        // Block `data_dir/logs` creation with a regular file so fs::copy cannot succeed.
        fs::write(tmp.path().join("logs"), b"not-a-directory").unwrap();

        let preserved = preserve_serial_log(tmp.path(), vm_id).expect("excerpt should still load");
        assert!(preserved.saved_path.is_none());

        let diag = format_serial_diagnostics(preserved.saved_path.as_deref(), &preserved.excerpt);
        assert!(!diag.contains("full serial log saved to:"));
        assert!(!diag.contains(&temp_serial.display().to_string()));
        assert!(diag.contains("Input/output error"));
    }

    #[test]
    fn preserve_serial_log_bounds_display_excerpt_while_copying_full_file() {
        let tmp = tempfile::tempdir().unwrap();
        let vm_id = "init-stock-large";
        let run_dir = tmp.path().join("run").join(vm_id);
        fs::create_dir_all(&run_dir).unwrap();

        let mut payload = Vec::with_capacity(MAX_SERIAL_DISPLAY_BYTES + 64 * 1024);
        payload.extend_from_slice(b"EARLY_UNIQUE_HEADER_LINE\n");
        let pad_line = b"padding boot output line 0123456789abcdef0123456789abcdef\n";
        while payload.len() < MAX_SERIAL_DISPLAY_BYTES + 32 * 1024 {
            payload.extend_from_slice(pad_line);
        }
        payload.extend_from_slice(b"[nai-agent-boot] FINAL_TAIL_MARKER\n");
        fs::write(run_dir.join("serial.log"), &payload).unwrap();

        let preserved = preserve_serial_log(tmp.path(), vm_id).unwrap();
        let saved = preserved.saved_path.as_deref().unwrap();
        assert_eq!(fs::metadata(saved).unwrap().len(), payload.len() as u64);
        assert!(preserved.excerpt.len() <= MAX_SERIAL_DISPLAY_BYTES);
        assert!(!preserved.excerpt.contains("EARLY_UNIQUE_HEADER_LINE"));
        assert!(preserved.excerpt.contains("FINAL_TAIL_MARKER"));
    }

    #[test]
    fn format_vm_log_diagnostics_prefers_private_output_and_excludes_unscoped_errors() {
        let tmp = tempfile::tempdir().unwrap();
        // Missing manager.log returns empty string
        assert!(format_vm_log_diagnostics(tmp.path(), "init-stock-1234").is_empty());

        let mgr_log = tmp.path().join("manager.log");
        fs::write(
            &mgr_log,
            "\
2026-12-25T09:00:00Z INFO unrelated line
2026-12-25T09:00:01Z INFO spawned nai-vmm vm_id=init-stock-1234 pid=999
Error: HVF call hv_vm_create failed: HV_DENIED (missing com.apple.security.hypervisor entitlement?)
2026-12-25T09:00:02Z WARN nai-vmm exited with error vm_id=init-stock-1234 exit_status=exit status: 1
",
        )
        .unwrap();

        let out = format_vm_log_diagnostics(tmp.path(), "init-stock-1234");
        assert!(out.contains("recent manager.log lines for init-stock-1234"));
        assert!(!out.contains("HV_DENIED"));
        assert!(out.contains("init-stock-1234"));
        assert!(!out.contains("unrelated line"));

        let dir = tmp.path().join("run/init-stock-1234");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("vmm.log"), b"\xffnative failure\n").unwrap();
        let out = format_vm_log_diagnostics(tmp.path(), "init-stock-1234");
        assert!(out.contains("native failure"));
        assert!(!out.contains("manager.log"));
        assert!(!out.contains("HV_DENIED"));
    }

    #[test]
    fn format_vm_log_diagnostics_scopes_to_target_vm_when_other_vm_warns_follow() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr_log = tmp.path().join("manager.log");
        let mut log = String::from(
            "\
2026-12-27T10:00:01Z INFO spawned nai-vmm vm_id=init-stock-target pid=1001
2026-12-27T10:00:02Z WARN nai-vmm exited with error vm_id=init-stock-target exit_status=exit status: 1
",
        );
        for i in 1..=15 {
            log.push_str(&format!(
                "2026-12-27T10:00:{:02}Z WARN nai-vmm exited with error vm_id=other-vm-9999 seq={i}\n",
                10 + i
            ));
        }
        // Also ensure prefix-matching VM IDs (init-stock-target-2) are excluded.
        log.push_str(
            "2026-12-27T10:00:40Z WARN nai-vmm exited with error vm_id=init-stock-target-2 seq=99\n",
        );
        fs::write(&mgr_log, log).unwrap();

        let out = format_vm_log_diagnostics(tmp.path(), "init-stock-target");
        assert!(out.contains("recent manager.log lines for init-stock-target"));
        assert!(out.contains("pid=1001"));
        assert!(out.contains("vm_id=init-stock-target exit_status=exit status: 1"));
        assert!(!out.contains("other-vm-9999"));
        assert!(!out.contains("init-stock-target-2"));
        assert!(!out.contains("unscoped manager.log fallback"));
    }

    #[test]
    fn format_vm_log_diagnostics_bounds_bytes_read_from_large_log() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr_log = tmp.path().join("manager.log");
        let mut log = String::with_capacity(MAX_MANAGER_LOG_READ_BYTES + 64 * 1024);
        log.push_str(
            "2026-12-27T01:00:00Z WARN stale failure vm_id=init-stock-bound STALE_BEFORE_WINDOW\n",
        );
        let pad =
            "2026-12-27T02:00:00Z INFO unrelated filler line 0123456789abcdef0123456789abcdef\n";
        while log.len() < MAX_MANAGER_LOG_READ_BYTES + 32 * 1024 {
            log.push_str(pad);
        }
        log.push_str(
            "2026-12-27T03:00:00Z WARN recent failure vm_id=init-stock-bound RECENT_IN_WINDOW\n",
        );
        fs::write(&mgr_log, log).unwrap();

        let out = format_vm_log_diagnostics(tmp.path(), "init-stock-bound");
        assert!(out.contains("RECENT_IN_WINDOW"));
        assert!(!out.contains("STALE_BEFORE_WINDOW"));
    }
}
