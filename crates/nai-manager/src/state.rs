use crate::events::EventBus;
use crate::metrics::MetricsStore;
use crate::mounts::{
    build_agent_directives, create_host_data_disk, push_agent_request, push_agent_with_retry,
    reconcile_fork_mounts, verify_agent_mounts_response, verify_agent_reconcile_response,
};
use crate::tasks::TaskManager;
use crate::{load_json_map, now_unix_ms, now_unix_ns, req_str, save_json_map, send_uds_rpc};
use anyhow::{bail, Context, Result};
use nai_net::{default_dial_sock_path, AccessTokenManager, CompiledNetworkPolicy, VmDialRegistry};
use nai_protocol::{
    normalize_and_validate_networks, DiskBackendKind, ImageRecord, LaunchConfig, MachineConfig,
    MountSlotKind, MountSpec, NetworkAttachmentSpec, NetworkMode, NodeNetworkConfig, PortMapping,
    ResumeContext, RpcRequest, RpcResponse, SnapshotManifest, VmNetworkInfo, VmNetworkPolicy,
    VmNetworkPolicyUpdate, VmNetworkStats, VmRecord, VmState, NONE_NETWORK_NAME,
};
use nai_snapshot::SnapshotStore;
use nai_storage::import_raw_to_layer;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Registration is the boundary where caller-owned local files become immutable.
fn freeze_local_image(mut img: ImageRecord, blobs: &nai_build::BlobStore) -> Result<ImageRecord> {
    use nai_protocol::LayerRef;
    // A caller-supplied digest is an assertion, never a trusted cache key.
    std::fs::create_dir_all(blobs.root())?;
    let staging = tempfile::tempdir_in(blobs.root())?;
    let staged = staging.path().join("input");
    let ingest = |src: &PathBuf, expected: Option<&str>| -> Result<_> {
        nai_storage::apfs_clonefile(&src.canonicalize()?, &staged)?;
        let (actual, _) = nai_build::cache::sha256_file(&staged)?;
        if let Some(expected) = expected {
            anyhow::ensure!(
                nai_build::cache::normalize_digest(expected)? == actual,
                "digest mismatch for {} (expected {expected}, got {actual})",
                src.display()
            );
        }
        blobs.ingest_file(&staged, Some(&actual))
    };
    let mut layers = img.effective_layer_refs();
    for layer in &mut layers {
        if let LayerRef::Local {
            path,
            digest,
            size_bytes,
        } = layer
        {
            let (d, size, blob) = ingest(path, digest.as_deref())?;
            if img.root_path == *path {
                img.root_path = blob.clone();
            }
            *path = blob;
            *digest = Some(d);
            *size_bytes = Some(size);
        }
    }
    img.layers = layers
        .iter()
        .filter_map(|l| l.local_path().map(PathBuf::from))
        .collect();
    img.layer_refs = layers;
    for (path, digest) in [
        (&mut img.kernel_path, &mut img.lineage.kernel_digest),
        (&mut img.aux_path, &mut img.aux_digest),
    ] {
        if let Some(path) = path {
            let (d, _, blob) = ingest(path, digest.as_deref())?;
            *path = blob;
            *digest = Some(d);
        }
    }
    Ok(img)
}

/// Identify immutable image contents, independent of tags and materialization paths.
fn image_version(rec: &ImageRecord) -> Option<String> {
    use sha2::{Digest, Sha256};
    let refs = rec.effective_layer_refs();
    let layers = refs
        .iter()
        .map(|l| l.digest().filter(|s| !s.is_empty()))
        .collect::<Option<Vec<_>>>();
    if rec.oci_digest.is_none()
        && (layers.is_none()
            || (rec.kernel_path.is_some() && rec.lineage.kernel_digest.is_none())
            || (rec.aux_path.is_some() && rec.aux_digest.is_none()))
    {
        return None;
    }
    let inputs = serde_json::to_vec(&(
        &rec.oci_digest,
        layers,
        rec.kind,
        rec.machine_type,
        rec.rootfs_fs,
        rec.virtual_size,
        &rec.lineage.kernel_digest,
        &rec.aux_digest,
        rec.ecid,
        &rec.boot_args,
        &rec.devices,
        &rec.recommend,
        &rec.runtime_config,
    ))
    .ok()?;
    Some(hex::encode(Sha256::digest(inputs)))
}

// Ambrosia can be replaced or installed while the manager is running.
fn firmware_digest(path: &std::path::Path) -> Option<String> {
    use sha2::{Digest, Sha256};
    Some(hex::encode(Sha256::digest(std::fs::read(path).ok()?)))
}

/// Host dependencies are independent of the image and shared across its aliases.
pub(crate) fn warm_version(rec: &ImageRecord) -> Option<String> {
    let version = rec.content_version.as_ref()?;
    let firmware = if rec.machine_type == nai_protocol::MachineType::VmappleV1 {
        firmware_digest(&nai_protocol::default_firmware_path())?
    } else {
        String::new()
    };
    Some(format!(
        "v{}:{version}:{firmware}",
        nai_protocol::SNAPSHOT_SCHEMA_VERSION
    ))
}

pub(crate) fn default_hardware(img: &ImageRecord) -> Result<nai_protocol::Hardware> {
    let (devices, cpus, memory_mib) = resolve_image_hardware(
        img.machine_type,
        &img.devices,
        img.recommend.as_ref(),
        None,
        None,
        &[],
    )?;
    Ok(nai_protocol::Hardware {
        devices: devices.canonical(),
        cpus,
        memory_mib,
        network_interfaces: nai_protocol::default_network_interfaces(),
    })
}

/// Resolve cold boot, warm and build hardware before consulting any snapshot.
pub(crate) fn resolve_image_hardware(
    machine: nai_protocol::MachineType,
    devices: &nai_protocol::Devices,
    recommend: Option<&nai_protocol::ImageRecommendConfig>,
    cpus: Option<u32>,
    memory: Option<u64>,
    overrides: &[(nai_protocol::Device, bool)],
) -> Result<(nai_protocol::Devices, u32, u64)> {
    let devices = devices
        .resolve_for_machine(machine, overrides)
        .map_err(anyhow::Error::msg)?;
    devices
        .validate_for_machine(machine)
        .map_err(anyhow::Error::msg)?;
    let limits = nai_build::BuildResourceLimits::host_default();
    let cpus = cpus.unwrap_or_else(|| {
        recommend
            .and_then(|r| r.cpus)
            .unwrap_or(4)
            .min(limits.max_cpus)
            .min(if machine == nai_protocol::MachineType::Vphone600apV1 {
                8
            } else {
                u32::MAX
            })
    });
    let memory = memory.unwrap_or_else(|| {
        recommend
            .and_then(|r| r.memory_mb)
            .unwrap_or(4096)
            .min(limits.max_memory_mib)
    });
    check_node_limits(cpus, memory, &limits)?;
    Ok((devices, cpus, memory))
}

fn check_node_limits(
    cpus: u32,
    memory: u64,
    limits: &nai_build::BuildResourceLimits,
) -> Result<()> {
    if cpus > limits.max_cpus || memory > limits.max_memory_mib {
        bail!(
            "requested hardware exceeds node limit ({} CPUs, {} MiB)",
            limits.max_cpus,
            limits.max_memory_mib
        );
    }
    if cpus == 0 || memory == 0 {
        bail!("CPU count and memory must be positive");
    }
    Ok(())
}

pub(crate) fn device_overrides(params: &Value) -> Result<Vec<(nai_protocol::Device, bool)>> {
    use nai_protocol::Device;
    let mut overrides = Vec::new();
    for (key, device) in [
        ("display", Device::Display),
        ("gpu", Device::Gpu),
        ("audio", Device::Audio),
    ] {
        if let Some(v) = params.get(key).filter(|v| !v.is_null()) {
            overrides.push((
                device,
                v.as_bool()
                    .with_context(|| format!("{key} must be a boolean"))?,
            ));
        }
    }
    Ok(overrides)
}

pub(crate) fn display_size(params: &Value) -> Result<Option<(u32, u32)>> {
    serde_json::from_value(params.get("display_size").cloned().unwrap_or(Value::Null))
        .context("parse display_size")
}

fn validate_snapshot_request(manifest: &SnapshotManifest, params: &Value) -> Result<()> {
    if [
        "machine",
        "firmware",
        "firmware_path",
        "kernel",
        "kernel_path",
        "kernel_override",
        "boot_args",
    ]
    .iter()
    .any(|k| !params[*k].is_null())
    {
        bail!("snapshot boot configuration is frozen");
    }
    use nai_protocol::Device;
    for (key, expected) in [
        ("cpus", manifest.cpus as u64),
        ("memory_mib", manifest.memory_bytes / (1024 * 1024)),
    ] {
        if let Some(v) = params.get(key).filter(|v| !v.is_null()) {
            if v.as_u64() != Some(expected) {
                bail!("snapshot {key} is frozen at {expected}");
            }
        }
    }
    for (device, enabled) in device_overrides(params)? {
        if enabled != manifest.devices.has(device) {
            bail!("snapshot {device:?} configuration is frozen");
        }
    }
    if params.get("camera").is_some_and(|v| !v.is_null()) && !manifest.devices.has(Device::Camera) {
        bail!("snapshot has no camera controller");
    }
    if display_size(params)?
        .is_some_and(|size| !manifest.devices.display() || size != manifest.devices.display_size())
        || (params["hidpi"] == true && !manifest.devices.hidpi())
    {
        bail!("snapshot display geometry is frozen");
    }
    manifest
        .devices
        .validate_for_machine(manifest.machine_type)
        .map_err(anyhow::Error::msg)
}

/// Image-backed runs and prewarming use the same boot contract. An explicit
/// machine must match the image, even if its fields happen to be empty.
pub(crate) fn image_machine(
    img: &ImageRecord,
    opts: nai_protocol::ImageBootOptions,
) -> Result<MachineConfig> {
    use nai_protocol::MachineType;
    if img.kind == nai_protocol::ImageKind::DataDisk {
        bail!("cannot boot a data disk");
    }
    let boot_args = opts.boot_args.or_else(|| img.boot_args.clone());
    Ok(match img.machine_type {
        MachineType::NaiVirtArm64V1 => {
            if opts.firmware_path.is_some() || opts.kernel_override.is_some() {
                bail!("nai-virt-arm64-v1 does not accept Ambrosia firmware or kernel_override, use --kernel");
            }
            MachineConfig::NaiVirtArm64V1 {
                kernel_path: opts
                    .kernel_path
                    .or_else(|| img.kernel_path.clone())
                    .context("nai-virt-arm64-v1 image is missing its kernel")?,
                dtb_path: None,
                initrd_path: None,
                boot_args,
                root_uuid: None,
            }
        }
        MachineType::Vphone600apV1 => {
            anyhow::ensure!(
                opts.firmware_path.is_none()
                    && opts.kernel_path.is_none()
                    && opts.kernel_override.is_none(),
                "vphone600ap-v1 rejects firmware and kernel overrides"
            );
            MachineConfig::Vphone600apV1 {
                template_dir: None,
                aux_disk: None,
                ecid: img.ecid,
                boot_args,
                screen_ppi: None,
                screen_scale: None,
            }
        }
        MachineType::VmappleV1 => {
            if opts.kernel_path.is_some() {
                bail!("vmapple-v1 requires Ambrosia, use --kernel-override instead of --kernel");
            }
            MachineConfig::VmappleV1 {
                firmware_path: opts
                    .firmware_path
                    .unwrap_or_else(nai_protocol::default_firmware_path),
                boot_args,
                ecid: img.ecid,
                assets: nai_protocol::VmappleAssets {
                    kernel_override: opts.kernel_override.or_else(|| img.kernel_path.clone()),
                    ..Default::default()
                },
            }
        }
    })
}

pub(crate) fn validate_image_machine(machine: &MachineConfig, img: &ImageRecord) -> Result<()> {
    if img.kind == nai_protocol::ImageKind::DataDisk {
        bail!("cannot boot a data disk");
    }
    if machine.machine_type() != img.machine_type {
        bail!("requested machine does not match the image");
    }
    Ok(())
}

struct StartingVmGuard(Arc<AtomicUsize>);

impl StartingVmGuard {
    fn enter(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(Arc::clone(counter))
    }
}

impl Drop for StartingVmGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct PersistedVm {
    pub(crate) record: VmRecord,
    pub(crate) config: LaunchConfig,
    // A name can be reused. Subscribers belong to this instance until removal.
    #[serde(skip)]
    pub(crate) log_cancel: tokio_util::sync::CancellationToken,
}

// A vPhone that closes the startup socket after GO may still be exiting.
// Give waitpid a bounded chance to collect its real status before killing it.
async fn reap_failed_start(child: &mut Child, early_eof: bool) -> std::io::Result<ExitStatus> {
    if early_eof {
        for _ in 0..10 {
            if let Ok(Some(status)) = child.try_wait() {
                return Ok(status);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    let _ = child.kill();
    child.wait()
}

fn failed_exit_reason(status: Option<ExitStatus>) -> &'static str {
    if status.and_then(|s| s.code()) == Some(i32::from(nai_protocol::EXIT_GUEST_RESET)) {
        "guest_reset"
    } else {
        "vmm_error"
    }
}

/// Default virtual capacity (10 GiB sparse) when `naiv volume create` or auto-created named/anonymous
/// volumes omit `--size`.
const DEFAULT_VOLUME_SIZE_BYTES: u64 = 10 * 1024 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct VolumeRecord {
    pub name: String,
    pub path: PathBuf,
    pub format: String,
    pub mode: String,
    pub size_bytes: u64,
    pub created_at_unix_ms: u64,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub anonymous: bool,
    /// Optional ordered remote OverlayBD layer URIs (bottom-to-top: `oci://`, `s3://`, `oss://`,
    /// `http://`, `https://`) for zero-download lazy remote volumes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_layers: Vec<String>,
}

const PRIVATE_DISKS: [&str; 6] = [
    "root-upper",
    "root.raw",
    "aux.raw",
    "data-disks",
    "nvram.bin",
    "SEPStorage",
];

fn require_fresh_disks(dir: &std::path::Path) -> Result<()> {
    for name in PRIVATE_DISKS {
        match std::fs::symlink_metadata(dir.join(name)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
            Ok(_) => bail!(
                "refusing to reuse existing private disk {}",
                dir.join(name).display()
            ),
        }
    }
    Ok(())
}

// Only anonymous volumes allocated by this attempt are eligible for rollback.
struct PendingVolumes<'a> {
    state: &'a ManagerState,
    names: Vec<String>,
}

impl Drop for PendingVolumes<'_> {
    fn drop(&mut self) {
        if self.names.is_empty() {
            return;
        }
        let (names, paths) = self.state.referenced_volume_names_and_paths();
        for name in self.names.drain(..) {
            let mut volumes = self.state.volumes.lock();
            if volumes
                .get(&name)
                .is_some_and(|v| v.anonymous && !names.contains(&name) && !paths.contains(&v.path))
            {
                let v = volumes.remove(&name).unwrap();
                drop(volumes);
                remove_volume_backing_path(&v.path);
            }
        }
        if let Err(e) = self.state.persist_volumes() {
            tracing::warn!(%e,"persist volume rollback");
        }
    }
}

pub(crate) struct VmOperation<'a>(&'a Mutex<HashSet<String>>, &'a str);
impl Drop for VmOperation<'_> {
    fn drop(&mut self) {
        self.0.lock().remove(self.1);
    }
}

pub(crate) struct ManagerState {
    vm_operations: Mutex<HashSet<String>>,
    pub(crate) data_dir: PathBuf,
    vmm_bin: PathBuf,
    pub(crate) vmm_vphone_bin: PathBuf,
    tools_source: Mutex<crate::tools::ToolsSource>,
    pub(crate) proxy_bind: SocketAddr,
    pub(crate) storaged_sock: Option<PathBuf>,
    pub(crate) api_token: Option<String>,
    pub(crate) vm_starting_count: Arc<AtomicUsize>,
    pub(crate) snapshots: SnapshotStore,
    pub(crate) dial_registry: Arc<VmDialRegistry>,
    pub(crate) node_network: NodeNetworkConfig,
    pub(crate) access_tokens: Arc<AccessTokenManager>,
    pub(crate) network_update_lock: tokio::sync::Mutex<()>,
    pub(crate) images: Mutex<HashMap<String, ImageRecord>>,
    /// Per-reference single-flight locks serializing concurrent on-demand OCI pulls on this node.
    pub(crate) pull_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Single-flight set of canonical image names currently undergoing background warm-snapshot refresh.
    pub(crate) warm_locks: Mutex<HashMap<String, std::sync::Weak<tokio::sync::Mutex<()>>>>,
    pub(crate) rewarm_in_flight: Mutex<HashSet<String>>,
    pub(crate) vms: Mutex<HashMap<String, PersistedVm>>,
    pub(crate) volumes: Mutex<HashMap<String, VolumeRecord>>,
    pub(crate) children: Mutex<HashMap<String, Child>>,
    pub(crate) active_builds: Mutex<HashMap<String, tokio_util::sync::CancellationToken>>,
    pub(crate) events: Arc<EventBus>,
    pub(crate) tasks: Arc<TaskManager>,
    pub(crate) metrics: Arc<MetricsStore>,
    pub(crate) shutdown: Arc<tokio::sync::Notify>,
}

impl ManagerState {
    #[allow(dead_code)]
    pub(crate) fn set_tools_source(&self, source: crate::tools::ToolsSource) {
        *self.tools_source.lock() = source;
    }

    pub(crate) fn resolve_tools(&self) -> Option<crate::tools::ResolvedTools> {
        let source = self.tools_source.lock().clone();
        match crate::tools::materialize_tools_dir(&self.data_dir, &source) {
            Ok(res) => res,
            Err(e) => {
                tracing::warn!(error = %e, "failed to materialize nai-tools dir");
                None
            }
        }
    }

    pub(crate) fn new(
        data_dir: PathBuf,
        proxy_bind: SocketAddr,
        storaged_sock: Option<PathBuf>,
        api_token: Option<String>,
    ) -> Result<Arc<Self>> {
        std::fs::create_dir_all(data_dir.join("images"))?;
        std::fs::create_dir_all(data_dir.join("run"))?;
        std::fs::create_dir_all(data_dir.join("volumes"))?;
        let snapshots = SnapshotStore::new(data_dir.join("snapshots"))?;
        let access_tokens = AccessTokenManager::load_or_create(&data_dir, None)?;
        let mut images: HashMap<String, ImageRecord> =
            load_json_map(&data_dir.join("images.json"))?;
        for img in images.values_mut() {
            img.content_version = image_version(img);
        }
        let vms = load_json_map(&data_dir.join("vms.json"))?;
        let volumes = load_json_map(&data_dir.join("volumes.json"))?;
        let events = Arc::new(EventBus::new());
        let tasks = Arc::new(TaskManager::new(Arc::clone(&events)));
        let metrics = Arc::new(MetricsStore::new());
        Ok(Arc::new(Self {
            data_dir,
            vmm_bin: crate::default_vmm_bin(),
            vmm_vphone_bin: crate::default_vmm_vphone_bin(),
            vm_operations: Default::default(),
            tools_source: Mutex::new(crate::tools::ToolsSource::default()),
            proxy_bind,
            storaged_sock,
            api_token: api_token.filter(|t| !t.trim().is_empty()),
            vm_starting_count: Arc::new(AtomicUsize::new(0)),
            snapshots,
            dial_registry: VmDialRegistry::new(),
            node_network: NodeNetworkConfig::default(),
            access_tokens,
            network_update_lock: tokio::sync::Mutex::new(()),
            images: Mutex::new(images),
            pull_locks: Mutex::new(HashMap::new()),
            warm_locks: Mutex::new(HashMap::new()),
            rewarm_in_flight: Mutex::new(HashSet::new()),
            vms: Mutex::new(vms),
            volumes: Mutex::new(volumes),
            children: Mutex::new(HashMap::new()),
            active_builds: Mutex::new(HashMap::new()),
            events,
            tasks,
            metrics,
            shutdown: Arc::new(tokio::sync::Notify::new()),
        }))
    }

    pub(crate) fn with_network(
        mut self: Arc<Self>,
        node_network: NodeNetworkConfig,
        access_token_seed: Option<&str>,
    ) -> Result<Arc<Self>> {
        let access_tokens = AccessTokenManager::load_or_create(&self.data_dir, access_token_seed)?;
        let s = Arc::get_mut(&mut self).expect("ManagerState uniquely owned during construction");
        s.node_network = node_network;
        s.access_tokens = access_tokens;
        Ok(self)
    }

    pub(crate) fn with_vmm_bin(mut self: Arc<Self>, vmm_bin: PathBuf) -> Arc<Self> {
        let s = Arc::get_mut(&mut self).expect("ManagerState uniquely owned during construction");
        s.vmm_bin = vmm_bin;
        self
    }

    pub(crate) fn with_vmm_vphone_bin(mut self: Arc<Self>, vmm_vphone_bin: PathBuf) -> Arc<Self> {
        let s = Arc::get_mut(&mut self).expect("ManagerState uniquely owned during construction");
        s.vmm_vphone_bin = vmm_vphone_bin;
        self
    }

    fn launch_traffic_token(&self, config: &LaunchConfig) -> Option<String> {
        if config.vm.network_interfaces.is_empty() {
            return None;
        }
        self.traffic_token_for(&config.vm_id, &config.runtime.network_policy)
    }

    pub(crate) fn traffic_token_for(
        &self,
        vm_id: &str,
        policy: &VmNetworkPolicy,
    ) -> Option<String> {
        if policy.allow_public_traffic {
            None
        } else {
            Some(self.access_tokens.generate_traffic_token(vm_id))
        }
    }

    /// Enforce `allowPublicTraffic` for Mode A proxy & CONNECT ingress.
    pub(crate) fn verify_ingress_access(
        &self,
        vm_id: &str,
        candidate_token: Option<&str>,
    ) -> std::result::Result<(), String> {
        let allow_public = self
            .dial_registry
            .lookup_entry(vm_id)
            .map(|e| e.allow_public_traffic)
            .or_else(|| {
                self.vms
                    .lock()
                    .get(vm_id)
                    .map(|p| p.config.runtime.network_policy.allow_public_traffic)
            })
            .unwrap_or(true);
        if allow_public {
            return Ok(());
        }
        match candidate_token {
            Some(tok) if self.access_tokens.verify_traffic_token(vm_id, tok) => Ok(()),
            _ => Err(format!(
                "valid {} header required for private VM '{vm_id}'",
                nai_protocol::TRAFFIC_ACCESS_TOKEN_HEADER
            )),
        }
    }

    fn merge_node_always_denied(&self, target: &mut Vec<String>) {
        for cidr in &self.node_network.always_denied_cidrs {
            if !target.iter().any(|existing| existing == cidr) {
                target.push(cidr.clone());
            }
        }
    }

    pub(crate) async fn get_vm_network(&self, vm_id: &str) -> Result<VmNetworkInfo> {
        self.reap_exited_children();
        let persisted = self
            .vms
            .lock()
            .get(vm_id)
            .cloned()
            .with_context(|| format!("unknown vm '{vm_id}'"))?;
        if persisted.config.vm.network_interfaces.is_empty() {
            bail!("VM has no network interface");
        }
        let stats = if persisted.record.state == VmState::Running
            && persisted.record.control_sock.exists()
        {
            self.proxy_vmm_rpc(vm_id, "network_stats", json!({}))
                .await
                .ok()
                .and_then(|v| serde_json::from_value::<VmNetworkStats>(v).ok())
        } else {
            None
        };
        let applied_generation = stats.as_ref().map(|s| s.applied_generation).unwrap_or(0);
        let traffic_access_token =
            self.traffic_token_for(vm_id, &persisted.config.runtime.network_policy);
        let mut networks = persisted.config.runtime.networks;
        let mut airgapped = persisted.config.runtime.network_airgapped;
        let _ = normalize_and_validate_networks(&mut networks, &mut airgapped);
        Ok(VmNetworkInfo {
            vm_id: vm_id.to_string(),
            airgapped,
            applied_generation,
            networks,
            policy: persisted.config.runtime.network_policy,
            traffic_access_token,
            stats,
        })
    }

    pub(crate) async fn update_vm_network(
        &self,
        vm_id: &str,
        update: VmNetworkPolicyUpdate,
    ) -> Result<VmNetworkInfo> {
        let _guard = self.network_update_lock.lock().await;
        self.reap_exited_children();
        let (state, current_policy, current_airgapped, control_sock) = {
            let vms = self.vms.lock();
            let p = vms
                .get(vm_id)
                .with_context(|| format!("unknown vm '{vm_id}'"))?;
            if p.config.vm.network_interfaces.is_empty() {
                bail!("VM has no network interface");
            }
            let mut tmp_nets = p.config.runtime.networks.clone();
            let mut ag = p.config.runtime.network_airgapped;
            let _ = normalize_and_validate_networks(&mut tmp_nets, &mut ag);
            (
                p.record.state,
                p.config.runtime.network_policy.clone(),
                ag,
                p.record.control_sock.clone(),
            )
        };
        let next_policy = update.apply_to(&current_policy);
        let next_airgapped = update.airgapped.unwrap_or(current_airgapped);
        CompiledNetworkPolicy::validate_policy(&next_policy).context("invalid network policy")?;

        let mut applied_generation = 0u64;
        if matches!(state, VmState::Running | VmState::Paused) {
            if !control_sock.exists() {
                bail!(
                    "cannot update live network policy for running VM '{vm_id}': control_sock '{}' is missing",
                    control_sock.display()
                );
            }
            let rpc_res = self
                .proxy_vmm_rpc(
                    vm_id,
                    "network_update_policy",
                    json!({
                        "policy": next_policy,
                        "airgapped": next_airgapped,
                        "terminate_existing": update.terminate_existing,
                    }),
                )
                .await
                .context("apply live network policy to running nai-vmm")?;
            applied_generation = rpc_res
                .get("generation")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
        }

        let token = self.traffic_token_for(vm_id, &next_policy);
        let (networks, traffic_access_token) = {
            let mut vms = self.vms.lock();
            let p = vms
                .get_mut(vm_id)
                .with_context(|| format!("unknown vm '{vm_id}'"))?;
            // Strip any legacy `"none"` entry so `network_airgapped` remains the single source of truth.
            p.config
                .runtime
                .networks
                .retain(|n| !n.network.eq_ignore_ascii_case(NONE_NETWORK_NAME));
            p.config.runtime.network_policy = next_policy.clone();
            p.config.runtime.network_airgapped = next_airgapped;
            p.record.network_policy = next_policy.clone();
            p.record.network_airgapped = next_airgapped;
            p.record.traffic_access_token = token.clone();
            (p.config.runtime.networks.clone(), token)
        };
        self.dial_registry
            .set_allow_public_traffic(vm_id, next_policy.allow_public_traffic);
        self.persist_vms()?;

        let info = VmNetworkInfo {
            vm_id: vm_id.to_string(),
            airgapped: next_airgapped,
            applied_generation,
            networks,
            policy: next_policy,
            traffic_access_token,
            stats: None,
        };
        if let Ok(val) = serde_json::to_value(&info) {
            self.events.emit("vm.network_updated", "vm", vm_id, val);
        }
        Ok(info)
    }

    pub(crate) fn persist_images(&self) -> Result<()> {
        save_json_map(&self.data_dir.join("images.json"), &self.images.lock())
    }

    pub(crate) fn persist_vms(&self) -> Result<()> {
        save_json_map(&self.data_dir.join("vms.json"), &self.vms.lock())
    }

    pub(crate) fn persist_volumes(&self) -> Result<()> {
        save_json_map(&self.data_dir.join("volumes.json"), &self.volumes.lock())
    }

    pub(crate) fn reap_exited_children(&self) {
        // try_wait caches the status. Leave ownership with the map until we
        // can reserve the VM, then recheck in case the VM has restarted.
        let exited: Vec<_> = self
            .children
            .lock()
            .iter_mut()
            .filter_map(|(id, child)| child.try_wait().ok().flatten().map(|_| id.clone()))
            .collect();
        for id in exited {
            let Ok(_operation) = self.reserve_vm(&id) else {
                continue;
            };
            if let Err(err) = self.collect_exit(&id, false) {
                tracing::warn!(%id, %err, "failed to collect VMM exit");
            }
        }
    }

    // Caller owns the VM reservation through persistence and notification.
    fn collect_exit(&self, vm_id: &str, forced: bool) -> Result<Option<VmRecord>> {
        let (pid, status) = {
            let mut children = self.children.lock();
            let Some(child) = children.get_mut(vm_id) else {
                return Ok(None);
            };
            let Some(status) = child.try_wait()? else {
                return Ok(None);
            };
            let pid = child.id();
            children.remove(vm_id);
            (pid, status)
        };
        let clean = status.success()
            || (forced
                && std::os::unix::process::ExitStatusExt::signal(&status) == Some(libc::SIGKILL));
        if let Some(run_dir) = safe_child_path(&self.data_dir.join("run"), vm_id) {
            cleanup_short_socket_dirs(&run_dir);
        }
        self.dial_registry.unregister(vm_id);
        let mut vms = self.vms.lock();
        let entry = vms
            .get_mut(vm_id)
            .with_context(|| format!("unknown vm_id {vm_id}"))?;
        entry.record.state = if !clean {
            VmState::Failed
        } else {
            VmState::Stopped
        };
        entry.record.pid = None;
        let backend = entry.config.vm.machine.machine_type();
        let out = Self::normalized_vm_record(entry);
        drop(vms);
        let log_path = self.data_dir.join("run").join(vm_id).join("vmm.log");
        let mut event = json!({ "vm_id": vm_id, "state": out.state });
        if clean {
            tracing::info!(vm_id = %vm_id, pid, ?backend, exit_status = %status, forced, log = %log_path.display(), "VMM stopped");
        } else {
            let reason = failed_exit_reason(Some(status));
            event["reason"] = json!(reason);
            tracing::warn!(vm_id = %vm_id, pid, ?backend, exit_status = %status, forced, reason, log = %log_path.display(), "VMM exited with error");
        }
        self.persist_vms()?;
        self.events.emit("vm.state_changed", "vm", vm_id, event);
        Ok(Some(out))
    }

    /// Anchor node-owned per-VM runtime paths under this node's `run_dir` and resolve an omitted
    /// Ambrosia firmware path to this node's own `default_firmware_path()`, preventing remote
    /// (e.g. Linux) client paths from leaking into `nai-vmm` on a macOS cluster node.
    pub(crate) fn normalize_vm_runtime_paths(
        &self,
        config: &mut LaunchConfig,
        run_dir: &std::path::Path,
    ) {
        config.runtime.dial_sock = default_dial_sock_path(run_dir, &config.vm_id);
        config.runtime.control_sock = run_dir.join(format!("vm-{}.ctrl.sock", config.vm_id));
        config.runtime.serial_log = Some(run_dir.join("serial.log"));
        if matches!(config.vm.machine, MachineConfig::Vphone600apV1 { .. }) {
            config.runtime.vsock_sock = Some(run_dir.join("vsock.sock"));
        }
        config.vm.storage.root.overlaybd_upper_dir = Some(run_dir.join("root-upper"));
        if config.vm.storage.root.root_disk.as_os_str().is_empty()
            || (config.image_id.is_some() && !config.vm.storage.root.root_disk.is_file())
        {
            config.vm.storage.root.root_disk = run_dir.join("root.raw");
        }
        if let MachineConfig::VmappleV1 {
            ref mut firmware_path,
            ..
        } = config.vm.machine
        {
            if firmware_path.as_os_str().is_empty() {
                *firmware_path = nai_protocol::default_firmware_path();
            }
        }
    }

    pub(crate) fn normalized_vm_record(p: &PersistedVm) -> VmRecord {
        let mut rec = p.record.clone();
        if rec.image_id.is_none() {
            rec.image_id = p.config.image_id.clone();
        }
        if rec.ports.is_empty() && !p.config.runtime.ports.is_empty() {
            rec.ports = p.config.runtime.ports.clone();
        }
        if rec.labels.is_empty() && !p.config.labels.is_empty() {
            rec.labels = p.config.labels.clone();
        }
        rec
    }

    pub(crate) async fn handle_rpc(self: &Arc<Self>, req: RpcRequest) -> RpcResponse {
        let id = req.id;
        match self.dispatch_rpc(&req.method, req.params).await {
            Ok(val) => RpcResponse::ok(id, val),
            Err(e) => RpcResponse::err(id, -32000, format!("{e:#}")),
        }
    }

    pub(crate) fn reserve_vm<'a>(&'a self, id: &'a str) -> Result<VmOperation<'a>> {
        anyhow::ensure!(
            self.vm_operations.lock().insert(id.to_owned()),
            "VM {id} is busy"
        );
        Ok(VmOperation(&self.vm_operations, id))
    }

    pub(crate) async fn dispatch_rpc(
        self: &Arc<Self>,
        method: &str,
        params: Value,
    ) -> Result<Value> {
        if method == "fork_vm" {
            // Keep the reservation, child and rollback together even if the caller disconnects.
            let state = Arc::clone(self);
            return tokio::spawn(async move { state.run_rpc("fork_vm", params).await })
                .await
                .context("fork task failed")?;
        }
        self.run_rpc(method, params).await
    }

    async fn run_rpc(&self, method: &str, params: Value) -> Result<Value> {
        match method {
            "ping" => Ok(json!({
                "version": env!("CARGO_PKG_VERSION"),
                "proxy_addr": self.proxy_bind.to_string(),
                "data_dir": self.data_dir,
                "pid": std::process::id(),
            })),
            "list_images" => {
                let mut list: Vec<ImageRecord> = self.images.lock().values().cloned().collect();
                list.sort_by(|a, b| a.name.cmp(&b.name));
                Ok(serde_json::to_value(list)?)
            }
            "inspect_image" => {
                let image_id = req_str(&params, "image_id")?;
                let rec = self
                    .images
                    .lock()
                    .get(image_id)
                    .cloned()
                    .with_context(|| format!("unknown image '{image_id}'"))?;
                Ok(serde_json::to_value(rec)?)
            }
            "delete_image" => {
                let image_id = req_str(&params, "image_id")?;
                let force = params
                    .get("force")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                self.reap_exited_children();

                if !self.images.lock().contains_key(image_id) {
                    bail!("unknown image '{image_id}'");
                }

                let referencing_vms: Vec<String> = self
                    .vms
                    .lock()
                    .values()
                    .filter(|v| v.config.image_id.as_deref() == Some(image_id))
                    .map(|v| v.record.vm_id.clone())
                    .collect();
                if !referencing_vms.is_empty() && !force {
                    let mut refs = referencing_vms;
                    refs.sort();
                    bail!(
                        "image '{image_id}' is referenced by VM(s): {} (remove them first or pass --force)",
                        refs.join(", ")
                    );
                }

                let removed = self.images.lock().remove(image_id);
                let still_shared = removed.as_ref().is_some_and(|rem| {
                    let images = self.images.lock();
                    let dir = safe_child_path(&self.data_dir.join("images"), image_id);
                    images.values().any(|other| {
                        other.root_path == rem.root_path
                            || dir.as_ref().is_some_and(|d| other.root_path.starts_with(d))
                    })
                });
                self.persist_images()?;
                if !still_shared {
                    if let Some(dir) = safe_child_path(&self.data_dir.join("images"), image_id) {
                        if dir.exists() {
                            let _ = std::fs::remove_dir_all(&dir);
                        }
                    }
                }
                let out = json!({
                    "image_id": image_id,
                    "deleted": true,
                });
                self.events
                    .emit("image.deleted", "image", image_id, out.clone());
                Ok(out)
            }
            "tag_image" => {
                let source = req_str(&params, "source")?;
                let target = req_str(&params, "target")?;
                if target.trim().is_empty()
                    || target.contains("..")
                    || target.starts_with('/')
                    || target.starts_with('\\')
                {
                    bail!("invalid target image name '{target}'");
                }
                let mut cloned = self
                    .images
                    .lock()
                    .get(source)
                    .cloned()
                    .with_context(|| format!("unknown source image '{source}'"))?;
                cloned.name = target.to_string();
                if target.contains('/') || target.contains(':') {
                    cloned.oci_reference = Some(target.to_string());
                }
                cloned.created_at_unix_ms = now_unix_ms();
                self.images
                    .lock()
                    .insert(target.to_string(), cloned.clone());
                self.persist_images()?;
                let val = serde_json::to_value(&cloned)?;
                self.events
                    .emit("image.updated", "image", target, val.clone());
                Ok(val)
            }
            "import_raw_image" => {
                let image_id = req_str(&params, "image_id")?;
                let raw_path = PathBuf::from(req_str(&params, "raw_path")?);
                let compression = params
                    .get("compression")
                    .and_then(|v| v.as_str())
                    .unwrap_or("zstd");
                let dst_dir = self.data_dir.join("images").join(image_id);
                std::fs::create_dir_all(&dst_dir)?;
                let layer_path = dst_dir.join("base.obd");
                let virtual_size = import_raw_to_layer(&raw_path, &layer_path, compression)?;
                let (digest, size, layer_path) =
                    nai_build::BlobStore::new(&self.data_dir).ingest_file(&layer_path, None)?;
                let rec = ImageRecord {
                    content_version: None,
                    name: image_id.to_string(),
                    backend: DiskBackendKind::OverlayBd,
                    root_path: layer_path.clone(),
                    layers: vec![layer_path.clone()],
                    layer_refs: vec![nai_protocol::LayerRef::Local {
                        path: layer_path,
                        digest: Some(digest),
                        size_bytes: Some(size),
                    }],
                    aux_path: None,
                    aux_digest: None,
                    storage_block_size: None,
                    storage_prefetch: None,
                    startup_manifest_path: None,
                    startup_manifest_digest: None,
                    ecid: None,
                    kernel_path: None,
                    lineage: Default::default(),
                    boot_args: None,
                    oci_reference: None,
                    oci_digest: None,
                    devices: Default::default(),
                    kind: Default::default(),
                    rootfs_fs: Default::default(),
                    machine_type: Default::default(),
                    runtime_config: Default::default(),
                    recommend: None,
                    warm_snapshot_id: None,
                    build_provenance: None,
                    virtual_size,
                    created_at_unix_ms: now_unix_ms(),
                };
                self.upsert_image(rec.clone())?;
                let val = serde_json::to_value(&rec)?;
                self.events
                    .emit("image.updated", "image", image_id, val.clone());
                Ok(val)
            }
            "register_image" => {
                let mut rec: ImageRecord = serde_json::from_value(
                    params.get("record").cloned().context("missing record")?,
                )?;
                rec.validate_boot().map_err(anyhow::Error::msg)?;
                rec.warm_snapshot_id = None;
                let blobs = nai_build::BlobStore::new(&self.data_dir);
                rec =
                    tokio::task::spawn_blocking(move || freeze_local_image(rec, &blobs)).await??;
                let name = rec.name.clone();
                self.upsert_image(rec.clone())?;
                let val = serde_json::to_value(&rec)?;
                self.events
                    .emit("image.updated", "image", &name, val.clone());
                Ok(val)
            }
            "list_vms" => {
                self.reap_exited_children();
                let mut list: Vec<VmRecord> = self
                    .vms
                    .lock()
                    .values()
                    .map(Self::normalized_vm_record)
                    .collect();
                list.sort_by(|a, b| a.vm_id.cmp(&b.vm_id));
                Ok(serde_json::to_value(list)?)
            }
            "inspect_vm" => {
                self.reap_exited_children();
                let vm_id = req_str(&params, "vm_id")?;
                let persisted = self
                    .vms
                    .lock()
                    .get(vm_id)
                    .cloned()
                    .with_context(|| format!("unknown vm '{vm_id}'"))?;
                let record = Self::normalized_vm_record(&persisted);
                let live_status = if matches!(record.state, VmState::Running | VmState::Paused)
                    && record.control_sock.exists()
                {
                    send_uds_rpc(&record.control_sock, "status", json!({}))
                        .await
                        .ok()
                } else {
                    None
                };
                Ok(json!({
                    "type": "vm",
                    "record": record,
                    "config": persisted.config,
                    "live_status": live_status,
                }))
            }
            "delete_vm" => {
                self.reap_exited_children();
                let vm_id = req_str(&params, "vm_id")?;
                let _operation = self.reserve_vm(vm_id)?;
                let force = params
                    .get("force")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let remove_volumes = params
                    .get("volumes")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let state = self
                    .vms
                    .lock()
                    .get(vm_id)
                    .map(|v| v.record.state)
                    .with_context(|| format!("unknown vm '{vm_id}'"))?;
                if matches!(
                    state,
                    VmState::Starting | VmState::Running | VmState::Paused
                ) {
                    if !force {
                        bail!("VM '{vm_id}' is running; stop it first or pass --force");
                    }
                    self.stop_vm(vm_id, 5, true).await?;
                }
                let removed_vm = self.remove_vm(vm_id);
                self.metrics.remove(vm_id);
                self.persist_vms()?;
                if let Some(run_dir) = safe_child_path(&self.data_dir.join("run"), vm_id) {
                    cleanup_short_socket_dirs(&run_dir);
                    if run_dir.exists() {
                        let _ = std::fs::remove_dir_all(&run_dir);
                    }
                }

                // `naiv rm -v`: delete unreferenced anonymous volumes that were attached to this VM
                // (named volumes are always preserved, matching `docker rm -v`).
                let mut removed_anon_volumes: Vec<String> = Vec::new();
                if remove_volumes {
                    if let Some(vm) = removed_vm {
                        let mut attached_vol_names = Vec::new();
                        for m in &vm.config.vm.storage.mounts() {
                            match m {
                                MountSpec::Bind(b) => {
                                    if let Some(ref vn) = b.volume_name {
                                        attached_vol_names.push(vn.clone());
                                    }
                                }
                                MountSpec::Disk(d) => {
                                    if let Some(ref vn) = d.volume_name {
                                        attached_vol_names.push(vn.clone());
                                    }
                                }
                            }
                        }
                        if !attached_vol_names.is_empty() {
                            let still_referenced = self.referenced_volume_names_and_paths();
                            let mut to_delete = Vec::new();
                            {
                                let mut vols = self.volumes.lock();
                                for vn in attached_vol_names {
                                    if let Some(rec) = vols.get(&vn) {
                                        let in_use = still_referenced.0.contains(&rec.name)
                                            || still_referenced.1.contains(&rec.path);
                                        if rec.anonymous && !in_use {
                                            if let Some(r) = vols.remove(&vn) {
                                                to_delete.push(r);
                                            }
                                        }
                                    }
                                }
                            }
                            if !to_delete.is_empty() {
                                let _ = self.persist_volumes();
                                for rec in to_delete {
                                    remove_volume_backing_path(&rec.path);
                                    removed_anon_volumes.push(rec.name.clone());
                                    self.events.emit(
                                        "volume.deleted",
                                        "volume",
                                        &rec.name,
                                        json!({ "name": rec.name, "deleted": true }),
                                    );
                                }
                            }
                        }
                    }
                }

                let out = json!({
                    "vm_id": vm_id,
                    "deleted": true,
                    "removed_volumes": removed_anon_volumes,
                });
                self.events.emit("vm.deleted", "vm", vm_id, out.clone());
                Ok(out)
            }
            "create_vm" => {
                let mut config: LaunchConfig = serde_json::from_value(
                    params.get("config").cloned().context("missing config")?,
                )?;
                anyhow::ensure!(
                    !config.restore && config.disk_parent.is_none(),
                    "use fork_vm to restore a snapshot"
                );
                if config.image.is_none() {
                    if let Some(img) = config
                        .image_id
                        .as_deref()
                        .and_then(|id| self.find_image_record(id))
                    {
                        self.bind_image(&mut config, &img)?;
                    }
                }
                if safe_child_path(&self.data_dir.join("run"), &config.vm_id).is_none() {
                    bail!("invalid vm_id '{}'", config.vm_id);
                }
                let id = config.vm_id.clone();
                let _operation = self.reserve_vm(&id)?;
                if self.vms.lock().contains_key(&config.vm_id) {
                    bail!("VM '{}' already exists", config.vm_id);
                }
                if matches!(config.vm.machine, MachineConfig::Vphone600apV1 { .. }) {
                    config.vm.devices = config
                        .vm
                        .devices
                        .resolve_for_machine(config.vm.machine.machine_type(), &[])
                        .map_err(anyhow::Error::msg)?;
                }
                config
                    .vm
                    .devices
                    .validate_for_machine(config.vm.machine.machine_type())
                    .map_err(anyhow::Error::msg)?;
                config.validate_bindings().map_err(anyhow::Error::msg)?;
                CompiledNetworkPolicy::validate_policy(&config.runtime.network_policy)
                    .context("invalid vm network_policy")?;
                normalize_and_validate_networks(
                    &mut config.runtime.networks,
                    &mut config.runtime.network_airgapped,
                )
                .map_err(|e| anyhow::anyhow!(e))?;
                self.merge_node_always_denied(&mut config.runtime.always_denied_cidrs);
                let mut mounts = config.vm.storage.mounts();
                let run_dir = self.data_dir.join("run").join(&config.vm_id);
                require_fresh_disks(&run_dir)?;
                let mut pending =
                    self.resolve_and_attach_volumes(&mut mounts, config.image.as_ref())?;
                nai_protocol::validate_mount_specs(
                    config.mount_budget(),
                    &mounts,
                    config.vm.reserved_fs_slots,
                )
                .map_err(|e| anyhow::anyhow!(e))?;
                config.vm.storage.set_mounts(mounts);
                std::fs::create_dir_all(&run_dir)?;
                self.normalize_vm_runtime_paths(&mut config, &run_dir);
                let dial_sock = config.runtime.dial_sock.clone();
                let control_sock = config.runtime.control_sock.clone();

                let traffic_access_token = self.launch_traffic_token(&config);
                let rec = VmRecord {
                    vm_id: config.vm_id.clone(),
                    name: config.name.clone(),
                    devices: config.vm.devices.clone(),
                    state: VmState::Created,
                    pid: None,
                    cpus: config.vm.cpus,
                    memory_mib: config.vm.memory_mib,
                    dial_sock,
                    control_sock,
                    network_mode: config.runtime.network_mode.clone(),
                    network_policy: config.runtime.network_policy.clone(),
                    network_airgapped: config.runtime.network_airgapped,
                    traffic_access_token,
                    image_id: config.image_id.clone(),
                    parent_snapshot: None,
                    ports: config.runtime.ports.clone(),
                    labels: config.labels.clone(),
                    created_at_unix_ms: now_unix_ms(),
                };
                let vm_id = rec.vm_id.clone();
                self.vms.lock().insert(
                    config.vm_id.clone(),
                    PersistedVm {
                        record: rec.clone(),
                        config,
                        log_cancel: Default::default(),
                    },
                );
                pending.names.clear();
                self.persist_vms()?;
                let val = serde_json::to_value(&rec)?;
                self.events.emit("vm.created", "vm", &vm_id, val.clone());
                Ok(val)
            }
            "start_vm" => {
                let vm_id = req_str(&params, "vm_id")?;
                let _operation = self.reserve_vm(vm_id)?;
                let rec = self.start_vm(vm_id, None).await?;
                Ok(serde_json::to_value(rec)?)
            }
            "stop_vm" => {
                let vm_id = req_str(&params, "vm_id")?;
                let _operation = self.reserve_vm(vm_id)?;
                let timeout_secs = params
                    .get("timeout_secs")
                    .or_else(|| params.get("timeout"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(15);
                let force = params
                    .get("force")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let rec = self.stop_vm(vm_id, timeout_secs, force).await?;
                Ok(serde_json::to_value(rec)?)
            }
            "pause_vm" => {
                self.reap_exited_children();
                let vm_id = req_str(&params, "vm_id")?;
                let _operation = self.reserve_vm(vm_id)?;
                let rec = self.pause_vm(vm_id).await?;
                Ok(serde_json::to_value(rec)?)
            }
            "resume_vm" => {
                self.reap_exited_children();
                let vm_id = req_str(&params, "vm_id")?;
                let _operation = self.reserve_vm(vm_id)?;
                let rec = self.resume_vm(vm_id).await?;
                Ok(serde_json::to_value(rec)?)
            }
            "list_mounts" => {
                let vm_id = req_str(&params, "vm_id")?;
                let persisted = self
                    .vms
                    .lock()
                    .get(vm_id)
                    .cloned()
                    .with_context(|| format!("unknown vm_id {vm_id}"))?;
                let live_vmm = if persisted.record.control_sock.exists() {
                    send_uds_rpc(&persisted.record.control_sock, "mounts", json!({}))
                        .await
                        .ok()
                } else {
                    None
                };
                Ok(json!({
                    "vm_id": vm_id,
                    "configured_mounts": persisted.config.vm.storage.mounts(),
                    "reserved_fs_slots": persisted.config.vm.reserved_fs_slots,
                    "live_vmm": live_vmm,
                }))
            }
            "sync_mounts" => {
                let vm_id = req_str(&params, "vm_id")?;
                let persisted = self
                    .vms
                    .lock()
                    .get(vm_id)
                    .cloned()
                    .with_context(|| format!("unknown vm_id {vm_id}"))?;
                let directives = build_agent_directives(&persisted.config.vm.storage.mounts());
                let agent_resp = push_agent_request(
                    &persisted.record.dial_sock,
                    json!({
                        "op": "apply_mounts",
                        "mounts": directives,
                        "unmount_paths": Vec::<PathBuf>::new(),
                    }),
                )
                .await?;
                Ok(agent_resp)
            }
            "create_disk" => {
                let path = PathBuf::from(req_str(&params, "path")?);
                let size_bytes = params
                    .get("size_bytes")
                    .and_then(|v| v.as_u64())
                    .context("missing `size_bytes`")?;
                let format = params
                    .get("format")
                    .and_then(|v| v.as_str())
                    .unwrap_or("raw");
                create_host_data_disk(&path, size_bytes, format)?;
                Ok(json!({
                    "path": path,
                    "size_bytes": size_bytes,
                    "format": format,
                }))
            }
            "fork_vm" => {
                let snapshot_id = req_str(&params, "snapshot_id")?;
                let new_vm_id = params
                    .get("vm_id")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| format!("fork-{}", &uuid::Uuid::new_v4().to_string()[..8]));
                if safe_child_path(&self.data_dir.join("run"), &new_vm_id).is_none() {
                    bail!("invalid vm_id '{new_vm_id}'");
                }
                let _operation = self.reserve_vm(&new_vm_id)?;
                if self.vms.lock().contains_key(&new_vm_id) {
                    bail!("VM '{new_vm_id}' already exists");
                }
                let (chain, _leases) = self.snapshots.acquire_chain_leases(snapshot_id)?;
                let manifest = chain.last().context("empty snapshot chain")?;
                if manifest.schema_version != nai_protocol::SNAPSHOT_SCHEMA_VERSION {
                    bail!("snapshot '{snapshot_id}' has incompatible schema {}, expected {} with frozen PCI topology", manifest.schema_version, nai_protocol::SNAPSHOT_SCHEMA_VERSION);
                }
                let ignore_host_abi = params
                    .get("ignore_host_abi")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if !ignore_host_abi {
                    let local_abi = nai_protocol::current_host_abi();
                    if let Some(ref snap_abi) = manifest.host_abi {
                        if snap_abi != &local_abi {
                            bail!(
                                "snapshot '{snapshot_id}' host_abi '{snap_abi}' is incompatible with local host '{local_abi}' (pass ignore_host_abi=true to override)"
                            );
                        }
                    }
                }
                let image_id = params
                    .get("image_id")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_string);
                validate_snapshot_request(manifest, &params)?;
                let cpus = manifest.cpus;
                let memory_mib = manifest.memory_bytes / (1024 * 1024);
                anyhow::ensure!(
                    manifest.memory_bytes.is_multiple_of(1024 * 1024),
                    "invalid snapshot memory size"
                );
                check_node_limits(
                    cpus,
                    memory_mib,
                    &nai_build::BuildResourceLimits::host_default(),
                )?;
                let mut requested_mounts: Vec<MountSpec> = params
                    .get("mounts")
                    .map(|v| serde_json::from_value(v.clone()))
                    .transpose()
                    .context("parse fork `mounts`")?
                    .unwrap_or_default();
                let run_dir = self.data_dir.join("run").join(&new_vm_id);
                require_fresh_disks(&run_dir)?;
                let mut pending = self
                    .resolve_and_attach_volumes(&mut requested_mounts, manifest.image.as_ref())?;
                let requested_ports: Vec<PortMapping> = params
                    .get("ports")
                    .map(|v| serde_json::from_value(v.clone()))
                    .transpose()
                    .context("parse fork `ports`")?
                    .unwrap_or_default();
                let mut resume_env = manifest
                    .image
                    .as_ref()
                    .map(|img| img.runtime_config.env.clone())
                    .unwrap_or_default();
                if let Some(extra_env_val) = params.get("env") {
                    let extra_env: BTreeMap<String, String> =
                        serde_json::from_value(extra_env_val.clone())
                            .context("parse fork `env`")?;
                    resume_env.extend(extra_env);
                }

                let (effective_mounts, unmount_paths) =
                    reconcile_fork_mounts(&manifest.mount_slots, &requested_mounts)?;
                let reserved_fs_slots = available_slots(manifest, &effective_mounts);
                let requested_slots: u8 = serde_json::from_value(
                    params.get("reserved_fs_slots").cloned().unwrap_or(json!(0)),
                )?;
                anyhow::ensure!(
                    requested_slots <= reserved_fs_slots,
                    "not enough reserved virtio-fs slots"
                );
                let dax_mode: nai_protocol::DaxMode = params
                    .get("dax_mode")
                    .map(|v| serde_json::from_value(v.clone()))
                    .transpose()?
                    .unwrap_or_default();
                anyhow::ensure!(
                    manifest.dax.is_none() || dax_mode != nai_protocol::DaxMode::Disabled,
                    "snapshot requires DAX"
                );
                let mut memory_reclaim: nai_protocol::MemoryReclaimConfig = params
                    .get("memory_reclaim")
                    .map(|v| serde_json::from_value(v.clone()))
                    .transpose()?
                    .unwrap_or_default();
                if !manifest.balloon && memory_reclaim.mode == nai_protocol::MemoryReclaimMode::Auto
                {
                    memory_reclaim.mode =
                        if manifest.machine_type == nai_protocol::MachineType::Vphone600apV1 {
                            nai_protocol::MemoryReclaimMode::None
                        } else {
                            nai_protocol::MemoryReclaimMode::Hvc
                        };
                }
                anyhow::ensure!(
                    manifest.balloon == memory_reclaim.mode.attaches_balloon_on_cold_boot(),
                    "snapshot balloon topology is frozen"
                );
                let mut requested_networks: Vec<NetworkAttachmentSpec> = params
                    .get("networks")
                    .map(|v| serde_json::from_value(v.clone()))
                    .transpose()
                    .context("parse fork `networks`")?
                    .unwrap_or_default();
                let mut requested_network_policy: VmNetworkPolicy = params
                    .get("network_policy")
                    .or_else(|| params.get("network"))
                    .map(|v| serde_json::from_value(v.clone()))
                    .transpose()
                    .context("parse fork `network_policy`")?
                    .unwrap_or_default();
                if let Some(allow_inet) = params
                    .get("allow_internet_access")
                    .or_else(|| params.get("allowInternetAccess"))
                    .and_then(|v| v.as_bool())
                {
                    requested_network_policy.allow_internet_access = allow_inet;
                }
                CompiledNetworkPolicy::validate_policy(&requested_network_policy)
                    .context("invalid fork network_policy")?;
                let mut requested_airgapped = params
                    .get("network_airgapped")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                normalize_and_validate_networks(&mut requested_networks, &mut requested_airgapped)
                    .map_err(|e| anyhow::anyhow!(e))?;
                let mut fork_always_denied = Vec::new();
                self.merge_node_always_denied(&mut fork_always_denied);

                let existed = run_dir.exists();
                std::fs::create_dir_all(&run_dir)?;
                let dial_sock = default_dial_sock_path(&run_dir, &new_vm_id);
                let control_sock = run_dir.join(format!("vm-{new_vm_id}.ctrl.sock"));

                let mut fork_machine = manifest.machine.clone();
                anyhow::ensure!(
                    fork_machine.machine_type() == manifest.machine_type,
                    "snapshot machine mismatch"
                );
                match &mut fork_machine {
                    MachineConfig::VmappleV1 { assets, .. } => {
                        assets.aux_disk = manifest
                            .aux_file
                            .as_ref()
                            .map(|f| self.snapshots.snapshot_dir(snapshot_id).join(f));
                    }
                    MachineConfig::Vphone600apV1 {
                        aux_disk,
                        template_dir,
                        ..
                    } => {
                        if let Some(ref f) = manifest.aux_file {
                            *aux_disk = Some(self.snapshots.snapshot_dir(snapshot_id).join(f));
                            *template_dir = None;
                        } else if aux_disk.is_none() && template_dir.is_none() {
                            *aux_disk = image_id
                                .as_deref()
                                .and_then(|id| self.find_image_record(id))
                                .and_then(|rec| rec.aux_path);
                        }
                    }
                    MachineConfig::NaiVirtArm64V1 { .. } => {}
                }
                let cfg = LaunchConfig {
                    disk_parent: Some(snapshot_id.to_owned()),
                    restore: false,
                    image: manifest.image.clone(),
                    vm_id: new_vm_id.clone(),
                    name: new_vm_id.clone(),
                    image_id: image_id.clone(),
                    labels: params
                        .get("labels")
                        .map(|v| serde_json::from_value(v.clone()))
                        .transpose()
                        .context("parse fork `labels`")?
                        .unwrap_or_default(),
                    vm: nai_protocol::VmConfig {
                        devices: manifest.devices.clone(),
                        machine: fork_machine,
                        cpus,
                        memory_mib,
                        network_interfaces: manifest.network_interfaces.clone(),
                        storage: nai_protocol::Storage::new(
                            nai_protocol::RootDrive {
                                disk_backend: manifest.disk_artifact.backend,
                                root_disk: run_dir.join("root.raw"),
                                overlaybd_lower_layers: vec![],
                                overlaybd_upper_dir: Some(run_dir.join("root-upper")),
                            },
                            effective_mounts.clone(),
                        ),
                        reserved_fs_slots,
                        kernel_digest: manifest.kernel_digest.clone(),
                    },
                    runtime: nai_protocol::RuntimeConfig {
                        networks: requested_networks,
                        network_mode: NetworkMode::DynamicProxy,
                        network_policy: requested_network_policy.clone(),
                        network_airgapped: requested_airgapped,
                        always_denied_cidrs: fork_always_denied,
                        serial_log: Some(run_dir.join("serial.log")),
                        control_sock: control_sock.clone(),
                        dial_sock: dial_sock.clone(),
                        vsock_sock: None,
                        inherited_lease_fds: vec![],
                        ports: requested_ports.clone(),
                        camera: params
                            .get("camera")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string()),
                        camera_label: params
                            .get("camera_label")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string()),
                        vcpu_scheduling: params
                            .get("vcpu_scheduling")
                            .map(|v| serde_json::from_value(v.clone()))
                            .transpose()
                            .context("parse fork vcpu_scheduling")?
                            .unwrap_or_default(),
                        memory_reclaim,
                        tools_dir: None,
                        tools_digest: manifest.tools_digest.clone(),
                        dax_mode,
                        dax_file: manifest.dax.as_ref().map(|d| d.path.clone()),
                    },
                };
                cfg.validate_bindings().map_err(anyhow::Error::msg)?;
                let fork_traffic_token = self.launch_traffic_token(&cfg);
                let rec = VmRecord {
                    vm_id: new_vm_id.clone(),
                    name: new_vm_id.clone(),
                    devices: manifest.devices.clone(),
                    state: VmState::Created,
                    pid: None,
                    cpus,
                    memory_mib,
                    dial_sock,
                    control_sock,
                    network_mode: NetworkMode::DynamicProxy,
                    network_policy: cfg.runtime.network_policy.clone(),
                    network_airgapped: cfg.runtime.network_airgapped,
                    traffic_access_token: fork_traffic_token,
                    image_id,
                    parent_snapshot: Some(snapshot_id.to_string()),
                    ports: requested_ports,
                    labels: cfg.labels.clone(),
                    created_at_unix_ms: now_unix_ms(),
                };
                self.vms.lock().insert(
                    new_vm_id.clone(),
                    PersistedVm {
                        record: rec,
                        config: cfg,
                        log_cancel: Default::default(),
                    },
                );
                self.persist_vms()?;

                // Disks snapshotted live (`snapshot == true`) were not unmounted before snapshot
                // and remain mounted in guest RAM unless explicitly overridden (`unmount_paths`).
                let resume_agent_mounts: Vec<MountSpec> = effective_mounts
                    .iter()
                    .filter(|m| !matches!(m, MountSpec::Disk(d) if d.snapshot && !d.guest_path.as_ref().is_some_and(|gp| unmount_paths.contains(gp))))
                    .cloned()
                    .collect();
                let resume_ctx = ResumeContext {
                    sandbox_id: new_vm_id.clone(),
                    epoch: (manifest.layer_depth + 1) as u64,
                    host_time_ns: now_unix_ns(),
                    env: resume_env,
                    mounts: build_agent_directives(&resume_agent_mounts),
                    unmount_paths,
                };
                match self.start_vm(&new_vm_id, Some(resume_ctx)).await {
                    Ok(started) => {
                        pending.names.clear();
                        Ok(serde_json::to_value(started)?)
                    }
                    Err(err) => {
                        self.remove_vm(&new_vm_id);
                        let _ = self.persist_vms();
                        if !existed {
                            std::fs::remove_dir_all(&run_dir)
                                .context("remove failed fork directory")?;
                        }
                        Err(err)
                    }
                }
            }
            "list_snapshots" => {
                let list = self.snapshots.list_published()?;
                Ok(serde_json::to_value(list)?)
            }
            "inspect_snapshot" => {
                let snapshot_id = req_str(&params, "snapshot_id")?;
                let manifest = self.snapshots.load_manifest(snapshot_id)?;
                let size_bytes = self.snapshots.snapshot_dir_size(snapshot_id);
                let leased = self.snapshots.is_leased(snapshot_id)?;
                Ok(json!({
                    "type": "snapshot",
                    "manifest": manifest,
                    "size_bytes": size_bytes,
                    "leased": leased,
                }))
            }
            "delete_snapshot" => {
                self.reap_exited_children();
                let snapshot_id = req_str(&params, "snapshot_id")?;
                let mut referencing: Vec<String> = Vec::new();
                for v in self.vms.lock().values() {
                    if v.record.parent_snapshot.as_deref() == Some(snapshot_id) {
                        if matches!(v.record.state, VmState::Running | VmState::Paused) {
                            bail!(
                                "snapshot '{snapshot_id}' is in use by running VM '{}'",
                                v.record.vm_id
                            );
                        }
                        referencing.push(v.record.vm_id.clone());
                    }
                }
                if !referencing.is_empty() {
                    referencing.sort();
                    bail!(
                        "snapshot '{snapshot_id}' is referenced by VM(s): {} (remove them first)",
                        referencing.join(", ")
                    );
                }
                let bytes = self.snapshots.delete_snapshot(snapshot_id)?;
                let out = json!({
                    "snapshot_id": snapshot_id,
                    "deleted": true,
                    "bytes_reclaimed": bytes,
                });
                self.events
                    .emit("snapshot.deleted", "snapshot", snapshot_id, out.clone());
                Ok(out)
            }
            "gc_snapshots" => {
                let dry_run = params
                    .get("dry_run")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let protected = self.protected_snapshot_ids();
                let report = self.snapshots.run_gc_with_options(&protected, dry_run)?;
                let val = serde_json::to_value(&report)?;
                if !dry_run && !report.reclaimed.is_empty() {
                    self.events
                        .emit("snapshot.pruned", "snapshot", "*", val.clone());
                }
                Ok(val)
            }
            "list_volumes" => {
                let mut list: Vec<VolumeRecord> = self
                    .volumes
                    .lock()
                    .values()
                    .cloned()
                    .map(refresh_volume_display_size)
                    .collect();
                list.sort_by(|a, b| a.name.cmp(&b.name));
                Ok(serde_json::to_value(list)?)
            }
            "inspect_volume" => {
                let name = req_str(&params, "name")?;
                let rec = self
                    .volumes
                    .lock()
                    .get(name)
                    .cloned()
                    .map(refresh_volume_display_size)
                    .with_context(|| format!("unknown volume '{name}'"))?;
                Ok(serde_json::to_value(rec)?)
            }
            "create_volume" => {
                let name = req_str(&params, "name")?;
                if safe_child_path(&self.data_dir.join("volumes"), name).is_none() {
                    bail!("invalid volume name '{name}'");
                }
                if self.volumes.lock().contains_key(name) {
                    bail!("volume '{name}' already exists");
                }
                let explicit_size = params.get("size_bytes").and_then(|v| v.as_u64());
                let remote_layers: Vec<String> = params
                    .get("remote_layers")
                    .map(|v| serde_json::from_value(v.clone()))
                    .transpose()
                    .context("parse volume `remote_layers`")?
                    .unwrap_or_default();
                let from_dir: Option<PathBuf> = params
                    .get("from_dir")
                    .and_then(|v| v.as_str())
                    .map(PathBuf::from);
                if !remote_layers.is_empty() && from_dir.is_some() {
                    bail!("cannot combine `--from` remote URI with `--from-dir`");
                }
                for uri in &remote_layers {
                    if !nai_protocol::is_remote_uri(uri) {
                        bail!("invalid remote volume URI '{uri}' (expected oci://, s3://, oss://, http://, or https://)");
                    }
                }

                // Plan A default:
                // - `--from <uri>` -> `obd` (lazy remote OverlayBD, zero download)
                // - `--from-dir <dir>` without `--format` -> `obd` (offline APFS -> zstd.obd)
                // - `--size` without `--format` -> `raw`
                // - otherwise -> `dir` (shared virtio-fs directory)
                let format_raw = params
                    .get("format")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_else(|| {
                        if !remote_layers.is_empty() || from_dir.is_some() {
                            "obd".to_string()
                        } else if explicit_size.is_some() {
                            "raw".to_string()
                        } else {
                            "dir".to_string()
                        }
                    });
                let labels: BTreeMap<String, String> = params
                    .get("labels")
                    .map(|v| serde_json::from_value(v.clone()))
                    .transpose()
                    .context("parse volume `labels`")?
                    .unwrap_or_default();
                let anonymous = params
                    .get("anonymous")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);

                let (canonical_format, mode, size_bytes, path) = if !remote_layers.is_empty() {
                    if !matches!(format_raw.as_str(), "obd" | "overlaybd") {
                        bail!("remote `--from` volumes require `--format obd`");
                    }
                    let mode = params
                        .get("mode")
                        .and_then(|v| v.as_str())
                        .unwrap_or("cow")
                        .to_string();
                    if !matches!(mode.as_str(), "cow" | "ro") {
                        bail!("invalid remote volume mode '{mode}' (expected cow or ro)");
                    }
                    (
                        "obd".to_string(),
                        mode,
                        0u64,
                        PathBuf::from(&remote_layers[0]),
                    )
                } else if let Some(ref src_dir) = from_dir {
                    if !src_dir.is_dir() {
                        bail!(
                            "--from-dir '{}' is not an existing directory",
                            src_dir.display()
                        );
                    }
                    let ext = match format_raw.as_str() {
                        "obd" | "overlaybd" => "obd",
                        "raw" | "img" => "raw",
                        other => {
                            bail!("--from-dir requires block format 'obd' or 'raw' (got '{other}')")
                        }
                    };
                    let mode = params
                        .get("mode")
                        .and_then(|v| v.as_str())
                        .unwrap_or(if ext == "obd" { "cow" } else { "exclusive" })
                        .to_string();
                    let dst_path = params
                        .get("path")
                        .and_then(|v| v.as_str())
                        .map(PathBuf::from)
                        .unwrap_or_else(|| {
                            self.data_dir.join("volumes").join(format!("{name}.{ext}"))
                        });
                    let virtual_size =
                        package_dir_to_apfs_volume(src_dir, &dst_path, ext, name, explicit_size)?;
                    (ext.to_string(), mode, virtual_size, dst_path)
                } else {
                    match format_raw.as_str() {
                        "dir" | "directory" | "virtiofs" | "virtio-fs" => {
                            if let Some(sz) = explicit_size.filter(|&s| s > 0) {
                                bail!(
                                    "directory volume ('--format dir') does not accept --size ({sz}); omit --size or pass --format raw|obd"
                                );
                            }
                            let mode = params
                                .get("mode")
                                .and_then(|v| v.as_str())
                                .unwrap_or("shared")
                                .to_string();
                            if !matches!(mode.as_str(), "shared" | "ro") {
                                bail!("invalid dir volume mode '{mode}' (expected shared or ro)");
                            }
                            let path = params
                                .get("path")
                                .and_then(|v| v.as_str())
                                .map(PathBuf::from)
                                .unwrap_or_else(|| self.data_dir.join("volumes").join(name));
                            std::fs::create_dir_all(&path)?;
                            ("dir".to_string(), mode, 0u64, path)
                        }
                        "obd" | "overlaybd" | "raw" | "img" => {
                            let ext = if matches!(format_raw.as_str(), "obd" | "overlaybd") {
                                "obd"
                            } else {
                                "raw"
                            };
                            let size_bytes = explicit_size.unwrap_or(DEFAULT_VOLUME_SIZE_BYTES);
                            if size_bytes == 0 || !size_bytes.is_multiple_of(512) {
                                bail!("volume size ({size_bytes} bytes) must be a non-zero multiple of 512 bytes");
                            }
                            let mode = params
                                .get("mode")
                                .and_then(|v| v.as_str())
                                .unwrap_or("exclusive")
                                .to_string();
                            if !matches!(mode.as_str(), "exclusive" | "ro") {
                                bail!(
                                    "invalid block volume mode '{mode}' (expected exclusive or ro)"
                                );
                            }
                            let path = params
                                .get("path")
                                .and_then(|v| v.as_str())
                                .map(PathBuf::from)
                                .unwrap_or_else(|| {
                                    self.data_dir.join("volumes").join(format!("{name}.{ext}"))
                                });
                            create_host_data_disk(&path, size_bytes, ext)?;
                            (ext.to_string(), mode, size_bytes, path)
                        }
                        other => {
                            bail!("unsupported volume format '{other}' (expected dir, raw, or obd)")
                        }
                    }
                };

                let rec = VolumeRecord {
                    name: name.to_string(),
                    path,
                    format: canonical_format,
                    mode,
                    size_bytes,
                    created_at_unix_ms: now_unix_ms(),
                    labels,
                    anonymous,
                    remote_layers,
                };
                self.volumes.lock().insert(name.to_string(), rec.clone());
                self.persist_volumes()?;
                let val = serde_json::to_value(&rec)?;
                self.events
                    .emit("volume.created", "volume", name, val.clone());
                Ok(val)
            }
            "delete_volume" => {
                self.reap_exited_children();
                let name = req_str(&params, "name")?;
                let force = params
                    .get("force")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let rec = self
                    .volumes
                    .lock()
                    .get(name)
                    .cloned()
                    .with_context(|| format!("unknown volume '{name}'"))?;
                let mut attached: Vec<String> = Vec::new();
                for v in self.vms.lock().values() {
                    let uses = v.config.vm.storage.mounts().iter().any(|m| match m {
                        MountSpec::Disk(d) => {
                            d.volume_name.as_deref() == Some(rec.name.as_str())
                                || d.source_path == rec.path
                                || d.id == rec.name
                        }
                        MountSpec::Bind(b) => {
                            b.volume_name.as_deref() == Some(rec.name.as_str())
                                || b.host_path == rec.path
                        }
                    });
                    if uses {
                        attached.push(v.record.vm_id.clone());
                    }
                }
                if !attached.is_empty() && !force {
                    attached.sort();
                    bail!(
                        "volume '{name}' is referenced by VM(s): {} (remove them first or pass --force)",
                        attached.join(", ")
                    );
                }
                self.volumes.lock().remove(name);
                self.persist_volumes()?;
                remove_volume_backing_path(&rec.path);
                let out = json!({
                    "name": name,
                    "deleted": true,
                });
                self.events
                    .emit("volume.deleted", "volume", name, out.clone());
                Ok(out)
            }
            "prune_volumes" => {
                self.reap_exited_children();
                let all = params.get("all").and_then(|v| v.as_bool()).unwrap_or(false);
                let dry_run = params
                    .get("dry_run")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let report = self.prune_volumes_inner(all, dry_run)?;
                let val = serde_json::to_value(&report)?;
                if !dry_run && !report.volumes_removed.is_empty() {
                    self.events
                        .emit("volume.pruned", "volume", "*", val.clone());
                }
                Ok(val)
            }
            "system_df" => {
                self.reap_exited_children();
                let images_count = self.images.lock().len();
                let vms_count = self.vms.lock().len();
                let volumes_count = self.volumes.lock().len();
                let snapshots_count = self
                    .snapshots
                    .list_published()
                    .map(|s| s.len())
                    .unwrap_or(0);
                let images_bytes = dir_size_recursive(&self.data_dir.join("images"));
                let lazy_cache_bytes = dir_size_recursive(&self.data_dir.join("registryfs-cache"));
                let snapshots_bytes = dir_size_recursive(&self.data_dir.join("snapshots"));
                let vm_uppers_bytes = dir_size_recursive(&self.data_dir.join("run"));
                let volumes_bytes = dir_size_recursive(&self.data_dir.join("volumes"));
                let reclaimable_snapshots = self
                    .snapshots
                    .run_gc_with_options(&std::collections::HashSet::new(), true)
                    .map(|r| r.bytes_reclaimed)
                    .unwrap_or(0);
                let reclaimable_volumes = self
                    .prune_volumes_inner(true, true)
                    .map(|r| r.bytes_reclaimed)
                    .unwrap_or(0);
                Ok(json!({
                    "data_dir": self.data_dir,
                    "categories": [
                        {
                            "kind": "images",
                            "count": images_count,
                            "size_bytes": images_bytes,
                            "reclaimable_bytes": 0u64,
                        },
                        {
                            "kind": "lazy_cache",
                            "count": 0usize,
                            "size_bytes": lazy_cache_bytes,
                            "reclaimable_bytes": lazy_cache_bytes,
                        },
                        {
                            "kind": "snapshots",
                            "count": snapshots_count,
                            "size_bytes": snapshots_bytes,
                            "reclaimable_bytes": reclaimable_snapshots,
                        },
                        {
                            "kind": "vm_uppers",
                            "count": vms_count,
                            "size_bytes": vm_uppers_bytes,
                            "reclaimable_bytes": 0u64,
                        },
                        {
                            "kind": "volumes",
                            "count": volumes_count,
                            "size_bytes": volumes_bytes,
                            "reclaimable_bytes": reclaimable_volumes,
                        },
                    ],
                    "total_bytes": images_bytes + lazy_cache_bytes + snapshots_bytes + vm_uppers_bytes + volumes_bytes,
                }))
            }
            other => bail!("unknown RPC method: {other}"),
        }
    }

    pub(crate) fn bind_image(&self, cfg: &mut LaunchConfig, img: &ImageRecord) -> Result<()> {
        validate_image_machine(&cfg.vm.machine, img)?;
        let blobs = nai_build::BlobStore::new(&self.data_dir);
        let pin = |path: &PathBuf, digest: Option<&str>| -> Result<PathBuf> {
            if let Some(blob) = digest
                .and_then(|d| blobs.blob_path(d).ok())
                .filter(|p| p.is_file())
            {
                return Ok(blob);
            }
            if path.is_symlink() {
                return Ok(path.canonicalize()?);
            }
            Ok(path.clone())
        };
        let root = &mut cfg.vm.storage.root;
        if root.overlaybd_lower_layers.is_empty() && root.disk_backend == DiskBackendKind::OverlayBd
        {
            for layer in img.effective_layer_refs() {
                let spec = PathBuf::from(layer.direct_storage_spec());
                if layer.is_external() {
                    if root.overlaybd_lower_layers.last() != Some(&spec) {
                        root.overlaybd_lower_layers.push(spec);
                    }
                } else {
                    root.overlaybd_lower_layers
                        .push(pin(&spec, layer.digest())?);
                }
            }
        }
        let kernel = match &mut cfg.vm.machine {
            MachineConfig::VmappleV1 { assets, .. } => {
                if assets.aux_disk.is_none() {
                    assets.aux_disk = img
                        .aux_path
                        .as_ref()
                        .map(|p| pin(p, img.aux_digest.as_deref()))
                        .transpose()?;
                }
                if assets.kernel_override.is_none() {
                    assets.kernel_override = img.kernel_path.clone();
                }
                assets.kernel_override.as_mut()
            }
            MachineConfig::Vphone600apV1 {
                aux_disk,
                template_dir,
                ecid,
                ..
            } => {
                let template = img
                    .aux_path
                    .as_ref()
                    .context("vPhone image missing template")?;
                let pinned = pin(template, img.aux_digest.as_deref())?;
                anyhow::ensure!(
                    template_dir.is_none()
                        && aux_disk
                            .as_ref()
                            .is_none_or(|p| p == template || p == &pinned),
                    "cannot override an image's vPhone template"
                );
                anyhow::ensure!(
                    ecid.is_none() || *ecid == img.ecid,
                    "cannot override an image's vPhone ECID"
                );
                *aux_disk = Some(pinned);
                *ecid = img.ecid;
                cfg.runtime.dax_mode = nai_protocol::DaxMode::Disabled;
                None
            }
            MachineConfig::NaiVirtArm64V1 { kernel_path, .. } => Some(kernel_path),
        };
        if let Some(k) = kernel.filter(|k| Some(&**k) == img.kernel_path.as_ref()) {
            cfg.vm.kernel_digest = img.lineage.kernel_digest.clone();
            *k = pin(k, cfg.vm.kernel_digest.as_deref())?;
        }
        if cfg.runtime.dax_mode == nai_protocol::DaxMode::Auto && cfg.runtime.dax_file.is_none() {
            cfg.runtime.dax_file = nai_protocol::resolve_cached_dax_file(
                &self.data_dir,
                img.lineage.dyld_uuid.as_deref(),
                img.lineage.os_build.as_deref(),
            );
        }
        cfg.image = Some(nai_protocol::ResolvedImage {
            digest: img
                .oci_digest
                .clone()
                .or_else(|| img.content_version.clone()),
            root_path: pin(&img.root_path, None)?,
            storage_block_size: img.storage_block_size,
            startup_manifest_path: img
                .startup_manifest_path
                .as_ref()
                .map(|p| pin(p, img.startup_manifest_digest.as_deref()))
                .transpose()?,
            runtime_config: img.runtime_config.clone(),
        });
        Ok(())
    }

    fn remove_vm(&self, vm_id: &str) -> Option<PersistedVm> {
        let vm = self.vms.lock().remove(vm_id)?;
        vm.log_cancel.cancel();
        Some(vm)
    }

    async fn start_vm(&self, vm_id: &str, resume_ctx: Option<ResumeContext>) -> Result<VmRecord> {
        let mut persisted = self
            .vms
            .lock()
            .get(vm_id)
            .cloned()
            .with_context(|| format!("unknown vm_id {vm_id}"))?;

        anyhow::ensure!(
            matches!(
                persisted.record.state,
                VmState::Created | VmState::Stopped | VmState::Failed
            ),
            "VM already started"
        );
        // This action exists only in the VMM invocation. Restart never replays RAM.
        persisted.config.restore = resume_ctx.is_some();
        let resolved_img = persisted
            .config
            .image
            .as_ref()
            .filter(|_| persisted.config.disk_parent.is_none());

        persisted
            .config
            .vm
            .devices
            .validate_for_machine(persisted.config.vm.machine.machine_type())
            .map_err(anyhow::Error::msg)?;
        persisted
            .config
            .validate_bindings()
            .map_err(anyhow::Error::msg)?;
        let vphone = matches!(
            persisted.config.vm.machine,
            MachineConfig::Vphone600apV1 { .. }
        );
        let has_nic = !persisted.config.vm.network_interfaces.is_empty();
        // A block device without a guest mountpoint is attached by the VMM alone.
        let resume_with_mounts = resume_ctx.as_ref().filter(|ctx| {
            !ctx.unmount_paths.is_empty() || ctx.mounts.iter().any(|m| m.guest_path.is_some())
        });
        anyhow::ensure!(
            has_nic || resume_with_mounts.is_none(),
            "guest mount operations require a NIC for nai-agent"
        );
        let retry_budget = Duration::from_secs(if vphone { 5 } else { 20 });
        if !vphone && persisted.config.runtime.tools_dir.is_none() {
            if let Some(resolved) = self.resolve_tools() {
                persisted.config.runtime.tools_dir = Some(resolved.dir);
                persisted.config.runtime.tools_digest = Some(resolved.digest);
            }
        }

        if persisted.config.disk_parent.is_none() {
            nai_protocol::validate_mount_specs(
                persisted.config.mount_budget(),
                &persisted.config.vm.storage.mounts(),
                persisted.config.vm.reserved_fs_slots,
            )
            .map_err(anyhow::Error::msg)?;
        }
        let run_dir = self.data_dir.join("run").join(vm_id);
        std::fs::create_dir_all(&run_dir)?;
        if persisted.record.state == VmState::Created {
            require_fresh_disks(&run_dir)?;
        }
        let cfg_path = run_dir.join("config.json");
        std::fs::write(&cfg_path, serde_json::to_vec_pretty(&persisted.config)?)?;

        // Acquire ancestor-chain `flock(LOCK_SH)` leases and mark inheritable across exec!
        let _inherited_leases = if let Some(snap_id) = &persisted.config.disk_parent {
            let (_chain, leases) = self.snapshots.acquire_chain_leases(snap_id)?;
            let _fds = leases.clear_cloexec_for_exec()?;
            Some(leases)
        } else {
            None
        };

        let vmm_exe = if vphone {
            &self.vmm_vphone_bin
        } else {
            &self.vmm_bin
        };
        // Both backends write diagnostics outside tracing, including before READY.
        // Keep fd 0 for the manager handshake and the guest serial log separate.
        let log_path = run_dir.join("vmm.log");
        let mut log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&log_path)
            .with_context(|| format!("open {}", log_path.display()))?;
        let backend = persisted.config.vm.machine.machine_type();
        writeln!(
            log,
            "\n--- start vm_id={vm_id} backend={backend:?} unix_ms={} ---",
            now_unix_ms()
        )?;
        let log_start = log.metadata()?.len();
        let mut cmd = Command::new(vmm_exe);
        cmd.arg("--config")
            .arg(&cfg_path)
            .arg("--snapshots-dir")
            .arg(self.data_dir.join("snapshots"))
            .arg("--run-dir")
            .arg(&run_dir)
            .stdout(log.try_clone()?)
            .stderr(log);

        if let Some(ref img) = resolved_img {
            cmd.arg("--root-disk").arg(&img.root_path);
            if let MachineConfig::Vphone600apV1 {
                aux_disk: Some(aux),
                ..
            } = &persisted.config.vm.machine
            {
                cmd.arg("--aux-disk").arg(aux);
            }
            if let Some(bs) = img.storage_block_size {
                cmd.arg("--storage-block-size").arg(bs.to_string());
            }
            if let Some(ref sm) = img.startup_manifest_path {
                if sm.is_file() {
                    cmd.arg("--startup-manifest").arg(sm);
                }
            }
        }

        // Propagate node-level `nai-storaged` socket path into `nai-vmm` when present so
        // remote OverlayBD / chunked layers share the host-wide cache pool & QoS gate.
        let effective_storaged_sock = self.effective_storaged_sock();
        if let Some(ref sock) = effective_storaged_sock {
            cmd.env("NAI_STORAGED_SOCK", sock);
        }

        use std::os::unix::net::UnixStream;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (startup, guest) = UnixStream::pair()?;
        startup.set_nonblocking(true)?;
        let mut startup = tokio::net::UnixStream::from_std(startup)?;
        cmd.env("NAI_STARTUP_HANDSHAKE", "1")
            .stdin(Stdio::from(std::os::fd::OwnedFd::from(guest)));
        let mut child = cmd
            .spawn()
            .with_context(|| format!("spawn nai-vmm ({})", vmm_exe.display()))?;
        drop(cmd);
        let pid = child.id();
        tracing::info!(
            vm_id = %vm_id,
            pid,
            ?backend,
            log = %log_path.display(),
            vmm_bin = %vmm_exe.display(),
            tools_dir = ?persisted.config.runtime.tools_dir,
            "spawned nai-vmm"
        );
        let mut released = false;
        let handshake = async {
            let mut msg = [0; 5];
            tokio::time::timeout(Duration::from_secs(120), startup.read_exact(&mut msg))
                .await
                .context("VMM startup timed out")?
                .context("VMM exited before READY")?;
            anyhow::ensure!(&msg == b"READY", "invalid VMM startup message");
            // Persist ownership before GO. vPhone initializes SEP and starts the
            // AP after GO, so it must confirm that its engine actually started.
            let mut out = persisted.record.clone();
            out.state = if vphone || resume_with_mounts.is_some() {
                VmState::Starting
            } else {
                VmState::Running
            };
            out.pid = Some(pid);
            self.vms
                .lock()
                .get_mut(vm_id)
                .context("VM removed during startup")?
                .record = out.clone();
            self.persist_vms()?;
            startup.write_all(b"GO").await?;
            released = true;
            if vphone {
                let mut ack = [0; 7];
                tokio::time::timeout(Duration::from_secs(120), startup.read_exact(&mut ack))
                    .await
                    .context("vPhone startup timed out")?
                    .context("vPhone exited before STARTED")?;
                anyhow::ensure!(&ack == b"STARTED", "invalid vPhone startup receipt");
                anyhow::ensure!(child.try_wait()?.is_none(), "vPhone exited during startup");
            }
            if let Some(ctx) = resume_with_mounts {
                let _guard = StartingVmGuard::enter(&self.vm_starting_count);
                let payload = json!({ "op": "apply_resume", "ctx": ctx });
                let resp = push_agent_with_retry(&out.dial_sock, payload, retry_budget)
                    .await
                    .context("post-fork nai-agent apply_resume RPC failed")?;
                verify_agent_reconcile_response(
                    &resp,
                    &ctx.mounts,
                    &ctx.unmount_paths,
                    "post-fork mount reconciliation",
                )?;
                anyhow::ensure!(
                    child.try_wait()?.is_none(),
                    "VMM exited during mount reconciliation"
                );
            }
            if out.state == VmState::Starting {
                out.state = VmState::Running;
                self.vms
                    .lock()
                    .get_mut(vm_id)
                    .context("VM removed during startup")?
                    .record = out.clone();
                self.persist_vms()?;
            }
            Ok::<_, anyhow::Error>(out)
        }
        .await;
        let out = match handshake {
            Ok(record) => record,
            Err(e) => {
                let early_eof = released
                    && e.downcast_ref::<std::io::Error>()
                        .is_some_and(|err| err.kind() == std::io::ErrorKind::UnexpectedEof);
                let exited = reap_failed_start(&mut child, early_eof).await.ok();
                if vphone && exited.is_some() {
                    cleanup_short_socket_dirs(&run_dir);
                }
                let fresh = persisted.record.state == VmState::Created;
                if let Some(entry) = self.vms.lock().get_mut(vm_id) {
                    entry.record = persisted.record;
                    if released {
                        entry.record.state = VmState::Failed;
                        entry.record.pid = None;
                    }
                }
                let _ = self.persist_vms();
                let mut summary = format!("{e:#} (VM {vm_id}, {})", log_path.display());
                if released {
                    let reason = failed_exit_reason(exited);
                    self.events.emit(
                        "vm.state_changed",
                        "vm",
                        vm_id,
                        json!({"vm_id": vm_id, "state": VmState::Failed, "reason": reason}),
                    );
                    tracing::warn!(vm_id, pid, ?backend, reason, log = %log_path.display(), "VMM exited during startup");
                    summary.push_str(&format!(": {reason}"));
                }
                // Before GO a fresh VM has no guest writes to preserve. Keep
                // builder scratch files and all disks of restarted VMs.
                if !released && fresh && exited.is_some() {
                    for name in PRIVATE_DISKS {
                        let path = run_dir.join(name);
                        let result = if path.is_dir() {
                            std::fs::remove_dir_all(&path)
                        } else {
                            std::fs::remove_file(&path)
                        };
                        if let Err(err) = result {
                            if err.kind() != std::io::ErrorKind::NotFound {
                                return Err(err).context("remove failed startup disk");
                            }
                        }
                    }
                }
                // A failed fork can remove the whole run directory on return.
                let diagnostics = log_tail(&log_path, log_start).unwrap_or_default();
                return Err(VmFailure {
                    summary,
                    diagnostics,
                }
                .into());
            }
        };
        self.children.lock().insert(vm_id.to_string(), child);
        if has_nic {
            self.dial_registry.register_with_access(
                vm_id.to_string(),
                persisted.record.dial_sock.clone(),
                persisted.config.runtime.network_policy.allow_public_traffic,
            );
        }

        // A synchronous resume already applied all directives. Never replay them.
        if !has_nic || resume_with_mounts.is_some() {
            if let Some(sock) = effective_storaged_sock {
                let id = vm_id.to_owned();
                tokio::spawn(async move {
                    crate::cluster::notify_storaged_vm_ready(&sock, &id).await;
                });
            }
        } else if let Some(ctx) = resume_ctx {
            let dial_sock = out.dial_sock.clone();
            let vm_id_owned = vm_id.to_string();
            let storaged = effective_storaged_sock.clone();
            let starting_guard = StartingVmGuard::enter(&self.vm_starting_count);
            tokio::spawn(async move {
                let _guard = starting_guard;
                let payload = json!({ "op": "apply_resume", "ctx": ctx });
                match push_agent_with_retry(&dial_sock, payload, retry_budget).await {
                    Ok(resp) => {
                        if let Err(e) =
                            verify_agent_mounts_response(&resp, "post-fork apply_resume")
                        {
                            tracing::warn!(
                                vm_id = %vm_id_owned,
                                error = %e,
                                "post-fork nai-agent resume returned negative acknowledgement"
                            );
                        } else {
                            tracing::info!(
                                vm_id = %vm_id_owned,
                                "post-fork ResumeContext applied via nai-agent"
                            );
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            vm_id = %vm_id_owned,
                            error = %e,
                            "post-fork nai-agent resume push did not complete (releasing storaged boot gate via timeout fallback)"
                        );
                    }
                }
                if let Some(sock) = storaged {
                    crate::cluster::notify_storaged_vm_ready(&sock, &vm_id_owned).await;
                }
            });
        } else if vphone {
            if let Some(sock) = effective_storaged_sock {
                let id = vm_id.to_owned();
                tokio::spawn(async move {
                    crate::cluster::notify_storaged_vm_ready(&sock, &id).await;
                });
            }
        } else if !persisted.config.vm.storage.mounts().is_empty() {
            let dial_sock = out.dial_sock.clone();
            let vm_id_owned = vm_id.to_string();
            let directives = build_agent_directives(&persisted.config.vm.storage.mounts());
            let storaged = effective_storaged_sock.clone();
            let starting_guard = StartingVmGuard::enter(&self.vm_starting_count);
            tokio::spawn(async move {
                let _guard = starting_guard;
                let payload = json!({
                    "op": "apply_mounts",
                    "mounts": &directives,
                    "unmount_paths": Vec::<PathBuf>::new(),
                });
                match push_agent_with_retry(&dial_sock, payload, Duration::from_secs(90)).await {
                    Ok(resp) => {
                        if let Err(e) = verify_agent_reconcile_response(
                            &resp,
                            &directives,
                            &[],
                            "auto-mount volumes",
                        ) {
                            tracing::warn!(
                                vm_id = %vm_id_owned,
                                error = %e,
                                "auto-mount via nai-agent reported mount/access failure"
                            );
                        } else {
                            tracing::info!(
                                vm_id = %vm_id_owned,
                                "auto-mounted configured volumes via nai-agent"
                            );
                        }
                    }
                    Err(e) => {
                        tracing::debug!(
                            vm_id = %vm_id_owned,
                            error = %e,
                            "auto-mount via nai-agent timed out (run `naiv mount sync {vm_id_owned}` once guest boots; releasing storaged boot gate via fallback)"
                        );
                    }
                }
                if let Some(sock) = storaged {
                    crate::cluster::notify_storaged_vm_ready(&sock, &vm_id_owned).await;
                }
            });
        } else {
            let dial_sock = out.dial_sock.clone();
            let vm_id_owned = vm_id.to_string();
            let storaged = effective_storaged_sock.clone();
            let starting_guard = StartingVmGuard::enter(&self.vm_starting_count);
            tokio::spawn(async move {
                let _guard = starting_guard;
                let payload = json!({ "op": "ping" });
                let timeout = if storaged.is_some() {
                    Duration::from_secs(90)
                } else {
                    Duration::from_secs(30)
                };
                if let Err(e) = push_agent_with_retry(&dial_sock, payload, timeout).await {
                    tracing::debug!(
                        vm_id = %vm_id_owned,
                        error = %e,
                        "nai-agent ping timed out (releasing storaged boot gate via timeout fallback)"
                    );
                }
                if let Some(sock) = storaged {
                    crate::cluster::notify_storaged_vm_ready(&sock, &vm_id_owned).await;
                }
            });
        }

        self.events.emit(
            "vm.state_changed",
            "vm",
            &out.vm_id,
            json!({ "vm_id": out.vm_id, "state": out.state, "pid": out.pid }),
        );
        Ok(out)
    }

    pub(crate) fn effective_storaged_sock(&self) -> Option<PathBuf> {
        self.storaged_sock.clone().or_else(|| {
            let candidate = self.data_dir.join("storaged.sock");
            candidate.exists().then_some(candidate)
        })
    }

    pub(crate) fn is_child_alive(&self, vm_id: &str) -> bool {
        let mut children = self.children.lock();
        let Some(child) = children.get_mut(vm_id) else {
            return false;
        };
        // Child caches its exit status. The reaper or stop_vm consumes it.
        matches!(child.try_wait(), Ok(None))
    }

    pub(crate) async fn wait_child_exit(&self, vm_id: &str, timeout: Duration) -> bool {
        tokio::time::timeout(timeout, self.wait_for_exit(vm_id))
            .await
            .is_ok()
    }

    async fn wait_for_exit(&self, vm_id: &str) {
        while self.is_child_alive(vm_id) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Return all snapshot IDs protected from GC: active build leases, image warm snapshots,
    /// VM parent snapshots, cached builder checkpoints, and their transitive `parent_id` ancestors.
    pub(crate) fn protected_snapshot_ids(&self) -> std::collections::HashSet<String> {
        let mut protected = std::collections::HashSet::new();
        let mut dummy_blobs = std::collections::HashSet::new();
        if let Ok((_blobs, snaps)) = nai_build::scan_active_leases(&self.data_dir) {
            protected.extend(snaps);
        }
        if let Ok(cache) = nai_build::BuildCache::open(&self.data_dir) {
            if let Ok((_blobs, snaps)) = cache.referenced_artifacts() {
                protected.extend(snaps);
            }
        }
        for img in self.images.lock().values() {
            if let Some(ref sid) = img.warm_snapshot_id {
                protected.insert(sid.clone());
            }
        }
        for vm in self.vms.lock().values() {
            if let Some(ref sid) = vm.record.parent_snapshot {
                protected.insert(sid.clone());
            }
        }
        nai_build::expand_protected_snapshot_closure(
            &self.data_dir,
            &mut protected,
            &mut dummy_blobs,
        );
        protected
    }

    /// Register or replace an `ImageRecord` atomically (used by `naiv build`).
    ///
    /// Bind only a locally verified snapshot of this exact image version.
    pub(crate) fn upsert_image(&self, mut rec: ImageRecord) -> Result<()> {
        rec.content_version = image_version(&rec);
        if let Some(id) = &rec.warm_snapshot_id {
            let version = warm_version(&rec);
            if version.is_none()
                || !self.snapshots.load_manifest(id).is_ok_and(|m| {
                    m.published
                        && m.warm_version == version
                        && m.kernel_digest == rec.lineage.kernel_digest
                })
            {
                rec.warm_snapshot_id = None;
            }
        }
        let name = rec.name.clone();
        self.images.lock().insert(name.clone(), rec.clone());
        self.persist_images()?;
        if let Ok(val) = serde_json::to_value(&rec) {
            self.events.emit("image.registered", "image", &name, val);
        }
        Ok(())
    }

    /// Look up the inherited `ImageRuntimeConfig` for a VM (if backed by a registered image).
    pub(crate) fn vm_image_runtime_config(
        &self,
        vm_id: &str,
    ) -> Option<nai_protocol::ImageRuntimeConfig> {
        let vms = self.vms.lock();
        let rec = vms.get(vm_id)?.config.image.as_ref()?;
        if rec.runtime_config.is_empty() {
            None
        } else {
            Some(rec.runtime_config.clone())
        }
    }

    /// Look up a registered `ImageRecord` by exact image name, exact `oci_reference`, or
    /// scheme-normalized `oci_reference` (matching `oci+http://`, `oci://`, `http://`, `https://`,
    /// and bare `host/repo:tag` interchangeably).
    pub(crate) fn find_image_record(&self, image_id: &str) -> Option<ImageRecord> {
        let images = self.images.lock();
        if let Some(rec) = images.get(image_id) {
            return Some(rec.clone());
        }
        if let Some(rec) = images
            .values()
            .find(|r| r.oci_reference.as_deref() == Some(image_id))
        {
            return Some(rec.clone());
        }
        let norm_target = strip_oci_scheme_for_match(image_id);
        images
            .values()
            .find(|r| {
                r.oci_reference
                    .as_deref()
                    .is_some_and(|ref_str| strip_oci_scheme_for_match(ref_str) == norm_target)
            })
            .cloned()
    }

    /// Ensure an image referenced by `POST /v1/vms` is registered on this Mac node according to
    /// `policy` (`missing`, `always`, `never`), using per-reference single-flight locking so
    /// concurrent cold starts for the same OCI image never race on disk writes.
    pub(crate) async fn ensure_vm_image_ready(
        &self,
        image_id: &str,
        policy: PullPolicyMode,
        lazy: bool,
    ) -> Result<Option<ImageRecord>> {
        let trimmed = image_id.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }

        if policy == PullPolicyMode::Never {
            if let Some(existing) = self.find_image_record(trimmed) {
                return Ok(Some(existing));
            }
            if looks_like_oci_image_ref(trimmed) {
                bail!("image '{trimmed}' not found on this node (pull_policy=never)");
            }
            return Ok(None);
        }

        if policy == PullPolicyMode::Missing {
            if let Some(existing) = self.find_image_record(trimmed) {
                return Ok(Some(existing));
            }
        }

        // Determine the remote OCI reference to pull (either directly an OCI ref, or an already
        // registered image's `oci_reference` when `policy == Always`).
        let pull_ref = if looks_like_oci_image_ref(trimmed) {
            trimmed.to_string()
        } else if policy == PullPolicyMode::Always {
            if let Some(existing) = self.find_image_record(trimmed) {
                match existing.oci_reference {
                    Some(ref r) if looks_like_oci_image_ref(r) => r.clone(),
                    _ => return Ok(Some(existing)),
                }
            } else {
                return Ok(None);
            }
        } else {
            return Ok(None);
        };

        // Single-flight lock keyed by normalized OCI reference so N concurrent `POST /v1/vms`
        // requests on the same node pull once and share the resulting registered ImageRecord.
        let lock_key = strip_oci_scheme_for_match(&pull_ref).to_string();
        let ref_lock = {
            let mut locks = self.pull_locks.lock();
            Arc::clone(
                locks
                    .entry(lock_key)
                    .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
            )
        };
        let _guard = ref_lock.lock().await;

        if policy == PullPolicyMode::Missing {
            if let Some(existing) = self.find_image_record(trimmed) {
                return Ok(Some(existing));
            }
        }

        let prev = self.find_image_record(trimmed);
        tracing::info!(
            image = %pull_ref,
            policy = ?policy,
            lazy = lazy,
            "auto-pulling OCI image on demand for POST /v1/vms"
        );
        let mut pulled = nai_oci::pull_oci_image(
            &self.data_dir,
            nai_oci::PullArgs {
                reference: pull_ref.clone(),
                local_name: prev.as_ref().map(|p| p.name.clone()),
                username: None,
                password: None,
                lazy,
            },
        )
        .await
        .with_context(|| format!("auto-pull OCI image '{pull_ref}' (lazy={lazy})"))?;

        // Preserve existing local Warm Snapshot when `--pull always` resolves the exact same
        // manifest digest and kernel digest.
        if let Some(ref prev_rec) = prev {
            if prev_rec.oci_digest.is_some()
                && prev_rec.oci_digest == pulled.oci_digest
                && prev_rec.lineage.kernel_digest == pulled.lineage.kernel_digest
            {
                pulled.warm_snapshot_id = prev_rec.warm_snapshot_id.clone();
            }
        }

        pulled.content_version = image_version(&pulled);
        self.upsert_image(pulled.clone())?;
        let detail = self.image_detail(&pulled);
        if let Ok(detail_val) = serde_json::to_value(&detail) {
            self.events
                .emit("image.updated", "image", &pulled.name, detail_val);
        }
        Ok(Some(pulled))
    }

    /// Trigger a single-flight background `warm_image` refresh when an image's warm snapshot is
    /// stale (e.g. `tools_digest`, `kernel_digest`, or `host_abi` drift, or missing files).
    /// Returns `true` if a new background task was scheduled, or `false` if one is already running.
    pub(crate) fn spawn_background_rewarm(
        self: &Arc<Self>,
        image_name: String,
        reason: &str,
    ) -> bool {
        if !self.rewarm_in_flight.lock().insert(image_name.clone()) {
            return false;
        }
        let state = Arc::clone(self);
        let reason_owned = reason.to_string();
        tracing::info!(
            image = %image_name,
            reason = %reason_owned,
            "scheduling background warm snapshot refresh"
        );
        tokio::spawn(async move {
            struct RewarmGuard {
                state: Arc<ManagerState>,
                image: String,
            }
            impl Drop for RewarmGuard {
                fn drop(&mut self) {
                    self.state.rewarm_in_flight.lock().remove(&self.image);
                }
            }
            let _guard = RewarmGuard {
                state: Arc::clone(&state),
                image: image_name.clone(),
            };
            match state
                .warm_image(&image_name, json!({ "force": false }))
                .await
            {
                Ok(res) => {
                    tracing::info!(
                        image = %image_name,
                        warm_snapshot_id = %res.get("warm_snapshot_id").and_then(|v| v.as_str()).unwrap_or(""),
                        reused = res.get("reused").and_then(|v| v.as_bool()).unwrap_or(false),
                        "background warm snapshot refresh finished"
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        image = %image_name,
                        error = %VmFailure::summary(&e),
                        "background warm snapshot refresh failed"
                    );
                }
            }
        });
        true
    }

    pub(crate) fn warm_manifest(
        &self,
        id: &str,
        verify_state: bool,
    ) -> Result<Option<SnapshotManifest>> {
        let manifest = match self.snapshots.load_manifest(id) {
            Ok(m) => Some(m),
            Err(e)
                if e.downcast_ref::<std::io::Error>()
                    .is_some_and(|err| err.kind() != std::io::ErrorKind::NotFound) =>
            {
                return Err(e)
            }
            Err(_) => None,
        };
        if let Some(m) = manifest {
            if self.snapshots.warm_files_intact(&m, verify_state)? {
                return Ok(Some(m));
            }
        }
        // Detach aliases only. Existing children may still depend on the disk.
        self.invalidate_warm(id);
        Ok(None)
    }

    fn invalidate_warm(&self, id: &str) {
        let mut images = self.images.lock();
        let mut changed = false;
        for image in images.values_mut() {
            if image.warm_snapshot_id.as_deref() == Some(id) {
                image.warm_snapshot_id = None;
                changed = true;
            }
        }
        drop(images);
        if changed {
            if let Err(e) = self.persist_images() {
                tracing::error!(%e,"persist warm invalidation");
            }
        }
    }

    /// Attempt to start a VM via its image's local APFS Warm Snapshot (`Template = Warm Snapshot
    /// COW Fork`). Returns `Some(VmRecord JSON)` on instant COW fork hit, or `None` (with a clear
    /// structured log message) whenever cold boot should be used instead.
    pub(crate) async fn try_start_from_image_warm_snapshot(
        self: &Arc<Self>,
        config: &LaunchConfig,
        img: &ImageRecord,
    ) -> Option<Value> {
        let snap_id = img.warm_snapshot_id.as_deref()?;
        let hardware = default_hardware(img).ok()?;
        if hardware != config.vm.hardware()
            || !config
                .runtime
                .memory_reclaim
                .mode
                .attaches_balloon_on_cold_boot()
        {
            return None;
        }
        let version = warm_version(img)?;
        let Some(manifest) = self.warm_manifest(snap_id, false).ok()? else {
            self.spawn_background_rewarm(img.name.clone(), "damaged warm snapshot");
            return None;
        };
        let tools = self.resolve_tools().map(|t| t.digest);
        if let Err(reason) = validate_warm_snapshot(
            &manifest,
            img,
            &version,
            &hardware,
            &nai_protocol::current_host_abi(),
            tools.as_deref(),
        ) {
            self.spawn_background_rewarm(img.name.clone(), &reason);
            return None;
        }
        if let Err(reason) = matches_request(&manifest, img, config) {
            tracing::info!(image = %img.name, %snap_id, %reason, "using cold boot for this request");
            return None;
        }

        let fork_params = json!({
            "snapshot_id": snap_id,
            "vm_id": config.vm_id,
            "image_id": img.name,
            "cpus": config.vm.cpus,
            "memory_mib": config.vm.memory_mib,
            "reserved_fs_slots": config.vm.reserved_fs_slots,
            "mounts": config.vm.storage.mounts(),
            "ports": config.runtime.ports,
            "camera": config.runtime.camera,
            "camera_label": config.runtime.camera_label,
            "vcpu_scheduling": config.runtime.vcpu_scheduling,
            "memory_reclaim": config.runtime.memory_reclaim,
            "dax_mode": config.runtime.dax_mode,
            "networks": config.runtime.networks,
            "network_policy": config.runtime.network_policy,
            "network_airgapped": config.runtime.network_airgapped,
            "labels": config.labels,
        });

        match self.dispatch_rpc("fork_vm", fork_params).await {
            Ok(val) => {
                tracing::info!(
                    vm_id = %config.vm_id,
                    image = %img.name,
                    snapshot_id = %snap_id,
                    "started VM via default image Warm Snapshot COW Fork"
                );
                Some(val)
            }
            Err(e) => {
                if matches!(self.warm_manifest(snap_id, true), Ok(None)) {
                    self.spawn_background_rewarm(img.name.clone(), "damaged warm snapshot");
                }
                tracing::warn!(
                    vm_id = %config.vm_id,
                    image = %img.name,
                    snapshot_id = %snap_id,
                    error = %VmFailure::summary(&e),
                    "image Warm Snapshot COW Fork failed; falling back to cold boot"
                );
                None
            }
        }
    }

    /// Look up or auto-create a managed volume (named or anonymous) under `<data_dir>/volumes/`.
    /// Under Plan A, `default_format` is `"dir"` unless the caller requested block-only options
    /// (`cow` / `snapshot` / `backend` / `fs`).
    fn ensure_managed_volume(
        &self,
        requested_name: Option<&str>,
        anonymous: bool,
        default_format: &str,
    ) -> Result<VolumeRecord> {
        let name = match requested_name {
            Some(n) if !n.is_empty() => {
                if safe_child_path(&self.data_dir.join("volumes"), n).is_none() {
                    bail!("invalid volume name '{n}'");
                }
                if let Some(existing) = self.volumes.lock().get(n).cloned() {
                    return Ok(existing);
                }
                n.to_string()
            }
            _ => format!("anon-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]),
        };

        let rec = if default_format == "dir" {
            let path = self.data_dir.join("volumes").join(&name);
            std::fs::create_dir_all(&path)?;
            VolumeRecord {
                name: name.clone(),
                path,
                format: "dir".to_string(),
                mode: "shared".to_string(),
                size_bytes: 0,
                created_at_unix_ms: now_unix_ms(),
                labels: BTreeMap::new(),
                anonymous,
                remote_layers: Vec::new(),
            }
        } else {
            let ext = if default_format == "obd" {
                "obd"
            } else {
                "raw"
            };
            let path = self.data_dir.join("volumes").join(format!("{name}.{ext}"));
            create_host_data_disk(&path, DEFAULT_VOLUME_SIZE_BYTES, ext)?;
            VolumeRecord {
                name: name.clone(),
                path,
                format: ext.to_string(),
                mode: "exclusive".to_string(),
                size_bytes: DEFAULT_VOLUME_SIZE_BYTES,
                created_at_unix_ms: now_unix_ms(),
                labels: BTreeMap::new(),
                anonymous,
                remote_layers: Vec::new(),
            }
        };
        self.volumes.lock().insert(name.clone(), rec.clone());
        self.persist_volumes()?;
        if let Ok(val) = serde_json::to_value(&rec) {
            self.events.emit("volume.created", "volume", &name, val);
        }
        Ok(rec)
    }

    fn referenced_volume_names_and_paths(
        &self,
    ) -> (
        std::collections::HashSet<String>,
        std::collections::HashSet<PathBuf>,
    ) {
        let mut names = std::collections::HashSet::new();
        let mut paths = std::collections::HashSet::new();
        for v in self.vms.lock().values() {
            for m in &v.config.vm.storage.mounts() {
                match m {
                    MountSpec::Disk(d) => {
                        if let Some(ref vn) = d.volume_name {
                            names.insert(vn.clone());
                        }
                        names.insert(d.id.clone());
                        paths.insert(d.source_path.clone());
                    }
                    MountSpec::Bind(b) => {
                        if let Some(ref vn) = b.volume_name {
                            names.insert(vn.clone());
                        }
                        paths.insert(b.host_path.clone());
                    }
                }
            }
        }
        (names, paths)
    }

    /// Resolve named/anonymous `MountSpec::Disk` entries (`volume_name.is_some()`) against
    /// `self.volumes` (auto-creating missing volumes under Plan A: `dir` by default, or `raw`/`obd`
    /// when block options are requested), convert `dir` volumes into `MountSpec::Bind` (`virtio-fs`),
    /// default `fs_type = Some("apfs")` on writable block volumes so blank disks auto-format cleanly,
    /// and auto-attach anonymous `dir` volumes for image `Dockerfile VOLUME` mountpoints.
    fn resolve_and_attach_volumes(
        &self,
        mounts: &mut Vec<MountSpec>,
        image: Option<&nai_protocol::ResolvedImage>,
    ) -> Result<PendingVolumes<'_>> {
        let mut pending = PendingVolumes {
            state: self,
            names: vec![],
        };
        for m in mounts.iter_mut() {
            let replacement: Option<MountSpec> = match m {
                MountSpec::Disk(d) => {
                    let Some(raw_vol) = d.volume_name.clone() else {
                        // Support `--mount type=image` / `--image-mount` referencing either a
                        // locally registered image name in `images.json` or a bare OCI reference
                        // (e.g. `hub.example.com/org/repo:v1` -> `oci://hub.example.com/org/repo:v1`).
                        if d.backend == Some(DiskBackendKind::OverlayBd)
                            && d.overlaybd_lower_layers.is_empty()
                        {
                            let src_str = d.source_path.display().to_string();
                            if !src_str.is_empty()
                                && !nai_protocol::is_remote_uri(&src_str)
                                && !d.source_path.is_file()
                            {
                                let local_img = {
                                    let images = self.images.lock();
                                    images.get(&src_str).cloned().or_else(|| {
                                        images
                                            .values()
                                            .find(|r| {
                                                r.oci_reference.as_deref() == Some(src_str.as_str())
                                            })
                                            .cloned()
                                    })
                                };
                                if let Some(img) = local_img {
                                    let mut layers = Vec::new();
                                    for lref in img.effective_layer_refs() {
                                        let p = PathBuf::from(lref.direct_storage_spec());
                                        if lref.is_external() && layers.last() == Some(&p) {
                                            continue;
                                        }
                                        layers.push(p);
                                    }
                                    if !layers.is_empty() {
                                        d.source_path = layers[0].clone();
                                        d.overlaybd_lower_layers = layers;
                                    }
                                } else if src_str.contains('/')
                                    && !src_str.starts_with('/')
                                    && !src_str.starts_with('.')
                                {
                                    let oci_uri = format!("oci://{src_str}");
                                    d.source_path = PathBuf::from(&oci_uri);
                                    d.overlaybd_lower_layers = vec![PathBuf::from(oci_uri)];
                                } else {
                                    bail!(
                                        "image mount source '{}' not found as a local image, local file, or remote URI (oci://, oci+http://, s3://, oss://, http://, https://)",
                                        src_str
                                    );
                                }
                            }
                        }
                        continue;
                    };
                    let is_anon = raw_vol.is_empty();
                    let block_opts_requested = d.mode == nai_protocol::DiskMountMode::Cow
                        || d.snapshot
                        || d.backend.is_some()
                        || d.fs_type.is_some();
                    let default_fmt = if !block_opts_requested {
                        "dir"
                    } else if d.backend == Some(DiskBackendKind::OverlayBd) {
                        "obd"
                    } else {
                        "raw"
                    };
                    let rec = self.ensure_managed_volume(
                        if is_anon {
                            None
                        } else {
                            Some(raw_vol.as_str())
                        },
                        is_anon,
                        default_fmt,
                    )?;
                    if is_anon {
                        pending.names.push(rec.name.clone());
                    }

                    if rec.format == "dir" {
                        if block_opts_requested {
                            bail!(
                                "volume '{}' has format 'dir' (virtio-fs) and does not support block-only options (cow/snapshot/backend/fs)",
                                rec.name
                            );
                        }
                        let guest_path = d.guest_path.clone().ok_or_else(|| {
                            anyhow::anyhow!(
                                "directory volume '{}' requires a target guest mount path",
                                rec.name
                            )
                        })?;
                        let read_only =
                            d.mode == nai_protocol::DiskMountMode::ReadOnly || rec.mode == "ro";
                        let tag = nai_protocol::sanitize_virtiofs_tag(
                            &rec.name,
                            &format!("{}:{}", rec.name, guest_path.display()),
                        );
                        Some(MountSpec::Bind(nai_protocol::BindMountSpec {
                            tag,
                            volume_name: Some(rec.name),
                            host_path: rec.path,
                            guest_path,
                            read_only,
                            uid: None,
                            gid: None,
                            cache: None,
                            xattr: nai_protocol::FsXattrMode::On,
                            copy_up: !read_only,
                        }))
                    } else if !rec.remote_layers.is_empty() {
                        // Lazy remote OverlayBD volume (`oci://`, `s3://`, `oss://`, `http(s)://`):
                        // zero pre-download; routes through `nai-storaged` SplitDaemon on VMM boot!
                        d.volume_name = Some(rec.name.clone());
                        d.source_path = PathBuf::from(&rec.remote_layers[0]);
                        d.overlaybd_lower_layers =
                            rec.remote_layers.iter().map(PathBuf::from).collect();
                        d.backend = Some(DiskBackendKind::OverlayBd);
                        if rec.mode == "ro" {
                            d.mode = nai_protocol::DiskMountMode::ReadOnly;
                        } else if d.mode == nai_protocol::DiskMountMode::Direct {
                            d.mode = nai_protocol::DiskMountMode::Cow;
                        }
                        // Remote volumes already contain formatted filesystems; never erase/copy-up!
                        d.fs_type = None;
                        d.copy_up = false;
                        let seed = format!(
                            "{}:{}",
                            rec.name,
                            d.guest_path
                                .as_ref()
                                .map(|p| p.display().to_string())
                                .unwrap_or_default()
                        );
                        d.id = nai_protocol::sanitize_disk_id(&rec.name, &seed);
                        None
                    } else {
                        d.volume_name = Some(rec.name.clone());
                        d.source_path = rec.path.clone();
                        if d.backend.is_none() {
                            d.backend = Some(if rec.format == "obd" {
                                DiskBackendKind::OverlayBd
                            } else {
                                DiskBackendKind::RawApfs
                            });
                        }
                        if rec.mode == "ro" && d.mode == nai_protocol::DiskMountMode::Direct {
                            d.mode = nai_protocol::DiskMountMode::ReadOnly;
                        } else if rec.format == "obd"
                            && d.mode == nai_protocol::DiskMountMode::Direct
                            && d.backend == Some(DiskBackendKind::OverlayBd)
                        {
                            d.mode = nai_protocol::DiskMountMode::Cow;
                        }
                        // Default blank writable block volumes to APFS so first mount auto-formats cleanly!
                        if d.fs_type.is_none() && d.mode != nai_protocol::DiskMountMode::ReadOnly {
                            d.fs_type = Some("apfs".to_string());
                        }
                        d.copy_up = d.mode != nai_protocol::DiskMountMode::ReadOnly;
                        let seed = format!(
                            "{}:{}",
                            rec.name,
                            d.guest_path
                                .as_ref()
                                .map(|p| p.display().to_string())
                                .unwrap_or_default()
                        );
                        d.id = nai_protocol::sanitize_disk_id(&rec.name, &seed);
                        None
                    }
                }
                MountSpec::Bind(_) => None,
            };
            if let Some(new_spec) = replacement {
                *m = new_spec;
            }
        }

        // Auto-attach anonymous `dir` volumes for any Dockerfile `VOLUME` declarations on the image
        // not already covered by an explicit caller mount!
        if let Some(image) = image {
            for vol_path in &image.runtime_config.volumes {
                let target = PathBuf::from(vol_path);
                let already_mounted = mounts.iter().any(|m| match m {
                    MountSpec::Bind(b) => b.guest_path == target,
                    MountSpec::Disk(d) => d.guest_path.as_ref() == Some(&target),
                });
                if already_mounted {
                    continue;
                }
                let rec = self.ensure_managed_volume(None, true, "dir")?;
                pending.names.push(rec.name.clone());
                let tag = nai_protocol::sanitize_virtiofs_tag(&rec.name, vol_path);
                mounts.push(MountSpec::Bind(nai_protocol::BindMountSpec {
                    tag,
                    volume_name: Some(rec.name),
                    host_path: rec.path,
                    guest_path: target,
                    read_only: false,
                    uid: None,
                    gid: None,
                    cache: None,
                    xattr: nai_protocol::FsXattrMode::On,
                    copy_up: true,
                }));
            }
        }

        Ok(pending)
    }

    /// Prune unreferenced managed volumes.
    /// - `all == false` (default, matching Docker Engine 23+): prune unreferenced anonymous volumes.
    /// - `all == true`: prune all unreferenced volumes (both anonymous and named).
    pub(crate) fn prune_volumes_inner(
        &self,
        all: bool,
        dry_run: bool,
    ) -> Result<nai_protocol::VolumePruneReport> {
        let (referenced_names, referenced_paths) = self.referenced_volume_names_and_paths();

        let candidates: Vec<VolumeRecord> = {
            let vols = self.volumes.lock();
            let mut list: Vec<VolumeRecord> = vols
                .values()
                .filter(|rec| {
                    let in_use = referenced_names.contains(&rec.name)
                        || referenced_paths.contains(&rec.path);
                    !in_use && (all || rec.anonymous)
                })
                .cloned()
                .collect();
            list.sort_by(|a, b| a.name.cmp(&b.name));
            list
        };

        let mut removed = Vec::with_capacity(candidates.len());
        let mut bytes_reclaimed = 0u64;
        for rec in &candidates {
            let actual_bytes = if rec.path.is_dir() {
                dir_size_recursive(&rec.path)
            } else {
                std::fs::metadata(&rec.path)
                    .map(|m| {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::MetadataExt;
                            let blocks = m.blocks().saturating_mul(512);
                            if blocks > 0 {
                                blocks
                            } else {
                                m.len()
                            }
                        }
                        #[cfg(not(unix))]
                        {
                            m.len()
                        }
                    })
                    .unwrap_or(0)
            };
            bytes_reclaimed = bytes_reclaimed.saturating_add(actual_bytes);
            removed.push(rec.name.clone());
        }

        if !dry_run && !candidates.is_empty() {
            {
                let mut vols = self.volumes.lock();
                for rec in &candidates {
                    vols.remove(&rec.name);
                }
            }
            self.persist_volumes()?;
            for rec in &candidates {
                remove_volume_backing_path(&rec.path);
            }
        }

        Ok(nai_protocol::VolumePruneReport {
            dry_run,
            volumes_removed: removed,
            bytes_reclaimed,
        })
    }

    async fn pause_vm(&self, vm_id: &str) -> Result<VmRecord> {
        let (state, control_sock) = {
            let vms = self.vms.lock();
            let entry = vms
                .get(vm_id)
                .with_context(|| format!("unknown vm_id {vm_id}"))?;
            (entry.record.state, entry.record.control_sock.clone())
        };
        if state == VmState::Paused {
            let vms = self.vms.lock();
            return Ok(Self::normalized_vm_record(vms.get(vm_id).unwrap()));
        }
        if state != VmState::Running {
            bail!("VM '{vm_id}' is not running (current state: {state:?})");
        }
        if !control_sock.exists() {
            bail!(
                "VM '{vm_id}' control socket {} is not available",
                control_sock.display()
            );
        }
        send_uds_rpc(&control_sock, "pause", json!({}))
            .await
            .with_context(|| format!("pause VM '{vm_id}' via control socket"))?;

        let mut vms = self.vms.lock();
        let entry = vms
            .get_mut(vm_id)
            .with_context(|| format!("unknown vm_id {vm_id}"))?;
        entry.record.state = VmState::Paused;
        let out = Self::normalized_vm_record(entry);
        drop(vms);
        self.persist_vms()?;
        self.events.emit(
            "vm.state_changed",
            "vm",
            vm_id,
            json!({ "vm_id": vm_id, "state": VmState::Paused }),
        );
        Ok(out)
    }

    async fn resume_vm(&self, vm_id: &str) -> Result<VmRecord> {
        let (state, control_sock) = {
            let vms = self.vms.lock();
            let entry = vms
                .get(vm_id)
                .with_context(|| format!("unknown vm_id {vm_id}"))?;
            (entry.record.state, entry.record.control_sock.clone())
        };
        if state == VmState::Running {
            let vms = self.vms.lock();
            return Ok(Self::normalized_vm_record(vms.get(vm_id).unwrap()));
        }
        if state != VmState::Paused {
            bail!("VM '{vm_id}' is not paused (current state: {state:?})");
        }
        if !control_sock.exists() {
            bail!(
                "VM '{vm_id}' control socket {} is not available",
                control_sock.display()
            );
        }
        send_uds_rpc(&control_sock, "resume", json!({}))
            .await
            .with_context(|| format!("resume VM '{vm_id}' via control socket"))?;

        let mut vms = self.vms.lock();
        let entry = vms
            .get_mut(vm_id)
            .with_context(|| format!("unknown vm_id {vm_id}"))?;
        entry.record.state = VmState::Running;
        let out = Self::normalized_vm_record(entry);
        drop(vms);
        self.persist_vms()?;
        self.events.emit(
            "vm.state_changed",
            "vm",
            vm_id,
            json!({ "vm_id": vm_id, "state": VmState::Running }),
        );
        Ok(out)
    }

    async fn stop_vm(&self, vm_id: &str, timeout_secs: u64, force: bool) -> Result<VmRecord> {
        let (state, dial_sock, control_sock) = {
            let vms = self.vms.lock();
            let entry = vms
                .get(vm_id)
                .with_context(|| format!("unknown vm_id {vm_id}"))?;
            (
                entry.record.state,
                entry.record.dial_sock.clone(),
                entry.record.control_sock.clone(),
            )
        };

        if !force
            && timeout_secs > 0
            && matches!(state, VmState::Running | VmState::Paused)
            && self.is_child_alive(vm_id)
        {
            // One budget covers both the shutdown request and teardown. An ACK
            // only means shutdown was requested, not that disks are closed.
            let graceful = async {
                let mut requested = false;
                if state == VmState::Running && dial_sock.exists() {
                    // Bound the agent probe so an unavailable guest leaves time for the VMM.
                    let response = tokio::time::timeout(
                        Duration::from_millis(1500),
                        push_agent_request(
                            &dial_sock,
                            json!({"op":"poweroff","timeout_secs":timeout_secs}),
                        ),
                    )
                    .await;
                    requested = matches!(response, Ok(Ok(reply)) if reply["ok"] == true);
                }
                if !requested && self.is_child_alive(vm_id) {
                    if control_sock.exists() {
                        if let Err(err) = send_uds_rpc(&control_sock, "shutdown", json!({})).await {
                            tracing::warn!(vm_id, %err, "VMM shutdown request failed");
                        }
                    } else if let Some(child) = self.children.lock().get(vm_id) {
                        // VMMs without a control socket use SIGTERM for graceful shutdown.
                        unsafe {
                            libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
                        }
                    }
                }
                self.wait_for_exit(vm_id).await;
            };
            let _ = tokio::time::timeout(Duration::from_secs(timeout_secs), graceful).await;
        }

        // Never detach a live child, even on error or task cancellation.
        let killed = {
            let mut children = self.children.lock();
            let Some(child) = children.get_mut(vm_id) else {
                return match state {
                    VmState::Created | VmState::Stopped => {
                        Ok(Self::normalized_vm_record(&self.vms.lock()[vm_id]))
                    }
                    VmState::Failed => {
                        anyhow::bail!("VMM previously failed; disk writeback was not confirmed. Check naiv logs {vm_id} --source vmm")
                    }
                    _ => {
                        anyhow::bail!("cannot confirm exit of VM {vm_id} without its child handle")
                    }
                };
            };
            let running = child.try_wait()?.is_none();
            if running {
                child.kill().context("failed to kill VMM")?;
            }
            running
        };
        // The graceful deadline has expired. Bound SIGKILL collection separately.
        let out = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(record) = self.collect_exit(vm_id, force && killed)? {
                    return Ok::<_, anyhow::Error>(record);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .context("could not confirm VMM exit after kill")??;
        if out.state == VmState::Failed {
            if killed {
                anyhow::bail!(
                    "VM shutdown timed out after {timeout_secs}s; disk writeback was not confirmed"
                );
            }
            anyhow::bail!("VMM exited uncleanly; disk writeback was not confirmed. Check naiv logs {vm_id} --source vmm");
        }
        Ok(out)
    }
}

/// Image pull behavior for `POST /v1/vms` on-demand OCI pulls.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum PullPolicyMode {
    #[default]
    Missing,
    Always,
    Never,
}

impl PullPolicyMode {
    pub(crate) fn parse_opt(raw: Option<&str>) -> Result<Self> {
        match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            None | Some("") | Some("missing") => Ok(Self::Missing),
            Some("always") => Ok(Self::Always),
            Some("never") => Ok(Self::Never),
            Some(other) => {
                bail!("invalid pull_policy '{other}' (expected missing, always, or never)")
            }
        }
    }
}

pub(crate) fn looks_like_oci_image_ref(s: &str) -> bool {
    let t = s.trim();
    !t.is_empty() && !t.contains(' ') && (t.contains('/') || t.contains('@'))
}

fn strip_oci_scheme_for_match(raw: &str) -> &str {
    let t = raw.trim();
    t.strip_prefix("oci+http://")
        .or_else(|| t.strip_prefix("oci://"))
        .or_else(|| t.strip_prefix("https://"))
        .or_else(|| t.strip_prefix("http://"))
        .unwrap_or(t)
}

/// Only failures here make the image's default cache stale. Explicit forks
/// validate the selected snapshot independently of today's image defaults.
pub(crate) fn validate_warm_snapshot(
    manifest: &SnapshotManifest,
    img: &ImageRecord,
    version: &str,
    hardware: &nai_protocol::Hardware,
    local_host_abi: &str,
    tools_digest: Option<&str>,
) -> std::result::Result<(), String> {
    if manifest.warm_version.as_deref() != Some(version) {
        return Err("warm version mismatch".into());
    }
    if manifest.machine_type != img.machine_type
        || !manifest.balloon
        || &manifest.hardware() != hardware
        || !manifest.memory_bytes.is_multiple_of(1024 * 1024)
    {
        return Err("default hardware mismatch".into());
    }
    if manifest.kernel_digest != img.lineage.kernel_digest {
        return Err("kernel_digest mismatch".into());
    }
    let expected_tools = (img.machine_type != nai_protocol::MachineType::Vphone600apV1)
        .then_some(tools_digest)
        .flatten();
    if manifest.tools_digest.as_deref() != expected_tools {
        return Err("tools_digest mismatch".into());
    }
    if manifest.schema_version != nai_protocol::SNAPSHOT_SCHEMA_VERSION {
        return Err(format!(
            "snapshot schema mismatch (snapshot={}, local={})",
            manifest.schema_version,
            nai_protocol::SNAPSHOT_SCHEMA_VERSION
        ));
    }
    if !manifest.published {
        return Err("snapshot is not published".to_string());
    }
    if let Some(ref snap_abi) = manifest.host_abi {
        if snap_abi != local_host_abi {
            return Err(format!(
                "host_abi mismatch (snapshot={snap_abi}, local={local_host_abi})"
            ));
        }
    }
    Ok(())
}

/// Request-specific overrides must never invalidate a shared default.
fn matches_request(
    manifest: &SnapshotManifest,
    img: &ImageRecord,
    config: &LaunchConfig,
) -> std::result::Result<(), String> {
    if manifest.hardware() != config.vm.hardware() {
        return Err("hardware mismatch".into());
    }
    // Enforce kernel_digest consistency: swapping an image's detached `kernel` OCI layer or
    // passing an explicit `--kernel-override` invalidates any warm snapshot from a different kernel.
    if matches!(&config.vm.machine, MachineConfig::VmappleV1 { assets, .. } if assets.kernel_override.is_some() && assets.kernel_override != img.kernel_path)
    {
        return Err("custom kernel_override requested".to_string());
    }
    let effective_kernel_digest = config
        .vm
        .kernel_digest
        .as_deref()
        .or(img.lineage.kernel_digest.as_deref());
    if manifest.kernel_digest.as_deref() != effective_kernel_digest {
        return Err(format!(
            "kernel_digest mismatch (snapshot={:?}, effective={:?})",
            manifest.kernel_digest, effective_kernel_digest
        ));
    }
    if config.runtime.tools_digest.is_some() && manifest.tools_digest != config.runtime.tools_digest
    {
        return Err(format!(
            "tools_digest mismatch (snapshot={:?}, current={:?})",
            manifest.tools_digest, config.runtime.tools_digest
        ));
    }
    if manifest.dax.is_some() && config.runtime.dax_mode == nai_protocol::DaxMode::Disabled {
        return Err(
            "warm snapshot requires Split-Mapping DAX, but --no-dax was requested".to_string(),
        );
    }
    if img.machine_type != manifest.machine_type
        || config.vm.machine.machine_type() != manifest.machine_type
    {
        return Err("snapshot machine mismatch".into());
    }
    if config.vm.storage.root.disk_backend != manifest.disk_artifact.backend {
        return Err(format!(
            "disk_backend mismatch (requested={:?}, snapshot={:?})",
            config.vm.storage.root.disk_backend, manifest.disk_artifact.backend
        ));
    }
    match &config.vm.machine {
        MachineConfig::NaiVirtArm64V1 {
            kernel_path,
            dtb_path,
            initrd_path,
            boot_args,
            root_uuid,
        } => {
            if root_uuid.is_some() {
                return Err("custom root_uuid requested".into());
            }
            if dtb_path.is_some() || initrd_path.is_some() {
                return Err("custom dtb/initrd override requested".to_string());
            }
            if img.kernel_path.as_ref() != Some(kernel_path) {
                return Err("custom DirectKernel kernel_path override requested".to_string());
            }
            if let Some(ref ba) = boot_args {
                if img.boot_args.as_deref() != Some(ba.as_str()) {
                    return Err("custom boot_args override requested".to_string());
                }
            }
        }
        MachineConfig::VmappleV1 {
            firmware_path,
            boot_args,
            assets,
            ecid,
        } => {
            if assets.aux_disk.is_some()
                || assets.local_policy_override.is_some()
                || assets.sfr_apticket_override.is_some()
                || (ecid.is_some() && *ecid != img.ecid)
            {
                return Err("custom Vmapple boot assets requested".into());
            }
            if !firmware_path.as_os_str().is_empty()
                && *firmware_path != nai_protocol::default_firmware_path()
            {
                return Err("custom firmware_path override requested".to_string());
            }
            if let Some(ref ba) = boot_args {
                if img.boot_args.as_deref() != Some(ba.as_str()) {
                    return Err("custom boot_args override requested".to_string());
                }
            }
        }
        MachineConfig::Vphone600apV1 {
            template_dir,
            boot_args,
            ecid,
            ..
        } => {
            if template_dir.is_some() || (ecid.is_some() && *ecid != img.ecid) {
                return Err("custom vphone boot assets requested".into());
            }
            if let Some(ref ba) = boot_args {
                if img.boot_args.as_deref() != Some(ba.as_str()) {
                    return Err("custom boot_args override requested".to_string());
                }
            }
        }
    }
    // Check direct mounts immediately; named/anonymous volume specs (`volume_name.is_some()`)
    // may resolve to `dir` virtio-fs mounts inside `fork_vm`, so only direct mounts are pre-checked here.
    let direct_mounts: Vec<MountSpec> = config
        .vm
        .storage
        .mounts()
        .iter()
        .filter(|m| match m {
            MountSpec::Disk(d) => d.volume_name.is_none(),
            MountSpec::Bind(_) => true,
        })
        .cloned()
        .collect();
    if manifest.balloon
        != config
            .runtime
            .memory_reclaim
            .mode
            .attaches_balloon_on_cold_boot()
    {
        return Err("balloon topology mismatch".into());
    }
    if !direct_mounts.is_empty() {
        let (effective, _) = reconcile_fork_mounts(&manifest.mount_slots, &direct_mounts)
            .map_err(|e| format!("mounts incompatible with snapshot mount_slots: {e}"))?;
        if available_slots(manifest, &effective) < config.vm.reserved_fs_slots {
            return Err("not enough reserved slots".into());
        }
    } else if available_slots(manifest, &[]) < config.vm.reserved_fs_slots {
        return Err("not enough reserved slots".into());
    }
    Ok(())
}

fn available_slots(manifest: &SnapshotManifest, mounts: &[MountSpec]) -> u8 {
    manifest
        .mount_slots
        .iter()
        .filter(|s| {
            s.kind == MountSlotKind::VirtioFs
                && s.reserved
                && !mounts
                    .iter()
                    .any(|m| matches!(m,MountSpec::Bind(b) if b.tag==s.tag_or_id))
        })
        .count() as u8
}

/// Child output is for the caller. Keep it out of HTTP classification and manager logs.
#[derive(Debug)]
pub(crate) struct VmFailure {
    pub(crate) summary: String,
    pub(crate) diagnostics: String,
}

impl VmFailure {
    fn summary(err: &anyhow::Error) -> String {
        match err.downcast_ref::<Self>() {
            Some(failure) => failure.summary.clone(),
            None => err.to_string(),
        }
    }
}

impl std::fmt::Display for VmFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}\n{}", self.summary, self.diagnostics)
    }
}

impl std::error::Error for VmFailure {}

/// Bound diagnostics to the current attempt, even after a restart.
pub(crate) fn log_tail(path: &std::path::Path, start: u64) -> std::io::Result<String> {
    const LIMIT: u64 = 8192;
    let mut file = std::fs::File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let offset = start.max(file.metadata()?.len().saturating_sub(LIMIT));
    file.seek(SeekFrom::Start(offset))?;
    let mut bytes = Vec::new();
    file.take(LIMIT).read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn safe_child_path(base: &std::path::Path, name: &str) -> Option<PathBuf> {
    if name.is_empty() || name == "." || name == ".." {
        return None;
    }
    let rel = std::path::Path::new(name);
    let mut components = rel.components();
    let first = components.next()?;
    if !matches!(first, std::path::Component::Normal(_)) || components.next().is_some() {
        return None;
    }
    Some(base.join(first.as_os_str()))
}

pub(crate) fn dir_size_recursive(dir: &std::path::Path) -> u64 {
    let mut total = 0u64;
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            if let Ok(md) = e.metadata() {
                if md.is_file() {
                    total += md.len();
                } else if md.is_dir() {
                    total += dir_size_recursive(&e.path());
                }
            }
        }
    }
    total
}

fn refresh_volume_display_size(mut rec: VolumeRecord) -> VolumeRecord {
    if rec.format == "dir" {
        rec.size_bytes = dir_size_recursive(&rec.path);
    }
    rec
}

fn remove_volume_backing_path(path: &std::path::Path) {
    if path.to_str().is_some_and(nai_protocol::is_remote_uri) {
        return;
    }
    if path.is_dir() {
        let _ = std::fs::remove_dir_all(path);
    } else if path.exists() {
        let _ = std::fs::remove_file(path);
    }
}

/// Package a local host directory into a raw GPT+APFS disk image via macOS `hdiutil create -fs APFS
/// -srcfolder` (rootless, zero FSKit), then either keep it as `.raw` or import it into a compressed
/// `.zstd.obd` OverlayBD layer via `nai_storage::import_raw_to_layer`.
pub(crate) fn package_dir_to_apfs_volume(
    src_dir: &std::path::Path,
    dst_path: &std::path::Path,
    ext: &str,
    vol_name: &str,
    explicit_size_bytes: Option<u64>,
) -> Result<u64> {
    if let Some(parent) = dst_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let clean_volname: String = vol_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(32)
        .collect();
    let clean_volname = if clean_volname.is_empty() {
        "NAI_VOL".to_string()
    } else {
        clean_volname
    };

    let tmp_dir = tempfile::tempdir()?;
    let tmp_dmg = tmp_dir.path().join("vol.dmg");
    let mut cmd = std::process::Command::new("/usr/bin/hdiutil");
    cmd.args(["create", "-fs", "APFS", "-volname", &clean_volname])
        .arg("-srcfolder")
        .arg(src_dir)
        .args(["-format", "UDRW", "-ov"]);
    if let Some(sz) = explicit_size_bytes {
        // hdiutil accepts `<N>b` for exact byte size (rounded up to sector boundary)
        cmd.arg("-size").arg(format!("{sz}b"));
    }
    cmd.arg(&tmp_dmg);
    let out = cmd
        .output()
        .context("invoke /usr/bin/hdiutil create -fs APFS -srcfolder")?;
    if !out.status.success() {
        bail!(
            "hdiutil create from '{}' failed: {}{}",
            src_dir.display(),
            String::from_utf8_lossy(&out.stdout).trim(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }

    let raw_size = std::fs::metadata(&tmp_dmg)?.len();
    if ext == "obd" {
        let _ = std::fs::remove_file(dst_path);
        let vsize =
            nai_storage::import_raw_to_layer(&tmp_dmg, dst_path, "zstd").with_context(|| {
                format!("import APFS volume into OverlayBD '{}'", dst_path.display())
            })?;
        Ok(vsize)
    } else {
        let _ = std::fs::remove_file(dst_path);
        match std::fs::rename(&tmp_dmg, dst_path) {
            Ok(()) => {}
            Err(_) => {
                std::fs::copy(&tmp_dmg, dst_path)?;
            }
        }
        Ok(raw_size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nai_protocol::{Devices, DiskSnapshotArtifact, SnapshotCommitMode, SnapshotManifest};

    fn test_state(tmp: &tempfile::TempDir) -> Arc<ManagerState> {
        use std::os::unix::fs::PermissionsExt;
        let vmm = tmp.path().join("vmm");
        std::fs::write(
            &vmm,
            "#!/bin/sh\nprintf READY >&0\ndd bs=2 count=1 >/dev/null 2>/dev/null\n",
        )
        .unwrap();
        std::fs::set_permissions(&vmm, std::fs::Permissions::from_mode(0o700)).unwrap();
        ManagerState::new(
            tmp.path().to_path_buf(),
            "127.0.0.1:0".parse().unwrap(),
            None,
            None,
        )
        .unwrap()
        .with_vmm_bin(vmm)
    }

    async fn call(st: &Arc<ManagerState>, method: &str, params: Value) -> RpcResponse {
        st.handle_rpc(RpcRequest {
            id: 1,
            method: method.to_string(),
            params,
        })
        .await
    }

    fn dummy_launch_config(data_dir: &std::path::Path, id: &str, image: &str) -> LaunchConfig {
        let run_dir = data_dir.join("run").join(id);
        LaunchConfig {
            disk_parent: None,
            restore: false,
            image: None,
            vm_id: id.to_string(),
            name: id.to_string(),
            image_id: Some(image.to_string()),

            labels: BTreeMap::new(),
            vm: nai_protocol::VmConfig {
                devices: Devices::default(),
                machine: MachineConfig::VmappleV1 {
                    firmware_path: PathBuf::from("/tmp/ambrosia.bin"),
                    boot_args: None,
                    ecid: None,
                    assets: Default::default(),
                },
                cpus: 4,
                memory_mib: 4096,
                network_interfaces: nai_protocol::default_network_interfaces(),
                storage: nai_protocol::Storage::new(
                    nai_protocol::RootDrive {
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
            runtime: nai_protocol::RuntimeConfig {
                networks: vec![],
                network_mode: NetworkMode::DynamicProxy,
                network_policy: Default::default(),
                network_airgapped: false,
                always_denied_cidrs: vec![],
                serial_log: Some(run_dir.join("serial.log")),
                control_sock: run_dir.join(format!("vm-{id}.ctrl.sock")),
                dial_sock: default_dial_sock_path(&run_dir, id),
                vsock_sock: None,
                inherited_lease_fds: vec![],
                ports: vec![PortMapping::parse_docker_spec("18080:8080").unwrap()],
                camera: None,
                camera_label: None,
                vcpu_scheduling: Default::default(),
                memory_reclaim: Default::default(),
                tools_dir: None,
                tools_digest: None,
                dax_mode: nai_protocol::DaxMode::Auto,
                dax_file: None,
            },
        }
    }

    #[tokio::test]
    async fn lifecycle_changes_are_busy_until_start_completes() {
        let tmp = tempfile::tempdir().unwrap();
        let st = test_state(&tmp);
        let cfg = dummy_launch_config(tmp.path(), "booting", "demo");
        st.dispatch_rpc("create_vm", json!({"config": cfg}))
            .await
            .unwrap();
        let params = json!({"vm_id": "booting", "force": true});
        let start = st.dispatch_rpc("start_vm", params.clone());
        tokio::pin!(start);
        // Poll start once, then leave it suspended at the READY handshake.
        tokio::select! {
            biased;
            result = &mut start => panic!("unexpected synchronous startup: {result:?}"),
            _ = std::future::ready(()) => {}
        }
        for method in ["stop_vm", "pause_vm", "resume_vm", "delete_vm"] {
            let err = st.dispatch_rpc(method, params.clone()).await.unwrap_err();
            assert_eq!(err.to_string(), "VM booting is busy", "{method}");
        }
        let err = st
            .create_vm_snapshot("booting", json!({}))
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "VM booting is busy");
        assert!(st.reserve_vm("other").is_ok());
        assert_eq!(start.await.unwrap()["state"], "running");
        let stopped = st.dispatch_rpc("stop_vm", params).await.unwrap();
        assert_eq!(stopped["state"], "stopped");
    }

    #[tokio::test]
    async fn both_backends_capture_stdout_and_stderr_per_vm() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let phone = tmp.path().join("phone");
        let st = test_state(&tmp).with_vmm_vphone_bin(phone.clone());
        let vmm = tmp.path().join("vmm");
        std::fs::write(
            &vmm,
            r#"#!/bin/sh
case "$0" in */phone) id=ios ;; *) id=mac ;; esac
echo "stdout-$id"
echo "stderr-$id" >&2
printf READY >&0
dd bs=2 count=1 >/dev/null 2>/dev/null
if [ "$id" = ios ]; then printf STARTED >&0; fi
exec /bin/sleep 30
"#,
        )?;
        std::fs::copy(vmm, phone)?;
        for id in ["mac", "ios"] {
            let mut cfg = dummy_launch_config(tmp.path(), id, "demo");
            if id == "ios" {
                cfg.vm.machine = serde_json::from_value(
                    json!({"kind":"vphone600ap-v1","template_dir":tmp.path()}),
                )?;
            }
            st.dispatch_rpc("create_vm", json!({"config":cfg})).await?;
        }
        tokio::try_join!(
            st.dispatch_rpc("start_vm", json!({"vm_id":"mac"})),
            st.dispatch_rpc("start_vm", json!({"vm_id":"ios"})),
        )?;
        for (id, other) in [("mac", "ios"), ("ios", "mac")] {
            st.dispatch_rpc("stop_vm", json!({"vm_id":id,"force":true}))
                .await?;
            let log = std::fs::read_to_string(tmp.path().join("run").join(id).join("vmm.log"))?;
            for stream in ["stdout", "stderr"] {
                assert!(log.contains(&format!("{stream}-{id}")), "{log}");
                assert!(!log.contains(&format!("{stream}-{other}")), "{log}");
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn failed_first_start_can_retry_without_losing_builder_scratch() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let st = test_state(&tmp);
        let cfg = dummy_launch_config(tmp.path(), "retry", "demo");
        let dir = tmp.path().join("run/retry");
        std::fs::create_dir_all(dir.join("build-scratch"))?;
        std::fs::write(dir.join("vmm.log"), b"previous attempt\n")?;
        st.dispatch_rpc("create_vm", json!({"config":cfg})).await?;
        let vmm = tmp.path().join("vmm");
        let working = std::fs::read(&vmm)?;
        std::fs::write(
            &vmm,
            r#"#!/bin/sh
mkdir "$(dirname "$0")/run/retry/root-upper"
echo "before-ready diagnostic" >&2
exit 1
"#,
        )?;
        let params = json!({"vm_id":"retry"});
        let err = st
            .dispatch_rpc("start_vm", params.clone())
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("before-ready diagnostic"), "{err}");
        assert!(!err.contains("previous attempt"));
        assert!(!dir.join("root-upper").exists());
        assert!(dir.join("build-scratch").exists());
        std::fs::write(vmm, working)?;
        st.dispatch_rpc("start_vm", params).await?;
        let log = std::fs::read_to_string(dir.join("vmm.log"))?;
        assert!(log.contains("previous attempt") && log.contains("before-ready diagnostic"));
        assert_eq!(log.matches("--- start vm_id=retry").count(), 2);
        st.dispatch_rpc("stop_vm", json!({"vm_id":"retry","force":true}))
            .await?;
        Ok(())
    }

    #[tokio::test]
    async fn new_vm_rejects_orphan_disks_and_rolls_back_anonymous_volumes() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let st = test_state(&tmp);
        let cfg = dummy_launch_config(tmp.path(), "fresh", "demo");
        let dir = tmp.path().join("run/fresh");
        std::fs::create_dir_all(&dir)?;
        for name in PRIVATE_DISKS {
            let path = dir.join(name);
            std::fs::write(&path, b"orphan")?;
            let err = st
                .dispatch_rpc("create_vm", json!({"config":cfg}))
                .await
                .unwrap_err();
            assert!(err.to_string().contains("existing private disk"));
            assert_eq!(std::fs::read(&path)?, b"orphan");
            std::fs::remove_file(path)?;
        }
        let image = nai_protocol::ResolvedImage {
            digest: None,
            root_path: Default::default(),
            storage_block_size: None,
            startup_manifest_path: None,
            runtime_config: nai_protocol::ImageRuntimeConfig {
                volumes: vec!["/work".into()],
                ..Default::default()
            },
        };
        let named = st.ensure_managed_volume(Some("keep"), false, "dir")?;
        let pending = st.resolve_and_attach_volumes(&mut vec![], Some(&image))?;
        let path = st.volumes.lock()[&pending.names[0]].path.clone();
        assert!(path.exists());
        drop(pending);
        assert!(!path.exists());
        assert!(named.path.exists());
        assert_eq!(st.volumes.lock().len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn vm_and_image_crud_and_reference_checks() {
        let tmp = tempfile::tempdir().unwrap();
        let st = test_state(&tmp);

        // Register an image
        let img_dir = tmp.path().join("images").join("demo:v1");
        std::fs::create_dir_all(&img_dir).unwrap();
        let root_file = img_dir.join("base.obd");
        std::fs::write(&root_file, b"demo").unwrap();
        let img = ImageRecord {
            content_version: None,
            name: "demo:v1".to_string(),
            backend: DiskBackendKind::OverlayBd,
            root_path: root_file.clone(),
            layers: vec![root_file],
            layer_refs: Vec::new(),
            aux_path: None,
            aux_digest: None,
            storage_block_size: None,
            storage_prefetch: None,
            startup_manifest_path: None,
            startup_manifest_digest: None,
            ecid: None,
            kernel_path: None,
            lineage: Default::default(),
            boot_args: None,
            oci_reference: None,
            oci_digest: None,
            devices: Default::default(),
            kind: Default::default(),
            rootfs_fs: Default::default(),
            machine_type: Default::default(),
            runtime_config: Default::default(),
            recommend: None,
            warm_snapshot_id: None,
            build_provenance: None,
            virtual_size: 4096,
            created_at_unix_ms: 1,
        };
        let r = call(&st, "register_image", json!({ "record": img })).await;
        assert!(r.error.is_none(), "{:?}", r.error);

        // A stale digest must fail even on a dedup hit.
        let registered = st.find_image_record("demo:v1").unwrap();
        let d = registered.layer_refs[0].digest().unwrap();
        let wrong = img_dir.join("wrong");
        std::fs::write(&wrong, b"wrong").unwrap();
        for digest in [d.to_string(), format!("sha256:{}", "0".repeat(64))] {
            let mut bad = registered.clone();
            bad.name = "bad".into();
            bad.layer_refs = vec![nai_protocol::LayerRef::Local {
                path: wrong.clone(),
                digest: Some(digest),
                size_bytes: None,
            }];
            let err = st
                .dispatch_rpc("register_image", json!({"record":bad}))
                .await
                .unwrap_err();
            assert!(err.to_string().contains("digest mismatch"));
            assert!(st.find_image_record("bad").is_none());
        }
        assert!(!nai_build::BlobStore::new(tmp.path()).exists(&"0".repeat(64)));

        // Create VM referencing demo:v1
        let cfg = dummy_launch_config(tmp.path(), "vm-1", "demo:v1");
        let r = call(&st, "create_vm", json!({ "config": cfg })).await;
        assert!(r.error.is_none(), "{:?}", r.error);

        let frozen = st.vms.lock()["vm-1"].config.clone();
        let layer = &frozen.vm.storage.root.overlaybd_lower_layers[0];
        std::fs::write(img_dir.join("base.obd"), b"changed").unwrap();
        assert_eq!(std::fs::read(layer).unwrap(), b"demo");
        assert!(frozen.image.as_ref().unwrap().digest.is_some());

        // Duplicate create must fail
        let dup = call(&st, "create_vm", json!({ "config": cfg })).await;
        assert!(dup.error.is_some());

        // Inspect VM returns record + config
        let insp = call(&st, "inspect_vm", json!({ "vm_id": "vm-1" })).await;
        assert!(insp.error.is_none());
        let val = insp.result.unwrap();
        assert_eq!(val["record"]["image_id"], "demo:v1");
        assert_eq!(val["record"]["ports"][0]["host_port"], 18080);

        // Deleting referenced image without force fails
        let r = call(&st, "delete_image", json!({ "image_id": "demo:v1" })).await;
        assert!(r.error.is_some());
        assert!(r.error.unwrap().message.contains("vm-1"));

        // Delete VM succeeds and removes run dir
        let r = call(&st, "delete_vm", json!({ "vm_id": "vm-1" })).await;
        assert!(r.error.is_none());
        assert!(!tmp.path().join("run").join("vm-1").exists());

        // Now deleting image succeeds and removes image dir
        let r = call(&st, "delete_image", json!({ "image_id": "demo:v1" })).await;
        assert!(r.error.is_none());
        assert!(!img_dir.exists());
    }

    #[tokio::test]
    async fn snapshot_delete_and_dry_run_gc_and_volumes_and_df() {
        let tmp = tempfile::tempdir().unwrap();
        let st = test_state(&tmp);

        let manifest = SnapshotManifest {
            image: None,
            balloon: true,
            machine: nai_protocol::MachineConfig::VmappleV1 {
                firmware_path: Default::default(),
                boot_args: None,
                ecid: None,
                assets: Default::default(),
            },
            warm_version: None,
            schema_version: nai_protocol::SNAPSHOT_SCHEMA_VERSION,
            network_interfaces: nai_protocol::default_network_interfaces(),
            snapshot_id: "snap-1".to_string(),
            name: "snap-1".to_string(),
            parent_id: None,
            layer_depth: 0,
            commit_state: SnapshotCommitMode::Sealed,
            published: true,
            durable: false,
            boot_session_uuid: "boot-1".to_string(),
            created_at_unix_ms: 1,
            devices: Devices::default(),
            cpus: 4,
            memory_bytes: 4 * 1024 * 1024 * 1024,
            page_size: 16384,
            ram_file: "ram.base".to_string(),
            ranges_file: None,
            aux_file: None,
            vmstate_file: "vmstate.bin".to_string(),
            disk_artifact: DiskSnapshotArtifact {
                backend: DiskBackendKind::OverlayBd,
                relative_path: "disk.obd".to_string(),
                virtual_size: 4096,
                logical_block_size: 4096,
                sha256: None,
                base_lower_layers: vec![],
            },
            sha256_digests: BTreeMap::new(),
            data_disks: vec![],
            mount_slots: vec![],
            host_abi: Some(nai_protocol::current_host_abi()),
            kernel_digest: None,
            tools_digest: None,
            dax: None,
            machine_type: Default::default(),
        };
        st.snapshots
            .publish_snapshot(&manifest, SnapshotCommitMode::Sealed)
            .unwrap();

        // Inspect snapshot
        let insp = call(&st, "inspect_snapshot", json!({ "snapshot_id": "snap-1" })).await;
        assert!(insp.error.is_none());
        assert_eq!(insp.result.unwrap()["leased"], false);

        // Dry-run GC keeps snapshot on disk
        let dry = call(&st, "gc_snapshots", json!({ "dry_run": true })).await;
        assert!(dry.error.is_none());
        assert_eq!(dry.result.unwrap()["dry_run"], true);
        assert!(st.snapshots.snapshot_dir("snap-1").exists());

        // Delete snapshot removes it
        let del = call(&st, "delete_snapshot", json!({ "snapshot_id": "snap-1" })).await;
        assert!(del.error.is_none());
        assert!(!st.snapshots.snapshot_dir("snap-1").exists());

        // Managed volume CRUD
        let v = call(
            &st,
            "create_volume",
            json!({ "name": "cache-vol", "size_bytes": 4096, "format": "raw", "mode": "exclusive" }),
        )
        .await;
        assert!(v.error.is_none(), "{:?}", v.error);
        let list = call(&st, "list_volumes", json!({})).await;
        assert_eq!(list.result.unwrap().as_array().unwrap().len(), 1);
        let df = call(&st, "system_df", json!({})).await;
        assert!(df.error.is_none());
        assert_eq!(
            df.result.unwrap()["categories"].as_array().unwrap().len(),
            5
        );
        let dv = call(&st, "delete_volume", json!({ "name": "cache-vol" })).await;
        assert!(dv.error.is_none());
        assert!(!tmp.path().join("volumes").join("cache-vol.raw").exists());
    }

    #[tokio::test]
    async fn tag_image_preserves_shared_files_and_pause_resume_stop_work() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let tmp = tempfile::tempdir().unwrap();
        let st = test_state(&tmp);

        // Register base image and tag an alias
        let img_dir = tmp.path().join("images").join("base-v1");
        std::fs::create_dir_all(&img_dir).unwrap();
        let root_file = img_dir.join("base.obd");
        std::fs::write(&root_file, b"image-bytes").unwrap();
        let img = ImageRecord {
            content_version: None,
            name: "base-v1".to_string(),
            backend: DiskBackendKind::OverlayBd,
            root_path: root_file.clone(),
            layers: vec![root_file.clone()],
            layer_refs: Vec::new(),
            aux_path: None,
            aux_digest: None,
            storage_block_size: None,
            storage_prefetch: None,
            startup_manifest_path: None,
            startup_manifest_digest: None,
            ecid: None,
            kernel_path: None,
            lineage: Default::default(),
            boot_args: None,
            oci_reference: None,
            oci_digest: None,
            devices: Default::default(),
            kind: Default::default(),
            rootfs_fs: Default::default(),
            machine_type: Default::default(),
            runtime_config: Default::default(),
            recommend: None,
            warm_snapshot_id: None,
            build_provenance: None,
            virtual_size: 4096,
            created_at_unix_ms: 1,
        };
        assert!(call(&st, "register_image", json!({ "record": img }))
            .await
            .error
            .is_none());

        let tagged = call(
            &st,
            "tag_image",
            json!({ "source": "base-v1", "target": "registry.example.com/nai/demo:v1" }),
        )
        .await;
        assert!(tagged.error.is_none(), "{:?}", tagged.error);
        assert_eq!(
            tagged.result.unwrap()["oci_reference"],
            "registry.example.com/nai/demo:v1"
        );

        // Deleting base-v1 must NOT delete shared files on disk while alias exists!
        assert!(call(&st, "delete_image", json!({ "image_id": "base-v1" }))
            .await
            .error
            .is_none());
        assert!(root_file.exists(), "shared image file must survive untag");

        // Create VM and spin up a mock VMM child + control socket to verify pause/resume/graceful stop
        let cfg = dummy_launch_config(tmp.path(), "vm-live", "registry.example.com/nai/demo:v1");
        assert!(call(&st, "create_vm", json!({ "config": cfg.clone() }))
            .await
            .error
            .is_none());

        // Closing stdin lets the mock VMM exit successfully on shutdown.
        let child = Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let child_pid = child.id();
        st.children.lock().insert("vm-live".to_string(), child);
        {
            let mut vms = st.vms.lock();
            let v = vms.get_mut("vm-live").unwrap();
            v.record.state = VmState::Running;
            v.record.pid = Some(child_pid);
        }

        // Mock control socket serving pause / resume / status / shutdown
        let ctrl_path = cfg.runtime.control_sock.clone();
        let paused_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let paused_clone = Arc::clone(&paused_flag);
        let shutdown_called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let shutdown_clone = Arc::clone(&shutdown_called);
        let manager = Arc::clone(&st);
        let listener = UnixListener::bind(&ctrl_path).unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let pf = Arc::clone(&paused_clone);
                let sf = Arc::clone(&shutdown_clone);
                let manager = Arc::clone(&manager);
                tokio::spawn(async move {
                    let mut br = BufReader::new(stream);
                    let mut line = String::new();
                    if br.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let req: RpcRequest = serde_json::from_str(line.trim()).unwrap();
                    let resp = match req.method.as_str() {
                        "pause" => {
                            pf.store(true, std::sync::atomic::Ordering::SeqCst);
                            RpcResponse::ok(req.id, json!({ "paused": true }))
                        }
                        "resume" => {
                            pf.store(false, std::sync::atomic::Ordering::SeqCst);
                            RpcResponse::ok(req.id, json!({ "paused": false }))
                        }
                        "status" => RpcResponse::ok(
                            req.id,
                            json!({ "running": true, "paused": pf.load(std::sync::atomic::Ordering::SeqCst) }),
                        ),
                        "shutdown" => {
                            sf.store(true, std::sync::atomic::Ordering::SeqCst);
                            manager
                                .children
                                .lock()
                                .get_mut("vm-live")
                                .unwrap()
                                .stdin
                                .take();
                            RpcResponse::ok(req.id, json!({ "ok": true }))
                        }
                        _ => RpcResponse::err(req.id, -32601, "unknown"),
                    };
                    let mut out = serde_json::to_vec(&resp).unwrap();
                    out.push(b'\n');
                    let _ = br.into_inner().write_all(&out).await;
                });
            }
        });

        let p = call(&st, "pause_vm", json!({ "vm_id": "vm-live" })).await;
        assert!(p.error.is_none(), "{:?}", p.error);
        assert_eq!(p.result.unwrap()["state"], "paused");
        assert!(paused_flag.load(std::sync::atomic::Ordering::SeqCst));

        let r = call(&st, "resume_vm", json!({ "vm_id": "vm-live" })).await;
        assert!(r.error.is_none(), "{:?}", r.error);
        assert_eq!(r.result.unwrap()["state"], "running");
        assert!(!paused_flag.load(std::sync::atomic::Ordering::SeqCst));

        let stopped = call(
            &st,
            "stop_vm",
            json!({ "vm_id": "vm-live", "timeout_secs": 3, "force": false }),
        )
        .await;
        assert!(stopped.error.is_none(), "{:?}", stopped.error);
        assert_eq!(stopped.result.unwrap()["state"], "stopped");
        assert!(
            shutdown_called.load(std::sync::atomic::Ordering::SeqCst),
            "graceful stop should invoke VMM shutdown RPC before SIGKILL"
        );
    }

    #[test]
    fn safe_child_path_blocks_traversal() {
        let base = std::path::Path::new("/tmp/nai/run");
        assert!(safe_child_path(base, "vm-1").is_some());
        assert!(safe_child_path(base, "naios:26.5-core").is_some());
        assert!(safe_child_path(base, "").is_none());
        assert!(safe_child_path(base, "..").is_none());
        assert!(safe_child_path(base, "../etc").is_none());
        assert!(safe_child_path(base, "/abs").is_none());
        assert!(safe_child_path(base, "a/b").is_none());
    }

    #[test]
    fn image_recommendations_yield_to_explicit_resources() {
        let r = nai_protocol::ImageRecommendConfig {
            cpus: Some(2),
            memory_mb: Some(1024),
        };
        let (d, c, m) = resolve_image_hardware(
            nai_protocol::MachineType::NaiVirtArm64V1,
            &Devices::default(),
            Some(&r),
            Some(3),
            None,
            &[],
        )
        .unwrap();
        assert_eq!((d.is_empty(), c, m), (true, 3, 1024));
    }

    #[test]
    fn image_limits_bound_recommendations_only() {
        let l = nai_build::BuildResourceLimits::host_default();
        let rec = nai_protocol::ImageRecommendConfig {
            cpus: Some(l.max_cpus + 1),
            memory_mb: Some(l.max_memory_mib + 1),
        };
        let resolve = |c, m| {
            resolve_image_hardware(
                Default::default(),
                &Devices::default(),
                Some(&rec),
                c,
                m,
                &[],
            )
        };
        let (_, c, m) = resolve(None, None).unwrap();
        assert_eq!((c, m), (l.max_cpus, l.max_memory_mib));
        assert_eq!(resolve(Some(1), None).unwrap().1, 1);
        assert!(resolve(Some(c + 1), None).is_err());
        assert!(resolve(None, Some(m + 1)).is_err());
    }

    #[test]
    fn matches_request_checks_abi_geometry_boot_and_mounts() {
        let local_abi = "macos-aarch64-cpu6f5129ac-25F71";
        let mut manifest = SnapshotManifest {
            image: None,
            balloon: true,
            machine: nai_protocol::MachineConfig::VmappleV1 {
                firmware_path: Default::default(),
                boot_args: None,
                ecid: None,
                assets: Default::default(),
            },
            warm_version: Some("current".into()),
            schema_version: nai_protocol::SNAPSHOT_SCHEMA_VERSION,
            network_interfaces: nai_protocol::default_network_interfaces(),
            snapshot_id: "warm-1".to_string(),
            name: "warm-1".to_string(),
            parent_id: None,
            layer_depth: 0,
            commit_state: SnapshotCommitMode::Sealed,
            published: true,
            durable: false,
            boot_session_uuid: "boot-1".to_string(),
            created_at_unix_ms: 1,
            devices: Devices::default(),
            cpus: 4,
            memory_bytes: 4096 * 1024 * 1024,
            page_size: 16384,
            ram_file: "ram.base".to_string(),
            ranges_file: None,
            aux_file: None,
            vmstate_file: "vmstate.bin".to_string(),
            disk_artifact: DiskSnapshotArtifact {
                backend: DiskBackendKind::OverlayBd,
                relative_path: "disk.obd".to_string(),
                virtual_size: 4096,
                logical_block_size: 4096,
                sha256: None,
                base_lower_layers: vec![],
            },
            sha256_digests: BTreeMap::new(),
            data_disks: vec![],
            mount_slots: vec![nai_protocol::SnapshotMountSlot {
                dev_index: 8,
                kind: MountSlotKind::VirtioFs,
                tag_or_id: "nai-slot-0".to_string(),
                host_path: None,
                guest_path: None,
                capacity_bytes: None,
                read_only: true,
                reserved: true,
                mode: None,
                snapshot_disk: false,
                backend: None,
                fs_type: None,
                uid: None,
                gid: None,
                no_owners: false,
                cache: None,
                xattr: nai_protocol::FsXattrMode::NoQuarantine,
            }],
            host_abi: Some(local_abi.to_string()),
            kernel_digest: None,
            tools_digest: None,
            dax: None,
            machine_type: Default::default(),
        };
        let img = ImageRecord {
            content_version: None,
            name: "app:v1".to_string(),
            backend: DiskBackendKind::OverlayBd,
            root_path: PathBuf::from("/tmp/base.obd"),
            layers: vec![],
            layer_refs: vec![],
            aux_path: None,
            aux_digest: None,
            storage_block_size: None,
            storage_prefetch: None,
            startup_manifest_path: None,
            startup_manifest_digest: None,
            ecid: None,
            kernel_path: None,
            lineage: Default::default(),
            boot_args: None,
            oci_reference: None,
            oci_digest: None,
            devices: Devices::default(),
            kind: nai_protocol::ImageKind::System,
            rootfs_fs: nai_protocol::RootfsFsKind::Apfs,
            machine_type: nai_protocol::MachineType::VmappleV1,
            runtime_config: Default::default(),
            recommend: None,
            warm_snapshot_id: Some("warm-1".to_string()),
            build_provenance: None,
            virtual_size: 4096,
            created_at_unix_ms: 1,
        };
        let mut cfg = dummy_launch_config(std::path::Path::new("/tmp"), "vm-warm-check", "app:v1");
        cfg.vm.machine = MachineConfig::VmappleV1 {
            firmware_path: nai_protocol::default_firmware_path(),
            boot_args: None,
            ecid: None,
            assets: Default::default(),
        };
        cfg.vm.cpus = 4;
        cfg.vm.memory_mib = 4096;

        cfg.vm.reserved_fs_slots = 2;
        assert!(matches_request(&manifest, &img, &cfg).is_err());
        cfg.vm.reserved_fs_slots = 0;
        cfg.runtime.memory_reclaim.mode = nai_protocol::MemoryReclaimMode::None;
        assert!(matches_request(&manifest, &img, &cfg).is_err());
        cfg.runtime.memory_reclaim.mode = nai_protocol::MemoryReclaimMode::Auto;
        let mut native = img.clone();
        native.machine_type = nai_protocol::MachineType::NaiVirtArm64V1;
        native.kernel_path = Some("stock.kc".into());
        native.boot_args = Some("serial=3".into());
        assert!(matches!(
            image_machine(&native, Default::default()).unwrap(),
            MachineConfig::NaiVirtArm64V1 { kernel_path, boot_args, .. }
                if kernel_path == PathBuf::from("stock.kc") && boot_args.as_deref() == Some("serial=3")
        ));
        assert!(validate_image_machine(&cfg.vm.machine, &native).is_err());
        assert!(image_machine(
            &native,
            nai_protocol::ImageBootOptions {
                firmware_path: Some("ambrosia.bin".into()),
                ..Default::default()
            }
        )
        .is_err());
        assert!(image_machine(
            &img,
            nai_protocol::ImageBootOptions {
                kernel_path: Some("direct.kc".into()),
                ..Default::default()
            }
        )
        .is_err());

        // 1. Clean default match -> Ok
        assert!(matches_request(&manifest, &img, &cfg).is_ok());

        validate_snapshot_request(&manifest, &json!({"cpus":manifest.cpus})).unwrap();
        for request in [
            json!({"cpus":8}),
            json!({"memory_mib":16}),
            json!({"gpu":true}),
            json!({"display":true}),
            json!({"camera":"host"}),
            json!({"kernel":"/other"}),
            json!({"boot_args":"-v"}),
        ] {
            assert!(
                validate_snapshot_request(&manifest, &request).is_err(),
                "{request}"
            );
        }
        manifest.network_interfaces.clear();
        let mismatch = matches_request(&manifest, &img, &cfg).unwrap_err();
        assert!(mismatch.contains("hardware mismatch"));
        manifest.network_interfaces = cfg.vm.network_interfaces.clone();

        let hardware = cfg.vm.hardware();
        let validate = |m: &SnapshotManifest| {
            validate_warm_snapshot(m, &img, "current", &hardware, local_abi, None)
        };
        validate(&manifest).unwrap();
        manifest.schema_version -= 1;
        assert!(validate(&manifest).is_err());
        manifest.schema_version = nai_protocol::SNAPSHOT_SCHEMA_VERSION;
        manifest.warm_version = Some("old".into());
        assert!(validate(&manifest).is_err());
        manifest.warm_version = Some("current".into());

        // 1b. Custom firmware_path override -> Err
        cfg.vm.machine = MachineConfig::VmappleV1 {
            firmware_path: PathBuf::from("/tmp/custom-ambrosia.bin"),
            boot_args: None,
            ecid: None,
            assets: Default::default(),
        };
        let err = matches_request(&manifest, &img, &cfg).unwrap_err();
        assert!(err.contains("firmware_path"), "got: {err}");
        cfg.vm.machine = MachineConfig::VmappleV1 {
            firmware_path: nai_protocol::default_firmware_path(),
            boot_args: None,
            ecid: None,
            assets: Default::default(),
        };

        // 2. Host ABI mismatch -> Err
        manifest.host_abi = Some("macos-aarch64-cpu1b588bb3-24A335".to_string());
        let err = validate(&manifest).unwrap_err();
        assert!(err.contains("host_abi mismatch"), "got: {err}");
        manifest.host_abi = Some(local_abi.to_string());

        // Recommendations and defaults must be just as binding as explicit overrides.
        cfg.vm.cpus = 8;
        validate(&manifest).unwrap();
        let err = matches_request(&manifest, &img, &cfg).unwrap_err();
        assert!(err.contains("hardware mismatch"), "got: {err}");
        cfg.vm.cpus = 4;

        // 4. Explicit --memory mismatch -> Err
        cfg.vm.memory_mib = 8192;
        let err = matches_request(&manifest, &img, &cfg).unwrap_err();
        assert!(err.contains("hardware mismatch"), "got: {err}");
        cfg.vm.memory_mib = 4096;

        // 5. Device mismatch -> Err
        cfg.vm.devices = Devices::desktop();
        let err = matches_request(&manifest, &img, &cfg).unwrap_err();
        assert!(err.contains("hardware mismatch"), "got: {err}");
        cfg.vm.devices = Devices::default();

        // 6. Bind mount fits in reserved slot -> Ok; 2 bind mounts exceed 1 reserved slot -> Err
        let mk_bind = |tag: &str, gp: &str| {
            MountSpec::Bind(nai_protocol::BindMountSpec {
                tag: tag.to_string(),
                volume_name: None,
                host_path: PathBuf::from("/tmp"),
                guest_path: PathBuf::from(gp),
                read_only: false,
                uid: None,
                gid: None,
                cache: None,
                xattr: nai_protocol::FsXattrMode::NoQuarantine,
                copy_up: false,
            })
        };
        cfg.vm
            .storage
            .set_mounts(vec![mk_bind("m0", "/Volumes/m0")]);
        assert!(matches_request(&manifest, &img, &cfg).is_ok());
        cfg.vm.storage.set_mounts(vec![
            mk_bind("m0", "/Volumes/m0"),
            mk_bind("m1", "/Volumes/m1"),
        ]);
        let err = matches_request(&manifest, &img, &cfg).unwrap_err();
        assert!(err.contains("mount_slots"), "got: {err}");
        cfg.vm.storage.set_mounts(vec![]);

        // 7. Kernel digest mismatch or custom `--kernel-override` invalidates warm snapshot!
        manifest.kernel_digest = Some("sha256:oldkernel".to_string());
        assert!(validate(&manifest).is_err());
        let err = matches_request(&manifest, &img, &cfg).unwrap_err();
        assert!(err.contains("kernel_digest mismatch"), "got: {err}");
        manifest.kernel_digest = None;

        // 7b. Tools digest mismatch (host upgraded nai-agent) invalidates warm snapshot!
        manifest.tools_digest = Some("sha256:oldtools".to_string());
        cfg.runtime.tools_digest = Some("sha256:newtools".to_string());
        assert!(validate(&manifest).is_err());
        let err = matches_request(&manifest, &img, &cfg).unwrap_err();
        assert!(err.contains("tools_digest mismatch"), "got: {err}");
        manifest.tools_digest = None;
        cfg.runtime.tools_digest = None;

        // 8. Warm snapshot with active Split-Mapping DAX rejects `--no-dax` (`DaxMode::Disabled`).
        manifest.dax = Some(nai_protocol::DaxSnapshotInfo {
            path: PathBuf::from("/tmp/dyld-cache-25F71.dax"),
            gpa: 0x0c_0000_0000,
            size: 16384,
            dyld_uuid: None,
            os_build: Some("25F71".to_string()),
        });
        assert!(matches_request(&manifest, &img, &cfg).is_ok());
        cfg.runtime.dax_mode = nai_protocol::DaxMode::Disabled;
        let err = matches_request(&manifest, &img, &cfg).unwrap_err();
        assert!(err.contains("--no-dax"), "got: {err}");
        cfg.runtime.dax_mode = nai_protocol::DaxMode::Auto;
        manifest.dax = None;

        let MachineConfig::VmappleV1 { assets, .. } = &mut cfg.vm.machine else {
            panic!()
        };
        assets.kernel_override = Some(PathBuf::from("/tmp/custom-xnu.im4p"));
        let err = matches_request(&manifest, &img, &cfg).unwrap_err();
        assert!(err.contains("kernel_override"), "got: {err}");
    }

    #[tokio::test]
    async fn fork_vm_enforces_host_abi_and_image_warm_fork_falls_back_on_mismatch() {
        let tmp = tempfile::tempdir().unwrap();
        let st = test_state(&tmp);

        let disk_path = tmp.path().join("base.obd");
        std::fs::write(&disk_path, b"mock-obd").unwrap();

        let publish_snap = |snap_id: &str, host_abi: Option<String>| {
            let dir = st.snapshots.snapshot_dir(snap_id);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("ram.base"), vec![0u8; 4096]).unwrap();
            std::fs::write(dir.join("disk.obd"), b"mock-disk").unwrap();
            std::fs::write(dir.join("vmstate.bin"), b"NAIVMS01mock").unwrap();
            let manifest = SnapshotManifest {
                image: None,
                balloon: true,
                machine: nai_protocol::MachineConfig::VmappleV1 {
                    firmware_path: Default::default(),
                    boot_args: None,
                    ecid: None,
                    assets: Default::default(),
                },
                warm_version: None,
                schema_version: nai_protocol::SNAPSHOT_SCHEMA_VERSION,
                network_interfaces: nai_protocol::default_network_interfaces(),
                snapshot_id: snap_id.to_string(),
                name: snap_id.to_string(),
                parent_id: None,
                layer_depth: 0,
                commit_state: SnapshotCommitMode::Sealed,
                published: true,
                durable: false,
                boot_session_uuid: "boot-1".to_string(),
                created_at_unix_ms: 1,
                devices: Devices::default(),
                cpus: 4,
                memory_bytes: 4096 * 1024 * 1024,
                page_size: 16384,
                ram_file: "ram.base".to_string(),
                ranges_file: None,
                aux_file: None,
                vmstate_file: "vmstate.bin".to_string(),
                disk_artifact: DiskSnapshotArtifact {
                    backend: DiskBackendKind::OverlayBd,
                    relative_path: "disk.obd".to_string(),
                    virtual_size: 4096,
                    logical_block_size: 4096,
                    sha256: None,
                    base_lower_layers: vec![],
                },
                sha256_digests: BTreeMap::new(),
                data_disks: vec![],
                mount_slots: vec![],
                host_abi,
                kernel_digest: None,
                tools_digest: None,
                dax: None,
                machine_type: Default::default(),
            };
            st.snapshots
                .publish_snapshot(&manifest, SnapshotCommitMode::Sealed)
                .unwrap();
        };

        publish_snap("snap-ok", Some(nai_protocol::current_host_abi()));
        publish_snap(
            "snap-other-abi",
            Some("macos-aarch64-cpu00000000-00Z00".to_string()),
        );

        // 1. Direct `fork_vm` rejects mismatched host_abi!
        let bad = call(
            &st,
            "fork_vm",
            json!({ "snapshot_id": "snap-other-abi", "vm_id": "vm-bad-abi" }),
        )
        .await;
        assert!(bad.error.is_some(), "expected host_abi rejection");
        assert!(
            bad.error.unwrap().message.contains("host_abi"),
            "error should mention host_abi"
        );

        // A failed fork removes its run directory. The error must retain the child diagnostic.
        let vmm = tmp.path().join("vmm");
        let working = std::fs::read(&vmm).unwrap();
        std::fs::write(&vmm, "#!/bin/sh\necho restore-failed >&2\nexit 1\n").unwrap();
        let err = st
            .dispatch_rpc(
                "fork_vm",
                json!({"snapshot_id":"snap-ok","vm_id":"failed-fork"}),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("restore-failed"), "{err:#}");
        assert!(!tmp.path().join("run/failed-fork").exists());
        std::fs::write(vmm, working).unwrap();

        // 2. Register an image pointing at the compatible warm snapshot -> default warm fork succeeds & keeps image_id!
        st.upsert_image(ImageRecord {
            content_version: None,
            name: "warm-img:v1".to_string(),
            backend: DiskBackendKind::OverlayBd,
            root_path: disk_path.clone(),
            layers: vec![disk_path.clone()],
            layer_refs: vec![],
            aux_path: None,
            aux_digest: None,
            storage_block_size: None,
            storage_prefetch: None,
            startup_manifest_path: None,
            startup_manifest_digest: None,
            ecid: None,
            kernel_path: None,
            lineage: Default::default(),
            boot_args: None,
            oci_reference: None,
            oci_digest: Some("test-version".into()),
            devices: Devices::default(),
            kind: nai_protocol::ImageKind::System,
            rootfs_fs: nai_protocol::RootfsFsKind::Apfs,
            machine_type: nai_protocol::MachineType::VmappleV1,
            runtime_config: Default::default(),
            recommend: None,
            warm_snapshot_id: Some("snap-ok".to_string()),
            build_provenance: None,
            virtual_size: 4096,
            created_at_unix_ms: 1,
        })
        .unwrap();

        let mut source = st.find_image_record("warm-img:v1").unwrap();
        let mut snap = st.snapshots.load_manifest("snap-ok").unwrap();
        snap.warm_version = warm_version(&source);
        assert!(snap.warm_version.is_some());
        let mut changed = source.clone();
        changed.boot_args = Some("-v".into());
        assert_ne!(image_version(&changed), source.content_version);
        changed = source.clone();
        changed.oci_digest = Some("different-version".into());
        assert_ne!(image_version(&changed), source.content_version);
        std::fs::write(
            st.snapshots.snapshot_dir("snap-ok").join("regions.bin"),
            b"mock",
        )
        .unwrap();
        st.snapshots
            .publish_snapshot(&snap, SnapshotCommitMode::Sealed)
            .unwrap();
        source.warm_snapshot_id = Some("snap-ok".into());
        st.upsert_image(source).unwrap();
        let mut cfg = dummy_launch_config(tmp.path(), "vm-from-warm", "warm-img:v1");
        cfg.vm.machine = MachineConfig::VmappleV1 {
            firmware_path: nai_protocol::default_firmware_path(),
            boot_args: None,
            ecid: None,
            assets: Default::default(),
        };
        cfg.vm.cpus = 4;
        cfg.vm.memory_mib = 4096;
        cfg.runtime.dax_mode = nai_protocol::DaxMode::Disabled;
        let forked = st
            .try_start_from_image_warm_snapshot(&cfg, &st.find_image_record("warm-img:v1").unwrap())
            .await
            .expect("compatible warm snapshot should COW fork");
        assert_eq!(forked["parent_snapshot"], "snap-ok");
        assert_eq!(forked["image_id"], "warm-img:v1");
        assert_eq!(forked["state"], "running");

        // Regression check (Finding #2): snapshot restore MUST NOT overwrite `overlaybd_lower_layers`
        // from `ImageRecord` (must defer to the snapshot manifest's frozen `base_lower_layers`).
        let forked_cfg_bytes =
            std::fs::read(tmp.path().join("run/vm-from-warm/config.json")).unwrap();
        let forked_cfg: LaunchConfig = serde_json::from_slice(&forked_cfg_bytes).unwrap();
        assert!(
            forked_cfg.vm.storage.root.overlaybd_lower_layers.is_empty(),
            "forked VM config must not overwrite snapshot base_lower_layers with ImageRecord layers: {:?}",
            forked_cfg.vm.storage.root.overlaybd_lower_layers
        );

        assert!(forked_cfg.restore);
        let saved = st.vms.lock()["vm-from-warm"].config.clone();
        assert!(!saved.restore);
        assert_eq!(forked_cfg.runtime.dax_mode, cfg.runtime.dax_mode);
        assert_eq!(saved.runtime.dax_mode, cfg.runtime.dax_mode);
        assert_eq!(saved.disk_parent.as_deref(), Some("snap-ok"));
        let vm = json!({"vm_id": "vm-from-warm"});
        st.dispatch_rpc("stop_vm", json!({"vm_id":"vm-from-warm","force":true}))
            .await
            .unwrap();
        st.dispatch_rpc("start_vm", vm).await.unwrap();
        let restarted: LaunchConfig = serde_json::from_slice(
            &std::fs::read(tmp.path().join("run/vm-from-warm/config.json")).unwrap(),
        )
        .unwrap();
        assert!(!restarted.restore);
        assert_eq!(restarted.runtime.dax_mode, cfg.runtime.dax_mode);

        // A damaged cache must be detached from all aliases, without deleting
        // the disk still owned by the previously launched VM.
        st.dispatch_rpc(
            "tag_image",
            json!({"source":"warm-img:v1","target":"alias:v1"}),
        )
        .await
        .unwrap();
        st.rewarm_in_flight.lock().insert("warm-img:v1".into());
        let img = st.find_image_record("warm-img:v1").unwrap();
        std::fs::write(
            st.snapshots.snapshot_dir("snap-ok").join("vmstate.bin"),
            b"bad",
        )
        .unwrap();
        assert!(st
            .try_start_from_image_warm_snapshot(&cfg, &img)
            .await
            .is_none());
        for name in ["warm-img:v1", "alias:v1"] {
            assert!(st
                .find_image_record(name)
                .unwrap()
                .warm_snapshot_id
                .is_none());
        }
        assert!(st
            .snapshots
            .snapshot_dir("snap-ok")
            .join("disk.obd")
            .exists());
        // Regression check (Finding #1): `warm_image` fails fast when the VMM exits early
        // The mock exits immediately after the startup handshake.
        let t0 = std::time::Instant::now();
        let warm_err = st
            .warm_image("warm-img:v1", json!({ "force": true, "timeout_secs": 30 }))
            .await
            .unwrap_err();
        assert!(
            warm_err
                .to_string()
                .contains("exited before nai-agent became ready"),
            "unexpected warm_image error: {warm_err:#}"
        );
        assert!(
            t0.elapsed() < Duration::from_secs(3),
            "warm_image should fail fast on dead VMM instead of waiting timeout_secs (took {:?})",
            t0.elapsed()
        );

        // 3. Register an image pointing at mismatched host_abi -> returns None (transparent cold-boot fallback!)
        st.upsert_image(ImageRecord {
            content_version: None,
            name: "stale-img:v1".to_string(),
            backend: DiskBackendKind::OverlayBd,
            root_path: disk_path.clone(),
            layers: vec![disk_path],
            layer_refs: vec![],
            aux_path: None,
            aux_digest: None,
            storage_block_size: None,
            storage_prefetch: None,
            startup_manifest_path: None,
            startup_manifest_digest: None,
            ecid: None,
            kernel_path: None,
            lineage: Default::default(),
            boot_args: None,
            oci_reference: None,
            oci_digest: None,
            devices: Devices::default(),
            kind: nai_protocol::ImageKind::System,
            rootfs_fs: nai_protocol::RootfsFsKind::Apfs,
            machine_type: nai_protocol::MachineType::VmappleV1,
            runtime_config: Default::default(),
            recommend: None,
            warm_snapshot_id: Some("snap-other-abi".to_string()),
            build_provenance: None,
            virtual_size: 4096,
            created_at_unix_ms: 1,
        })
        .unwrap();
        let cfg2 = dummy_launch_config(tmp.path(), "vm-from-stale", "stale-img:v1");
        assert!(
            st.try_start_from_image_warm_snapshot(
                &cfg2,
                &st.find_image_record("stale-img:v1").unwrap()
            )
            .await
            .is_none(),
            "mismatched host_abi warm snapshot must fall back to cold boot"
        );

        // 4. Updating an image with a new `kernel_digest` automatically invalidates its stale warm_snapshot_id!
        let mut swapped = st.find_image_record("warm-img:v1").unwrap();
        swapped.lineage.kernel_digest = Some("sha256:newkernel0000".to_string());
        st.upsert_image(swapped).unwrap();
        let after_swap = st.find_image_record("warm-img:v1").unwrap();
        assert!(
            after_swap.warm_snapshot_id.is_none(),
            "upsert_image must invalidate warm_snapshot_id when kernel_digest changes"
        );
    }

    #[tokio::test]
    async fn auto_rewarm_deduplicates() {
        let tmp = tempfile::tempdir().unwrap();
        let st = test_state(&tmp);
        // Simulate an already in-flight refresh for the image: second call must deduplicate.
        st.rewarm_in_flight
            .lock()
            .insert("macos:26.5-headless".to_string());
        assert!(
            !st.spawn_background_rewarm("macos:26.5-headless".to_string(), "tools_digest mismatch")
        );
        st.rewarm_in_flight.lock().remove("macos:26.5-headless");
        assert!(
            st.spawn_background_rewarm("macos:26.5-headless".to_string(), "tools_digest mismatch")
        );
        // Wait briefly for the spawned task (unknown image) to finish and release the guard.
        for _ in 0..50 {
            if !st.rewarm_in_flight.lock().contains("macos:26.5-headless") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!st.rewarm_in_flight.lock().contains("macos:26.5-headless"));
    }

    #[tokio::test]
    async fn create_vm_normalizes_remote_linux_paths_and_empty_firmware_preserves_warm_snapshot() {
        let tmp = tempfile::tempdir().unwrap();
        let st = test_state(&tmp);

        // Simulate a remote Linux client POST /v1/vms JSON payload with omitted firmware_path and
        // foreign `/home/linux-user/...` paths.
        let remote_cfg_json = json!({
            "vm_id": "vm-from-linux",
            "name": "vm-from-linux",
            "devices": [],
            "machine": { "kind": "vmapple-v1" },
            "cpus": 4,
            "memory_mib": 4096,
            "disk_backend": "overlay-bd",
            "root_disk": "/home/linux-user/.nai/run/vm-from-linux/root.raw",
            "overlaybd_upper_dir": "/home/linux-user/.nai/run/vm-from-linux/root-upper",
            "image_id": "macos:26.5-headless",
            "serial_log": "/home/linux-user/.nai/run/vm-from-linux/serial.log",
            "control_sock": "/home/linux-user/.nai/run/vm-from-linux/vm-vm-from-linux.ctrl.sock",
            "dial_sock": "/home/linux-user/.nai/run/vm-from-linux/vm-vm-from-linux.dial.sock"
        });
        st.dispatch_rpc("create_vm", json!({ "config": remote_cfg_json }))
            .await
            .unwrap();

        let stored = st.vms.lock().get("vm-from-linux").cloned().unwrap();
        let expected_run = tmp.path().join("run").join("vm-from-linux");
        assert_eq!(
            stored.config.vm.storage.root.root_disk,
            expected_run.join("root.raw")
        );
        assert_eq!(
            stored.config.vm.storage.root.overlaybd_upper_dir,
            Some(expected_run.join("root-upper"))
        );
        assert_eq!(
            stored.config.runtime.serial_log,
            Some(expected_run.join("serial.log"))
        );
        assert_eq!(
            stored.config.runtime.control_sock,
            expected_run.join("vm-vm-from-linux.ctrl.sock")
        );
        assert_eq!(
            stored.config.runtime.dial_sock,
            default_dial_sock_path(&expected_run, "vm-from-linux")
        );
        match stored.config.vm.machine {
            MachineConfig::VmappleV1 { firmware_path, .. } => {
                assert_eq!(firmware_path, nai_protocol::default_firmware_path());
            }
            other => panic!("expected Ambrosia, got {other:?}"),
        }

        // Also verify empty firmware_path passes `matches_request`.
        let mut cfg_empty_fw = dummy_launch_config(tmp.path(), "vm-empty-fw", "img:v1");
        cfg_empty_fw.vm.machine = MachineConfig::VmappleV1 {
            firmware_path: PathBuf::new(),
            boot_args: None,
            ecid: None,
            assets: Default::default(),
        };
        let img = ImageRecord {
            content_version: None,
            name: "img:v1".to_string(),
            backend: DiskBackendKind::OverlayBd,
            root_path: tmp.path().join("base.obd"),
            layers: vec![tmp.path().join("base.obd")],
            layer_refs: vec![],
            aux_path: None,
            aux_digest: None,
            storage_block_size: None,
            storage_prefetch: None,
            startup_manifest_path: None,
            startup_manifest_digest: None,
            ecid: None,
            kernel_path: None,
            lineage: Default::default(),
            boot_args: None,
            oci_reference: None,
            oci_digest: None,
            devices: Devices::default(),
            kind: nai_protocol::ImageKind::System,
            rootfs_fs: nai_protocol::RootfsFsKind::Apfs,
            machine_type: nai_protocol::MachineType::VmappleV1,
            runtime_config: Default::default(),
            recommend: None,
            warm_snapshot_id: Some("warm-1".to_string()),
            build_provenance: None,
            virtual_size: 4096,
            created_at_unix_ms: 1,
        };
        let manifest = SnapshotManifest {
            image: None,
            balloon: true,
            machine: nai_protocol::MachineConfig::VmappleV1 {
                firmware_path: Default::default(),
                boot_args: None,
                ecid: None,
                assets: Default::default(),
            },
            warm_version: None,
            schema_version: nai_protocol::SNAPSHOT_SCHEMA_VERSION,
            network_interfaces: nai_protocol::default_network_interfaces(),
            snapshot_id: "warm-1".to_string(),
            name: "warm-1".to_string(),
            parent_id: None,
            layer_depth: 0,
            commit_state: SnapshotCommitMode::Sealed,
            published: true,
            durable: false,
            boot_session_uuid: "boot-1".to_string(),
            created_at_unix_ms: 1,
            devices: Devices::default(),
            cpus: 4,
            memory_bytes: 4096 * 1024 * 1024,
            page_size: 16384,
            ram_file: "ram.base".to_string(),
            ranges_file: None,
            aux_file: None,
            vmstate_file: "vmstate.bin".to_string(),
            disk_artifact: DiskSnapshotArtifact {
                backend: DiskBackendKind::OverlayBd,
                relative_path: "disk.obd".to_string(),
                virtual_size: 4096,
                logical_block_size: 4096,
                sha256: None,
                base_lower_layers: vec![],
            },
            sha256_digests: BTreeMap::new(),
            data_disks: vec![],
            mount_slots: vec![],
            host_abi: Some("test-abi".to_string()),
            kernel_digest: None,
            tools_digest: None,
            dax: None,
            machine_type: Default::default(),
        };
        matches_request(&manifest, &img, &cfg_empty_fw).unwrap();
    }

    #[test]
    fn image_detail_reports_external_oci_lazy_layers_and_zero_cache_ratio() {
        let tmp = tempfile::tempdir().unwrap();
        let st = ManagerState::new(
            tmp.path().to_path_buf(),
            "127.0.0.1:0".parse().unwrap(),
            None,
            None,
        )
        .unwrap();
        let rec = ImageRecord {
            content_version: None,
            name: "nai-macos-26.5-headless".to_string(),
            backend: DiskBackendKind::OverlayBd,
            root_path: PathBuf::from("oci://hub.example.com/org/nai-macos:26.5-headless"),
            layers: vec![],
            layer_refs: vec![
                nai_protocol::LayerRef::External {
                    oci_ref: "oci://hub.example.com/org/nai-macos:26.5-headless".to_string(),
                    digest: "sha256:aaaa".to_string(),
                    size_bytes: 2_000,
                    media_type: Some(nai_protocol::NAI_LAYER_MEDIA_TYPE.to_string()),
                    title: Some("00-aaaa.zstd.obd".to_string()),
                },
                nai_protocol::LayerRef::External {
                    oci_ref: "oci://hub.example.com/org/nai-macos:26.5-headless".to_string(),
                    digest: "sha256:bbbb".to_string(),
                    size_bytes: 1_000,
                    media_type: Some(nai_protocol::NAI_LAYER_MEDIA_TYPE.to_string()),
                    title: Some("01-bbbb.zstd.obd".to_string()),
                },
            ],
            aux_path: None,
            aux_digest: None,
            storage_block_size: None,
            storage_prefetch: None,
            startup_manifest_path: None,
            startup_manifest_digest: None,
            ecid: None,
            kernel_path: None,
            lineage: Default::default(),
            boot_args: None,
            oci_reference: Some("hub.example.com/org/nai-macos:26.5-headless".to_string()),
            oci_digest: Some("sha256:manifest".to_string()),
            devices: Devices::default(),
            kind: Default::default(),
            rootfs_fs: Default::default(),
            machine_type: Default::default(),
            runtime_config: Default::default(),
            recommend: None,
            warm_snapshot_id: None,
            build_provenance: None,
            virtual_size: 3_000,
            created_at_unix_ms: 1,
        };

        let detail = st.image_detail(&rec);
        assert!(detail.is_lazy);
        assert_eq!(detail.layers.len(), 2);
        assert_eq!(detail.layers[0].role, "base");
        assert_eq!(detail.layers[1].role, "top");
        assert!(detail.layers.iter().all(|l| l.is_lazy));
        assert_eq!(detail.remote_compressed_bytes, 3_000);
        assert_eq!(detail.local_cached_bytes, 0);
        assert_eq!(detail.cache_ratio, 0.0);
    }

    #[tokio::test]
    async fn reaper_respects_reservation_and_stop_preserves_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let st = test_state(&tmp);
        let cfg = dummy_launch_config(tmp.path(), "reaped", "demo");
        st.dispatch_rpc("create_vm", json!({"config":cfg}))
            .await
            .unwrap();
        let mut child = Command::new("/usr/bin/false").spawn().unwrap();
        assert!(!child.wait().unwrap().success());
        st.children.lock().insert("reaped".into(), child);
        st.vms.lock().get_mut("reaped").unwrap().record.state = VmState::Running;
        let op = st.reserve_vm("reaped").unwrap();
        st.reap_exited_children();
        assert!(st.children.lock().contains_key("reaped"));
        drop(op);
        st.reap_exited_children();
        assert!(st
            .dispatch_rpc("stop_vm", json!({"vm_id":"reaped"}))
            .await
            .is_err());
        assert_eq!(st.vms.lock()["reaped"].record.state, VmState::Failed);
    }

    #[tokio::test]
    async fn restart_without_child_cannot_confirm_stop_or_delete_disk() {
        for state in [VmState::Running, VmState::Paused, VmState::Starting] {
            check_untracked_vm(state).await;
        }
    }

    async fn check_untracked_vm(state: VmState) {
        let tmp = tempfile::tempdir().unwrap();
        let st = test_state(&tmp);
        let cfg = dummy_launch_config(tmp.path(), "lost", "demo");
        st.dispatch_rpc("create_vm", json!({"config":cfg}))
            .await
            .unwrap();
        let mut child = Command::new("/bin/sleep").arg("20").spawn().unwrap();
        let dir = tmp.path().join("run/lost");
        std::fs::create_dir_all(&dir).unwrap();
        let nvram = dir.join("nvram.bin");
        std::fs::write(&nvram, b"private state").unwrap();
        {
            let mut vms = st.vms.lock();
            let rec = &mut vms.get_mut("lost").unwrap().record;
            rec.state = state;
            rec.pid = Some(child.id());
        }
        st.persist_vms().unwrap();
        drop(st);
        let st = test_state(&tmp);
        for (op, force) in [("stop_vm", true), ("delete_vm", false), ("delete_vm", true)] {
            assert!(st
                .dispatch_rpc(op, json!({"vm_id":"lost","force":force}))
                .await
                .is_err());
            assert_eq!(st.vms.lock()["lost"].record.state, state);
            assert_eq!(std::fs::read(&nvram).unwrap(), b"private state");
        }
        assert!(child.try_wait().unwrap().is_none());
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn firmware_digest_tracks_installation_and_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ambrosia.bin");
        assert!(firmware_digest(&path).is_none());
        std::fs::write(&path, b"firmware A").unwrap();
        let first = firmware_digest(&path).unwrap();
        std::fs::write(&path, b"firmware B").unwrap();
        assert_ne!(first, firmware_digest(&path).unwrap());
    }

    #[test]
    fn vphone_materializes_fixed_devices_before_overrides() {
        let machine = nai_protocol::MachineType::Vphone600apV1;
        let defaults = Devices::default();
        let recommend = nai_protocol::ImageRecommendConfig {
            cpus: Some(16),
            ..Default::default()
        };
        let (devices, cpus, _) =
            resolve_image_hardware(machine, &defaults, Some(&recommend), None, None, &[]).unwrap();
        assert_eq!(devices, Devices::vphone());
        assert!((1..=8).contains(&cpus));
        for dev in [
            nai_protocol::Device::Gpu,
            nai_protocol::Device::Display,
            nai_protocol::Device::Audio,
        ] {
            assert!(
                resolve_image_hardware(machine, &defaults, None, None, None, &[(dev, false)])
                    .is_err()
            );
        }
    }

    async fn mock_shutdown(
        st: &Arc<ManagerState>,
        cfg: LaunchConfig,
        ack_delay: Duration,
        exit_after: u64,
    ) -> tokio::task::JoinHandle<()> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let id = cfg.vm_id.as_str();
        let sock = cfg.runtime.control_sock.clone();
        st.dispatch_rpc("create_vm", json!({"config":cfg}))
            .await
            .unwrap();
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let child = Command::new("/bin/sleep")
            .arg(exit_after.to_string())
            .spawn()
            .unwrap();
        {
            let mut vms = st.vms.lock();
            let record = &mut vms.get_mut(id).unwrap().record;
            record.control_sock = sock;
            record.state = VmState::Running;
            record.pid = Some(child.id());
        }
        st.children.lock().insert(id.into(), child);
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut line = String::new();
            BufReader::new(&mut stream)
                .read_line(&mut line)
                .await
                .unwrap();
            assert_eq!(
                serde_json::from_str::<RpcRequest>(&line).unwrap().method,
                "shutdown"
            );
            tokio::time::sleep(ack_delay).await;
            stream
                .write_all(b"{\"id\":1,\"result\":{}}\n")
                .await
                .unwrap();
        })
    }

    #[tokio::test]
    async fn stop_deadline_includes_rpc_and_exit_wait() {
        let tmp = tempfile::tempdir().unwrap();
        let st = test_state(&tmp);
        let cfg = dummy_launch_config(tmp.path(), "slow", "demo");
        let server = mock_shutdown(&st, cfg, Duration::from_millis(600), 30).await;
        let start = tokio::time::Instant::now();
        let err = st.stop_vm("slow", 1, false).await.unwrap_err();
        let elapsed = start.elapsed();
        server.await.unwrap();
        assert!(err.to_string().contains("timed out"));
        assert!(
            (Duration::from_secs(1)..Duration::from_millis(1450)).contains(&elapsed),
            "{elapsed:?}"
        );
        assert_eq!(st.vms.lock()["slow"].record.state, VmState::Failed);
        assert!(!st.children.lock().contains_key("slow"));
    }

    #[tokio::test]
    async fn vphone_stop_waits_for_writeback_after_shutdown_ack() {
        let tmp = tempfile::tempdir().unwrap();
        let st = test_state(&tmp);
        let mut cfg = dummy_launch_config(tmp.path(), "vp-stop", "demo");
        cfg.vm.machine =
            serde_json::from_value(json!({"kind":"vphone600ap-v1","template_dir":tmp.path()}))
                .unwrap();
        let server = mock_shutdown(&st, cfg, Duration::ZERO, 4).await;
        let record = st.stop_vm("vp-stop", 6, false).await.unwrap();
        server.await.unwrap();
        assert_eq!(record.state, VmState::Stopped);
    }

    #[tokio::test]
    async fn vphone_reset_before_started_is_reported_without_running() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let mock = tmp.path().join("vmm");
        let st = test_state(&tmp).with_vmm_vphone_bin(mock.clone());
        std::fs::write(&mock, format!(
            "#!/bin/sh\nprintf READY >&0\ndd bs=2 count=1 >/dev/null 2>/dev/null\nexec 0>&-\nsleep 0.02\nexit {}\n",
            nai_protocol::EXIT_GUEST_RESET
        ))?;
        let mut cfg = dummy_launch_config(tmp.path(), "early", "demo");
        cfg.vm.machine =
            serde_json::from_value(json!({"kind":"vphone600ap-v1","template_dir":tmp.path()}))?;
        st.dispatch_rpc("create_vm", json!({"config":cfg})).await?;
        let err = st
            .dispatch_rpc("start_vm", json!({"vm_id":"early"}))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("guest_reset"), "{err:#}");
        let (events, _) = st.events.subscribe(Some(0), Some("vm"));
        let changes: Vec<_> = events
            .iter()
            .filter(|e| e.event_type == "vm.state_changed")
            .collect();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].payload["state"], "failed");
        assert_eq!(changes[0].payload["reason"], "guest_reset");
        assert_eq!(st.vms.lock()["early"].record.state, VmState::Failed);
        Ok(())
    }

    #[tokio::test]
    async fn warm_vphone_retains_diagnostics_after_removing_temporary_vm() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let mock = tmp.path().join("vmm");
        let st = test_state(&tmp).with_vmm_vphone_bin(mock.clone());
        std::fs::write(
            &mock,
            r#"#!/bin/sh
printf READY >&0
dd bs=2 count=1 >/dev/null 2>/dev/null
printf STARTED >&0
sleep 0.1
echo "unknown display failure" >&2
exit 1
"#,
        )?;
        let disk = tmp.path().join("base.obd");
        let aux = tmp.path().join("aux.raw");
        std::fs::write(&disk, [1u8; 4096])?;
        std::fs::write(&aux, [2u8; 4096])?;
        st.dispatch_rpc(
            "register_image",
            json!({"record":{
                "name":"phone", "backend":"overlay-bd", "machine_type":"vphone600ap-v1",
                "root_path":disk, "layers":[disk], "aux_path":aux, "ecid":123,
                "virtual_size":4096, "created_at_unix_ms":0
            }}),
        )
        .await?;
        let err = st
            .warm_image("phone", json!({"force":true,"timeout_secs":5}))
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("before display frame") && msg.contains("unknown display failure"),
            "{msg}"
        );
        assert!(st.vms.lock().is_empty());
        assert!(std::fs::read_dir(tmp.path().join("run"))?.next().is_none());
        Ok(())
    }

    #[tokio::test]
    async fn vphone_exit_after_go_preserves_private_state_and_fails_start() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let mock = tmp.path().join("vmm");
        let sep = tmp.path().join("run/vp-fail/SEPStorage");
        std::fs::write(&mock, format!(
            "#!/bin/sh\nprintf READY >&0\ndd bs=2 count=1 >/dev/null 2>/dev/null\nprintf dirty > '{}'\necho 'SEP failed'\nexit 1\n",
            sep.display()
        )).unwrap();
        std::fs::set_permissions(&mock, std::fs::Permissions::from_mode(0o755)).unwrap();
        let st = ManagerState::new(
            tmp.path().into(),
            "127.0.0.1:0".parse().unwrap(),
            None,
            None,
        )
        .unwrap()
        .with_vmm_vphone_bin(mock);
        let mut cfg = dummy_launch_config(tmp.path(), "vp-fail", "demo");
        cfg.runtime.vsock_sock = Some(tmp.path().join("other-vm.sock"));
        cfg.vm.machine =
            serde_json::from_value(json!({"kind":"vphone600ap-v1","template_dir":tmp.path()}))
                .unwrap();
        st.dispatch_rpc("create_vm", json!({"config":cfg}))
            .await
            .unwrap();
        let err = st
            .dispatch_rpc("start_vm", json!({"vm_id":"vp-fail"}))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("before STARTED"), "{err:#}");
        assert!(err.to_string().contains("SEP failed"), "{err:#}");
        let vm = st.vms.lock()["vp-fail"].clone();
        assert_eq!(
            vm.config.runtime.vsock_sock,
            Some(tmp.path().join("run/vp-fail/vsock.sock"))
        );
        let record = vm.record;
        assert_eq!(record.state, VmState::Failed);
        assert_eq!(record.pid, None);
        assert_eq!(std::fs::read(sep).unwrap(), b"dirty");
        assert!(!st.children.lock().contains_key("vp-fail"));
    }

    #[test]
    fn vphone_warm_snapshot_version_and_validation() {
        let local_abi = nai_protocol::current_host_abi();
        let img = ImageRecord {
            content_version: Some("vphone-content-v1".into()),
            name: "ios-vphone:v1".into(),
            backend: DiskBackendKind::OverlayBd,
            root_path: PathBuf::from("/tmp/root.obd"),
            layers: vec![PathBuf::from("/tmp/root.obd")],
            layer_refs: vec![],
            aux_path: Some(PathBuf::from("/tmp/aux.img")),
            aux_digest: Some("sha256:aaaa".into()),
            storage_block_size: None,
            storage_prefetch: None,
            startup_manifest_path: None,
            startup_manifest_digest: None,
            ecid: Some(0x11223344),
            kernel_path: None,
            lineage: Default::default(),
            boot_args: Some("serial=3".into()),
            oci_reference: None,
            oci_digest: Some("sha256:bbbb".into()),
            devices: nai_protocol::Devices::vphone(),
            kind: nai_protocol::ImageKind::System,
            rootfs_fs: nai_protocol::RootfsFsKind::Apfs,
            machine_type: nai_protocol::MachineType::Vphone600apV1,
            runtime_config: Default::default(),
            recommend: None,
            warm_snapshot_id: None,
            build_provenance: None,
            virtual_size: 4096,
            created_at_unix_ms: 1,
        };
        let ver = warm_version(&img).expect("vphone image with content_version has warm_version");
        let hw = default_hardware(&img).unwrap();
        let manifest = SnapshotManifest {
            machine: MachineConfig::Vphone600apV1 {
                aux_disk: None,
                template_dir: None,
                ecid: img.ecid,
                boot_args: img.boot_args.clone(),
                screen_ppi: None,
                screen_scale: None,
            },
            balloon: true,
            image: None,
            warm_version: Some(ver.clone()),
            schema_version: nai_protocol::SNAPSHOT_SCHEMA_VERSION,
            network_interfaces: hw.network_interfaces.clone(),
            snapshot_id: "snap-vp-1".into(),
            name: "snap-vp-1".into(),
            parent_id: None,
            layer_depth: 0,
            commit_state: SnapshotCommitMode::Sealed,
            published: true,
            durable: false,
            boot_session_uuid: "b0".into(),
            created_at_unix_ms: 1,
            devices: hw.devices.clone(),
            cpus: hw.cpus,
            memory_bytes: hw.memory_mib * 1024 * 1024,
            page_size: nai_protocol::APPLE_SILICON_PAGE_SIZE,
            ram_file: "ram.base".into(),
            ranges_file: Some("ram.ranges".into()),
            aux_file: Some("aux.img".into()),
            vmstate_file: "platform/ap.bin".into(),
            disk_artifact: DiskSnapshotArtifact {
                backend: DiskBackendKind::OverlayBd,
                relative_path: "disk.obd".into(),
                virtual_size: 4096,
                logical_block_size: 4096,
                sha256: None,
                base_lower_layers: vec![],
            },
            sha256_digests: BTreeMap::new(),
            data_disks: vec![],
            mount_slots: vec![],
            host_abi: Some(local_abi.clone()),
            kernel_digest: None,
            tools_digest: None,
            dax: None,
            machine_type: nai_protocol::MachineType::Vphone600apV1,
        };
        // Host tools_digest is ignored for Vphone600apV1 (no virtio-fs tools share).
        validate_warm_snapshot(
            &manifest,
            &img,
            &ver,
            &hw,
            &local_abi,
            Some("sha256:hosttools"),
        )
        .expect("vphone warm snapshot should validate even when host has nai-tools");
        validate_snapshot_request(&manifest, &json!({})).unwrap();
    }

    #[tokio::test]
    async fn vphone_start_vm_forwards_storage_block_size_for_ios_image() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let args_out = tmp.path().join("vphone-argv.txt");
        let mock_vphone = tmp.path().join("mock-nai-vmm-vphone.sh");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\nprintf READY >&0\ndd bs=2 count=1 >/dev/null 2>/dev/null\nprintf STARTED >&0\nexec /bin/sleep 30\n",
            args_out.display()
        );
        std::fs::write(&mock_vphone, script).unwrap();
        std::fs::set_permissions(&mock_vphone, std::fs::Permissions::from_mode(0o755)).unwrap();

        let st = ManagerState::new(
            tmp.path().to_path_buf(),
            "127.0.0.1:0".parse().unwrap(),
            None,
            None,
        )
        .unwrap()
        .with_vmm_vphone_bin(mock_vphone);

        let root_file = tmp.path().join("ios-root.obd");
        let aux_file = tmp.path().join("ios-aux.img");
        std::fs::write(&root_file, b"root").unwrap();
        std::fs::write(&aux_file, b"aux").unwrap();

        let img = ImageRecord {
            name: "ios-blocksize:v1".to_string(),
            backend: DiskBackendKind::OverlayBd,
            root_path: root_file.clone(),
            layers: vec![root_file.clone()],
            layer_refs: vec![],
            aux_path: Some(aux_file.clone()),
            aux_digest: None,
            storage_block_size: Some(4096),
            storage_prefetch: None,
            startup_manifest_path: None,
            startup_manifest_digest: None,
            ecid: None,
            kernel_path: None,
            lineage: Default::default(),
            boot_args: None,
            oci_reference: None,
            oci_digest: None,
            devices: Default::default(),
            content_version: None,
            kind: nai_protocol::ImageKind::System,
            rootfs_fs: Default::default(),
            machine_type: nai_protocol::MachineType::Vphone600apV1,
            runtime_config: Default::default(),
            recommend: None,
            warm_snapshot_id: None,
            build_provenance: None,
            virtual_size: 4096,
            created_at_unix_ms: 1,
        };
        assert!(call(&st, "register_image", json!({ "record": img }))
            .await
            .error
            .is_none());

        let mut cfg = dummy_launch_config(tmp.path(), "vp-bs-test", "ios-blocksize:v1");
        cfg.vm.machine = image_machine(&img, Default::default()).unwrap();
        st.bind_image(&mut cfg, &img).unwrap();
        assert!(call(&st, "create_vm", json!({ "config": cfg }))
            .await
            .error
            .is_none());

        let started = call(&st, "start_vm", json!({ "vm_id": "vp-bs-test" })).await;
        assert!(started.error.is_none(), "{:?}", started.error);

        // Wait briefly for the mock script to write its argv file.
        for _ in 0..40 {
            if args_out.exists() && std::fs::metadata(&args_out).map(|m| m.len()).unwrap_or(0) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let argv_text = std::fs::read_to_string(&args_out).unwrap();
        let argv: Vec<&str> = argv_text.lines().collect();
        let bs_pos = argv
            .iter()
            .position(|a| *a == "--storage-block-size")
            .expect("expected --storage-block-size in nai-vmm-vphone argv");
        assert_eq!(argv.get(bs_pos + 1).copied(), Some("4096"));
        assert!(argv.contains(&"--root-disk"));
        assert!(argv.contains(&"--aux-disk"));

        // A failing adapter exit cannot be reported as a clean disk shutdown.
        st.children
            .lock()
            .get_mut("vp-bs-test")
            .unwrap()
            .kill()
            .unwrap();
        let error = st
            .dispatch_rpc("stop_vm", json!({ "vm_id":"vp-bs-test" }))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("writeback"));
        assert_eq!(st.vms.lock()["vp-bs-test"].record.state, VmState::Failed);
    }

    #[tokio::test]
    async fn reap_exited_children_transitions_nonzero_exit_to_failed_and_zero_to_stopped() {
        let tmp = tempfile::tempdir().unwrap();
        let st = test_state(&tmp);

        for (vm_id, code) in [
            ("vm-clean-exit", 0),
            ("vm-crash-exit", 1),
            ("vm-reset", nai_protocol::EXIT_GUEST_RESET),
        ] {
            let cfg = dummy_launch_config(tmp.path(), vm_id, "img-test");
            st.dispatch_rpc("create_vm", json!({ "config": cfg }))
                .await
                .unwrap();
            let child = Command::new("/bin/sh")
                .arg("-c")
                .arg(format!("exit {code}"))
                .spawn()
                .unwrap();
            let pid = child.id();
            {
                let mut vms = st.vms.lock();
                let entry = vms.get_mut(vm_id).unwrap();
                entry.record.state = VmState::Running;
                entry.record.pid = Some(pid);
            }
            st.children.lock().insert(vm_id.to_string(), child);
        }

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            st.reap_exited_children();
            if st.children.lock().is_empty() || std::time::Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }

        let vms = st.vms.lock();
        let clean = &vms["vm-clean-exit"].record;
        let crash = &vms["vm-crash-exit"].record;
        assert_eq!(clean.state, VmState::Stopped);
        assert_eq!(clean.pid, None);
        assert_eq!(crash.state, VmState::Failed);
        assert_eq!(crash.pid, None);
        assert_eq!(vms["vm-reset"].record.state, VmState::Failed);
        let (events, _) = st.events.subscribe(Some(0), Some("vm"));
        let resets: Vec<_> = events
            .iter()
            .filter(|e| e.event_type == "vm.state_changed" && e.payload["reason"] == "guest_reset")
            .collect();
        assert_eq!(resets.len(), 1);
        assert_eq!(resets[0].resource_id, "vm-reset");
    }

    fn fork_fixture() -> (tempfile::TempDir, Arc<ManagerState>, SnapshotManifest) {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::Builder::new()
            .prefix("nai-f-")
            .tempdir_in("/tmp")
            .unwrap();
        let dir_a = tmp.path().join("host-a");
        std::fs::create_dir_all(&dir_a).unwrap();

        // Mock `nai-vmm` that performs READY/GO handshake and sleeps until killed.
        let mock_vmm = tmp.path().join("mock-nai-vmm.sh");
        std::fs::write(
            &mock_vmm,
            "#!/bin/sh\nprintf READY >&0\ndd bs=2 count=1 >/dev/null 2>/dev/null\nexec /bin/sleep 30\n",
        )
        .unwrap();
        std::fs::set_permissions(&mock_vmm, std::fs::Permissions::from_mode(0o755)).unwrap();

        let st = ManagerState::new(
            tmp.path().to_path_buf(),
            "127.0.0.1:0".parse().unwrap(),
            None,
            None,
        )
        .unwrap()
        .with_vmm_bin(mock_vmm);

        // Parent snapshot with `work` mounted at `/private/tmp/work` + immutable `nai-tools`.
        let snap_id = "fs-seed";
        let snap_dir = st.snapshots.snapshot_dir(snap_id);
        std::fs::create_dir_all(&snap_dir).unwrap();
        std::fs::write(snap_dir.join("ram.base"), vec![0u8; 4096]).unwrap();
        std::fs::write(snap_dir.join("disk.obd"), b"mock-disk").unwrap();
        std::fs::write(snap_dir.join("vmstate.bin"), b"NAIVMS01mock").unwrap();
        let manifest = SnapshotManifest {
            image: None,
            balloon: true,
            machine: MachineConfig::VmappleV1 {
                firmware_path: Default::default(),
                boot_args: None,
                ecid: None,
                assets: Default::default(),
            },
            warm_version: None,
            schema_version: nai_protocol::SNAPSHOT_SCHEMA_VERSION,
            network_interfaces: nai_protocol::default_network_interfaces(),
            snapshot_id: snap_id.to_string(),
            name: snap_id.to_string(),
            parent_id: None,
            layer_depth: 0,
            commit_state: SnapshotCommitMode::Sealed,
            published: true,
            durable: false,
            boot_session_uuid: "boot-fs-seed".to_string(),
            created_at_unix_ms: 1,
            devices: Devices::default(),
            cpus: 4,
            memory_bytes: 4096 * 1024 * 1024,
            page_size: 16384,
            ram_file: "ram.base".to_string(),
            ranges_file: None,
            aux_file: None,
            vmstate_file: "vmstate.bin".to_string(),
            disk_artifact: DiskSnapshotArtifact {
                backend: DiskBackendKind::OverlayBd,
                relative_path: "disk.obd".to_string(),
                virtual_size: 4096,
                logical_block_size: 4096,
                sha256: None,
                base_lower_layers: vec![],
            },
            sha256_digests: BTreeMap::new(),
            data_disks: vec![],
            mount_slots: vec![
                nai_protocol::SnapshotMountSlot {
                    dev_index: 5,
                    kind: MountSlotKind::VirtioFs,
                    tag_or_id: nai_protocol::NAI_TOOLS_VIRTIOFS_TAG.to_string(),
                    host_path: Some(tmp.path().join("tools")),
                    guest_path: Some(PathBuf::from(nai_protocol::NAI_TOOLS_GUEST_MOUNT_PATH)),
                    capacity_bytes: None,
                    read_only: true,
                    reserved: false,
                    mode: None,
                    snapshot_disk: false,
                    backend: None,
                    fs_type: None,
                    uid: None,
                    gid: None,
                    no_owners: false,
                    cache: Some(nai_protocol::FsCacheMode::Always),
                    xattr: nai_protocol::FsXattrMode::NoQuarantine,
                },
                nai_protocol::SnapshotMountSlot {
                    dev_index: 6,
                    kind: MountSlotKind::VirtioFs,
                    tag_or_id: "work".to_string(),
                    host_path: Some(dir_a.clone()),
                    guest_path: Some(PathBuf::from("/private/tmp/work")),
                    capacity_bytes: None,
                    read_only: false,
                    reserved: false,
                    mode: None,
                    snapshot_disk: false,
                    backend: None,
                    fs_type: None,
                    uid: None,
                    gid: None,
                    no_owners: false,
                    cache: Some(nai_protocol::FsCacheMode::Auto),
                    xattr: nai_protocol::FsXattrMode::On,
                },
            ],
            host_abi: Some(nai_protocol::current_host_abi()),
            kernel_digest: None,
            tools_digest: None,
            dax: None,
            machine_type: Default::default(),
        };
        (tmp, st, manifest)
    }

    #[tokio::test]
    async fn fork_without_nic_allows_an_attached_disk_without_a_mountpoint() {
        let (tmp, st, mut manifest) = fork_fixture();
        manifest.network_interfaces.clear();
        let disk = tmp.path().join("attached.img");
        std::fs::write(&disk, [0u8; 4096]).unwrap();
        let slot = &mut manifest.mount_slots[1];
        slot.kind = MountSlotKind::VirtioBlk;
        slot.host_path = Some(disk.clone());
        slot.guest_path = None;
        slot.read_only = true;
        slot.mode = Some(nai_protocol::DiskMountMode::ReadOnly);
        slot.backend = Some(DiskBackendKind::RawApfs);
        slot.capacity_bytes = Some(4096);
        slot.cache = None;
        st.snapshots
            .publish_snapshot(&manifest, SnapshotCommitMode::Sealed)
            .unwrap();

        let vm = st
            .fork_from_snapshot(&manifest.snapshot_id, json!({"vm_id": "disk-only"}))
            .await
            .unwrap();
        assert_eq!(vm["vms"][0]["state"], "running");
        assert_eq!(
            st.vms.lock()["disk-only"].config.vm.storage.data[0].source_path,
            disk
        );
        st.dispatch_rpc("delete_vm", json!({"vm_id": "disk-only", "force": true}))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn fork_without_nic_rejects_guest_mounts() {
        let (tmp, st, mut manifest) = fork_fixture();
        manifest.network_interfaces.clear();
        st.snapshots
            .publish_snapshot(&manifest, SnapshotCommitMode::Sealed)
            .unwrap();
        let err = st
            .fork_from_snapshot(&manifest.snapshot_id, json!({"vm_id": "needs-agent"}))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("require a NIC"), "{err:#}");
        assert!(!tmp.path().join("run/needs-agent").exists());
    }

    async fn accept_resume(
        data_dir: &std::path::Path,
        vm_id: &str,
    ) -> (Value, tokio::net::unix::OwnedWriteHalf) {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let run_dir = data_dir.join("run").join(vm_id);
        let dial_sock = default_dial_sock_path(&run_dir, vm_id);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !run_dir.exists() {
            if tokio::time::Instant::now() >= deadline {
                panic!("run_dir never created for {vm_id}");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let _ = std::fs::remove_file(&dial_sock);
        let listener = tokio::net::UnixListener::bind(&dial_sock).unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let (r, mut w) = stream.into_split();
        let mut reader = BufReader::new(r);
        let mut dial_line = String::new();
        reader.read_line(&mut dial_line).await.unwrap();
        assert!(dial_line.starts_with("DIAL tcp 9900"), "{dial_line}");
        w.write_all(b"OK\n").await.unwrap();
        w.flush().await.unwrap();

        let mut req_line = String::new();
        reader.read_line(&mut req_line).await.unwrap();
        let req_val: Value = serde_json::from_str(req_line.trim()).unwrap();

        (req_val, w)
    }

    #[tokio::test]
    async fn fork_request_cancelled_before_mount_ack_still_rolls_back_on_failure() {
        use tokio::io::AsyncWriteExt;
        let (tmp, st, manifest) = fork_fixture();
        st.snapshots
            .publish_snapshot(&manifest, SnapshotCommitMode::Sealed)
            .unwrap();

        let id = "pending";
        let mut fork = Box::pin(st.fork_from_snapshot(&manifest.snapshot_id, json!({"vm_id": id})));
        let (req, mut agent) = tokio::select! {
            res = &mut fork => panic!("fork completed before mount ack: {res:?}"),
            request = accept_resume(tmp.path(), id) => request,
        };
        assert_eq!(req["op"], "apply_resume");
        let vms = st.dispatch_rpc("list_vms", json!({})).await.unwrap();
        drop(fork);
        // The manager must retain the VM reservation until the agent replies.
        assert_eq!(vms[0]["state"], "starting");
        assert!(st.reserve_vm(id).is_err());
        agent
            .write_all(b"{\"ok\":false,\"error\":\"mount failed\"}\n")
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while st.reserve_vm(id).is_err() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(!st.children.lock().contains_key(id));
        assert!(!st.vms.lock().contains_key(id));
        assert!(!tmp.path().join("run").join(id).exists());
    }

    #[tokio::test]
    async fn fork_vm_requires_positive_mount_ack_and_cleans_up_on_unmount_denial_or_stale_reuse() {
        use tokio::io::AsyncWriteExt;
        let (tmp, st, manifest) = fork_fixture();
        let snap_id = &manifest.snapshot_id;
        let dir_b = tmp.path().join("host-b");
        let dir_c = tmp.path().join("host-c");
        std::fs::create_dir_all(&dir_b).unwrap();
        std::fs::create_dir_all(&dir_c).unwrap();
        st.snapshots
            .publish_snapshot(&manifest, SnapshotCommitMode::Sealed)
            .unwrap();

        let spawn_mock_agent = |data_dir: PathBuf, vm_id: String, agent_response: Value| {
            tokio::spawn(async move {
                let (req_val, mut w) = accept_resume(&data_dir, &vm_id).await;
                let mut resp_bytes = serde_json::to_vec(&agent_response).unwrap();
                resp_bytes.push(b'\n');
                w.write_all(&resp_bytes).await.unwrap();
                w.flush().await.unwrap();
                req_val
            })
        };

        let make_bind_req = |host: &std::path::Path| {
            json!([{
                "type": "bind",
                "tag": "work",
                "host_path": host,
                "guest_path": "/private/tmp/work",
                "read_only": false,
                "xattr": "on",
            }])
        };

        // 1. Busy mount / EPERM unmount denial -> fork_vm MUST fail and clean up child, record, and run_dir.
        let deny_task = spawn_mock_agent(
            tmp.path().to_path_buf(),
            "fs-child-deny".to_string(),
            json!({
                "ok": false,
                "error": "unmount /private/tmp/work: umount failed: Operation not permitted",
                "mounts": [
                    {"target": "/private/tmp/work", "kind": "unmount", "ok": false, "detail": "umount failed: Operation not permitted"},
                    {"target": "/private/tmp/work", "kind": "virtio-fs:work", "ok": false, "detail": "skipped mount: previous unmount of stale binding at this path failed"}
                ]
            }),
        );
        let deny_err = st
            .dispatch_rpc(
                "fork_vm",
                json!({
                    "snapshot_id": snap_id,
                    "vm_id": "fs-child-deny",
                    "mounts": make_bind_req(&dir_b),
                }),
            )
            .await
            .unwrap_err();
        assert!(
            deny_err.to_string().contains("Operation not permitted"),
            "{deny_err:#}"
        );
        let deny_req = deny_task.await.unwrap();
        assert_eq!(deny_req["op"], "apply_resume");
        assert_eq!(
            deny_req["ctx"]["unmount_paths"],
            json!(["/private/tmp/work"])
        );
        assert!(!st.children.lock().contains_key("fs-child-deny"));
        assert!(!st.vms.lock().contains_key("fs-child-deny"));
        assert!(!tmp.path().join("run/fs-child-deny").exists());

        // 2. Stale reuse (`already mounted`) on rebound path -> fork_vm MUST reject and clean up.
        let stale_task = spawn_mock_agent(
            tmp.path().to_path_buf(),
            "fs-child-stale".to_string(),
            json!({
                "ok": true,
                "mounts": [
                    {"target": "/private/tmp/work", "kind": "virtio-fs:work", "ok": true, "detail": "already mounted (work)"}
                ]
            }),
        );
        let stale_err = st
            .dispatch_rpc(
                "fork_vm",
                json!({
                    "snapshot_id": snap_id,
                    "vm_id": "fs-child-stale",
                    "mounts": make_bind_req(&dir_b),
                }),
            )
            .await
            .unwrap_err();
        assert!(
            stale_err.to_string().contains("not freshly mounted"),
            "{stale_err:#}"
        );
        let _ = stale_task.await.unwrap();
        assert!(!st.children.lock().contains_key("fs-child-stale"));
        assert!(!st.vms.lock().contains_key("fs-child-stale"));
        assert!(!tmp.path().join("run/fs-child-stale").exists());

        // 3. Two sibling forks with positive ACK (`dir_b` and `dir_c`) succeed cleanly with
        //    independent host bindings and keep immutable `nai-tools` untouched.
        for (vm_id, host_dir) in [("fs-sib-1", &dir_b), ("fs-sib-2", &dir_c)] {
            let ok_task = spawn_mock_agent(
                tmp.path().to_path_buf(),
                vm_id.to_string(),
                json!({
                    "ok": true,
                    "mounts": [
                        {"target": "/private/tmp/work", "kind": "unmount", "ok": true, "detail": "unmounted"},
                        {"target": "/private/tmp/work", "kind": "virtio-fs:work", "ok": true, "detail": "mounted (work)"}
                    ]
                }),
            );
            let res = st
                .dispatch_rpc(
                    "fork_vm",
                    json!({
                        "snapshot_id": snap_id,
                        "vm_id": vm_id,
                        "mounts": make_bind_req(host_dir),
                    }),
                )
                .await
                .unwrap();
            assert_eq!(res["vm_id"], vm_id);
            assert_eq!(res["state"], "running");
            let req = ok_task.await.unwrap();
            assert_eq!(req["ctx"]["unmount_paths"], json!(["/private/tmp/work"]));
            let mounts = req["ctx"]["mounts"].as_array().unwrap();
            assert_eq!(mounts.len(), 1);
            assert_eq!(mounts[0]["tag"], "work");
            assert_eq!(mounts[0]["guest_path"], "/private/tmp/work");

            {
                let vms = st.vms.lock();
                let shares = &vms[vm_id].config.vm.storage.shares;
                assert_eq!(shares.len(), 1);
                assert_eq!(shares[0].host_path, *host_dir);
            }
            st.dispatch_rpc("delete_vm", json!({"vm_id": vm_id, "force": true}))
                .await
                .unwrap();
        }
    }
}

fn cleanup_short_socket_dirs(run_dir: &std::path::Path) {
    let Ok(entries) = std::fs::read_dir(run_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("sock") {
            continue;
        }
        if let Ok(target) = std::fs::read_link(&path) {
            if let Some(parent) = target.parent() {
                // Only directories owned by the vPhone adapter use this layout.
                let owned = parent.parent() == Some(std::path::Path::new("/tmp"))
                    && parent
                        .file_name()
                        .and_then(|s| s.to_str())
                        .and_then(|s| s.strip_prefix("nai-vp-"))
                        .and_then(|s| s.split_once('-'))
                        .is_some_and(|(pid, suffix)| {
                            pid.parse::<u32>().is_ok()
                                && suffix.len() == 8
                                && suffix.bytes().all(|b| b.is_ascii_hexdigit())
                        });
                if owned {
                    let _ = std::fs::remove_dir_all(parent);
                }
            }
        }
    }
}
