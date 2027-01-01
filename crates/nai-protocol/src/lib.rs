//! Shared protocol, configuration, manifest, and JSON-RPC types for `nai`.

/// VMM process status for a guest-requested reboot that ended this run.
/// The request alone does not establish whether the guest panicked.
pub const EXIT_GUEST_RESET: u8 = 10;

/// Hand off execution permission through the inherited socketpair. A standalone
/// invocation has no manager. Backends that need a start receipt retain the stream.
#[cfg(unix)]
pub fn wait_for_manager() -> std::io::Result<Option<std::os::unix::net::UnixStream>> {
    use std::io::{Read, Write};
    use std::os::fd::AsFd;
    if std::env::var_os("NAI_STARTUP_HANDSHAKE").is_none() {
        return Ok(None);
    }
    let mut manager =
        std::os::unix::net::UnixStream::from(std::io::stdin().as_fd().try_clone_to_owned()?);
    manager.write_all(b"READY")?;
    let mut cmd = [0; 2];
    manager.read_exact(&mut cmd)?;
    if &cmd != b"GO" {
        return Err(std::io::Error::other("manager aborted launch"));
    }
    Ok(Some(manager))
}

mod agent;
pub mod api;
pub mod display_stream;
mod mount_parse;
mod mounts;
pub mod network;

pub use agent::*;
pub use api::*;
pub use display_stream::*;
pub use mount_parse::*;
pub use mounts::*;
pub use network::*;

pub const NAI_LAYER_MEDIA_TYPE: &str = "application/vnd.nai.overlaybd.layer.v1+zstd";
pub const NAI_LZ4_LAYER_MEDIA_TYPE: &str = "application/vnd.nai.overlaybd.layer.v1+lz4";
pub const NAI_RAW_LAYER_MEDIA_TYPE: &str = "application/vnd.nai.overlaybd.layer.v1+raw";

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn is_empty_path(p: &Path) -> bool {
    p.as_os_str().is_empty()
}

/// Canonical per-VM userspace NAT / guest TCP dial socket path under `run_dir`.
pub fn default_dial_sock_path(run_dir: &Path, vm_id: &str) -> PathBuf {
    run_dir.join(format!("vm-{vm_id}.dial.sock"))
}

pub const PROTOCOL_VERSION: u32 = 1;
pub const SNAPSHOT_SCHEMA_VERSION: u32 = 1;
pub const MAX_SNAPSHOT_LAYER_DEPTH: u32 = 32;
pub const MAX_SNAPSHOT_LAYERS: usize = 32;
pub const APPLE_SILICON_PAGE_SIZE: u64 = 16 * 1024;
pub const GUEST_FIXED_IP: &str = "10.0.2.15";
pub const GUEST_GATEWAY_IP: &str = "10.0.2.2";
pub const GUEST_DNS_IP: &str = "10.0.2.3";
pub const GUEST_FIXED_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

/// Resolve the default `ambrosia.bin` firmware path, preferring bundled copies shipped
/// alongside the binary (e.g. Homebrew `share/nai/ambrosia.bin`, sibling `firmware/ambrosia.bin`,
/// or repo checkout) before falling back to `~/.nai/firmware/ambrosia.bin`.
pub fn default_firmware_path() -> PathBuf {
    let mut candidates = Vec::new();
    if let Some(exe) = std::env::current_exe()
        .ok()
        .map(|exe| std::fs::canonicalize(&exe).unwrap_or(exe))
    {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("firmware/ambrosia.bin"));
            candidates.push(dir.join("ambrosia.bin"));
            candidates.push(dir.join("../share/nai/ambrosia.bin"));
            candidates.push(dir.join("../firmware/ambrosia.bin"));
            // Cargo target/{debug,release}/nai -> repo root firmware/ambrosia.bin
            candidates.push(dir.join("../../firmware/ambrosia.bin"));
        }
    }
    candidates.push(PathBuf::from("firmware/ambrosia.bin"));
    let home_fallback = std::env::var_os("HOME")
        .map(|h| PathBuf::from(h).join(".nai/firmware/ambrosia.bin"))
        .unwrap_or_else(|| PathBuf::from("ambrosia.bin"));
    for c in candidates {
        if c.is_file() {
            return std::fs::canonicalize(&c).unwrap_or(c);
        }
    }
    home_fallback
}

mod devices;
pub use devices::{Device, DevicePolicy, DeviceSpec, Devices};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmappleAssets {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aux_disk: Option<PathBuf>,
    /// Optional path to a detached `kernelcache.im4p` (or raw `MH_FILESET` Mach-O) injected into
    /// Ambrosia's in-memory `bundle.cpio` as `override-kernelcache.im4p` (without mutating Preboot).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_override: Option<PathBuf>,
    /// Optional path to a detached `LocalPolicy` (`*.img4`) injected into Ambrosia's in-memory
    /// `bundle.cpio` as `override-local-policy.img4` so Minimal disks need not keep boot policy
    /// inside a writable `Apple_APFS_ISC` partition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_policy_override: Option<PathBuf>,
    /// Optional path to a detached SFR `apticket.der` injected into Ambrosia's in-memory
    /// `bundle.cpio` as `override-sfr-apticket.der`. When paired with `local_policy_override`,
    /// Ambrosia skips opening the guest disk's `Apple_APFS_ISC` partition entirely.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sfr_apticket_override: Option<PathBuf>,
}

/// Image launch overrides supplied before the Manager knows the image machine.
/// Only resolved MachineConfig values are passed to a VMM.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageBootOptions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firmware_path: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kernel_path: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kernel_override: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boot_args: Option<String>,
}

/// Guest boot strategy — runtime is agnostic to guest SIP/SSV/kernel/userspace provenance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum MachineConfig {
    /// Boot via Ambrosia 0.1.3 firmware on the `vmapple` layout.
    /// Compatible with stock SIP-on macOS, SIP-off stripped macOS, and custom kernelcaches.
    #[serde(rename = "vmapple-v1")]
    VmappleV1 {
        #[serde(
            default = "default_firmware_path",
            skip_serializing_if = "is_empty_path"
        )]
        firmware_path: PathBuf,
        #[serde(default)]
        boot_args: Option<String>,
        /// Optional ECID (must match the Auxiliary Storage image's ECID).
        #[serde(default)]
        ecid: Option<u64>,
        #[serde(flatten)]
        assets: VmappleAssets,
    },
    /// Direct arm64 XNU / Darwin (or raw test binary) kernel boot without full firmware stack.
    #[serde(rename = "nai-virt-arm64-v1")]
    NaiVirtArm64V1 {
        kernel_path: PathBuf,
        #[serde(default)]
        dtb_path: Option<PathBuf>,
        #[serde(default)]
        initrd_path: Option<PathBuf>,
        #[serde(default)]
        boot_args: Option<String>,
        /// Optional root partition UUID exposed in ADT `/chosen/boot-uuid`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        root_uuid: Option<String>,
    },
    /// `vresearch1` / `vphone600ap` IMG4 + SPTM/TXM + OpenSEP dual-VM boot (`nai-vmm-vphone`).
    #[serde(rename = "vphone600ap-v1")]
    Vphone600apV1 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        aux_disk: Option<PathBuf>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        template_dir: Option<PathBuf>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ecid: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        boot_args: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        screen_ppi: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        screen_scale: Option<u32>,
    },
}

impl MachineConfig {
    pub fn aux_disk(&self) -> Option<&PathBuf> {
        match self {
            Self::VmappleV1 { assets, .. } => assets.aux_disk.as_ref(),
            Self::Vphone600apV1 { aux_disk, .. } => aux_disk.as_ref(),
            Self::NaiVirtArm64V1 { .. } => None,
        }
    }

    pub fn machine_type(&self) -> MachineType {
        match self {
            Self::NaiVirtArm64V1 { .. } => MachineType::NaiVirtArm64V1,
            Self::Vphone600apV1 { .. } => MachineType::Vphone600apV1,

            Self::VmappleV1 { .. } => MachineType::VmappleV1,
        }
    }
}

/// Storage backend selection for guest block devices.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DiskBackendKind {
    /// Raw file + APFS `clonefile` + dirty bitmap (bring-up & baseline).
    RawApfs,
    /// In-process `overlaybd-darwin` (`obd-core-adapter::BlockImage`).
    #[default]
    OverlayBd,
}

/// Inbound networking exposure mode.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum NetworkMode {
    /// Mode A (default, rootless): `nai-manager` dynamic reverse proxy (`*.localhost`, `/proxy`, `HTTP CONNECT`).
    #[default]
    DynamicProxy,
    /// Mode B (optional privileged `nai-netd`): `utun` 1:1 NAT giving the VM a host-routable private IP.
    UtunNat { host_ip: String },
}

fn default_port_host_ip() -> String {
    "127.0.0.1".to_string()
}

fn default_guest_host() -> String {
    "127.0.0.1".to_string()
}

fn default_true() -> bool {
    true
}

/// Docker `-p` style host-to-guest TCP port mapping (`[host_ip:][host_port]:guest_port`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortMapping {
    /// Host bind IP (`"127.0.0.1"` by default; `"0.0.0.0"` exposes to LAN).
    #[serde(default = "default_port_host_ip")]
    pub host_ip: String,
    /// Host TCP port (`0` asks the OS to pick an ephemeral port — useful for concurrent forks).
    #[serde(default)]
    pub host_port: u16,
    /// Target TCP port inside the guest.
    pub guest_port: u16,
    /// Target address inside the guest when tunneling through `nai-agent` (default `"127.0.0.1"`).
    #[serde(default = "default_guest_host")]
    pub guest_host: String,
    /// Route through guest `nai-agent` (`op: "tunnel"`, reaches both `127.0.0.1` and `0.0.0.0` listeners).
    /// Set to `false` to dial guest `en0` directly via `smoltcp`.
    #[serde(default = "default_true")]
    pub via_agent: bool,
}

impl PortMapping {
    /// Parse Docker `-p` syntax: `"19222:9222"`, `"0.0.0.0:19222:9222"`, `":9222"`, `"0.0.0.0::9222"`.
    pub fn parse_docker_spec(spec: &str) -> Result<Self, String> {
        let parts: Vec<&str> = spec.split(':').collect();
        let (host_ip, host_port_str, guest_port_str) = match parts.as_slice() {
            [g] => ("127.0.0.1", "", *g),
            [h, g] => ("127.0.0.1", *h, *g),
            [ip, h, g] => (if ip.is_empty() { "127.0.0.1" } else { *ip }, *h, *g),
            _ => {
                return Err(format!(
                    "invalid port mapping '{spec}' (expected [host_ip:][host_port]:guest_port)"
                ))
            }
        };
        let host_port = if host_port_str.is_empty() {
            0
        } else {
            host_port_str
                .parse::<u16>()
                .map_err(|_| format!("invalid host_port '{host_port_str}' in '{spec}'"))?
        };
        let guest_port = guest_port_str
            .parse::<u16>()
            .map_err(|_| format!("invalid guest_port '{guest_port_str}' in '{spec}'"))?;
        if guest_port == 0 {
            return Err(format!("guest_port must be > 0 in '{spec}'"));
        }
        Ok(Self {
            host_ip: host_ip.to_string(),
            host_port,
            guest_port,
            guest_host: default_guest_host(),
            via_agent: true,
        })
    }
}

/// Dual-path snapshot commit semantics.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SnapshotCommitMode {
    /// Fast local hot-fork snapshot: fsynced read-only layers, skips heavy digests.
    Sealed,
    /// Fully verified durable snapshot: SHA-256 digests, `F_FULLFSYNC`, atomic rename.
    Committed,
}

/// Unified host physical memory reclaim strategy for a VM.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MemoryReclaimMode {
    /// Default: attach 2-queue `virtio-balloon` (+ Ambrosia `Kernel.Patch` on cold boot)
    /// and listen for `hvc #0x4e42`; auto-switch to `Hvc` on first HVC call.
    #[default]
    Auto,
    /// Force host-driven VirtIO Balloon reclaim (suppress `hvc #0x4e42`).
    Balloon,
    /// Force naiOS custom XNU `hvc #0x4e42` reclaim (omit Balloon PCI device).
    Hvc,
    /// Disable active memory reclaim (suppress `hvc #0x4e42`).
    None,
}

impl MemoryReclaimMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Balloon => "balloon",
            Self::Hvc => "hvc",
            Self::None => "none",
        }
    }

    pub fn parse_str(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "balloon" => Ok(Self::Balloon),
            "hvc" => Ok(Self::Hvc),
            "none" | "off" => Ok(Self::None),
            other => Err(format!(
                "invalid memory-reclaim mode {other:?} (expected auto|balloon|hvc|none)"
            )),
        }
    }

    /// Whether a cold-boot VM with this mode should attach the VirtIO Balloon PCI device
    /// and inject Ambrosia's in-memory `AppleVirtIOBalloon` `Kernel.Patch`.
    pub fn attaches_balloon_on_cold_boot(&self) -> bool {
        matches!(self, Self::Auto | Self::Balloon)
    }
}

/// Per-VM memory reclaim configuration embedded in `RuntimeConfig`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryReclaimConfig {
    #[serde(default)]
    pub mode: MemoryReclaimMode,
    /// Minimum memory floor (MiB) preserved for the guest under balloon inflation.
    /// Also used as the elastic cold-boot floor when `elastic_boot_floor` is true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_memory_mib: Option<u64>,
    /// When true and `min_memory_mib` is set, pre-inflate unzeroed balloon pages on
    /// `DRIVER_OK` before userland boots (relies on Ambrosia's no-zero patch).
    #[serde(default)]
    pub elastic_boot_floor: bool,
    /// Target available headroom (MiB) kept inside guest before inflating.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_headroom_mib: Option<u64>,
    /// Idle seconds before active balloon starts gentle inflation (default: 15).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_threshold_secs: Option<u64>,
}

/// Live memory reclaim telemetry summary exposed by `nai-vmm` `"status"`, `naiv inspect`, and `nai-manager`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryReclaimSummary {
    pub configured_mode: MemoryReclaimMode,
    pub active_mode: MemoryReclaimMode,
    pub balloon_attached: bool,
    pub balloon_driver_ok: bool,
    pub agent_telemetry_connected: bool,
    pub guest_ram_mib: u64,
    pub min_memory_mib: u64,
    pub balloon_target_mib: u64,
    pub balloon_inflated_mib: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_available_mib: Option<u64>,
    #[serde(default)]
    pub guest_pressure_level: String,
    pub reclaimed_private_bytes: u64,
    pub hvc_calls: u64,
    pub balloon_inflates: u64,
    pub balloon_deflates: u64,
    pub balloon_emergency_deflates: u64,
}

/// Host scheduling only. Never part of the guest CPU topology or snapshot state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VcpuQos {
    #[default]
    Inherit,
    Background,
    Utility,
    Default,
    UserInitiated,
    UserInteractive,
}

impl std::str::FromStr for VcpuQos {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "inherit" => Ok(Self::Inherit),
            "background" => Ok(Self::Background),
            "utility" => Ok(Self::Utility),
            "default" => Ok(Self::Default),
            "user-initiated" => Ok(Self::UserInitiated),
            "user-interactive" => Ok(Self::UserInteractive),
            _ => Err(format!("invalid vCPU QoS: {s}")),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VcpuScheduling {
    pub qos: VcpuQos,
    pub trace: bool,
}

impl VcpuScheduling {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Per-instance launch configuration passed from `nai-manager` (or CLI) to `nai-vmm`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LaunchConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<ResolvedImage>,
    /// Persistent disk ancestry, also used when cold booting after stop.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_parent: Option<String>,
    /// Only set on the first invocation of a fork.
    #[serde(default)]
    pub restore: bool,
    pub vm_id: String,
    pub name: String,
    /// Optional registered image name/id.
    #[serde(default)]
    pub image_id: Option<String>,
    /// Optional key-value labels attached to the VM (e.g., `com.docker.compose.project`,
    /// `com.docker.compose.service`, `com.docker.compose.config-hash`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    // Keep the flat launch JSON shared with the gateway and standalone VMM tools.
    #[serde(flatten)]
    pub vm: VmConfig,
    #[serde(flatten)]
    pub runtime: RuntimeConfig,
}

/// Guest-visible NIC identity, independent of routing and access policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInterface {
    pub id: String,
}

impl NetworkInterface {
    // Both the NAT and the board use the same fixed guest MAC today.
    pub fn mac(&self) -> [u8; 6] {
        GUEST_FIXED_MAC
    }
}

pub fn default_network_interfaces() -> Vec<NetworkInterface> {
    vec![NetworkInterface { id: "net0".into() }]
}

/// Both current ARM64 machines require a root drive.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RootDrive {
    #[serde(default)]
    pub disk_backend: DiskBackendKind,
    #[serde(default, skip_serializing_if = "is_empty_path")]
    pub root_disk: PathBuf,
    /// Optional OverlayBD read-only lower layers (bottom to top) when using `OverlayBd`.
    #[serde(default)]
    pub overlaybd_lower_layers: Vec<PathBuf>,
    /// Optional OverlayBD writable upper directory.
    #[serde(default)]
    pub overlaybd_upper_dir: Option<PathBuf>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(from = "StorageWire", into = "StorageWire")]
pub struct Storage {
    pub root: RootDrive,
    pub data: Vec<DiskMountSpec>,
    pub shares: Vec<BindMountSpec>,
}

impl Storage {
    pub fn new(root: RootDrive, mounts: Vec<MountSpec>) -> Self {
        let mut storage = Self {
            root,
            data: vec![],
            shares: vec![],
        };
        storage.set_mounts(mounts);
        storage
    }

    pub fn set_mounts(&mut self, mounts: Vec<MountSpec>) {
        self.data.clear();
        self.shares.clear();
        for mount in mounts {
            match mount {
                MountSpec::Disk(disk) => self.data.push(disk),
                MountSpec::Bind(share) => self.shares.push(share),
            }
        }
    }

    pub fn mounts(&self) -> Vec<MountSpec> {
        self.data
            .iter()
            .cloned()
            .map(MountSpec::Disk)
            .chain(self.shares.iter().cloned().map(MountSpec::Bind))
            .collect()
    }
}

// CLI, Gateway and the agent exchange a single list of mount directives.
#[derive(Serialize, Deserialize)]
struct StorageWire {
    #[serde(flatten)]
    root: RootDrive,
    #[serde(default)]
    mounts: Vec<MountSpec>,
}

impl From<StorageWire> for Storage {
    fn from(wire: StorageWire) -> Self {
        Self::new(wire.root, wire.mounts)
    }
}

impl From<Storage> for StorageWire {
    fn from(storage: Storage) -> Self {
        Self {
            mounts: storage.mounts(),
            root: storage.root,
        }
    }
}

/// Machine, boot assets and guest-visible hardware selected for this VM.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VmConfig {
    #[serde(default, skip_serializing_if = "Devices::is_empty")]
    pub devices: Devices,
    pub machine: MachineConfig,
    pub cpus: u32,
    pub memory_mib: u64,
    #[serde(flatten)]
    pub storage: Storage,
    #[serde(default = "default_network_interfaces")]
    pub network_interfaces: Vec<NetworkInterface>,
    /// Number of pre-allocated unmounted `virtio-fs` slots (`nai-slot-0..N-1`) for dynamic COW fork rebinding.
    #[serde(default)]
    pub reserved_fs_slots: u8,
    /// Optional SHA-256 digest (`sha256:...`) of the selected kernel recorded into `SnapshotManifest`
    /// so Warm Snapshots are automatically invalidated when the image's kernel changes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_digest: Option<String>,
}

/// Host-side services, resource policy and per-process bindings.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RuntimeConfig {
    /// Per-VM network attachments (`default`, `none`, or custom network names).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<NetworkAttachmentSpec>,
    #[serde(default, skip_serializing_if = "VcpuScheduling::is_default")]
    pub vcpu_scheduling: VcpuScheduling,
    #[serde(default)]
    pub network_mode: NetworkMode,
    /// Per-VM AgentENV-compatible network egress & ingress security policy.
    #[serde(default, skip_serializing_if = "VmNetworkPolicy::is_default")]
    pub network_policy: VmNetworkPolicy,
    /// When `true` (`--network none`), blocks all guest-originated outbound business traffic
    /// while preserving host-initiated `dial.sock` control-plane connectivity to `nai-agent`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub network_airgapped: bool,
    /// Node-level non-overridable denied CIDRs injected by `nai-manager` at VM spawn.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub always_denied_cidrs: Vec<String>,
    #[serde(default)]
    pub serial_log: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "is_empty_path")]
    pub control_sock: PathBuf,
    #[serde(default, skip_serializing_if = "is_empty_path")]
    pub dial_sock: PathBuf,
    #[serde(default)]
    pub vsock_sock: Option<PathBuf>,
    /// Inherited shared-flock lease file descriptors (passed across `exec` by `nai-manager`).
    #[serde(default)]
    pub inherited_lease_fds: Vec<i32>,
    /// Docker `-p` style host-to-guest TCP port forwards (runtime-only, not stored in snapshots).
    #[serde(default)]
    pub ports: Vec<PortMapping>,
    /// Optional virtual USB UVC camera source attached to the xHCI controller at boot/fork:
    /// `"test-pattern"`, `"test-pattern:1280x720@30"`, or `"shm:/path/to/camera.shm"`.
    #[serde(default)]
    pub camera: Option<String>,
    /// Optional per-VM text label stamped onto the virtual camera's NV12 frames.
    #[serde(default)]
    pub camera_label: Option<String>,
    /// Unified host physical memory reclaim configuration (`auto|balloon|hvc|none`).
    #[serde(default)]
    pub memory_reclaim: MemoryReclaimConfig,
    /// Resolved host path to the immutable, content-addressed `nai-tools` directory
    /// (`<data_dir>/tools/macos-arm64/<sha256>/`, containing `bin/nai-agent` and optional `lib/`),
    /// attached read-only via `virtio-fs` (`tag="nai-tools"`, guest path `/opt/nai`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools_dir: Option<PathBuf>,
    /// SHA-256 digest (`sha256:...`) of `tools_dir` recorded into `SnapshotManifest` so Warm
    /// Snapshots are automatically invalidated when the host's `nai-agent`/tools change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools_digest: Option<String>,
    /// Split-Mapping DAX mode for cross-VM `dyld_shared_cache` sharing (`auto` by default,
    /// `disabled` when explicitly opted out via `--no-dax`).
    #[serde(default)]
    pub dax_mode: DaxMode,
    /// Resolved host path to the flat 16 KiB-aligned `dyld-cache-*.dax` backing file mapped at
    /// `DYLD_DAX_BASE_GPA` (`0x0c_0000_0000`). Automatically populated by `nai-manager` or snapshot
    /// restoration when `dax_mode == DaxMode::Auto`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dax_file: Option<PathBuf>,
}

/// Immutable inputs retained independently of image tags.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResolvedImage {
    pub digest: Option<String>,
    pub root_path: PathBuf,
    pub storage_block_size: Option<u64>,
    pub startup_manifest_path: Option<PathBuf>,
    pub runtime_config: ImageRuntimeConfig,
}

impl LaunchConfig {
    pub fn restore_from(&self) -> Option<&String> {
        self.disk_parent.as_ref().filter(|_| self.restore)
    }

    pub fn validate_bindings(&self) -> Result<(), String> {
        if let MachineConfig::Vphone600apV1 {
            aux_disk,
            template_dir,
            screen_scale,
            screen_ppi,
            ..
        } = &self.vm.machine
        {
            self.vm
                .devices
                .validate_for_machine(MachineType::Vphone600apV1)?;
            let reclaim = &self.runtime.memory_reclaim;
            if reclaim.mode == MemoryReclaimMode::Hvc
                || reclaim.target_headroom_mib.is_some()
                || reclaim.idle_threshold_secs.is_some()
                || reclaim.min_memory_mib.is_some_and(|m| {
                    m > self.vm.memory_mib || reclaim.mode == MemoryReclaimMode::None
                })
            {
                return Err("unsupported vPhone memory reclaim policy or floor".into());
            }
            if self.vm.network_interfaces.len() != 1 {
                return Err(
                    "vphone600ap-v1 requires exactly one NIC (use --network none for isolation)"
                        .into(),
                );
            }
            if !(1..=8).contains(&self.vm.cpus)
                || self.vm.memory_mib < 512
                || self.vm.memory_mib.checked_mul(1024 * 1024).is_none()
            {
                return Err("vphone600ap-v1 requires 1..=8 CPUs and at least 512 MiB".into());
            }
            if self.restore && self.disk_parent.is_none() {
                return Err("vphone600ap-v1 restore requires disk_parent".into());
            }
            if self.vm.kernel_digest.is_some() {
                return Err("vphone600ap-v1 does not support detached kernels".into());
            }
            if self.image.is_some() && template_dir.is_some() {
                return Err("vPhone image requires its own aux template".into());
            }
            if aux_disk.is_some() == template_dir.is_some() {
                return Err("vphone600ap-v1 requires exactly one firmware template (aux or local directory)".into());
            }
            if screen_scale.is_some_and(|v| !(1..=4).contains(&v)) || *screen_ppi == Some(0) {
                return Err("invalid vPhone screen scale or PPI".into());
            }
            if self.vm.storage.root.disk_backend != DiskBackendKind::OverlayBd
                || !self.vm.storage.mounts().is_empty()
                || self.vm.reserved_fs_slots != 0
                || self
                    .image
                    .as_ref()
                    .is_some_and(|img| !img.runtime_config.volumes.is_empty())
            {
                return Err("vphone600ap-v1 supports one OverlayBD root disk and no additional mounts or slots".into());
            }
        }

        if let Some(source) = &self.runtime.camera {
            if !self.vm.devices.has(Device::Camera) {
                return Err("camera source requires a camera controller".into());
            }
            if source.trim().is_empty() {
                return Err("empty camera source".into());
            }
        } else if self.runtime.camera_label.is_some() {
            return Err("camera label requires a source".into());
        }
        match self.vm.network_interfaces.as_slice() {
            [] if !self.runtime.ports.is_empty() => Err("port forwarding requires a NIC".into()),
            [] => Ok(()),
            [nic] if nic.id.trim().is_empty() => Err("empty NIC id".into()),
            [_] => Ok(()),
            _ => Err("only one NIC is supported".into()),
        }
    }

    /// Build the initial runtime network routing & policy snapshot applied by `nai-vmm` at boot.
    pub fn initial_network_snapshot(&self) -> VmNetworkRoutingSnapshot {
        let mut networks = self.runtime.networks.clone();
        let mut airgapped = self.runtime.network_airgapped;
        let _ = normalize_and_validate_networks(&mut networks, &mut airgapped);
        VmNetworkRoutingSnapshot {
            generation: 1,
            airgapped,
            all_internal: false,
            always_denied_cidrs: self.runtime.always_denied_cidrs.clone(),
            memberships: Vec::new(),
            peers: Vec::new(),
            dns_records: BTreeMap::new(),
            policy: self.runtime.network_policy.clone(),
        }
    }
}

/// Split-Mapping DAX policy for `dyld_shared_cache` cross-VM zero-copy sharing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DaxMode {
    /// Automatically attach the host's cached `dyld-cache-*.dax` matching this VM's bloodline
    /// (or parent snapshot) without requiring any user flags or environment variables.
    #[default]
    Auto,
    /// Explicitly disable Split-Mapping DAX (`--no-dax`).
    Disabled,
}

/// Split-Mapping DAX metadata recorded in `SnapshotManifest` when a snapshot was captured with an
/// active DAX window. Restoring such a snapshot automatically re-attaches the matching host `.dax`
/// file at `gpa` and fails fast if the backing file is missing or mismatched.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaxSnapshotInfo {
    pub path: PathBuf,
    pub gpa: u64,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dyld_uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_build: Option<String>,
}

/// Locate a host-cached Split-Mapping DAX file (`dyld-cache-<uuid|build>.dax`) under
/// `<data_dir>/cache/dax/` (falling back to `$HOME/.nai/cache/dax/` when `data_dir` differs).
///
/// Matches `dyld_uuid` first (exact cache identity), then `os_build` (e.g. `25F71`). Returns
/// `None` when neither identifier is known or no matching file exists on disk.
pub fn resolve_cached_dax_file(
    data_dir: &std::path::Path,
    dyld_uuid: Option<&str>,
    os_build: Option<&str>,
) -> Option<PathBuf> {
    let mut candidate_dirs = vec![data_dir.join("cache").join("dax")];
    if let Some(home) = std::env::var_os("HOME") {
        let home_dax = PathBuf::from(home).join(".nai").join("cache").join("dax");
        if candidate_dirs.first() != Some(&home_dax) {
            candidate_dirs.push(home_dax);
        }
    }
    let mut names: Vec<String> = Vec::new();
    if let Some(uuid) = dyld_uuid.map(str::trim).filter(|s| !s.is_empty()) {
        names.push(format!("dyld-cache-{uuid}.dax"));
    }
    if let Some(build) = os_build.map(str::trim).filter(|s| !s.is_empty()) {
        names.push(format!("dyld-cache-{build}.dax"));
    }
    for dir in candidate_dirs {
        for name in &names {
            let p = dir.join(name);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

/// Snapshot disk layer artifact metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskSnapshotArtifact {
    pub backend: DiskBackendKind,
    /// Relative path inside the snapshot directory (or OverlayBD layer blob path).
    pub relative_path: String,
    pub virtual_size: u64,
    pub logical_block_size: u32,
    #[serde(default)]
    pub sha256: Option<String>,
    /// Base lower OverlayBD layer paths (e.g. `base.obd`) below the snapshot chain.
    #[serde(default)]
    pub base_lower_layers: Vec<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hardware {
    pub cpus: u32,
    pub memory_mib: u64,
    pub devices: Devices,
    pub network_interfaces: Vec<NetworkInterface>,
}
impl VmConfig {
    pub fn hardware(&self) -> Hardware {
        Hardware {
            cpus: self.cpus,
            memory_mib: self.memory_mib,
            devices: self.devices.canonical(),
            network_interfaces: self.network_interfaces.clone(),
        }
    }
}
impl SnapshotManifest {
    pub fn hardware(&self) -> Hardware {
        Hardware {
            cpus: self.cpus,
            memory_mib: self.memory_bytes / (1024 * 1024),
            devices: self.devices.canonical(),
            network_interfaces: self.network_interfaces.clone(),
        }
    }
}

/// Snapshot metadata stored as `<snapshot_dir>/manifest.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotManifest {
    pub machine: MachineConfig,
    pub balloon: bool,
    pub image: Option<ResolvedImage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warm_version: Option<String>,
    pub schema_version: u32,
    pub network_interfaces: Vec<NetworkInterface>,
    pub snapshot_id: String,
    pub name: String,
    #[serde(default)]
    pub parent_id: Option<String>,
    /// 0 for base full-RAM snapshot; 1..=32 for incremental delta layers.
    pub layer_depth: u32,
    pub commit_state: SnapshotCommitMode,
    pub published: bool,
    pub durable: bool,
    pub boot_session_uuid: String,
    pub created_at_unix_ms: u64,
    pub devices: Devices,
    pub cpus: u32,
    pub memory_bytes: u64,
    pub page_size: u64,
    /// Relative filename of RAM payload (`ram.base` or `ram.delta`).
    pub ram_file: String,
    /// Relative filename of `VMACRNG1` range table (present for incremental deltas).
    #[serde(default)]
    pub ranges_file: Option<String>,
    #[serde(default)]
    pub aux_file: Option<String>,
    pub vmstate_file: String,
    pub disk_artifact: DiskSnapshotArtifact,
    #[serde(default)]
    pub sha256_digests: BTreeMap<String, String>,
    /// Opt-in snapshotted data disk artifacts.
    #[serde(default)]
    pub data_disks: Vec<DataDiskSnapshotArtifact>,
    /// Frozen PCIe mount slot table (`virtio-blk` data disks + `virtio-fs` explicit & reserved slots).
    #[serde(default)]
    pub mount_slots: Vec<SnapshotMountSlot>,
    /// Host ABI fingerprint (`<os>-<arch>-cpu<family>-<osbuild>`) recorded at capture time to guard
    /// Warm Snapshot COW forks against cross-chip / cross-host-OS incompatibility.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_abi: Option<String>,
    /// SHA-256 digest (`sha256:...`) of the detached `kernel` OCI layer active when the snapshot
    /// was captured (`None` for Preboot stock kernel). Used to invalidate stale Warm Snapshots when
    /// an image swaps its kernel layer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_digest: Option<String>,
    /// SHA-256 digest (`sha256:...`) of the host-injected `nai-tools` bundle active when the
    /// snapshot was captured (`None` if no `nai-tools` share was attached).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools_digest: Option<String>,
    /// Split-Mapping DAX window active when this snapshot was captured (`None` if DAX was inactive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dax: Option<DaxSnapshotInfo>,
    /// Guest boot contract active when this snapshot was captured (`VmappleDirect` vs `DirectKernel`),
    /// preserved across COW forks so PCIe MMIO windows and VirtIO device IDs match verbatim.
    pub machine_type: MachineType,
}

/// Canonical local host ABI fingerprint (`<os>-<arch>-cpu<cpufamily>-<osbuild>` on macOS).
///
/// Captures both the Apple Silicon generation (`hw.cpufamily`) and the host macOS build
/// (`kern.osversion`, falling back to `kern.osrelease`) so Warm Snapshots are never blindly
/// restored across incompatible chip ISA features or opaque `hv_gic_state` formats.
pub fn current_host_abi() -> String {
    static CACHED: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    CACHED.get_or_init(compute_host_abi_uncached).clone()
}

/// Host macOS product version (e.g. `"26.6.2"` or `"27.2.1"` via `kern.osproductversion`).
pub fn current_host_os_version() -> Option<String> {
    static CACHED: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    CACHED
        .get_or_init(|| {
            #[cfg(target_os = "macos")]
            {
                sysctl_string(c"kern.osproductversion")
            }
            #[cfg(not(target_os = "macos"))]
            {
                None
            }
        })
        .clone()
}

/// Parse the leading major version integer from a macOS product version string (`"27.2.1"` -> `Some(27)`).
pub fn parse_macos_major_version(version: &str) -> Option<u32> {
    version
        .trim()
        .split('.')
        .next()
        .and_then(|major| major.parse::<u32>().ok())
        .filter(|&v| v > 0)
}

/// Host macOS major version integer (e.g. `Some(26)` or `Some(27)`), used by cluster routers
/// to match same-major guest OS images and prevent macOS 27 guests from landing on macOS 26 hosts.
pub fn current_host_macos_major() -> Option<u32> {
    current_host_os_version()
        .as_deref()
        .and_then(parse_macos_major_version)
}

fn compute_host_abi_uncached() -> String {
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;

    #[cfg(target_os = "macos")]
    {
        let cpu_family = sysctl_u32(c"hw.cpufamily")
            .map(|v| format!("cpu{v:x}"))
            .unwrap_or_else(|| "cpu0".to_string());
        let os_build = sysctl_string(c"kern.osversion")
            .or_else(|| sysctl_string(c"kern.osrelease"))
            .unwrap_or_else(|| "unknown".to_string());
        format!("{os}-{arch}-{cpu_family}-{os_build}")
    }

    #[cfg(not(target_os = "macos"))]
    {
        format!("{os}-{arch}")
    }
}

#[cfg(target_os = "macos")]
fn sysctl_u32(name: &std::ffi::CStr) -> Option<u32> {
    let mut val: u32 = 0;
    let mut len = std::mem::size_of::<u32>();
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            (&mut val as *mut u32).cast::<libc::c_void>(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 && len == std::mem::size_of::<u32>() {
        Some(val)
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
fn sysctl_string(name: &std::ffi::CStr) -> Option<String> {
    let mut len: usize = 0;
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            std::ptr::null_mut(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || len == 0 || len > 256 {
        return None;
    }
    let mut buf = vec![0u8; len];
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            buf.as_mut_ptr().cast::<libc::c_void>(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    buf.truncate(len);
    while buf.last() == Some(&0) {
        buf.pop();
    }
    let s = String::from_utf8(buf).ok()?.trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// Guest identity, clock, and mount refresh payload pushed via `nai-agent` right after COW fork resume.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumeContext {
    pub sandbox_id: String,
    pub epoch: u64,
    pub host_time_ns: u64,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub mounts: Vec<AgentMountDirective>,
    #[serde(default)]
    pub unmount_paths: Vec<PathBuf>,
}

/// Image purpose is independent of the guest OS and machine.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ImageKind {
    #[default]
    System,
    DataDisk,
}

/// Guest rootfs filesystem type.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RootfsFsKind {
    #[default]
    Apfs,
    Ext4,
}

/// Guest boot contract used to cold-boot the image.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MachineType {
    #[default]
    #[serde(rename = "vmapple-v1")]
    VmappleV1,
    #[serde(rename = "nai-virt-arm64-v1")]
    NaiVirtArm64V1,
    #[serde(rename = "vphone600ap-v1")]
    Vphone600apV1,
}

impl MachineType {
    pub fn os(self) -> &'static str {
        match self {
            Self::Vphone600apV1 => "ios",
            Self::VmappleV1 | Self::NaiVirtArm64V1 => "darwin",
        }
    }
}

/// Distributed boot assets use content digests, never host paths.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageBoot {
    pub machine: MachineType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kernel: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub args: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ecid: Option<u64>,
}

/// Single OverlayBD read-only layer reference in an image stack (bottom-to-top).
/// Supports hybrid stacks combining remote lazy OCI layers (`External`) with newly built local
/// OverlayBD delta layers (`Local`) so builds never full-pull remote bases and `naiv image push`
/// avoids re-uploading base layers already present in the registry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum LayerRef {
    Local {
        path: PathBuf,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        digest: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        size_bytes: Option<u64>,
    },
    External {
        /// OCI image reference where this layer blob lives (e.g. `oci://registry.example.com/nai/macos:26.5`
        /// or `registry.example.com/nai/macos:26.5`).
        oci_ref: String,
        /// Content digest (`sha256:...`).
        digest: String,
        size_bytes: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        media_type: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
    },
}

impl LayerRef {
    pub fn digest(&self) -> Option<&str> {
        match self {
            Self::Local { digest, .. } => digest.as_deref(),
            Self::External { digest, .. } => Some(digest.as_str()),
        }
    }

    pub fn local_path(&self) -> Option<&std::path::Path> {
        match self {
            Self::Local { path, .. } => Some(path.as_path()),
            Self::External { .. } => None,
        }
    }

    pub fn is_external(&self) -> bool {
        matches!(self, Self::External { .. })
    }

    pub fn size_bytes(&self) -> Option<u64> {
        match self {
            Self::Local { size_bytes, .. } => *size_bytes,
            Self::External { size_bytes, .. } => Some(*size_bytes),
        }
    }

    /// Convert to a storage spec string consumable by `OverlayBdBackend::open_remote` / `nai-storaged`.
    pub fn storage_spec(&self) -> String {
        match self {
            Self::Local { path, .. } => path.display().to_string(),
            Self::External { oci_ref, .. } => oci_ref.clone(),
        }
    }

    /// Return a pre-resolved direct OCI blob URI (`oci[+http]://<host>/<repo>/blobs/<digest>?size=<bytes>`)
    /// when this external layer already carries a valid SHA-256 digest and non-zero size, allowing
    /// `nai-storaged` to bypass OCI manifest HTTP fetches on cold start. Falls back to [`Self::storage_spec`].
    pub fn direct_storage_spec(&self) -> String {
        if let Self::External {
            oci_ref,
            digest,
            size_bytes,
            ..
        } = self
        {
            if digest.starts_with("sha256:") && digest.len() == 71 && *size_bytes > 0 {
                let raw = oci_ref.trim();
                let (scheme, stripped) = if let Some(r) = raw.strip_prefix("oci+http://") {
                    ("oci+http", r)
                } else if let Some(r) = raw.strip_prefix("oci://") {
                    ("oci", r)
                } else {
                    return self.storage_spec();
                };
                if let Some((registry, repo_and_ref)) = stripped.split_once('/') {
                    let repo = if let Some((r, _)) = repo_and_ref.split_once('@') {
                        r
                    } else if let Some((r, _)) = repo_and_ref.rsplit_once(':') {
                        r
                    } else {
                        repo_and_ref
                    };
                    if !registry.is_empty() && !repo.is_empty() {
                        return format!(
                            "{scheme}://{registry}/{repo}/blobs/{digest}?size={size_bytes}"
                        );
                    }
                }
            }
        }
        self.storage_spec()
    }
}

/// OCI-compatible runtime defaults inherited from Dockerfile instructions (`ENV`, `WORKDIR`, `USER`,
/// `ENTRYPOINT`, `CMD`, `EXPOSE`, `LABEL`, `STOPSIGNAL`, `VOLUME`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageRuntimeConfig {
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workdir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default)]
    pub entrypoint: Vec<String>,
    #[serde(default)]
    pub cmd: Vec<String>,
    #[serde(default)]
    pub exposed_ports: Vec<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_signal: Option<String>,
    #[serde(default)]
    pub volumes: Vec<String>,
}

impl ImageRuntimeConfig {
    pub fn is_empty(&self) -> bool {
        self.env.is_empty()
            && self.workdir.is_none()
            && self.user.is_none()
            && self.entrypoint.is_empty()
            && self.cmd.is_empty()
            && self.exposed_ports.is_empty()
            && self.labels.is_empty()
            && self.stop_signal.is_none()
            && self.volumes.is_empty()
    }
}

/// Recommended runtime VM hardware defaults embedded in OCI `config.json`'s `nai` extension
/// (populated from `LABEL org.nai-vm.recommend.*` during `naiv build` and consumed by `naiv run`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageRecommendConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpus: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mb: Option<u64>,
}

impl ImageRecommendConfig {
    pub fn is_empty(&self) -> bool {
        self.cpus.is_none() && self.memory_mb.is_none()
    }

    /// Overlay `other`'s non-None fields onto `self`, returning `None` if all fields remain unset.
    pub fn merged_with(&self, other: &Self) -> Option<Self> {
        let merged = Self {
            cpus: other.cpus.or(self.cpus),
            memory_mb: other.memory_mb.or(self.memory_mb),
        };
        if merged.is_empty() {
            None
        } else {
            Some(merged)
        }
    }
}

/// Provenance recorded when an image is produced by `naiv build`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageBuildProvenance {
    pub built_at_unix_ms: u64,
    pub base_image: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_stage: Option<String>,
    #[serde(default)]
    pub step_count: usize,
    #[serde(default)]
    pub cache_hits: usize,
}

/// Read-only OS & kernel lineage metadata persisted in `ImageRecord` and OCI Manifest annotations,
/// automatically inherited across `FROM` during `naiv build` (`image-init-and-distribution-design.md` §3.2).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageLineage {
    /// macOS marketing version (e.g. `"26.5"` — `org.naios.os.version`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    /// Exact macOS OS Build identifier (e.g. `"25F71"` — `org.naios.os.build`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_build: Option<String>,
    /// 16-byte UUID of `dyld_shared_cache_arm64e` (`org.naios.dyld.uuid`), used for
    /// version-safe Split-Mapping DAX cross-template sharing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dyld_uuid: Option<String>,
    /// Base image variant (`"stock"` | `"minimal"` — `org.naios.variant`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
    /// Kernel flavor (`"stock"` | `"naios-xnu"` — `org.naios.kernel.type`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_type: Option<String>,
    /// SHA-256 digest (`sha256:...`) of the detached `kernel` OCI non-disk layer
    /// (`org.naios.kernel.digest`), used for warm-snapshot invalidation on kernel swap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_digest: Option<String>,
}

impl ImageLineage {
    pub fn is_empty(&self) -> bool {
        self.os_version.is_none()
            && self.os_build.is_none()
            && self.dyld_uuid.is_none()
            && self.variant.is_none()
            && self.kernel_type.is_none()
            && self.kernel_digest.is_none()
    }
}

/// Registered guest image in `nai-manager`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageRecord {
    /// Computed by the owning node when registering or loading the image.
    #[serde(skip)]
    pub content_version: Option<String>,
    pub name: String,
    pub backend: DiskBackendKind,
    pub root_path: PathBuf,
    /// Ordered read-only OverlayBD layers (bottom-to-top, e.g. preboot -> core -> gui).
    #[serde(default)]
    pub layers: Vec<PathBuf>,
    /// Rich ordered read-only layer stack supporting hybrid `External` (lazy OCI) + `Local` layers.
    /// When empty, consumers fall back to `layers` (or `root_path`) for backward compatibility.
    #[serde(default)]
    pub layer_refs: Vec<LayerRef>,
    #[serde(default)]
    pub aux_path: Option<PathBuf>,
    /// Optional content-addressed SHA-256 digest (`sha256:...`) of `aux_path`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aux_digest: Option<String>,
    /// Optional per-image recommended lazy cache block size (`org.naios.storage.block-size`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_block_size: Option<u64>,
    /// Optional per-image recommended prefetch policy (`org.naios.storage.prefetch`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_prefetch: Option<String>,
    /// Optional local path to inherited/pulled Startup Manifest JSON (`startup-manifest.json`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_manifest_path: Option<PathBuf>,
    /// Optional content-addressed SHA-256 digest (`sha256:...`) of `startup_manifest_path`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_manifest_digest: Option<String>,
    #[serde(default)]
    pub ecid: Option<u64>,
    #[serde(default)]
    pub kernel_path: Option<PathBuf>,
    #[serde(default, flatten)]
    pub lineage: ImageLineage,
    #[serde(default)]
    pub boot_args: Option<String>,
    /// Optional OCI reference this image was pulled from (e.g. `registry.example.com/nai/naios:26.5-gui`).
    #[serde(default)]
    pub oci_reference: Option<String>,
    /// Optional OCI manifest digest (`sha256:...`).
    #[serde(default)]
    pub oci_digest: Option<String>,
    /// Guest device declarations preserved across pull, build and push.
    #[serde(default, skip_serializing_if = "Devices::is_empty")]
    pub devices: Devices,
    #[serde(default)]
    pub kind: ImageKind,
    #[serde(default)]
    pub rootfs_fs: RootfsFsKind,
    pub machine_type: MachineType,
    #[serde(default)]
    pub runtime_config: ImageRuntimeConfig,
    /// Optional recommended runtime VM hardware defaults (`LABEL org.nai-vm.recommend.*`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommend: Option<ImageRecommendConfig>,
    /// Optional warm snapshot id for instant fork-based startup (`--snapshot` during `naiv build`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warm_snapshot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_provenance: Option<ImageBuildProvenance>,
    pub virtual_size: u64,
    pub created_at_unix_ms: u64,
}

impl ImageKind {
    pub fn validate_boot(
        self,
        machine: MachineType,
        kernel: bool,
        aux: bool,
        ecid: Option<u64>,
        args: Option<&str>,
        devices: &Devices,
    ) -> Result<(), String> {
        match self {
            Self::System if machine == MachineType::Vphone600apV1 && (kernel || !aux) => {
                Err("vphone600ap-v1 requires an aux template and rejects a detached kernel".into())
            }
            Self::DataDisk
                if kernel || aux || ecid.is_some() || args.is_some() || !devices.is_empty() =>
            {
                Err("data-disk cannot declare boot assets or devices".into())
            }
            Self::System
                if machine == MachineType::NaiVirtArm64V1 && (!kernel || aux || ecid.is_some()) =>
            {
                Err("nai-virt-arm64-v1 requires a kernel and rejects aux/ECID".into())
            }
            _ => Ok(()),
        }
    }
}

impl ImageRecord {
    pub fn validate_boot(&self) -> Result<(), String> {
        self.kind.validate_boot(
            self.machine_type,
            self.kernel_path.is_some(),
            self.aux_path.is_some(),
            self.ecid,
            self.boot_args.as_deref(),
            &self.devices,
        )
    }

    /// Return the authoritative ordered layer list (bottom-to-top), falling back to legacy `layers`
    /// or `root_path` when `layer_refs` is empty.
    pub fn effective_layer_refs(&self) -> Vec<LayerRef> {
        if !self.layer_refs.is_empty() {
            return self.layer_refs.clone();
        }
        if !self.layers.is_empty() {
            return self
                .layers
                .iter()
                .map(|p| LayerRef::Local {
                    path: p.clone(),
                    digest: None,
                    size_bytes: None,
                })
                .collect();
        }
        let root_str = self.root_path.display().to_string();
        if root_str.starts_with("oci://") || root_str.starts_with("oci+http://") {
            vec![LayerRef::External {
                oci_ref: root_str,
                digest: self.oci_digest.clone().unwrap_or_default(),
                size_bytes: self.virtual_size,
                media_type: None,
                title: None,
            }]
        } else {
            vec![LayerRef::Local {
                path: self.root_path.clone(),
                digest: None,
                size_bytes: None,
            }]
        }
    }
}

/// Live VM instance summary tracked by `nai-manager`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmRecord {
    pub vm_id: String,
    pub name: String,
    pub devices: Devices,
    pub state: VmState,
    pub pid: Option<u32>,
    pub cpus: u32,
    pub memory_mib: u64,
    pub dial_sock: PathBuf,
    pub control_sock: PathBuf,
    pub network_mode: NetworkMode,
    #[serde(default, skip_serializing_if = "VmNetworkPolicy::is_default")]
    pub network_policy: VmNetworkPolicy,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub network_airgapped: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_access_token: Option<String>,
    #[serde(default)]
    pub image_id: Option<String>,
    #[serde(default)]
    pub parent_snapshot: Option<String>,
    #[serde(default)]
    pub ports: Vec<PortMapping>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    pub created_at_unix_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VmState {
    Created,
    Starting,
    Running,
    Paused,
    Stopped,
    Failed,
}

/// Garbage collection report.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcReport {
    pub dry_run: bool,
    pub scanned: usize,
    pub live_leased: Vec<String>,
    pub referenced_by_child: Vec<String>,
    pub reclaimed: Vec<String>,
    pub bytes_reclaimed: u64,
}

/// JSON-RPC request envelope used over UDS between `nai-cli`, `nai-manager`, and `nai-vmm`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RpcRequest {
    pub id: u64,
    pub method: String,
    #[serde(default)]
    pub params: serde_json::Value,
}

/// JSON-RPC response envelope.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RpcResponse {
    pub id: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RpcError {
    pub code: i32,
    pub message: String,
}

impl RpcResponse {
    pub fn ok(id: u64, result: serde_json::Value) -> Self {
        Self {
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: u64, code: i32, message: impl Into<String>) -> Self {
        Self {
            id,
            result: None,
            error: Some(RpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardware_uses_effective_display_size() {
        assert!(serde_json::from_str::<MachineConfig>(r#"{"kind":"restore"}"#).is_err());
        let mut explicit = Devices::desktop();
        explicit
            .configure_display(Some((1280, 800)), false)
            .unwrap();
        assert_eq!(explicit.canonical(), Devices::desktop().canonical());
        let native = MachineType::NaiVirtArm64V1;
        let empty = Devices::default();
        assert!(ImageKind::System
            .validate_boot(native, false, false, None, None, &empty)
            .is_err());
        assert!(ImageKind::System
            .validate_boot(native, true, true, None, None, &empty)
            .is_err());
        assert!(ImageKind::DataDisk
            .validate_boot(native, true, false, None, None, &empty)
            .is_err());
    }

    #[test]
    fn boot_assets_belong_to_vmapple() {
        let machine: MachineConfig = serde_json::from_value(serde_json::json!({
            "kind": "vmapple-v1", "aux_disk": "/aux", "kernel_override": "/kc",
            "local_policy_override": "/policy", "sfr_apticket_override": "/ticket"
        }))
        .unwrap();
        let wire = serde_json::to_value(machine).unwrap();
        assert_eq!(wire["aux_disk"], "/aux");
        assert_eq!(wire["kernel_override"], "/kc");
        assert_eq!(wire["local_policy_override"], "/policy");
        assert_eq!(wire["sfr_apticket_override"], "/ticket");
    }

    #[test]
    fn storage_separates_shares_from_disks_on_the_wire_roundtrip() {
        let request = serde_json::json!({
            "vm_id":"test", "name":"test", "cpus":1, "memory_mib":1024,
            "machine":{"kind":"nai-virt-arm64-v1","kernel_path":"/kernel"},
            "root_disk":"/root", "mounts":[
                {"type":"bind","tag":"dir","host_path":"/host","guest_path":"/guest"},
                {"type":"disk","id":"data","source_path":"/disk"}
            ]
        });
        let cfg: LaunchConfig = serde_json::from_value(request).unwrap();
        assert_eq!(cfg.vm.storage.root.root_disk, PathBuf::from("/root"));
        assert_eq!(cfg.vm.storage.data[0].id, "data");
        assert_eq!(cfg.vm.storage.shares[0].tag, "dir");
        let flat = serde_json::to_value(&cfg).unwrap();
        assert_eq!(flat["mounts"][0]["type"], "disk");
        let restored: LaunchConfig = serde_json::from_value(flat).unwrap();
        assert_eq!(restored.vm.storage.mounts(), cfg.vm.storage.mounts());
    }

    #[test]
    fn launch_config_preserves_flat_wire_format_and_separates_host_state() {
        let mut request = serde_json::json!({
            "vm_id": "pd", "name": "pd", "cpus": 2, "memory_mib": 1024,
            "machine": {"kind": "nai-virt-arm64-v1", "kernel_path": "/kernel"},
            "control_sock": "/run/ctrl", "inherited_lease_fds": [12],
            "network_airgapped": true
        });
        let launch: LaunchConfig = serde_json::from_value(request.clone()).unwrap();
        assert_eq!(launch.vm.cpus, 2);
        assert_eq!(launch.vm.network_interfaces, default_network_interfaces());
        let mut bare = launch.clone();
        bare.vm.network_interfaces.clear();
        let wire = serde_json::to_value(&bare).unwrap();
        assert_eq!(wire["network_interfaces"], serde_json::json!([]));
        let mut decoded: LaunchConfig = serde_json::from_value(wire).unwrap();
        assert!(decoded.vm.network_interfaces.is_empty());
        assert!(decoded.validate_bindings().is_ok());
        decoded.vm.network_interfaces = vec![NetworkInterface { id: "net0".into() }; 2];
        assert!(decoded.validate_bindings().is_err());
        assert!(launch.runtime.network_airgapped);
        let vm = serde_json::to_value(&launch.vm).unwrap();
        for key in [
            "control_sock",
            "inherited_lease_fds",
            "network_airgapped",
            "restore_from",
            "vm_id",
        ] {
            assert!(
                vm.get(key).is_none(),
                "{key} leaked into guest configuration"
            );
        }
        let flat = serde_json::to_value(&launch).unwrap();
        assert!(flat.get("vm").is_none() && flat.get("runtime").is_none());
        request["machine"] = serde_json::to_value(&launch.vm.machine).unwrap();
        for (key, value) in request.as_object().unwrap() {
            assert_eq!(&flat[key], value);
        }
    }

    #[test]
    fn vcpu_scheduling_wire_defaults_and_roundtrip() {
        let default: VcpuScheduling = serde_json::from_str("{}").unwrap();
        assert!(default.is_default());
        for name in [
            "inherit",
            "background",
            "utility",
            "default",
            "user-initiated",
            "user-interactive",
        ] {
            let qos: VcpuQos = name.parse().unwrap();
            let value = serde_json::json!({"qos": name, "trace": true});
            let cfg = VcpuScheduling { qos, trace: true };
            assert_eq!(serde_json::to_value(cfg).unwrap(), value);
            assert_eq!(
                serde_json::from_value::<VcpuScheduling>(value).unwrap(),
                cfg
            );
        }
        assert!("p-core".parse::<VcpuQos>().is_err());
    }

    #[test]
    fn image_record_requires_machine_but_defaults_to_no_devices() {
        let record = r#"{
            "machine_type": "vmapple-v1",
            "name": "macos:26.5",
            "backend": "overlay-bd",
            "root_path": "/tmp/base.obd",
            "layers": ["/tmp/base.obd"],
            "virtual_size": 68719476736,
            "created_at_unix_ms": 1700000000000
        }"#;
        let mut value: serde_json::Value = serde_json::from_str(record).unwrap();
        value.as_object_mut().unwrap().remove("machine_type");
        assert!(serde_json::from_value::<ImageRecord>(value).is_err());
        let rec: ImageRecord = serde_json::from_str(record).unwrap();
        assert!(rec.devices.is_empty());
        assert_eq!(rec.name, "macos:26.5");
        assert_eq!(rec.kind, ImageKind::System);
        assert_eq!(rec.rootfs_fs, RootfsFsKind::Apfs);
        assert_eq!(rec.machine_type, MachineType::VmappleV1);
        assert!(rec.layer_refs.is_empty());
        assert!(rec.runtime_config.is_empty());
        assert!(rec.warm_snapshot_id.is_none());
        let eff = rec.effective_layer_refs();
        assert_eq!(eff.len(), 1);
        assert_eq!(
            eff[0].local_path(),
            Some(std::path::Path::new("/tmp/base.obd"))
        );
    }

    #[test]
    fn hybrid_layer_refs_and_build_event_roundtrip() {
        let layers = vec![
            LayerRef::External {
                oci_ref: "oci://registry.example.com/nai/macos:26.5".to_string(),
                digest: "sha256:aaaa".to_string(),
                size_bytes: 1024,
                media_type: Some("application/vnd.nai.overlaybd.layer.v1+zstd".to_string()),
                title: Some("base.zstd.obd".to_string()),
            },
            LayerRef::Local {
                path: PathBuf::from("/tmp/step1.obd"),
                digest: Some("sha256:bbbb".to_string()),
                size_bytes: Some(256),
            },
        ];
        let enc = serde_json::to_string(&layers).unwrap();
        let dec: Vec<LayerRef> = serde_json::from_str(&enc).unwrap();
        assert_eq!(dec, layers);
        assert!(dec[0].is_external());
        assert!(!dec[1].is_external());
        assert_eq!(
            dec[0].storage_spec(),
            "oci://registry.example.com/nai/macos:26.5"
        );
        assert_eq!(dec[1].storage_spec(), "/tmp/step1.obd");

        let ev = BuildEvent::StepSeal {
            step_index: 2,
            layer_digest: Some("sha256:cccc".to_string()),
            size_bytes: 4096,
            empty: false,
            duration_ms: 12,
        };
        let ev_json = serde_json::to_string(&ev).unwrap();
        let ev_dec: BuildEvent = serde_json::from_str(&ev_json).unwrap();
        assert_eq!(ev_dec, ev);
    }

    #[test]
    fn current_host_abi_and_build_request_default_warm_snapshot() {
        let abi1 = current_host_abi();
        let abi2 = current_host_abi();
        assert_eq!(abi1, abi2);
        assert!(!abi1.is_empty());
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        assert!(
            abi1.starts_with("macos-aarch64-cpu"),
            "unexpected macOS ARM64 host_abi: {abi1}"
        );

        let default_req = BuildRequest::default();
        assert_eq!(
            default_req.save_warm_snapshot, None,
            "BuildRequest::default() should leave save_warm_snapshot unset (None)"
        );
        let from_empty_json: BuildRequest = serde_json::from_str("{}").unwrap();
        assert_eq!(
            from_empty_json.save_warm_snapshot, None,
            "JSON without save_warm_snapshot must deserialize to None"
        );
        let opted_in: BuildRequest =
            serde_json::from_str(r#"{"save_warm_snapshot": true}"#).unwrap();
        assert_eq!(opted_in.save_warm_snapshot, Some(true));
        let opted_out: BuildRequest =
            serde_json::from_str(r#"{"save_warm_snapshot": false}"#).unwrap();
        assert_eq!(opted_out.save_warm_snapshot, Some(false));
    }

    #[test]
    fn resolve_cached_dax_file_prefers_uuid_then_build() {
        let unique = format!(
            "nai-dax-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let tmp = std::env::temp_dir().join(unique);
        let dax_dir = tmp.join("cache").join("dax");
        std::fs::create_dir_all(&dax_dir).unwrap();
        let by_build = dax_dir.join("dyld-cache-TESTBUILD1.dax");
        let by_uuid = dax_dir.join("dyld-cache-TESTUUID1.dax");
        std::fs::write(&by_build, b"build").unwrap();
        assert_eq!(
            resolve_cached_dax_file(&tmp, Some("TESTUUID1"), Some("TESTBUILD1")).as_deref(),
            Some(by_build.as_path())
        );
        std::fs::write(&by_uuid, b"uuid").unwrap();
        assert_eq!(
            resolve_cached_dax_file(&tmp, Some("TESTUUID1"), Some("TESTBUILD1")).as_deref(),
            Some(by_uuid.as_path())
        );
        assert_eq!(
            resolve_cached_dax_file(&tmp, Some("NO_SUCH_UUID"), Some("NO_SUCH_BUILD")),
            None
        );
        assert_eq!(DaxMode::default(), DaxMode::Auto);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn layer_ref_direct_storage_spec_emits_blob_uri_when_digest_and_size_present() {
        let dig = format!("sha256:{}", "a".repeat(64));
        let ext = LayerRef::External {
            oci_ref: "oci://registry.example.com/demo/nai-macos:26.5-headless".to_string(),
            digest: dig.clone(),
            size_bytes: 2_237_977_819,
            media_type: None,
            title: None,
        };
        assert_eq!(
            ext.direct_storage_spec(),
            format!("oci://registry.example.com/demo/nai-macos/blobs/{dig}?size=2237977819")
        );

        let fallback = LayerRef::External {
            oci_ref: "oci://registry.example.com/demo/nai-macos:26.5-headless".to_string(),
            digest: "sha256:short".to_string(),
            size_bytes: 1024,
            media_type: None,
            title: None,
        };
        assert_eq!(
            fallback.direct_storage_spec(),
            "oci://registry.example.com/demo/nai-macos:26.5-headless"
        );
    }
}

#[test]
fn vphone_machine_contract() {
    let machine = MachineType::Vphone600apV1;
    let wire = serde_json::json!("vphone600ap-v1");
    assert_eq!(serde_json::to_value(machine).unwrap(), wire);
    assert_eq!(
        serde_json::from_value::<MachineType>(wire).unwrap(),
        machine
    );
    assert_eq!(machine.os(), "ios");
    assert!(ImageKind::System
        .validate_boot(machine, false, true, None, None, &Devices::default())
        .is_ok());
    assert!(ImageKind::System
        .validate_boot(machine, true, true, None, None, &Devices::default())
        .is_err());
}

#[cfg(test)]
mod host_os_tests {
    use super::*;

    #[test]
    fn parse_macos_major_version_extracts_26_and_27() {
        assert_eq!(parse_macos_major_version("26.6.2"), Some(26));
        assert_eq!(parse_macos_major_version("27.2.1"), Some(27));
        assert_eq!(parse_macos_major_version(" 27.0 "), Some(27));
        assert_eq!(parse_macos_major_version(""), None);
        assert_eq!(parse_macos_major_version("0.1"), None);
        #[cfg(target_os = "macos")]
        {
            assert!(current_host_os_version().is_some());
            assert!(current_host_macos_major().unwrap_or(0) >= 14);
        }
    }
}
