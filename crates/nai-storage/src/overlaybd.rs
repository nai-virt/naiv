use crate::lazy_oci::{is_oci_uri, open_lazy_oci_layers, LazyOciConfig};
use crate::lazy_remote::{
    is_http_uri, is_s3_uri, open_lazy_http_layers, open_lazy_s3_layers, LazyHttpConfig,
    LazyS3Config,
};
use crate::storaged_proto::{StorageDaemonClient, StorageDaemonRoStack};
use crate::{durable_path, sync_dir, BlockBackend, SealResult, OBD_MAX_IO};
use ::overlaybd::backend::cache::CachedFile;
use ::overlaybd::backend::switch::SwitchFile;
use ::overlaybd::{
    backend::local::LocalFile,
    config::UpperMode,
    format::NO_PHYSICAL_OFFSET,
    helper::prepare_runtime_upper,
    index::{LogIndex, Segment, SegmentMapping},
    index_file::{
        compact_to, open_file_rw, open_files_ro, stack_files, CommitArgs, LSMTFile,
        LSMTReadOnlyFile,
    },
    virtual_file::VirtualFile,
    zfile::{is_zfile, zfile_open_ro_vfile, CompressArgs, CompressOptions, ZFileCompactWriter},
};
use anyhow::{bail, ensure, Context, Result};
use nai_protocol::DiskBackendKind;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::runtime::{Handle, Runtime};

enum RtOwner {
    Owned(Runtime),
    External(Handle),
}

impl RtOwner {
    fn block_on<F: std::future::Future>(&self, f: F) -> F::Output {
        match self {
            RtOwner::Owned(rt) => rt.block_on(f),
            RtOwner::External(h) => {
                if Handle::try_current().is_ok() {
                    tokio::task::block_in_place(|| h.block_on(f))
                } else {
                    h.block_on(f)
                }
            }
        }
    }
}

enum ObdImage {
    Rw(Arc<LSMTFile>),
    Ro(Arc<LSMTReadOnlyFile>),
    /// Read-shared / Write-local split backed by `nai-storaged`:
    /// - `upper`: per-VM writable `LSMTFile` directly on local APFS (zero write IPC)
    /// - `sealed_local_lowers`: local layers sealed during this VM's lifetime (oldest -> newest),
    ///   consulted between `upper` and `lower` (newest -> oldest) with zero IPC
    /// - `lower`: node-shared read-only lower stack over UDS + mmap shm slots
    SplitDaemon {
        upper: Arc<LSMTFile>,
        sealed_local_lowers: Vec<Arc<LSMTReadOnlyFile>>,
        lower: Arc<StorageDaemonRoStack>,
    },
    /// Read-only stack served directly by `nai-storaged` (no writable upper).
    DaemonRo(Arc<StorageDaemonRoStack>),
}

/// Subtract `[cut_start, cut_end)` from a sorted list of disjoint `[start, end)` byte intervals.
fn subtract_interval(ranges: &mut Vec<(u64, u64)>, cut_start: u64, cut_end: u64) {
    if cut_end <= cut_start || ranges.is_empty() {
        return;
    }
    let mut next = Vec::with_capacity(ranges.len() + 1);
    for &(s, e) in ranges.iter() {
        if cut_end <= s || cut_start >= e {
            next.push((s, e));
        } else {
            if s < cut_start {
                next.push((s, cut_start));
            }
            if cut_end < e {
                next.push((cut_end, e));
            }
        }
    }
    *ranges = next;
}

/// Return the overlapping intervals of `ranges` with `[seg_start, seg_end)`.
fn intersect_intervals(ranges: &[(u64, u64)], seg_start: u64, seg_end: u64) -> Vec<(u64, u64)> {
    let mut hits = Vec::new();
    for &(s, e) in ranges {
        let lo = s.max(seg_start);
        let hi = e.min(seg_end);
        if lo < hi {
            hits.push((lo, hi));
        }
    }
    hits
}

async fn read_split_daemon(
    upper: &Arc<LSMTFile>,
    sealed_local_lowers: &[Arc<LSMTReadOnlyFile>],
    lower: &Arc<StorageDaemonRoStack>,
    offset: u64,
    dst: &mut [u8],
) -> Result<usize> {
    const ALIGN: u64 = 512;
    if dst.is_empty() {
        return Ok(0);
    }
    let end = offset.saturating_add(dst.len() as u64);
    let start_blk = offset / ALIGN;
    let end_blk = end.div_ceil(ALIGN);
    let blk_count = (end_blk - start_blk) as u32;

    let upper_segs = {
        let idx = upper.index();
        let guard = idx.read().await;
        let mut segs = Vec::new();
        guard
            .upper
            .lookup(Segment::new(start_blk, blk_count), &mut segs);
        segs
    };

    // Fast path 1: 100% untouched by this VM (and no sealed local steps) -> single zero-copy shm read.
    if upper_segs.is_empty() && sealed_local_lowers.is_empty() {
        return lower.read_at_into(offset, dst).await;
    }

    // Fast path 2: 100% covered by local upper (written or discarded/zeroed) -> ZERO IPC.
    if upper_segs.len() == 1
        && upper_segs[0].offset() <= start_blk
        && upper_segs[0].end() >= end_blk
    {
        return upper.read_at_into(offset, dst).await;
    }

    // General multi-layer merge: upper -> sealed_local_lowers (newest -> oldest) -> daemon lower.
    // Any mapped segment (including `zeroed` / discarded whiteouts) shadows all older layers.
    let mut uncovered: Vec<(u64, u64)> = vec![(offset, end)];
    let mut total_read = 0usize;

    for m in upper_segs {
        let seg_start = (m.offset() * ALIGN).max(offset);
        let seg_end = (m.end() * ALIGN).min(end);
        for (s, e) in intersect_intervals(&uncovered, seg_start, seg_end) {
            let span_len = (e - s) as usize;
            let dst_off = (s - offset) as usize;
            let n = upper
                .read_at_into(s, &mut dst[dst_off..dst_off + span_len])
                .await?;
            total_read += n;
            if n < span_len {
                return Ok(total_read);
            }
            subtract_interval(&mut uncovered, s, e);
        }
        if uncovered.is_empty() {
            return Ok(total_read);
        }
    }

    for ro_layer in sealed_local_lowers.iter().rev() {
        if uncovered.is_empty() {
            return Ok(total_read);
        }
        let mut layer_segs = Vec::new();
        ro_layer
            .index()
            .lookup(Segment::new(start_blk, blk_count), &mut layer_segs);
        for m in layer_segs {
            let seg_start = (m.offset() * ALIGN).max(offset);
            let seg_end = (m.end() * ALIGN).min(end);
            for (s, e) in intersect_intervals(&uncovered, seg_start, seg_end) {
                let span_len = (e - s) as usize;
                let dst_off = (s - offset) as usize;
                let n = ro_layer
                    .read_at_into(s, &mut dst[dst_off..dst_off + span_len])
                    .await?;
                total_read += n;
                if n < span_len {
                    return Ok(total_read);
                }
                subtract_interval(&mut uncovered, s, e);
            }
            if uncovered.is_empty() {
                return Ok(total_read);
            }
        }
    }

    for (s, e) in uncovered {
        let gap_len = (e - s) as usize;
        let dst_off = (s - offset) as usize;
        let n = lower
            .read_at_into(s, &mut dst[dst_off..dst_off + gap_len])
            .await?;
        total_read += n;
        if n < gap_len {
            return Ok(total_read);
        }
    }
    Ok(total_read)
}

impl ObdImage {
    async fn read_at_into(&self, offset: u64, dst: &mut [u8]) -> Result<usize> {
        match self {
            Self::Rw(f) => f.read_at_into(offset, dst).await,
            Self::Ro(f) => f.read_at_into(offset, dst).await,
            Self::SplitDaemon {
                upper,
                sealed_local_lowers,
                lower,
            } => read_split_daemon(upper, sealed_local_lowers, lower, offset, dst).await,
            Self::DaemonRo(lower) => lower.read_at_into(offset, dst).await,
        }
    }

    async fn read_at(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        match self {
            Self::Rw(f) => Ok(f.read_at(offset, len).await?.to_vec()),
            Self::Ro(f) => Ok(f.read_at(offset, len).await?.to_vec()),
            Self::SplitDaemon {
                upper,
                sealed_local_lowers,
                lower,
            } => {
                let mut buf = vec![0u8; len];
                let n =
                    read_split_daemon(upper, sealed_local_lowers, lower, offset, &mut buf).await?;
                buf.truncate(n);
                Ok(buf)
            }
            Self::DaemonRo(lower) => {
                let mut buf = vec![0u8; len];
                let n = lower.read_at_into(offset, &mut buf).await?;
                buf.truncate(n);
                Ok(buf)
            }
        }
    }

    fn as_rw(&self) -> Result<&Arc<LSMTFile>> {
        match self {
            Self::Rw(f) | Self::SplitDaemon { upper: f, .. } => Ok(f),
            Self::Ro(_) | Self::DaemonRo(_) => bail!("OverlayBD disk is read-only"),
        }
    }
}

/// Export compression codec using upstream OverlayBD `zfile` (`ZFileCompactWriter`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ObdCompression {
    None,
    Lz4,
    Zstd,
}

impl ObdCompression {
    fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "none" | "raw" => Ok(Self::None),
            "lz4" => Ok(Self::Lz4),
            "zstd" => Ok(Self::Zstd),
            other => bail!(
                "unsupported OverlayBD zfile compression `{other}` (expected none, lz4, or zstd)"
            ),
        }
    }

    async fn make_commit_args(self, out: Arc<dyn VirtualFile>) -> Result<CommitArgs> {
        // 16 KiB zfile block size aligns 1:1 with Apple Silicon ARM64 guest pages
        // (zero extra read amplification) while improving zstd compression ratio ~15-25%
        // over 4 KiB blocks.
        const ZFILE_BLOCK_SIZE: u32 = 16 * 1024;
        let workers = std::thread::available_parallelism()
            .map(|n| n.get().min(12))
            .unwrap_or(1);
        let mut commit_args = match self {
            Self::None => CommitArgs::new(out),
            Self::Lz4 | Self::Zstd => {
                let algo = match self {
                    Self::Lz4 => CompressOptions::LZ4,
                    Self::Zstd => CompressOptions::ZSTD,
                    Self::None => unreachable!(),
                };
                let mut args = CompressArgs::new(CompressOptions::new(algo, ZFILE_BLOCK_SIZE, 0));
                args.workers = workers;
                let writer = ZFileCompactWriter::new(out, &args).await?;
                CommitArgs::from_writer(Arc::new(writer))
            }
        };
        commit_args.concurrency = workers.clamp(2, 16);
        Ok(commit_args)
    }
}

/// Export a single sealed Raw layer to an empty, private staging file.
/// Preserve UUID, parent UUID, user tag and discard mappings, even for a delta.
pub async fn export_raw_layer_zstd(source: &Path, destination: &Path) -> Result<()> {
    let layer = LSMTReadOnlyFile::open(Arc::new(LocalFile::open_ro(source)?)).await?;
    let out = Arc::new(LocalFile::open_rw(destination, false)?);
    ensure!(out.size().await? == 0, "expected an empty staging file");
    let args = ObdCompression::Zstd.make_commit_args(out).await?;
    layer.commit_preserving_metadata(args).await?;
    Ok(())
}

/// Multi-layer LSMT COW disk backed directly by upstream `overlaybd::index_file::LSMTFile`.
pub struct OverlayBdBackend {
    rt: RtOwner,
    image: tokio::sync::RwLock<ObdImage>,
    upper_dir: PathBuf,
    lower_layers: Mutex<Vec<PathBuf>>,
    virtual_size: u64,
    sector_size: u32,
    read_only: bool,
    export_compression: ObdCompression,
    oci_cached_files: Vec<Arc<CachedFile>>,
    remote_layers: Vec<Arc<dyn VirtualFile>>,
}

impl OverlayBdBackend {
    async fn open_ro_layer(path: &Path) -> Result<Arc<dyn VirtualFile>> {
        let vf: Arc<dyn VirtualFile> = Arc::new(LocalFile::open_ro(path)?);
        if is_zfile(vf.clone()).await? == 1 {
            return zfile_open_ro_vfile(vf, false)
                .await
                .with_context(|| format!("open zfile OverlayBD layer {}", path.display()));
        }
        Ok(vf)
    }

    fn make_rt(rt: Option<Handle>) -> Result<RtOwner> {
        Ok(match rt {
            Some(h) => RtOwner::External(h),
            None => match Handle::try_current() {
                Ok(h) => RtOwner::External(h),
                Err(_) => RtOwner::Owned(
                    tokio::runtime::Builder::new_multi_thread()
                        .worker_threads(2)
                        .enable_all()
                        .build()?,
                ),
            },
        })
    }

    async fn open_lsmt_stack(upper_dir: &Path, lower_layers: &[PathBuf]) -> Result<Arc<LSMTFile>> {
        let data_vf: Arc<dyn VirtualFile> =
            Arc::new(LocalFile::open_rw(upper_dir.join("upper.data"), false)?);
        let index_vf: Arc<dyn VirtualFile> =
            Arc::new(LocalFile::open_rw(upper_dir.join("upper.index"), false)?);
        let rw_upper = open_file_rw(data_vf, Some(index_vf))
            .await
            .context("open OverlayBD upper LSMTFile")?;
        if lower_layers.is_empty() {
            return Ok(Arc::new(rw_upper));
        }
        let mut ro_files: Vec<Arc<dyn VirtualFile>> = Vec::with_capacity(lower_layers.len());
        for layer_path in lower_layers {
            ro_files.push(Self::open_ro_layer(layer_path).await?);
        }
        let ro_stack = open_files_ro(&ro_files)
            .await
            .context("open OverlayBD read-only lower stack")?;
        let stacked = stack_files(&rw_upper, &ro_stack, false)
            .await
            .context("stack OverlayBD upper over lowers")?;
        Ok(Arc::new(stacked))
    }

    /// Create a fresh writable OverlayBD upper stacked over `lower_layers` (oldest -> newest)
    /// and open it as a `BlockBackend`.
    pub fn create_and_open(
        upper_dir: &Path,
        lower_layers: &[PathBuf],
        virtual_size: u64,
        sector_size: u32,
        compression: &str,
        rt: Option<Handle>,
    ) -> Result<Self> {
        let export_compression = ObdCompression::parse(compression)?;
        let rt_owner = Self::make_rt(rt)?;
        std::fs::create_dir_all(upper_dir)?;
        let data_path = upper_dir.join("upper.data");
        let index_path = upper_dir.join("upper.index");
        if !data_path.exists() {
            prepare_runtime_upper(
                &data_path,
                Some(index_path.as_path()),
                virtual_size,
                UpperMode::HybridLogStructured,
            )?;
            durable_path(&data_path)?;
            durable_path(&index_path)?;
            sync_dir(upper_dir)?;
        }

        let image = rt_owner.block_on(Self::open_lsmt_stack(upper_dir, lower_layers))?;
        Ok(Self {
            rt: rt_owner,
            image: tokio::sync::RwLock::new(ObdImage::Rw(image)),
            upper_dir: upper_dir.to_path_buf(),
            lower_layers: Mutex::new(lower_layers.to_vec()),
            virtual_size,
            sector_size,
            read_only: false,
            export_compression,
            oci_cached_files: Vec::new(),
            remote_layers: Vec::new(),
        })
    }

    /// Re-open an existing OverlayBD upper stacked over `lower_layers`.
    pub fn open_existing(
        upper_dir: &Path,
        lower_layers: &[PathBuf],
        virtual_size: u64,
        sector_size: u32,
        rt: Option<Handle>,
    ) -> Result<Self> {
        let rt_owner = Self::make_rt(rt)?;
        let image = rt_owner.block_on(Self::open_lsmt_stack(upper_dir, lower_layers))?;
        Ok(Self {
            rt: rt_owner,
            image: tokio::sync::RwLock::new(ObdImage::Rw(image)),
            upper_dir: upper_dir.to_path_buf(),
            lower_layers: Mutex::new(lower_layers.to_vec()),
            virtual_size,
            sector_size,
            read_only: false,
            export_compression: ObdCompression::None,
            oci_cached_files: Vec::new(),
            remote_layers: Vec::new(),
        })
    }

    /// Open one or more sealed OverlayBD layers read-only (no upper directory created).
    pub fn open_read_only(
        lower_layers: &[PathBuf],
        sector_size: u32,
        rt: Option<Handle>,
    ) -> Result<Self> {
        ensure!(
            !lower_layers.is_empty(),
            "open_read_only requires at least one OverlayBD layer"
        );
        let rt_owner = Self::make_rt(rt)?;
        let (image, virtual_size) = rt_owner.block_on(async {
            let mut ro_files: Vec<Arc<dyn VirtualFile>> = Vec::with_capacity(lower_layers.len());
            for layer_path in lower_layers {
                ro_files.push(Self::open_ro_layer(layer_path).await?);
            }
            let ro_stack = open_files_ro(&ro_files)
                .await
                .context("open OverlayBD read-only stack")?;
            let sz = ro_stack.size().await?;
            Ok::<_, anyhow::Error>((ObdImage::Ro(Arc::new(ro_stack)), sz))
        })?;
        Ok(Self {
            rt: rt_owner,
            image: tokio::sync::RwLock::new(image),
            upper_dir: PathBuf::new(),
            lower_layers: Mutex::new(lower_layers.to_vec()),
            virtual_size,
            sector_size,
            read_only: true,
            export_compression: ObdCompression::None,
            oci_cached_files: Vec::new(),
            remote_layers: Vec::new(),
        })
    }

    /// Open a remote `oci://` OverlayBD layer stack lazily via upstream `RegistryFsV2` and `CachedFs`.
    pub fn open_oci(
        config: LazyOciConfig,
        upper_dir: Option<&Path>,
        read_only: bool,
        sector_size: u32,
        rt: Option<Handle>,
    ) -> Result<Self> {
        let lower_specs = vec![PathBuf::from(config.reference.clone())];
        let rt_owner = Self::make_rt(rt)?;
        let (layer_vfs, cached_files) = rt_owner.block_on(open_lazy_oci_layers(config))?;
        Self::finish_open_remote_stack(
            rt_owner,
            layer_vfs,
            cached_files,
            lower_specs,
            upper_dir,
            read_only,
            sector_size,
        )
    }

    /// Open one or more remote `s3://` / `oss://` OverlayBD layers lazily via upstream
    /// `OssBackend` and `CachedFs`.
    pub fn open_s3(
        urls: &[String],
        config: LazyS3Config,
        upper_dir: Option<&Path>,
        read_only: bool,
        sector_size: u32,
        rt: Option<Handle>,
    ) -> Result<Self> {
        let lower_specs: Vec<PathBuf> = urls.iter().map(PathBuf::from).collect();
        let rt_owner = Self::make_rt(rt)?;
        let (layer_vfs, cached_files) = rt_owner.block_on(open_lazy_s3_layers(urls, &config))?;
        Self::finish_open_remote_stack(
            rt_owner,
            layer_vfs,
            cached_files,
            lower_specs,
            upper_dir,
            read_only,
            sector_size,
        )
    }

    /// Open one or more remote `http://` / `https://` OverlayBD layers lazily via HTTP `Range`
    /// and upstream `CachedFs`.
    pub fn open_http(
        urls: &[String],
        config: LazyHttpConfig,
        upper_dir: Option<&Path>,
        read_only: bool,
        sector_size: u32,
        rt: Option<Handle>,
    ) -> Result<Self> {
        let lower_specs: Vec<PathBuf> = urls.iter().map(PathBuf::from).collect();
        let rt_owner = Self::make_rt(rt)?;
        let (layer_vfs, cached_files) = rt_owner.block_on(open_lazy_http_layers(urls, &config))?;
        Self::finish_open_remote_stack(
            rt_owner,
            layer_vfs,
            cached_files,
            lower_specs,
            upper_dir,
            read_only,
            sector_size,
        )
    }

    /// Open an ordered stack of lower layers where entries may be `oci://`, `s3://`, `oss://`,
    /// `http://`, `https://`, or local `.obd` file paths.
    pub fn open_remote(
        layer_specs: &[String],
        cache_dir: &Path,
        upper_dir: Option<&Path>,
        read_only: bool,
        sector_size: u32,
        rt: Option<Handle>,
    ) -> Result<Self> {
        ensure!(
            !layer_specs.is_empty(),
            "open_remote requires at least one layer URI or path"
        );
        let lower_specs: Vec<PathBuf> = layer_specs
            .iter()
            .map(|s| PathBuf::from(s.trim()))
            .collect();
        let rt_owner = Self::make_rt(rt)?;
        let s3_cfg = LazyS3Config::from_env(cache_dir.join("s3"));
        let http_cfg = LazyHttpConfig::from_env(cache_dir.join("http"));

        let (layer_vfs, cached_files) = rt_owner.block_on(async {
            let mut vfs: Vec<Arc<dyn VirtualFile>> = Vec::new();
            let mut cached: Vec<Arc<CachedFile>> = Vec::new();
            for spec in layer_specs {
                let s = spec.trim();
                if is_oci_uri(s) {
                    let (mut lv, mut cf) =
                        open_lazy_oci_layers(LazyOciConfig::new(s, cache_dir.join("oci"))).await?;
                    vfs.append(&mut lv);
                    cached.append(&mut cf);
                } else if is_s3_uri(s) {
                    let (mut lv, mut cf) = open_lazy_s3_layers(&[s.to_string()], &s3_cfg).await?;
                    vfs.append(&mut lv);
                    cached.append(&mut cf);
                } else if is_http_uri(s) {
                    let (mut lv, mut cf) =
                        open_lazy_http_layers(&[s.to_string()], &http_cfg).await?;
                    vfs.append(&mut lv);
                    cached.append(&mut cf);
                } else {
                    vfs.push(Self::open_ro_layer(Path::new(s)).await?);
                }
            }
            Ok::<_, anyhow::Error>((vfs, cached))
        })?;

        Self::finish_open_remote_stack(
            rt_owner,
            layer_vfs,
            cached_files,
            lower_specs,
            upper_dir,
            read_only,
            sector_size,
        )
    }

    fn finish_open_remote_stack(
        rt_owner: RtOwner,
        layer_vfs: Vec<Arc<dyn VirtualFile>>,
        cached_files: Vec<Arc<CachedFile>>,
        lower_specs: Vec<PathBuf>,
        upper_dir: Option<&Path>,
        read_only: bool,
        sector_size: u32,
    ) -> Result<Self> {
        let (image, virtual_size) = rt_owner.block_on(async {
            let ro_stack = open_files_ro(&layer_vfs)
                .await
                .context("open OverlayBD read-only stack over remote layers")?;
            let vsize = ro_stack.size().await?;
            if read_only {
                return Ok::<_, anyhow::Error>((ObdImage::Ro(Arc::new(ro_stack)), vsize));
            }
            let udir = upper_dir.context("writable remote OverlayBD mode requires upper_dir")?;
            std::fs::create_dir_all(udir)?;
            let (data_path, index_path) = (udir.join("upper.data"), udir.join("upper.index"));
            if !data_path.exists() {
                prepare_runtime_upper(
                    &data_path,
                    Some(index_path.as_path()),
                    vsize,
                    UpperMode::HybridLogStructured,
                )?;
                durable_path(&data_path)?;
                durable_path(&index_path)?;
                sync_dir(udir)?;
            }
            let data_vf: Arc<dyn VirtualFile> = Arc::new(LocalFile::open_rw(data_path, false)?);
            let index_vf: Arc<dyn VirtualFile> = Arc::new(LocalFile::open_rw(index_path, false)?);
            let rw_upper = open_file_rw(data_vf, Some(index_vf)).await?;
            let stacked = stack_files(&rw_upper, &ro_stack, false).await?;
            Ok((ObdImage::Rw(Arc::new(stacked)), vsize))
        })?;
        Ok(Self {
            rt: rt_owner,
            image: tokio::sync::RwLock::new(image),
            upper_dir: upper_dir.map(Path::to_path_buf).unwrap_or_default(),
            lower_layers: Mutex::new(lower_specs),
            virtual_size,
            sector_size,
            read_only,
            export_compression: ObdCompression::Zstd,
            oci_cached_files: cached_files,
            remote_layers: layer_vfs,
        })
    }

    /// Open a read-shared / write-local OverlayBD disk stack backed by a node-level `nai-storaged`
    /// daemon (`storaged_sock`):
    /// - Read-only lower layers (`layer_specs`, bottom -> top) are shared across all VMs on the
    ///   node inside `nai-storaged`'s singleton `FileCacheBackend` and read zero-copy over
    ///   `mmap` shared-memory slots.
    /// - When `!read_only`, each VM keeps its own writable `upper.data` / `upper.index` directly
    ///   on local APFS (`upper_dir`) with zero IPC on writes, flushes, discards, or snapshot exports.
    pub fn open_remote_via_daemon(
        storaged_sock: &Path,
        layer_specs: &[String],
        upper_dir: Option<&Path>,
        read_only: bool,
        sector_size: u32,
        rt: Option<Handle>,
    ) -> Result<Self> {
        Self::open_remote_via_daemon_with_device(
            storaged_sock,
            layer_specs,
            upper_dir,
            read_only,
            sector_size,
            rt,
            None,
        )
    }

    /// Variant of [`Self::open_remote_via_daemon`] that associates the opened read-only stack with
    /// `device_key` (typically `vm_id`) so `nai-storaged`'s boot-storm `download_gate` defers
    /// background prefetch until `nai-manager` sends `NotifyVmReady(device_key)`.
    pub fn open_remote_via_daemon_with_device(
        storaged_sock: &Path,
        layer_specs: &[String],
        upper_dir: Option<&Path>,
        read_only: bool,
        sector_size: u32,
        rt: Option<Handle>,
        device_key: Option<&str>,
    ) -> Result<Self> {
        Self::open_remote_via_daemon_with_options(
            storaged_sock,
            layer_specs,
            upper_dir,
            read_only,
            sector_size,
            rt,
            device_key,
            None,
            None,
        )
    }

    /// Variant of [`Self::open_remote_via_daemon_with_device`] that also forwards per-image
    /// `block_size` and local/remote `startup_manifest` hints directly to `nai-storaged`.
    #[allow(clippy::too_many_arguments)]
    pub fn open_remote_via_daemon_with_options(
        storaged_sock: &Path,
        layer_specs: &[String],
        upper_dir: Option<&Path>,
        read_only: bool,
        sector_size: u32,
        rt: Option<Handle>,
        device_key: Option<&str>,
        block_size: Option<u64>,
        startup_manifest: Option<&str>,
    ) -> Result<Self> {
        ensure!(
            !layer_specs.is_empty(),
            "open_remote_via_daemon requires at least one layer URI or path"
        );
        let rt_owner = Self::make_rt(rt)?;
        let (image, virtual_size) = rt_owner.block_on(async {
            let client = StorageDaemonClient::connect(storaged_sock).await?;
            let ro_stack = Arc::new(
                client
                    .open_ro_stack_with_options(
                        layer_specs,
                        device_key,
                        block_size,
                        startup_manifest,
                    )
                    .await?,
            );
            let vsize = ro_stack.virtual_size();
            tracing::info!(
                socket = %storaged_sock.display(),
                stack_id = ro_stack.stack_id(),
                stack_key = %ro_stack.stack_key(),
                device_key = ?device_key,
                reused = ro_stack.reused(),
                virtual_size = vsize,
                "connected OverlayBdBackend to node-level nai-storaged"
            );
            if read_only {
                return Ok::<_, anyhow::Error>((ObdImage::DaemonRo(ro_stack), vsize));
            }
            let udir = upper_dir.context("writable daemon OverlayBD mode requires upper_dir")?;
            std::fs::create_dir_all(udir)?;
            let (data_path, index_path) = (udir.join("upper.data"), udir.join("upper.index"));
            if !data_path.exists() {
                prepare_runtime_upper(
                    &data_path,
                    Some(index_path.as_path()),
                    vsize,
                    UpperMode::HybridLogStructured,
                )?;
                durable_path(&data_path)?;
                durable_path(&index_path)?;
                sync_dir(udir)?;
            }
            let data_vf: Arc<dyn VirtualFile> = Arc::new(LocalFile::open_rw(data_path, false)?);
            let index_vf: Arc<dyn VirtualFile> = Arc::new(LocalFile::open_rw(index_path, false)?);
            let rw_upper = Arc::new(open_file_rw(data_vf, Some(index_vf)).await?);
            Ok((
                ObdImage::SplitDaemon {
                    upper: rw_upper,
                    sealed_local_lowers: Vec::new(),
                    lower: ro_stack,
                },
                vsize,
            ))
        })?;

        let lower_specs: Vec<PathBuf> = layer_specs
            .iter()
            .map(|s| PathBuf::from(s.trim()))
            .collect();
        Ok(Self {
            rt: rt_owner,
            image: tokio::sync::RwLock::new(image),
            upper_dir: upper_dir.map(Path::to_path_buf).unwrap_or_default(),
            lower_layers: Mutex::new(lower_specs),
            virtual_size,
            sector_size,
            read_only,
            export_compression: ObdCompression::Zstd,
            oci_cached_files: Vec::new(),
            remote_layers: Vec::new(),
        })
    }

    /// Number of remote/lower layers tracked for live `SwitchFile` hot-swapping.
    pub fn remote_layer_count(&self) -> usize {
        self.remote_layers.len()
    }

    /// Hot-swap a running remote lower layer (0 = bottom-most) to a local sealed `.obd` / `.zstd.obd`
    /// file using upstream `overlaybd::backend::switch::SwitchFile::set_switch_file`.
    /// All subsequent reads go directly to local disk with zero VM downtime.
    pub fn switch_layer_to_local(
        &self,
        layer_index: usize,
        local_path: impl AsRef<Path>,
    ) -> Result<()> {
        let vf = self.remote_layers.get(layer_index).with_context(|| {
            format!(
                "remote layer index {layer_index} out of bounds (len={})",
                self.remote_layers.len()
            )
        })?;
        let switch = vf
            .as_any()
            .and_then(|a| a.downcast_ref::<SwitchFile>())
            .with_context(|| format!("layer {layer_index} is not backed by SwitchFile"))?;
        let path = local_path.as_ref().to_path_buf();
        self.rt.block_on(switch.set_switch_file(&path))
    }

    /// Probe the virtual disk capacity (in bytes) of a sealed read-only OverlayBD layer file.
    pub fn probe_layer_virtual_size(layer_path: &Path) -> Result<u64> {
        let rt_owner = Self::make_rt(None)?;
        rt_owner.block_on(async {
            let vf = Self::open_ro_layer(layer_path).await?;
            let ro = open_files_ro(&[vf])
                .await
                .with_context(|| format!("probe OverlayBD layer {}", layer_path.display()))?;
            ro.size().await
        })
    }

    /// Move a sealed in-place `upper.data` file to `dest_layer`, falling back to copy+remove on
    /// cross-device moves (`EXDEV`).
    fn move_sealed_file(src: &Path, dst: &Path) -> Result<()> {
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)?;
        }
        match std::fs::rename(src, dst) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
                std::fs::copy(src, dst).with_context(|| {
                    format!(
                        "cross-device copy sealed layer {} -> {}",
                        src.display(),
                        dst.display()
                    )
                })?;
                let _ = std::fs::remove_file(src);
            }
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("rename sealed layer {} -> {}", src.display(), dst.display())
                });
            }
        }
        durable_path(dst)?;
        if let Some(parent) = dst.parent() {
            sync_dir(parent)?;
        }
        Ok(())
    }

    fn compute_file_sha256_and_size(path: &Path) -> Result<(String, u64)> {
        use std::fmt::Write as _;
        use std::io::Read as _;
        let mut f = File::open(path)
            .with_context(|| format!("open sealed layer {} for sha256", path.display()))?;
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
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(7 + 64);
        hex.push_str("sha256:");
        for b in digest {
            let _ = write!(&mut hex, "{b:02x}");
        }
        Ok((hex, total))
    }

    async fn create_fresh_rw_upper(&self) -> Result<LSMTFile> {
        let data_path = self.upper_dir.join("upper.data");
        let index_path = self.upper_dir.join("upper.index");
        let _ = std::fs::remove_file(&data_path);
        let _ = std::fs::remove_file(&index_path);
        prepare_runtime_upper(
            &data_path,
            Some(index_path.as_path()),
            self.virtual_size,
            UpperMode::HybridLogStructured,
        )?;
        durable_path(&data_path)?;
        durable_path(&index_path)?;
        sync_dir(&self.upper_dir)?;
        let data_vf: Arc<dyn VirtualFile> = Arc::new(LocalFile::open_rw(&data_path, false)?);
        let index_vf: Arc<dyn VirtualFile> = Arc::new(LocalFile::open_rw(&index_path, false)?);
        open_file_rw(data_vf, Some(index_vf))
            .await
            .context("open fresh OverlayBD upper LSMTFile")
    }

    /// Seal the active writable upper into `dest_layer`, reset upper to a fresh empty layer, and
    /// restack on top of `[existing_lowers..., dest_layer]`.
    ///
    /// - Returns [`SealResult::Empty`] without creating any file or growing the layer stack when
    ///   zero sectors were written/discarded in the upper layer.
    /// - Supports both [`ObdImage::Rw`] (local and lazy remote lowers, using fast in-place
    ///   `close_seal_onto_lowers()` when uncompressed or `commit_with_args()` + handle reuse when
    ///   compressed) and [`ObdImage::SplitDaemon`] (pushing into `sealed_local_lowers` with zero
    ///   daemon reconnection).
    pub fn seal_and_restack(
        &self,
        dest_layer: &Path,
        compression_override: Option<&str>,
    ) -> Result<SealResult> {
        ensure!(
            !self.read_only,
            "cannot seal layer on read-only OverlayBD disk"
        );
        let comp = match compression_override {
            Some(c) => ObdCompression::parse(c)?,
            None => self.export_compression,
        };
        ensure!(
            !dest_layer.exists(),
            "destination layer already exists: {}",
            dest_layer.display()
        );
        if let Some(parent) = dest_layer.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let sealed = self.rt.block_on(async {
            let mut guard = self.image.write().await;
            {
                let rw = guard.as_rw()?;
                rw.flush_for_checkpoint().await?;
                let upper_len = rw.index().read().await.upper_len();
                if upper_len == 0 {
                    return Ok::<bool, anyhow::Error>(false);
                }
            }

            let data_path = self.upper_dir.join("upper.data");
            let index_path = self.upper_dir.join("upper.index");

            match &mut *guard {
                ObdImage::Rw(img) => {
                    if comp == ObdCompression::None {
                        // Fast O(1) in-place seal: seals upper.data directly and preserves all
                        // existing lower VirtualFile handles (local or lazy remote) without reopen.
                        let (new_ro_stack, _desc) = img
                            .close_seal_onto_lowers()
                            .await
                            .context("close_seal_onto_lowers for OverlayBD Rw")?;
                        let _ = std::fs::remove_file(&index_path);
                        Self::move_sealed_file(&data_path, dest_layer)?;
                        let rw_upper = self.create_fresh_rw_upper().await?;
                        let stacked = stack_files(&rw_upper, &new_ro_stack, false)
                            .await
                            .context("stack fresh upper over sealed Rw stack")?;
                        *img = Arc::new(stacked);
                    } else {
                        // Compressed delta commit (zstd / lz4) to dest_layer, then stack onto
                        // existing lower handles + newly sealed compressed layer.
                        OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .mode(0o600)
                            .custom_flags(libc::O_NOFOLLOW)
                            .open(dest_layer)?;
                        let out: Arc<dyn VirtualFile> =
                            Arc::new(LocalFile::open_rw(dest_layer, false)?);
                        let commit_args = comp.make_commit_args(out.clone()).await?;
                        let existing_lowers = img.lower_layer_files_bottom_to_top();
                        if existing_lowers.is_empty() {
                            img.commit_with_args(commit_args).await?;
                        } else {
                            let d_vf: Arc<dyn VirtualFile> =
                                Arc::new(LocalFile::open_rw(&data_path, false)?);
                            let i_vf: Arc<dyn VirtualFile> =
                                Arc::new(LocalFile::open_rw(&index_path, false)?);
                            let standalone_upper = open_file_rw(d_vf, Some(i_vf))
                                .await
                                .context("re-open OverlayBD upper for compressed seal")?;
                            standalone_upper.commit_with_args(commit_args).await?;
                        }
                        out.sync().await?;
                        durable_path(dest_layer)?;
                        if let Some(p) = dest_layer.parent() {
                            sync_dir(p)?;
                        }
                        let mut ro_files = existing_lowers;
                        ro_files.push(Self::open_ro_layer(dest_layer).await?);
                        let ro_stack = open_files_ro(&ro_files)
                            .await
                            .context("open read-only lower stack after compressed seal")?;
                        let rw_upper = self.create_fresh_rw_upper().await?;
                        let stacked = stack_files(&rw_upper, &ro_stack, false)
                            .await
                            .context("stack fresh upper over compressed sealed stack")?;
                        *img = Arc::new(stacked);
                    }
                }
                ObdImage::SplitDaemon {
                    upper,
                    sealed_local_lowers,
                    ..
                } => {
                    let sealed_ro = if comp == ObdCompression::None {
                        let (ro, _desc) = upper
                            .close_seal_and_reopen()
                            .await
                            .context("close_seal_and_reopen for SplitDaemon upper")?;
                        let _ = std::fs::remove_file(&index_path);
                        Self::move_sealed_file(&data_path, dest_layer)?;
                        Arc::new(ro)
                    } else {
                        OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .mode(0o600)
                            .custom_flags(libc::O_NOFOLLOW)
                            .open(dest_layer)?;
                        let out: Arc<dyn VirtualFile> =
                            Arc::new(LocalFile::open_rw(dest_layer, false)?);
                        let commit_args = comp.make_commit_args(out.clone()).await?;
                        upper.commit_with_args(commit_args).await?;
                        out.sync().await?;
                        durable_path(dest_layer)?;
                        if let Some(p) = dest_layer.parent() {
                            sync_dir(p)?;
                        }
                        let vf = Self::open_ro_layer(dest_layer).await?;
                        Arc::new(
                            open_files_ro(&[vf])
                                .await
                                .context("open sealed SplitDaemon layer")?,
                        )
                    };
                    sealed_local_lowers.push(sealed_ro);
                    let fresh_upper = self.create_fresh_rw_upper().await?;
                    *upper = Arc::new(fresh_upper);
                }
                ObdImage::Ro(_) | ObdImage::DaemonRo(_) => {
                    bail!("OverlayBD disk is read-only");
                }
            }
            Ok(true)
        })?;

        if !sealed {
            return Ok(SealResult::Empty);
        }

        self.lower_layers.lock().push(dest_layer.to_path_buf());
        let (sha256, size_bytes) = Self::compute_file_sha256_and_size(dest_layer)?;
        Ok(SealResult::Sealed {
            path: dest_layer.to_path_buf(),
            size_bytes,
            sha256,
        })
    }

    /// Seal current upper to `dest_layer`, reset upper to a fresh empty layer, and restack
    /// on top of `[existing_lowers..., dest_layer]`.
    pub fn restack_upper(&self, dest_layer: &Path) -> Result<()> {
        let _ = self.seal_and_restack(dest_layer, None)?;
        Ok(())
    }
}

impl BlockBackend for OverlayBdBackend {
    fn kind(&self) -> DiskBackendKind {
        DiskBackendKind::OverlayBd
    }
    fn capacity_bytes(&self) -> u64 {
        self.virtual_size
    }
    fn sector_size(&self) -> u32 {
        self.sector_size
    }
    fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        ensure!(
            offset
                .checked_add(buf.len() as u64)
                .is_some_and(|e| e <= self.virtual_size),
            "OverlayBD read out of bounds"
        );
        self.rt.block_on(async {
            let img = self.image.read().await;
            let mut pos = 0usize;
            while pos < buf.len() {
                let cur_off = offset + pos as u64;
                let chunk = (buf.len() - pos).min(OBD_MAX_IO);
                let dst = &mut buf[pos..pos + chunk];
                if cur_off.is_multiple_of(512) && chunk.is_multiple_of(512) {
                    let n = img.read_at_into(cur_off, dst).await?;
                    ensure!(n == chunk, "short OverlayBD read: {n}/{chunk}");
                } else {
                    let aligned_start = (cur_off / 512) * 512;
                    let aligned_end = (cur_off + chunk as u64).div_ceil(512) * 512;
                    let tmp = img
                        .read_at(aligned_start, (aligned_end - aligned_start) as usize)
                        .await?;
                    let skip = (cur_off - aligned_start) as usize;
                    dst.copy_from_slice(&tmp[skip..skip + chunk]);
                }
                pos += chunk;
            }
            Ok(())
        })
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> Result<()> {
        ensure!(!self.read_only, "OverlayBD disk is read-only");
        if data.is_empty() {
            return Ok(());
        }
        ensure!(
            offset
                .checked_add(data.len() as u64)
                .is_some_and(|e| e <= self.virtual_size),
            "OverlayBD write out of bounds"
        );
        self.rt.block_on(async {
            let img_guard = self.image.write().await;
            let img = img_guard.as_rw()?;
            let mut pos = 0usize;
            while pos < data.len() {
                let cur_off = offset + pos as u64;
                let chunk = (data.len() - pos).min(OBD_MAX_IO);
                let src = &data[pos..pos + chunk];
                if cur_off.is_multiple_of(512) && chunk.is_multiple_of(512) {
                    let n = img.write_at(cur_off, src).await?;
                    ensure!(n == chunk, "short OverlayBD write: {n}/{chunk}");
                } else {
                    let aligned_start = (cur_off / 512) * 512;
                    let aligned_end = (cur_off + chunk as u64).div_ceil(512) * 512;
                    let mut blk = img
                        .read_at(aligned_start, (aligned_end - aligned_start) as usize)
                        .await?
                        .to_vec();
                    let skip = (cur_off - aligned_start) as usize;
                    blk[skip..skip + chunk].copy_from_slice(src);
                    let n = img.write_at(aligned_start, &blk).await?;
                    ensure!(n == blk.len(), "short OverlayBD RMW write");
                }
                pos += chunk;
            }
            Ok(())
        })
    }

    fn write_zeroes(&self, offset: u64, len: usize) -> Result<()> {
        // `LSMTFile::discard_range()` records zeroed index mappings without writing
        // physical zero bytes and guarantees zero readback (shadowing lower layers).
        self.discard(offset, len)
    }

    fn discard(&self, offset: u64, len: usize) -> Result<()> {
        ensure!(!self.read_only, "OverlayBD disk is read-only");
        if len == 0 {
            return Ok(());
        }
        let end = offset
            .checked_add(len as u64)
            .filter(|&e| e <= self.virtual_size)
            .context("OverlayBD discard out of bounds")?;

        // `LSMTFile::discard_range` requires 512-byte alignment.
        let aligned_start = offset.div_ceil(512) * 512;
        let aligned_end = (end / 512) * 512;

        if aligned_start >= aligned_end {
            let zeros = vec![0u8; len];
            return self.write_at(offset, &zeros);
        }

        if offset < aligned_start {
            let head = (aligned_start - offset) as usize;
            let zeros = vec![0u8; head];
            self.write_at(offset, &zeros)?;
        }

        self.rt.block_on(async {
            let img_guard = self.image.write().await;
            let img = img_guard.as_rw()?;
            img.discard_range(aligned_start, aligned_end - aligned_start)
                .await
        })?;

        if aligned_end < end {
            let tail = (end - aligned_end) as usize;
            let zeros = vec![0u8; tail];
            self.write_at(aligned_end, &zeros)?;
        }
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        for cf in &self.oci_cached_files {
            self.rt.block_on(cf.sync())?;
        }
        if self.read_only {
            return Ok(());
        }
        self.rt.block_on(async {
            let img_guard = self.image.write().await;
            let img = img_guard.as_rw()?;
            img.sync().await?;
            durable_path(&self.upper_dir.join("upper.data"))?;
            durable_path(&self.upper_dir.join("upper.index"))?;
            Ok(())
        })
    }

    fn lower_layers(&self) -> Vec<PathBuf> {
        self.lower_layers.lock().clone()
    }

    fn repoint_lower_layer(&self, old_path: &Path, new_path: &Path) -> Result<bool> {
        let mut lowers = self.lower_layers.lock();
        let mut changed = false;
        for entry in lowers.iter_mut() {
            if entry.as_path() == old_path {
                *entry = new_path.to_path_buf();
                changed = true;
            }
        }
        Ok(changed)
    }

    fn export_snapshot_layer(&self, dest_path: &Path) -> Result<()> {
        ensure!(
            !self.read_only,
            "cannot export upper layer from read-only OverlayBD disk"
        );
        if let Some(parent) = dest_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        self.rt.block_on(async {
            let img_guard = self.image.write().await;
            let img = img_guard.as_rw()?;
            img.flush_for_checkpoint().await?;
            // Reserve target file exclusively (`O_CREAT | O_EXCL | O_NOFOLLOW`)
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(dest_path)?;
            let out: Arc<dyn VirtualFile> = Arc::new(LocalFile::open_rw(dest_path, false)?);
            let commit_args = self
                .export_compression
                .make_commit_args(out.clone())
                .await?;
            // Upstream `LSMTFile::commit_with_args` commits a single writable upper layer
            // (producing a true incremental delta layer without flattening lower read-only layers).
            let is_unstacked = matches!(&*img_guard, ObdImage::SplitDaemon { .. })
                || img.lower_layer_files_bottom_to_top().is_empty();
            if is_unstacked {
                img.commit_with_args(commit_args).await?;
            } else {
                let data_vf: Arc<dyn VirtualFile> = Arc::new(LocalFile::open_rw(
                    self.upper_dir.join("upper.data"),
                    false,
                )?);
                let index_vf: Arc<dyn VirtualFile> = Arc::new(LocalFile::open_rw(
                    self.upper_dir.join("upper.index"),
                    false,
                )?);
                let rw_upper = open_file_rw(data_vf, Some(index_vf))
                    .await
                    .context("re-open OverlayBD upper for incremental delta commit")?;
                rw_upper.commit_with_args(commit_args).await?;
            }
            out.sync().await?;
            durable_path(dest_path)?;
            if let Some(p) = dest_path.parent() {
                sync_dir(p)?;
            }
            Ok(())
        })
    }

    fn seal_layer(
        &self,
        dest_path: &Path,
        compression_override: Option<&str>,
    ) -> Result<SealResult> {
        self.seal_and_restack(dest_path, compression_override)
    }
}

/// Offline seal of a cleanly closed OverlayBD upper directory (`upper.data` + `upper.index`) into
/// an immutable OverlayBD layer at `dest_layer` without requiring a running VMM.
///
/// Typically invoked after a clean guest `PSCI_SYSTEM_OFF` shutdown to capture any final
/// unmount/APFS metadata delta. Returns [`SealResult::Empty`] when zero sectors were written.
pub fn seal_upper_offline(
    upper_dir: &Path,
    dest_layer: &Path,
    compression: &str,
) -> Result<SealResult> {
    let comp = ObdCompression::parse(compression)?;
    let data_path = upper_dir.join("upper.data");
    let index_path = upper_dir.join("upper.index");
    if !data_path.exists() {
        return Ok(SealResult::Empty);
    }
    ensure!(
        !dest_layer.exists(),
        "destination layer already exists: {}",
        dest_layer.display()
    );
    let rt_owner = OverlayBdBackend::make_rt(None)?;
    let sealed = rt_owner.block_on(async {
        let data_vf: Arc<dyn VirtualFile> = Arc::new(LocalFile::open_rw(&data_path, false)?);
        let index_vf: Option<Arc<dyn VirtualFile>> = if index_path.exists() {
            Some(Arc::new(LocalFile::open_rw(&index_path, false)?))
        } else {
            None
        };
        let rw_upper = open_file_rw(data_vf, index_vf)
            .await
            .with_context(|| format!("open offline OverlayBD upper in {}", upper_dir.display()))?;
        rw_upper.flush_for_checkpoint().await?;
        let upper_len = rw_upper.index().read().await.upper_len();
        if upper_len == 0 {
            return Ok::<bool, anyhow::Error>(false);
        }
        if let Some(parent) = dest_layer.parent() {
            std::fs::create_dir_all(parent)?;
        }
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(dest_layer)?;
        let out: Arc<dyn VirtualFile> = Arc::new(LocalFile::open_rw(dest_layer, false)?);
        let commit_args = comp.make_commit_args(out.clone()).await?;
        rw_upper.commit_with_args(commit_args).await?;
        out.sync().await?;
        durable_path(dest_layer)?;
        if let Some(p) = dest_layer.parent() {
            sync_dir(p)?;
        }
        Ok(true)
    })?;
    if !sealed {
        return Ok(SealResult::Empty);
    }
    let (sha256, size_bytes) = OverlayBdBackend::compute_file_sha256_and_size(dest_layer)?;
    Ok(SealResult::Sealed {
        path: dest_layer.to_path_buf(),
        size_bytes,
        sha256,
    })
}

/// Statistics returned by [`import_raw_diff_to_layer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiffImportStats {
    pub virtual_size: u64,
    pub written_bytes: u64,
    pub zeroed_bytes: u64,
    pub skipped_bytes: u64,
}

#[cfg(unix)]
fn next_data_offset(file: &File, offset: u64, file_len: u64) -> u64 {
    use std::os::fd::AsRawFd;
    if offset >= file_len {
        return file_len;
    }
    // `SEEK_DATA` returns the next offset >= `offset` containing non-hole data,
    // or `-1` with `ENXIO` if no data exists before EOF.
    let res = unsafe { libc::lseek(file.as_raw_fd(), offset as libc::off_t, libc::SEEK_DATA) };
    if res < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENXIO) {
            return file_len;
        }
        // Fallback for filesystems without SEEK_DATA support
        return offset;
    }
    (res as u64).min(file_len)
}

#[cfg(not(unix))]
fn next_data_offset(_file: &File, offset: u64, file_len: u64) -> u64 {
    offset.min(file_len)
}

fn is_all_zero(slice: &[u8]) -> bool {
    let (prefix, middle, suffix) = unsafe { slice.align_to::<u128>() };
    prefix.iter().all(|&b| b == 0)
        && middle.iter().all(|&w| w == 0)
        && suffix.iter().all(|&b| b == 0)
}

fn push_segment_mappings(
    mappings: &mut Vec<SegmentMapping>,
    byte_offset: u64,
    byte_len: u64,
    zeroed: bool,
) {
    debug_assert!(byte_offset.is_multiple_of(512) && byte_len.is_multiple_of(512));
    if byte_len == 0 {
        return;
    }
    let mut sector = byte_offset / 512;
    let mut remaining = byte_len / 512;
    if let Some(last) = mappings.last_mut() {
        if last.zeroed == zeroed && last.end() == sector {
            let can_add = (Segment::MAX_LENGTH as u64 - last.length() as u64).min(remaining);
            if can_add > 0 && (zeroed || last.mend() == sector) {
                last.segment.length += can_add as u32;
                sector += can_add;
                remaining -= can_add;
            }
        }
    }
    while remaining > 0 {
        let step = remaining.min(Segment::MAX_LENGTH as u64);
        let moffset = if zeroed { NO_PHYSICAL_OFFSET } else { sector };
        mappings.push(SegmentMapping::new(sector, step as u32, moffset, zeroed, 0));
        sector += step;
        remaining -= step;
    }
}

#[cfg(target_os = "macos")]
#[repr(C, packed(4))]
struct MacLog2Phys {
    l2p_flags: u32,
    l2p_contigbytes: libc::off_t,
    l2p_devoffset: libc::off_t,
}

#[cfg(target_os = "macos")]
const _: () = assert!(std::mem::size_of::<MacLog2Phys>() == 20);

#[cfg(target_os = "macos")]
fn log2phys_ext(file: &File, offset: u64, max_len: u64) -> Option<(i64, u64)> {
    use std::os::fd::AsRawFd;
    if max_len == 0 {
        return None;
    }
    let mut l2p = MacLog2Phys {
        l2p_flags: 0,
        l2p_contigbytes: max_len.min(i64::MAX as u64) as libc::off_t,
        l2p_devoffset: offset.min(i64::MAX as u64) as libc::off_t,
    };
    let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_LOG2PHYS_EXT, &mut l2p) };
    if rc == 0 && l2p.l2p_contigbytes > 0 {
        Some((l2p.l2p_devoffset, l2p.l2p_contigbytes as u64))
    } else {
        None
    }
}

fn compact_raw_mappings_to_layer(
    raw_path: Option<&Path>,
    mappings: &[SegmentMapping],
    virtual_size: u64,
    dest_layer: &Path,
    compression: &str,
) -> Result<()> {
    let codec = ObdCompression::parse(compression)?;
    if let Some(parent) = dest_layer.parent() {
        std::fs::create_dir_all(parent)?;
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dest_layer)
        .with_context(|| format!("create OverlayBD layer {}", dest_layer.display()))?;

    let rt_owner = OverlayBdBackend::make_rt(None)?;
    let res: Result<()> = rt_owner.block_on(async {
        let src_layers: Vec<Arc<dyn VirtualFile>> = match raw_path {
            Some(path) => vec![Arc::new(LocalFile::open_ro(path)?)],
            None => Vec::new(),
        };
        let out: Arc<dyn VirtualFile> = Arc::new(LocalFile::open_rw(dest_layer, false)?);
        let commit_args = codec.make_commit_args(out.clone()).await?;
        compact_to(&src_layers, mappings, virtual_size, commit_args).await?;
        out.sync().await?;
        durable_path(dest_layer)?;
        if let Some(parent) = dest_layer.parent() {
            sync_dir(parent)?;
        }
        Ok(())
    });
    if res.is_err() {
        let _ = std::fs::remove_file(dest_layer);
    }
    res
}

/// Compact/flatten an ordered stack of read-only OverlayBD layers (`lower_layers`, bottom-to-top)
/// into a single standalone sealed OverlayBD layer at `dest_layer`.
///
/// Used for periodic compaction of long-lived OverlayBD cache volume delta chains so layer depth
/// stays bounded.
pub fn flatten_layers_to_layer(
    lower_layers: &[PathBuf],
    dest_layer: &Path,
    compression: &str,
) -> Result<u64> {
    ensure!(
        !lower_layers.is_empty(),
        "flatten_layers_to_layer requires at least one input layer"
    );
    let codec = ObdCompression::parse(compression)?;
    if let Some(parent) = dest_layer.parent() {
        std::fs::create_dir_all(parent)?;
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dest_layer)
        .with_context(|| format!("create flattened OverlayBD layer {}", dest_layer.display()))?;

    let rt_owner = OverlayBdBackend::make_rt(None)?;
    let res: Result<u64> = rt_owner.block_on(async {
        let mut ro_files: Vec<Arc<dyn VirtualFile>> = Vec::with_capacity(lower_layers.len());
        for p in lower_layers {
            ro_files.push(OverlayBdBackend::open_ro_layer(p).await?);
        }
        let ro_stack = open_files_ro(&ro_files)
            .await
            .context("open read-only OverlayBD stack for flattening")?;
        let vsize = ro_stack.size().await?;
        let src_layers = ro_stack.get_lower_files();
        let ro_index = ro_stack
            .index_view()
            .context("OverlayBD read-only stack missing index view for compaction")?;
        let out: Arc<dyn VirtualFile> = Arc::new(LocalFile::open_rw(dest_layer, false)?);
        let commit_args = codec.make_commit_args(out.clone()).await?;
        compact_to(&src_layers, ro_index.mappings(), vsize, commit_args)
            .await
            .context("compact OverlayBD layer stack")?;
        out.sync().await?;
        durable_path(dest_layer)?;
        if let Some(parent) = dest_layer.parent() {
            sync_dir(parent)?;
        }
        Ok(vsize)
    });
    if res.is_err() {
        let _ = std::fs::remove_file(dest_layer);
    }
    res
}

/// Import a raw disk image file into a sealed read-only OverlayBD base layer file.
pub fn import_raw_to_layer(raw_path: &Path, dest_layer: &Path, compression: &str) -> Result<u64> {
    let raw =
        File::open(raw_path).with_context(|| format!("open raw image {}", raw_path.display()))?;
    let raw_size = raw.metadata()?.len();
    if raw_size == 0 || raw_size % 512 != 0 {
        bail!("raw disk size {raw_size} must be a non-zero multiple of 512 bytes");
    }

    let mut mappings = Vec::new();
    let mut buf = vec![0u8; OBD_MAX_IO];
    const SUB_CHUNK: usize = 64 * 1024;
    let mut offset = 0u64;
    while offset < raw_size {
        let data_off = next_data_offset(&raw, offset, raw_size);
        if data_off >= raw_size {
            break;
        }
        offset = (data_off / 512) * 512;
        let to_read = ((raw_size - offset) as usize).min(buf.len());
        raw.read_exact_at(&mut buf[..to_read], offset)?;
        let mut sub = 0usize;
        let mut dirty_start: Option<usize> = None;
        while sub < to_read {
            let sub_end = (sub + SUB_CHUNK).min(to_read);
            if !is_all_zero(&buf[sub..sub_end]) {
                if dirty_start.is_none() {
                    dirty_start = Some(sub);
                }
            } else if let Some(ds) = dirty_start.take() {
                push_segment_mappings(&mut mappings, offset + ds as u64, (sub - ds) as u64, false);
            }
            sub = sub_end;
        }
        if let Some(ds) = dirty_start {
            push_segment_mappings(
                &mut mappings,
                offset + ds as u64,
                (to_read - ds) as u64,
                false,
            );
        }
        offset += to_read as u64;
    }

    compact_raw_mappings_to_layer(Some(raw_path), &mappings, raw_size, dest_layer, compression)?;
    Ok(raw_size)
}

/// Partition an ordered list of non-overlapping OverlayBD [`SegmentMapping`] entries into
/// disjoint LBA buckets such that each bucket carries at most `max_uncompressed_bytes` of
/// backed (non-zeroed) data.
///
/// Single mappings larger than `max_uncompressed_bytes` are cleanly split along 512-byte
/// sector boundaries while preserving `moffset`, `zeroed`, and `tag`.
fn partition_mappings_by_budget(
    mappings: &[SegmentMapping],
    max_uncompressed_bytes: u64,
) -> Vec<Vec<SegmentMapping>> {
    let max_sectors = (max_uncompressed_bytes / 512).max(1);
    let mut buckets: Vec<Vec<SegmentMapping>> = Vec::new();
    let mut current: Vec<SegmentMapping> = Vec::new();
    let mut cur_sectors: u64 = 0;

    for m in mappings {
        if m.zeroed {
            current.push(*m);
            continue;
        }
        let mut rem = m.segment.length as u64;
        let mut off = m.segment.offset;
        let mut moff = m.moffset;
        while rem > 0 {
            if cur_sectors >= max_sectors && !current.is_empty() {
                buckets.push(std::mem::take(&mut current));
                cur_sectors = 0;
            }
            let avail = max_sectors.saturating_sub(cur_sectors).max(1);
            let step = rem.min(avail).min(Segment::MAX_LENGTH as u64);
            let sub_moff = if moff == NO_PHYSICAL_OFFSET {
                NO_PHYSICAL_OFFSET
            } else {
                moff
            };
            current.push(SegmentMapping::new(
                off,
                step as u32,
                sub_moff,
                false,
                m.tag,
            ));
            off += step;
            if moff != NO_PHYSICAL_OFFSET {
                moff += step;
            }
            rem -= step;
            cur_sectors += step;
        }
    }
    if !current.is_empty() {
        buckets.push(current);
    }
    buckets
}

/// Split an oversized sealed OverlayBD layer into disjoint LBA shards under `dest_dir` so every
/// emitted shard's compressed file size is `<= max_layer_bytes`.
///
/// Fast path: when `src_layer` is already `<= max_layer_bytes`, returns `vec![src_layer]`
/// immediately with zero I/O or recompression (leaving all smaller layers such as macOS 26.5
/// images completely untouched).
pub fn split_obd_layer_if_needed(
    src_layer: &Path,
    dest_dir: &Path,
    base_name: &str,
    compression: &str,
    max_layer_bytes: u64,
) -> Result<Vec<PathBuf>> {
    ensure!(
        max_layer_bytes >= 64 * 1024,
        "max_layer_bytes ({max_layer_bytes}) must be at least 64 KiB"
    );
    let src_len = std::fs::metadata(src_layer)
        .with_context(|| format!("stat OverlayBD layer {}", src_layer.display()))?
        .len();
    if src_len <= max_layer_bytes {
        return Ok(vec![src_layer.to_path_buf()]);
    }

    let codec = ObdCompression::parse(compression)?;
    let ext = match codec {
        ObdCompression::Zstd => "zstd.obd",
        ObdCompression::Lz4 => "lz4.obd",
        ObdCompression::None => "obd",
    };
    std::fs::create_dir_all(dest_dir)
        .with_context(|| format!("create split output dir {}", dest_dir.display()))?;

    let rt_owner = OverlayBdBackend::make_rt(None)?;
    rt_owner.block_on(async {
        let ro_file = OverlayBdBackend::open_ro_layer(src_layer).await?;
        let ro_stack = open_files_ro(&[ro_file])
            .await
            .context("open read-only OverlayBD layer for LBA sharding")?;
        let vsize = ro_stack.size().await?;
        let src_layers = ro_stack.get_lower_files();
        let ro_index = ro_stack
            .index_view()
            .context("OverlayBD layer missing index view for LBA sharding")?;
        let all_mappings = ro_index.mappings();

        let total_data_bytes: u64 = all_mappings
            .iter()
            .filter(|m| !m.zeroed)
            .map(|m| (m.segment.length as u64) * 512)
            .sum();
        if total_data_bytes == 0 {
            return Ok(vec![src_layer.to_path_buf()]);
        }

        // Aim for ~85% of max_layer_bytes per shard so variable compression ratios stay safely under cap.
        let target_compressed = ((max_layer_bytes as u128 * 85) / 100).max(64 * 1024) as u64;
        let initial_parts = src_len.div_ceil(target_compressed).max(2);
        let initial_budget = total_data_bytes.div_ceil(initial_parts).max(512);

        let mut work_queue: std::collections::VecDeque<(Vec<SegmentMapping>, u8)> =
            partition_mappings_by_budget(all_mappings, initial_budget)
                .into_iter()
                .map(|b| (b, 0u8))
                .collect();

        let mut outputs: Vec<PathBuf> = Vec::new();
        let mut part_idx: usize = 0;

        while let Some((bucket, depth)) = work_queue.pop_front() {
            if bucket.is_empty() {
                continue;
            }
            let out_path = dest_dir.join(format!("{base_name}-part{part_idx:02}.{ext}"));
            let _ = std::fs::remove_file(&out_path);
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&out_path)
                .with_context(|| format!("create split layer {}", out_path.display()))?;

            let out: Arc<dyn VirtualFile> = Arc::new(LocalFile::open_rw(&out_path, false)?);
            let commit_args = codec.make_commit_args(out.clone()).await?;
            if let Err(err) = compact_to(&src_layers, &bucket, vsize, commit_args).await {
                let _ = std::fs::remove_file(&out_path);
                return Err(err).context("compact OverlayBD LBA shard");
            }
            out.sync().await?;
            let written_len = std::fs::metadata(&out_path)?.len();
            if written_len > max_layer_bytes && depth < 4 {
                let bucket_bytes: u64 = bucket
                    .iter()
                    .filter(|m| !m.zeroed)
                    .map(|m| (m.segment.length as u64) * 512)
                    .sum();
                if bucket_bytes > 1024 {
                    let _ = std::fs::remove_file(&out_path);
                    let half = (bucket_bytes / 2).max(512);
                    let sub = partition_mappings_by_budget(&bucket, half);
                    if sub.len() > 1 {
                        for sb in sub.into_iter().rev() {
                            work_queue.push_front((sb, depth + 1));
                        }
                        continue;
                    }
                }
            }
            durable_path(&out_path)?;
            outputs.push(out_path);
            part_idx += 1;
        }
        sync_dir(dest_dir)?;
        Ok(outputs)
    })
}

/// Import a raw disk image into one or more sealed read-only OverlayBD base layers.
///
/// When `max_layer_bytes` is `None` or the resulting layer is `<= max_layer_bytes`, produces a
/// single layer identical to [`import_raw_to_layer`]. When larger, splits the base layer into
/// disjoint LBA shards so each emitted blob stays `<= max_layer_bytes`.
pub fn import_raw_to_layers(
    raw_path: &Path,
    dest_dir: &Path,
    base_name: &str,
    compression: &str,
    max_layer_bytes: Option<u64>,
) -> Result<(u64, Vec<PathBuf>)> {
    let codec = ObdCompression::parse(compression)?;
    let ext = match codec {
        ObdCompression::Zstd => "zstd.obd",
        ObdCompression::Lz4 => "lz4.obd",
        ObdCompression::None => "obd",
    };
    let single_path = dest_dir.join(format!("{base_name}.{ext}"));
    let virtual_size = import_raw_to_layer(raw_path, &single_path, compression)?;
    let Some(limit) = max_layer_bytes else {
        return Ok((virtual_size, vec![single_path]));
    };
    let parts = split_obd_layer_if_needed(&single_path, dest_dir, base_name, compression, limit)?;
    if parts.len() > 1 || parts.first().map(|p| p != &single_path).unwrap_or(false) {
        let _ = std::fs::remove_file(&single_path);
    }
    Ok((virtual_size, parts))
}

/// Export an incremental OverlayBD delta layer containing only the block differences
/// between `base_raw_path` (lower state) and `raw_path` (target upper state).
///
/// Unchanged blocks (such as an untouched 2.7 GiB `Preboot/os.dmg` cryptex) are omitted
/// completely so they resolve from lower OverlayBD layers; blocks that became all-zero
/// in `raw_path` are recorded via zero-shadow mappings.
pub fn import_raw_diff_to_layer(
    raw_path: &Path,
    base_raw_path: &Path,
    dest_layer: &Path,
    compression: &str,
) -> Result<DiffImportStats> {
    let raw = File::open(raw_path)
        .with_context(|| format!("open target raw image {}", raw_path.display()))?;
    let base = File::open(base_raw_path)
        .with_context(|| format!("open base raw image {}", base_raw_path.display()))?;
    let raw_meta = raw.metadata()?;
    let base_meta = base.metadata()?;
    let raw_size = raw_meta.len();
    let base_size = base_meta.len();
    if raw_size == 0 || raw_size % 512 != 0 {
        bail!("raw disk size {raw_size} must be a non-zero multiple of 512 bytes");
    }
    ensure!(
        raw_size == base_size,
        "raw disk size mismatch: target={} bytes vs base={} bytes",
        raw_size,
        base_size
    );

    #[cfg(target_os = "macos")]
    let same_dev = {
        use std::os::unix::fs::MetadataExt;
        raw_meta.dev() == base_meta.dev()
    };

    let mut mappings = Vec::new();
    let mut raw_buf = vec![0u8; OBD_MAX_IO];
    let mut base_buf = vec![0u8; OBD_MAX_IO];
    // APFS extents can end on a 4 KiB boundary. Keep comparison chunks aligned
    // to the disk, so a short extent cannot shift all following zero runs.
    fn chunk_end(start: u64, sub: usize, len: usize) -> usize {
        const CHUNK: usize = 16 * 1024;
        (sub + CHUNK - (start as usize + sub) % CHUNK).min(len)
    }
    #[cfg(target_os = "macos")]
    const MAX_EXTENT_QUERY: u64 = 256 * 1024 * 1024;

    let mut written_bytes = 0u64;
    let mut zeroed_bytes = 0u64;
    let mut skipped_bytes = 0u64;
    let mut offset = 0u64;

    while offset < raw_size {
        let next_raw = next_data_offset(&raw, offset, raw_size);
        let next_base = next_data_offset(&base, offset, raw_size);
        let next_any = next_raw.min(next_base);
        if next_any >= raw_size {
            skipped_bytes += raw_size - offset;
            break;
        }
        let aligned_next = (next_any / 512) * 512;
        if aligned_next > offset {
            skipped_bytes += aligned_next - offset;
            offset = aligned_next;
        }

        let mut max_read = ((raw_size - offset) as usize).min(raw_buf.len());

        #[cfg(target_os = "macos")]
        if same_dev {
            let query_len = (raw_size - offset).min(MAX_EXTENT_QUERY);
            if let (Some((raw_dev, raw_contig)), Some((base_dev, base_contig))) = (
                log2phys_ext(&raw, offset, query_len),
                log2phys_ext(&base, offset, query_len),
            ) {
                if (raw_dev < 0 && base_dev < 0) || (raw_dev >= 0 && raw_dev == base_dev) {
                    let skip = (raw_contig.min(base_contig).min(raw_size - offset) / 512) * 512;
                    if skip > 0 {
                        skipped_bytes += skip;
                        offset += skip;
                        continue;
                    }
                } else if base_dev < 0 && raw_dev >= 0 {
                    let region_len = (base_contig.min(raw_size - offset) / 512) * 512;
                    if region_len > 0 {
                        let region_end = offset + region_len;
                        let mut cur = offset;
                        while cur < region_end {
                            let next_r = next_data_offset(&raw, cur, region_end);
                            if next_r >= region_end {
                                skipped_bytes += region_end - cur;
                                break;
                            }
                            let aligned_r = (next_r / 512) * 512;
                            if aligned_r > cur {
                                skipped_bytes += aligned_r - cur;
                                cur = aligned_r;
                            }
                            let chunk_len = ((region_end - cur) as usize).min(raw_buf.len());
                            raw.read_exact_at(&mut raw_buf[..chunk_len], cur)?;
                            let mut sub = 0usize;
                            let mut dirty_start: Option<usize> = None;
                            while sub < chunk_len {
                                let sub_end = chunk_end(cur, sub, chunk_len);
                                if !is_all_zero(&raw_buf[sub..sub_end]) {
                                    if dirty_start.is_none() {
                                        dirty_start = Some(sub);
                                    }
                                } else {
                                    if let Some(ds) = dirty_start.take() {
                                        let len = (sub - ds) as u64;
                                        push_segment_mappings(
                                            &mut mappings,
                                            cur + ds as u64,
                                            len,
                                            false,
                                        );
                                        written_bytes += len;
                                    }
                                    skipped_bytes += (sub_end - sub) as u64;
                                }
                                sub = sub_end;
                            }
                            if let Some(ds) = dirty_start {
                                let len = (chunk_len - ds) as u64;
                                push_segment_mappings(&mut mappings, cur + ds as u64, len, false);
                                written_bytes += len;
                            }
                            cur += chunk_len as u64;
                        }
                        offset = region_end;
                        continue;
                    }
                } else if raw_dev < 0 && base_dev >= 0 {
                    let region_len = (raw_contig.min(raw_size - offset) / 512) * 512;
                    if region_len > 0 {
                        let region_end = offset + region_len;
                        let mut cur = offset;
                        while cur < region_end {
                            let next_b = next_data_offset(&base, cur, region_end);
                            if next_b >= region_end {
                                skipped_bytes += region_end - cur;
                                break;
                            }
                            let aligned_b = (next_b / 512) * 512;
                            if aligned_b > cur {
                                skipped_bytes += aligned_b - cur;
                                cur = aligned_b;
                            }
                            let chunk_len = ((region_end - cur) as usize).min(base_buf.len());
                            base.read_exact_at(&mut base_buf[..chunk_len], cur)?;
                            let mut sub = 0usize;
                            while sub < chunk_len {
                                let sub_end = chunk_end(cur, sub, chunk_len);
                                if is_all_zero(&base_buf[sub..sub_end]) {
                                    skipped_bytes += (sub_end - sub) as u64;
                                } else {
                                    let len = (sub_end - sub) as u64;
                                    push_segment_mappings(
                                        &mut mappings,
                                        cur + sub as u64,
                                        len,
                                        true,
                                    );
                                    zeroed_bytes += len;
                                }
                                sub = sub_end;
                            }
                            cur += chunk_len as u64;
                        }
                        offset = region_end;
                        continue;
                    }
                } else {
                    let window = (raw_contig.min(base_contig).min(raw_size - offset) / 512) * 512;
                    if window > 0 {
                        max_read = (window as usize).min(max_read);
                    }
                }
            }
        }

        let to_read = max_read;
        raw.read_exact_at(&mut raw_buf[..to_read], offset)?;
        base.read_exact_at(&mut base_buf[..to_read], offset)?;

        if raw_buf[..to_read] == base_buf[..to_read] {
            skipped_bytes += to_read as u64;
            offset += to_read as u64;
            continue;
        }

        let mut sub = 0usize;
        let mut dirty_start: Option<usize> = None;
        while sub < to_read {
            let sub_end = chunk_end(offset, sub, to_read);
            let r_slice = &raw_buf[sub..sub_end];
            let b_slice = &base_buf[sub..sub_end];
            if r_slice == b_slice {
                if let Some(ds) = dirty_start.take() {
                    let len = (sub - ds) as u64;
                    push_segment_mappings(&mut mappings, offset + ds as u64, len, false);
                    written_bytes += len;
                }
                skipped_bytes += (sub_end - sub) as u64;
            } else if is_all_zero(r_slice) {
                if let Some(ds) = dirty_start.take() {
                    let len = (sub - ds) as u64;
                    push_segment_mappings(&mut mappings, offset + ds as u64, len, false);
                    written_bytes += len;
                }
                let len = (sub_end - sub) as u64;
                push_segment_mappings(&mut mappings, offset + sub as u64, len, true);
                zeroed_bytes += len;
            } else if dirty_start.is_none() {
                dirty_start = Some(sub);
            }
            sub = sub_end;
        }
        if let Some(ds) = dirty_start {
            let len = (to_read - ds) as u64;
            push_segment_mappings(&mut mappings, offset + ds as u64, len, false);
            written_bytes += len;
        }
        offset += to_read as u64;
    }

    compact_raw_mappings_to_layer(Some(raw_path), &mappings, raw_size, dest_layer, compression)?;

    Ok(DiffImportStats {
        virtual_size: raw_size,
        written_bytes,
        zeroed_bytes,
        skipped_bytes,
    })
}

/// Create an empty sealed read-only OverlayBD base layer file of `capacity_bytes`.
pub fn create_empty_obd_disk(dest_layer: &Path, capacity_bytes: u64) -> Result<()> {
    ensure!(
        capacity_bytes > 0 && capacity_bytes.is_multiple_of(512),
        "OverlayBD disk size {capacity_bytes} must be a non-zero multiple of 512 bytes"
    );
    compact_raw_mappings_to_layer(None, &[], capacity_bytes, dest_layer, "none")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlaybd_multilayer_cow_fork_and_large_io_chunking() {
        let dir = tempfile::tempdir().unwrap();
        let cap = 16 * 1024 * 1024; // 16 MiB

        // 1. Base VM writes across > 4 MiB boundary (6 MiB single write tests chunking!)
        let base_upper = dir.path().join("base-upper");
        let base =
            OverlayBdBackend::create_and_open(&base_upper, &[], cap, 512, "none", None).unwrap();
        let big_pattern: Vec<u8> = (0..(6 * 1024 * 1024))
            .map(|i| ((i * 31) & 0xff) as u8)
            .collect();
        base.write_at(512 * 1024, &big_pattern).unwrap();
        base.flush().unwrap();

        let snap0 = dir.path().join("snap0.obd");
        base.export_snapshot_layer(&snap0).unwrap();

        // 2. Two independent COW forks stacked on snap0
        let fork_a = OverlayBdBackend::create_and_open(
            &dir.path().join("fork-a"),
            std::slice::from_ref(&snap0),
            cap,
            512,
            "none",
            None,
        )
        .unwrap();
        let fork_b = OverlayBdBackend::create_and_open(
            &dir.path().join("fork-b"),
            std::slice::from_ref(&snap0),
            cap,
            512,
            "none",
            None,
        )
        .unwrap();

        let mut verify = vec![0u8; 6 * 1024 * 1024];
        fork_a.read_at(512 * 1024, &mut verify).unwrap();
        assert_eq!(verify, big_pattern);

        fork_a.write_at(512 * 1024, b"FORK_A_OVERRIDE!").unwrap();
        fork_a.flush().unwrap();

        // fork_b must still see the untouched base layer
        let mut b_head = [0u8; 16];
        fork_b.read_at(512 * 1024, &mut b_head).unwrap();
        assert_eq!(&b_head, &big_pattern[..16]);

        // Read-only OverlayBD stack rejects writes and serves reads cleanly
        let ro = OverlayBdBackend::open_read_only(std::slice::from_ref(&snap0), 512, None).unwrap();
        assert!(ro.is_read_only());
        assert_eq!(ro.capacity_bytes(), cap);
        let mut ro_head = [0u8; 16];
        ro.read_at(512 * 1024, &mut ro_head).unwrap();
        assert_eq!(&ro_head, &big_pattern[..16]);
        assert!(ro.write_at(0, &[1u8; 512]).is_err());
        assert!(ro.discard(0, 512).is_err());
    }

    #[test]
    fn overlaybd_discard_and_write_zeroes_avoid_zero_bloat() {
        let dir = tempfile::tempdir().unwrap();
        let cap = 8 * 1024 * 1024; // 8 MiB

        // Base layer with 2 MiB of non-zero data at offset 1 MiB.
        let base_upper = dir.path().join("base-upper");
        let base =
            OverlayBdBackend::create_and_open(&base_upper, &[], cap, 512, "none", None).unwrap();
        let payload = vec![0xA5u8; 2 * 1024 * 1024];
        base.write_at(1024 * 1024, &payload).unwrap();
        base.flush().unwrap();
        let base_layer = dir.path().join("base.obd");
        base.export_snapshot_layer(&base_layer).unwrap();

        // Stacked COW child discards 1 MiB and write_zeroes 512 KiB over the lower layer.
        let child_upper = dir.path().join("child-upper");
        let child = OverlayBdBackend::create_and_open(
            &child_upper,
            std::slice::from_ref(&base_layer),
            cap,
            512,
            "none",
            None,
        )
        .unwrap();

        let upper_data_before = std::fs::metadata(child_upper.join("upper.data"))
            .unwrap()
            .len();

        // 1 MiB aligned discard + 512 KiB aligned write_zeroes
        child.discard(1024 * 1024, 1024 * 1024).unwrap();
        child.write_zeroes(2 * 1024 * 1024, 512 * 1024).unwrap();
        // Unaligned sub-sector write_zeroes edge case inside the remaining 512 KiB
        child
            .write_zeroes(2 * 1024 * 1024 + 512 * 1024 + 100, 200)
            .unwrap();
        child.flush().unwrap();

        let upper_data_after = std::fs::metadata(child_upper.join("upper.data"))
            .unwrap()
            .len();
        // Aligned discard/write_zeroes must NOT write 1.5 MiB of physical zero bytes to upper.data.
        assert!(
            upper_data_after - upper_data_before < 64 * 1024,
            "upper.data grew unexpectedly from {upper_data_before} to {upper_data_after}"
        );

        // Readback verification on live child
        let mut buf = vec![0xFFu8; 2 * 1024 * 1024];
        child.read_at(1024 * 1024, &mut buf).unwrap();
        assert!(buf[..(1536 * 1024)].iter().all(|&b| b == 0));
        assert!(buf[(1536 * 1024)..(1536 * 1024 + 100)]
            .iter()
            .all(|&b| b == 0xA5));
        assert!(buf[(1536 * 1024 + 100)..(1536 * 1024 + 300)]
            .iter()
            .all(|&b| b == 0));
        assert!(buf[(1536 * 1024 + 300)..].iter().all(|&b| b == 0xA5));

        // Export incremental delta layer: zeroed mappings take zero physical payload bytes!
        let delta_layer = dir.path().join("delta.obd");
        child.export_snapshot_layer(&delta_layer).unwrap();
        let delta_size = std::fs::metadata(&delta_layer).unwrap().len();
        assert!(
            delta_size < 64 * 1024,
            "exported delta layer bloated to {delta_size} bytes"
        );

        // Re-open [base, delta] read-only and verify discarded range still shadows base as zeros.
        let ro = OverlayBdBackend::open_read_only(&[base_layer.clone(), delta_layer], 512, None)
            .unwrap();
        let mut ro_buf = vec![0xFFu8; 2 * 1024 * 1024];
        ro.read_at(1024 * 1024, &mut ro_buf).unwrap();
        assert_eq!(ro_buf, buf);
    }

    #[test]
    fn overlaybd_zfile_compression_roundtrip_zstd_and_lz4() {
        let dir = tempfile::tempdir().unwrap();
        let cap = 4 * 1024 * 1024; // 4 MiB
        let raw_path = dir.path().join("disk.raw");

        // Build a 4 MiB raw disk with 2 MiB of highly compressible non-zero data + 2 MiB zeros.
        let mut raw_data = vec![0u8; cap as usize];
        for (i, chunk) in raw_data[..2 * 1024 * 1024].chunks_mut(64).enumerate() {
            let line = format!("naiOS-zfile-block-{i:08x}-padding-0123456789abcdef-naiOS-01234567");
            chunk.copy_from_slice(&line.as_bytes()[..64]);
        }
        std::fs::write(&raw_path, &raw_data).unwrap();

        let raw_layer = dir.path().join("raw.obd");
        let zstd_layer = dir.path().join("zstd.obd");
        let lz4_layer = dir.path().join("lz4.obd");

        assert_eq!(
            import_raw_to_layer(&raw_path, &raw_layer, "none").unwrap(),
            cap
        );
        assert_eq!(
            import_raw_to_layer(&raw_path, &zstd_layer, "zstd").unwrap(),
            cap
        );
        assert_eq!(
            import_raw_to_layer(&raw_path, &lz4_layer, "lz4").unwrap(),
            cap
        );

        // Verify authentic upstream OverlayBD ZFile magic header.
        let zfile_magic = b"ZFile\0\x01\0";
        assert_eq!(&std::fs::read(&zstd_layer).unwrap()[..8], zfile_magic);
        assert_eq!(&std::fs::read(&lz4_layer).unwrap()[..8], zfile_magic);
        assert_ne!(&std::fs::read(&raw_layer).unwrap()[..8], zfile_magic);

        let raw_len = std::fs::metadata(&raw_layer).unwrap().len();
        let zstd_len = std::fs::metadata(&zstd_layer).unwrap().len();
        let lz4_len = std::fs::metadata(&lz4_layer).unwrap().len();
        assert!(
            zstd_len < raw_len / 5,
            "expected zstd zfile ({zstd_len}) << raw ({raw_len})"
        );
        assert!(
            lz4_len < raw_len / 3,
            "expected lz4 zfile ({lz4_len}) << raw ({raw_len})"
        );

        // Verify probe_layer_virtual_size, open_read_only, and stacked COW over zfile layers.
        for layer in [&zstd_layer, &lz4_layer] {
            assert_eq!(
                OverlayBdBackend::probe_layer_virtual_size(layer).unwrap(),
                cap
            );

            let ro =
                OverlayBdBackend::open_read_only(std::slice::from_ref(layer), 512, None).unwrap();
            let mut readback = vec![0u8; cap as usize];
            ro.read_at(0, &mut readback).unwrap();
            assert_eq!(readback, raw_data);

            let upper_dir = dir.path().join(format!(
                "upper-{}",
                layer.file_name().unwrap().to_string_lossy()
            ));
            let cow = OverlayBdBackend::create_and_open(
                &upper_dir,
                std::slice::from_ref(layer),
                cap,
                512,
                "zstd",
                None,
            )
            .unwrap();
            cow.write_at(4096, b"COW_OVER_ZFILE!").unwrap();
            cow.flush().unwrap();

            let delta = dir.path().join(format!(
                "delta-{}.obd",
                layer.file_name().unwrap().to_string_lossy()
            ));
            cow.export_snapshot_layer(&delta).unwrap();
            assert_eq!(&std::fs::read(&delta).unwrap()[..8], zfile_magic);

            let stacked_ro =
                OverlayBdBackend::open_read_only(&[layer.clone(), delta], 512, None).unwrap();
            let mut head = [0u8; 15];
            stacked_ro.read_at(4096, &mut head).unwrap();
            assert_eq!(&head, b"COW_OVER_ZFILE!");
        }
    }

    #[test]
    fn overlaybd_import_raw_diff_three_layer_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let cap: u64 = 12 * 1024 * 1024; // 12 MiB

        // Layer 0 (simulated Preboot + os.dmg): 2 MiB pseudo-random block at offset 1 MiB
        // and 1 MiB pattern at offset 4 MiB.
        let mut raw0 = vec![0u8; cap as usize];
        for (i, b) in raw0[1024 * 1024..3 * 1024 * 1024].iter_mut().enumerate() {
            *b = ((i.wrapping_mul(251) ^ (i >> 8)) & 0xff) as u8 | 1;
        }
        raw0[4 * 1024 * 1024..5 * 1024 * 1024].fill(0x5A);
        let raw0_path = dir.path().join("raw0.img");
        std::fs::write(&raw0_path, &raw0).unwrap();

        // Layer 1 (simulated Core): keeps Layer 0's 2 MiB untouched, adds 256 KiB at offset 6 MiB,
        // modifies 32 KiB inside offset 4 MiB, and zeroes 64 KiB inside offset 4 MiB.
        let mut raw1 = raw0.clone();
        raw1[6 * 1024 * 1024..6 * 1024 * 1024 + 256 * 1024].fill(0xC1);
        raw1[4 * 1024 * 1024..4 * 1024 * 1024 + 32 * 1024].fill(0x77);
        raw1[4 * 1024 * 1024 + 128 * 1024..4 * 1024 * 1024 + 192 * 1024].fill(0x00);
        let raw1_path = dir.path().join("raw1.img");
        std::fs::write(&raw1_path, &raw1).unwrap();

        // Layer 2 (simulated GUI): keeps Layer 0 + most of Layer 1 untouched, adds 128 KiB at 9 MiB,
        // and zeroes 32 KiB of Layer 1's 6 MiB region.
        let mut raw2 = raw1.clone();
        raw2[9 * 1024 * 1024..9 * 1024 * 1024 + 128 * 1024].fill(0xE2);
        raw2[6 * 1024 * 1024..6 * 1024 * 1024 + 32 * 1024].fill(0x00);
        let raw2_path = dir.path().join("raw2.img");
        std::fs::write(&raw2_path, &raw2).unwrap();

        let l0 = dir.path().join("layer0.zstd.obd");
        let l1 = dir.path().join("layer1.zstd.obd");
        let l2 = dir.path().join("layer2.zstd.obd");

        assert_eq!(import_raw_to_layer(&raw0_path, &l0, "zstd").unwrap(), cap);
        let s1 = import_raw_diff_to_layer(&raw1_path, &raw0_path, &l1, "zstd").unwrap();
        assert_eq!(s1.written_bytes, (256 + 32) * 1024);
        assert_eq!(s1.zeroed_bytes, 64 * 1024);

        let s2 = import_raw_diff_to_layer(&raw2_path, &raw1_path, &l2, "zstd").unwrap();
        assert_eq!(s2.written_bytes, 128 * 1024);
        assert_eq!(s2.zeroed_bytes, 32 * 1024);

        // Delta layers must be dramatically smaller than the 2 MiB base layer.
        let l0_len = std::fs::metadata(&l0).unwrap().len();
        let l1_len = std::fs::metadata(&l1).unwrap().len();
        let l2_len = std::fs::metadata(&l2).unwrap().len();
        assert!(
            l1_len < l0_len / 5,
            "l1 ({l1_len}) should not include l0 ({l0_len})"
        );
        assert!(
            l2_len < l0_len / 5,
            "l2 ({l2_len}) should not include l0 ({l0_len})"
        );

        // Verify [l0, l1] matches raw1 byte-for-byte.
        let ro1 = OverlayBdBackend::open_read_only(&[l0.clone(), l1.clone()], 512, None).unwrap();
        let mut buf1 = vec![0u8; cap as usize];
        ro1.read_at(0, &mut buf1).unwrap();
        assert_eq!(buf1, raw1);

        // Verify [l0, l1, l2] matches raw2 byte-for-byte (including zero-shadows across layers).
        let ro2 = OverlayBdBackend::open_read_only(&[l0, l1, l2], 512, None).unwrap();
        let mut buf2 = vec![0u8; cap as usize];
        ro2.read_at(0, &mut buf2).unwrap();
        assert_eq!(buf2, raw2);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn overlaybd_import_raw_diff_apfs_cow_clone_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let cap: u64 = 32 * 1024 * 1024;
        let base_path = dir.path().join("base.raw");
        let child_path = dir.path().join("child.raw");

        {
            let f = OpenOptions::new()
                .create(true)
                .truncate(true)
                .read(true)
                .write(true)
                .open(&base_path)
                .unwrap();
            f.set_len(cap).unwrap();
            let mut block_a = vec![0u8; 4 * 1024 * 1024];
            for (i, b) in block_a.iter_mut().enumerate() {
                *b = ((i.wrapping_mul(131) ^ (i >> 7)) & 0xff) as u8 | 1;
            }
            f.write_all_at(&block_a, 2 * 1024 * 1024).unwrap();
            let block_b = vec![0x5Au8; 2 * 1024 * 1024];
            f.write_all_at(&block_b, 10 * 1024 * 1024).unwrap();
            f.sync_all().unwrap();
        }

        let status = std::process::Command::new("/bin/cp")
            .args([
                "-c",
                base_path.to_str().unwrap(),
                child_path.to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(status.success(), "cp -c APFS CoW clone failed");

        {
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&child_path)
                .unwrap();
            // Modify a single 4 KiB block inside a shared 2 MiB region
            f.write_all_at(&vec![0x77u8; 4096], 10 * 1024 * 1024 + 64 * 1024)
                .unwrap();
            // Zero 64 KiB inside a shared region
            f.write_all_at(&vec![0u8; 64 * 1024], 10 * 1024 * 1024 + 256 * 1024)
                .unwrap();
            // Write 256 KiB into a previously sparse hole
            f.write_all_at(&vec![0xC3u8; 256 * 1024], 20 * 1024 * 1024)
                .unwrap();
            f.sync_all().unwrap();
        }

        let l0 = dir.path().join("l0.zstd.obd");
        let l1 = dir.path().join("l1.zstd.obd");
        assert_eq!(import_raw_to_layer(&base_path, &l0, "zstd").unwrap(), cap);
        let stats = import_raw_diff_to_layer(&child_path, &base_path, &l1, "zstd").unwrap();
        assert_eq!(stats.written_bytes, 16 * 1024 + 256 * 1024);
        assert_eq!(stats.zeroed_bytes, 64 * 1024);
        assert_eq!(
            stats.written_bytes + stats.zeroed_bytes + stats.skipped_bytes,
            cap
        );

        let ro = OverlayBdBackend::open_read_only(&[l0, l1], 512, None).unwrap();
        let mut expected = vec![0u8; cap as usize];
        File::open(&child_path)
            .unwrap()
            .read_exact_at(&mut expected, 0)
            .unwrap();
        let mut actual = vec![0u8; cap as usize];
        ro.read_at(0, &mut actual).unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn seal_and_restack_rw_handles_empty_none_zstd_discards_and_offline() {
        let dir = tempfile::tempdir().unwrap();
        let cap = 4 * 1024 * 1024; // 4 MiB

        // Create base layer filled with 0x11 at [0..64 KiB)
        let base_upper = dir.path().join("base-upper");
        let base =
            OverlayBdBackend::create_and_open(&base_upper, &[], cap, 512, "zstd", None).unwrap();
        base.write_at(0, &vec![0x11u8; 64 * 1024]).unwrap();
        base.flush().unwrap();
        let base_layer = dir.path().join("base.zstd.obd");
        base.export_snapshot_layer(&base_layer).unwrap();

        // Open build VM stacked over base_layer
        let vm_upper = dir.path().join("vm-upper");
        let vm = OverlayBdBackend::create_and_open(
            &vm_upper,
            std::slice::from_ref(&base_layer),
            cap,
            512,
            "zstd",
            None,
        )
        .unwrap();
        assert_eq!(vm.lower_layers(), vec![base_layer.clone()]);

        // 1. Empty upper -> SealResult::Empty, no file created, lower_layers unchanged!
        let empty_path = dir.path().join("empty.obd");
        let r0 = vm.seal_layer(&empty_path, Some("none")).unwrap();
        assert_eq!(r0, SealResult::Empty);
        assert!(!empty_path.exists());
        assert_eq!(vm.lower_layers(), vec![base_layer.clone()]);

        // 2. Step 1 (compression = "none" -> fast in-place close_seal_onto_lowers):
        //    Overwrite [0..16 KiB) with 0x22.
        vm.write_at(0, &vec![0x22u8; 16 * 1024]).unwrap();
        vm.flush().unwrap();
        let step1 = dir.path().join("step1.obd");
        let r1 = vm.seal_layer(&step1, Some("none")).unwrap();
        match r1 {
            SealResult::Sealed {
                path,
                size_bytes,
                sha256,
            } => {
                assert_eq!(path, step1);
                assert!(size_bytes > 0);
                assert!(sha256.starts_with("sha256:"));
            }
            SealResult::Empty => panic!("expected Sealed for step1"),
        }
        assert_eq!(vm.lower_layers(), vec![base_layer.clone(), step1.clone()]);

        // Calling seal again immediately with no new writes returns Empty!
        let empty2 = dir.path().join("empty2.obd");
        assert_eq!(
            vm.seal_layer(&empty2, Some("zstd")).unwrap(),
            SealResult::Empty
        );
        assert!(!empty2.exists());

        // 3. Step 2 (compression = "zstd"):
        //    Overwrite [8 KiB..24 KiB) with 0x33 and discard [32 KiB..40 KiB) (whiteout over base 0x11).
        vm.write_at(8 * 1024, &vec![0x33u8; 16 * 1024]).unwrap();
        vm.discard(32 * 1024, 8 * 1024).unwrap();
        vm.flush().unwrap();
        let step2 = dir.path().join("step2.zstd.obd");
        let r2 = vm.seal_layer(&step2, Some("zstd")).unwrap();
        assert!(matches!(r2, SealResult::Sealed { .. }));
        assert_eq!(
            vm.lower_layers(),
            vec![base_layer.clone(), step1.clone(), step2.clone()]
        );

        // 3b. Simulate BlobStore::ingest_file moving `step2` to an immutable blob path and calling
        // `repoint_lower_layer` so subsequent snapshots persist the durable blob path.
        let step2_blob = dir.path().join("step2-ingested.zstd.obd");
        std::fs::rename(&step2, &step2_blob).unwrap();
        assert!(vm.repoint_lower_layer(&step2, &step2_blob).unwrap());
        assert_eq!(
            vm.lower_layers(),
            vec![base_layer.clone(), step1.clone(), step2_blob.clone()]
        );

        // 4. Write live upper [0..4 KiB) = 0x44, verify live readback across all 4 layers!
        vm.write_at(0, &vec![0x44u8; 4 * 1024]).unwrap();
        vm.flush().unwrap();
        let mut live = vec![0xEEu8; 64 * 1024];
        vm.read_at(0, &mut live).unwrap();
        assert!(live[0..4 * 1024].iter().all(|&b| b == 0x44));
        assert!(live[4 * 1024..8 * 1024].iter().all(|&b| b == 0x22));
        assert!(live[8 * 1024..24 * 1024].iter().all(|&b| b == 0x33));
        assert!(live[24 * 1024..32 * 1024].iter().all(|&b| b == 0x11));
        assert!(live[32 * 1024..40 * 1024].iter().all(|&b| b == 0x00));
        assert!(live[40 * 1024..64 * 1024].iter().all(|&b| b == 0x11));

        // 5. Simulate clean VM shutdown -> drop vm, then seal_upper_offline captures the final [0..4 KiB) delta!
        let final_lowers = vm.lower_layers();
        drop(vm);
        let step3 = dir.path().join("step3-offline.zstd.obd");
        let r3 = seal_upper_offline(&vm_upper, &step3, "zstd").unwrap();
        assert!(matches!(r3, SealResult::Sealed { .. }));

        // Verify cold reopening strictly from [base, step1, step2, step3] matches `live` byte-for-byte!
        let mut all_layers = final_lowers;
        all_layers.push(step3);
        let ro = OverlayBdBackend::open_read_only(&all_layers, 512, None).unwrap();
        let mut cold = vec![0u8; 64 * 1024];
        ro.read_at(0, &mut cold).unwrap();
        assert_eq!(cold, live);

        // Offline seal of an empty upper returns Empty!
        let empty_dir = dir.path().join("empty-offline");
        let _empty_vm =
            OverlayBdBackend::create_and_open(&empty_dir, &[], cap, 512, "none", None).unwrap();
        drop(_empty_vm);
        let unused = dir.path().join("unused.obd");
        assert_eq!(
            seal_upper_offline(&empty_dir, &unused, "zstd").unwrap(),
            SealResult::Empty
        );
        assert!(!unused.exists());
    }

    #[test]
    fn split_obd_layer_if_needed_noop_below_threshold() {
        let dir = tempfile::tempdir().unwrap();
        let raw_path = dir.path().join("small.raw");
        let mut raw = vec![0u8; 512 * 1024];
        for (i, b) in raw.iter_mut().enumerate() {
            *b = ((i * 31 + 7) & 0xff) as u8;
        }
        std::fs::write(&raw_path, &raw).unwrap();
        let layer = dir.path().join("small.zstd.obd");
        import_raw_to_layer(&raw_path, &layer, "zstd").unwrap();

        let split_dir = dir.path().join("split");
        let parts = split_obd_layer_if_needed(&layer, &split_dir, "small", "zstd", 16 * 1024 * 1024)
            .unwrap();
        assert_eq!(parts, vec![layer]);
        assert!(!split_dir.exists(), "fast path must perform zero split I/O");
    }

    #[test]
    fn split_obd_layer_if_needed_produces_bit_exact_disjoint_shards() {
        let dir = tempfile::tempdir().unwrap();
        let cap = 4 * 1024 * 1024usize;
        let mut raw = vec![0u8; cap];
        // Deterministic high-entropy PRNG data across two regions separated by a 512 KiB zero hole
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        for (i, b) in raw.iter_mut().enumerate() {
            if (1536 * 1024..2048 * 1024).contains(&i) {
                continue; // keep zero hole
            }
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = (state & 0xff) as u8;
        }
        let raw_path = dir.path().join("entropy.raw");
        std::fs::write(&raw_path, &raw).unwrap();
        let mono_layer = dir.path().join("entropy.zstd.obd");
        import_raw_to_layer(&raw_path, &mono_layer, "zstd").unwrap();
        let mono_size = std::fs::metadata(&mono_layer).unwrap().len();
        assert!(mono_size > 2 * 1024 * 1024, "expected >2 MiB incompressible layer, got {mono_size}");

        let cap_per_shard = 1024 * 1024u64; // 1 MiB max per shard
        let split_dir = dir.path().join("shards");
        let parts =
            split_obd_layer_if_needed(&mono_layer, &split_dir, "entropy", "zstd", cap_per_shard)
                .unwrap();
        assert!(parts.len() >= 4, "expected >= 4 shards, got {}", parts.len());
        for part in &parts {
            let sz = std::fs::metadata(part).unwrap().len();
            assert!(
                sz <= cap_per_shard,
                "shard {} size {sz} exceeded cap {cap_per_shard}",
                part.display()
            );
        }

        // Re-open all disjoint shards stacked together and verify 100% byte-for-byte equality with raw!
        let ro = OverlayBdBackend::open_read_only(&parts, 512, None).unwrap();
        assert_eq!(ro.capacity_bytes(), cap as u64);
        let mut readback = vec![0u8; cap];
        ro.read_at(0, &mut readback).unwrap();
        assert_eq!(readback, raw);
    }
}
