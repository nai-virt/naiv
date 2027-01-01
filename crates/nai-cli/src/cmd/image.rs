use crate::client::{percent_encode, NaiClient};
use crate::cmd::init::{handle_init, handle_ipsw, InitArgs, IpswCmd};
use crate::output::{render_images, OutputCtx};
use crate::parse::absolutize_path;
use anyhow::{bail, Context, Result};
use clap::{Args, Subcommand};
use nai_oci::{self as oci, PullArgs, PushArgs};
use nai_protocol::api::{ImageDetail, ImagePullRequest, TaskAccepted};
use serde_json::{json, Value};
use std::path::PathBuf;

#[derive(Args, Debug)]
pub struct PullCmdArgs {
    /// OCI image reference (e.g. `ghcr.io/nai-vm/macos:26.5-base`).
    pub reference: String,
    /// Local image name under `<data-dir>/images/` (defaults to `<repo>-<tag>`).
    #[arg(long)]
    pub name: Option<String>,
    /// Register for on-demand partial pull via RegistryFS v2 (downloads only manifest/config/aux.img).
    #[arg(long)]
    pub lazy: bool,
    /// Skip registering the pulled image with `nai-manager` (performs direct local pull).
    #[arg(long)]
    pub no_register: bool,
    /// Optional registry username (defaults to `$NAI_REGISTRY_USER` or `~/.docker/config.json`).
    #[arg(long)]
    pub username: Option<String>,
    /// Optional registry password.
    #[arg(long)]
    pub password: Option<String>,
}

#[derive(Args, Debug)]
pub struct PushCmdArgs {
    /// OCI destination reference (or local image name when `--layer` is omitted and `[target]` is given).
    pub reference: String,
    /// Optional remote OCI destination when pushing a registered local image without `--layer`.
    pub target: Option<String>,
    /// Ordered read-only OverlayBD layers (bottom-to-top, repeatable). If omitted, uses the local image's layers.
    #[arg(short = 'l', long = "layer")]
    pub layers: Vec<PathBuf>,
    /// Optional macOS auxiliary NVRAM disk image (`aux-prepared.img`) bundled as an OCI layer.
    #[arg(long = "aux")]
    pub aux_disk: Option<PathBuf>,
    /// Optional detached kernelcache (`kernelcache.im4p` or raw Mach-O) uploaded as an independent
    /// non-disk OCI layer (`io.nai.layer.role = "kernel"`), injected via Ambrosia `override-kernelcache.im4p`.
    #[arg(long = "kernel")]
    pub kernel: Option<PathBuf>,
    /// macOS marketing version annotation (`org.naios.os.version`, e.g. `26.5`).
    #[arg(long = "os-version")]
    pub os_version: Option<String>,
    /// Exact macOS OS Build annotation (`org.naios.os.build`, e.g. `25F71`).
    #[arg(long = "os-build")]
    pub os_build: Option<String>,
    /// `dyld_shared_cache_arm64e` UUID annotation (`org.naios.dyld.uuid`).
    #[arg(long = "dyld-uuid")]
    pub dyld_uuid: Option<String>,
    /// Base image variant annotation (`org.naios.variant`: `stock` or `minimal`).
    #[arg(long = "variant")]
    pub variant: Option<String>,
    /// Kernel flavor annotation (`org.naios.kernel.type`: `stock` or `naios-xnu`).
    #[arg(long = "kernel-type")]
    pub kernel_type: Option<String>,
    /// Optional Apple Silicon ECID matching the aux disk boot objects (e.g. `0x0123456789abcdef`).
    #[arg(long)]
    pub ecid: Option<String>,
    /// Optional default kernel boot-args stored in OCI config.
    #[arg(long)]
    pub boot_args: Option<String>,
    /// Additional tags to point to the same manifest (repeatable).
    #[arg(short = 't', long = "tag")]
    pub extra_tags: Vec<String>,
    /// Machine profile recorded in the OCI image config (inherits image profile when pushing a local image).
    #[arg(long)]
    pub profile: Option<String>,
    /// Recommended per-image lazy cache block size (`org.naios.storage.block-size`, e.g. `256k`, `1m`, `4m`).
    #[arg(long = "block-size")]
    pub block_size: Option<String>,
    /// Recommended prefetch policy (`org.naios.storage.prefetch`: `on-demand`, `startup-manifest`, `background`).
    #[arg(long)]
    pub prefetch: Option<String>,
    /// Path to a recorded Startup Manifest JSON file uploaded alongside the image layers.
    #[arg(long = "startup-manifest", conflicts_with = "no_startup_manifest")]
    pub startup_manifest: Option<PathBuf>,
    /// Explicitly omit any inherited Startup Manifest when pushing this image.
    #[arg(long = "no-startup-manifest", conflicts_with = "startup_manifest")]
    pub no_startup_manifest: bool,
    /// Optional registry username.
    #[arg(long)]
    pub username: Option<String>,
    /// Optional maximum compressed size per uploaded OverlayBD layer blob (e.g. `15G`, `18G`).
    /// Local layers exceeding this cap are transparently split into disjoint LBA shards prior to
    /// upload (smaller layers and remote external refs are left untouched).
    #[arg(long = "max-layer-size")]
    pub max_layer_size: Option<String>,
    /// Optional registry password.
    #[arg(long)]
    pub password: Option<String>,
}

#[derive(Args, Debug)]
pub struct RmiArgs {
    /// One or more local image names to remove.
    #[arg(required = true)]
    pub images: Vec<String>,
    /// Force removal even if referenced by stopped VMs.
    #[arg(short = 'f', long)]
    pub force: bool,
}

#[derive(Args, Debug)]
pub struct TagArgs {
    /// Existing local image name.
    pub source: String,
    /// New tag or OCI reference name to assign locally.
    pub target: String,
}

#[derive(Subcommand, Debug)]
pub enum ImageCmd {
    /// Initialize a stock macOS image from an IPSW or a local base image.
    Init(InitArgs),
    /// Manage cached Apple macOS IPSW downloads (`ls`, `prune`).
    Ipsw {
        #[command(subcommand)]
        sub: IpswCmd,
    },
    /// List locally registered images.
    #[command(visible_alias = "list")]
    Ls,
    /// Pull an OCI OverlayBD image from a registry.
    Pull(PullCmdArgs),
    /// Push a local image or OverlayBD layers to an OCI registry.
    Push(Box<PushCmdArgs>),
    /// Create a local alias/tag pointing to an existing image.
    Tag(TagArgs),
    /// Remove one or more local images.
    #[command(visible_alias = "delete")]
    Rm(RmiArgs),
    /// Inspect detailed metadata and lazy-cache ratio of a local image.
    Inspect { image: String },
    /// Prefetch all remote chunks of a lazy image into local storage.
    Materialize { image: String },
    /// Warm the image with this host’s default hardware.
    Warm {
        /// Registered local image name.
        image: String,
        /// Maximum seconds to wait for `nai-agent` readiness (default `180`).
        #[arg(long, default_value_t = 180)]
        timeout: u64,
        /// Force capturing a new warm snapshot even if a compatible one already exists.
        #[arg(short = 'f', long)]
        force: bool,
    },
    /// Prune the lazy chunk cache (optionally keeping up to `--max-bytes`).
    CachePrune {
        #[arg(long, default_value_t = 0)]
        max_bytes: u64,
    },
    /// Import an existing raw disk image (Tart / UTM / VZ `.raw`) into an OverlayBD base layer.
    ImportRaw {
        /// Local image tag to register (or path when `-t/--tag` is used).
        image_id: String,
        /// Path to the raw APFS disk image.
        raw_path: PathBuf,
        #[arg(long, default_value = "zstd")]
        compression: String,
        /// Optional macOS auxiliary NVRAM disk image (`aux.img`).
        #[arg(long = "aux")]
        aux: Option<PathBuf>,
        /// Optional Apple Silicon ECID matching the aux disk (e.g. `0x0123456789abcdef`).
        #[arg(long)]
        ecid: Option<String>,
        /// Optional kernel boot-args stored on the image record.
        #[arg(long)]
        boot_args: Option<String>,
        /// Machine profile (`macos-headless` or `macos-gui`).
        #[arg(long)]
        profile: Option<String>,
        /// Inject `nai-agent` + SetupAssistant bypass onto the APFS Data volume before importing.
        #[arg(long)]
        inject_agent: bool,
    },
    /// Deprecated compatibility alias for `naiv image init <target> --from <path.ipsw>`.
    #[command(hide = true)]
    ImportIpsw {
        image_id: String,
        ipsw_path: PathBuf,
        #[arg(long, default_value_t = 64)]
        disk_gb: u32,
    },
}

pub async fn handle_images(client: &NaiClient, out: OutputCtx) -> Result<()> {
    let imgs: Vec<ImageDetail> = client.get_typed("/v1/images").await?;
    render_images(out, &imgs)
}

pub async fn handle_pull(client: &NaiClient, args: PullCmdArgs, out: OutputCtx) -> Result<()> {
    if args.no_register {
        let animate = crate::progress::progress_enabled(&out);
        let bars = std::sync::Arc::new(crate::progress::LayerBars::new(false));
        let sink = animate.then(|| crate::progress::layer_sink(std::sync::Arc::clone(&bars)));
        let rec = oci::pull_oci_image_with_progress(
            client.data_dir(),
            PullArgs {
                reference: args.reference,
                local_name: args.name,
                username: args.username,
                password: args.password,
                lazy: args.lazy,
            },
            sink,
        )
        .await?;
        if animate {
            bars.clear();
        }
        if out.quiet || !out.is_json() {
            out.print_id(&rec.name);
        } else {
            out.print_json(&rec)?;
        }
        return Ok(());
    }

    let req = ImagePullRequest {
        reference: args.reference.clone(),
        name: args.name,
        lazy: args.lazy,
        username: args.username,
        password: args.password,
    };
    let accepted: TaskAccepted = client
        .post_typed("/v1/images/pull", &serde_json::to_value(&req)?)
        .await?;
    let task = client
        .wait_for_task(&accepted.task_id, crate::progress::progress_enabled(&out))
        .await?;
    let name = task
        .result
        .as_ref()
        .and_then(|v| v.get("name"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or(args.reference);
    if out.quiet || !out.is_json() {
        out.print_id(&name);
    } else if let Some(ref res) = task.result {
        out.print_value(res)?;
    } else {
        out.print_json(&task)?;
    }
    Ok(())
}

pub async fn handle_push(client: &NaiClient, args: PushCmdArgs, out: OutputCtx) -> Result<()> {
    if client.is_remote() && args.layers.is_empty() {
        bail!(
            "remote cluster images are pushed directly from the builder node via `naiv build -t <registry/repo:tag> --push <context>` (or pass `--layer <PATH>` to push local `.obd` files directly)"
        );
    }
    let (
        push_ref,
        layers,
        layer_refs,
        aux_disk,
        parsed_ecid,
        boot_args,
        profile,
        runtime_config,
        recommend,
        image_kind,
        rootfs_fs,
        machine_type,
        inherited_block_size,
        inherited_prefetch,
        inherited_startup_manifest,
        inherited_kernel_path,
        inherited_lineage,
    ) = if args.layers.is_empty() {
        // Resolve local image metadata via `~/.nai/nai.sock` when `--layer` is omitted.
        let local_name = &args.reference;
        let url = format!("/v1/images/{}", percent_encode(local_name));
        let detail: ImageDetail = client
            .get_typed(&url)
            .await
            .with_context(|| {
                format!(
                    "local image '{local_name}' not found (pass --layer <PATH> to push raw .obd files directly)"
                )
            })?;
        let push_ref = args
            .target
            .or(detail.oci_reference.clone())
            .or_else(|| {
                // Allow `naiv push registry.example.com/repo/app:v1` when the local tag itself is an OCI ref.
                if local_name.contains('/') {
                    Some(local_name.clone())
                } else {
                    None
                }
            })
            .with_context(|| {
                format!(
                    "no remote OCI reference known for local image '{local_name}'; pass `naiv push {local_name} <registry/repo:tag>`"
                )
            })?;
        let layers: Vec<PathBuf> = if detail.layers.is_empty() {
            vec![PathBuf::from(detail.root_path)]
        } else {
            detail
                .layers
                .into_iter()
                .map(|l| PathBuf::from(l.path))
                .collect()
        };
        let ecid = match args.ecid.as_deref() {
            Some(s) => Some(oci::parse_ecid(s)?),
            None => detail.ecid,
        };
        let rc = if detail.runtime_config.is_empty() {
            None
        } else {
            Some(detail.runtime_config)
        };
        let eff_profile = match args.profile {
            Some(p) => crate::parse::parse_profile(&p)?,
            None => detail.devices,
        };
        (
            push_ref,
            layers,
            detail.layer_refs,
            args.aux_disk.or_else(|| detail.aux_path.map(PathBuf::from)),
            ecid,
            args.boot_args.or(detail.boot_args),
            eff_profile,
            rc,
            detail.recommend.filter(|r| !r.is_empty()),
            detail.image_kind,
            detail.rootfs_fs,
            detail.machine_type,
            detail.storage_block_size,
            detail.storage_prefetch,
            detail.startup_manifest_path.map(PathBuf::from),
            detail.kernel_path.map(PathBuf::from),
            detail.lineage,
        )
    } else {
        let ecid = args.ecid.as_deref().map(oci::parse_ecid).transpose()?;
        (
            args.target.unwrap_or(args.reference),
            args.layers,
            Vec::new(),
            args.aux_disk,
            ecid,
            args.boot_args,
            crate::parse::parse_profile(args.profile.as_deref().unwrap_or("gui"))?,
            None,
            None,
            Default::default(),
            Default::default(),
            Default::default(),
            None,
            None,
            None,
            None,
            nai_protocol::ImageLineage::default(),
        )
    };

    let explicit_block_size = args
        .block_size
        .as_deref()
        .map(|raw| {
            let sz = crate::parse::parse_byte_size(raw)?;
            if !(4096..=16 * 1024 * 1024).contains(&sz) || !sz.is_power_of_two() {
                anyhow::bail!(
                    "invalid --block-size '{raw}' ({sz} bytes): must be a power of two between 4K and 16M"
                );
            }
            Ok::<u64, anyhow::Error>(sz)
        })
        .transpose()?;
    let block_size_hint = explicit_block_size.or(inherited_block_size);

    let explicit_startup_manifest = args
        .startup_manifest
        .as_deref()
        .map(crate::parse::absolutize_path)
        .transpose()?;
    let startup_manifest_path = if args.no_startup_manifest {
        None
    } else {
        explicit_startup_manifest.or_else(|| inherited_startup_manifest.filter(|p| p.is_file()))
    };
    let prefetch_hint = args.prefetch.or_else(|| {
        if args.no_startup_manifest {
            inherited_prefetch.filter(|p| p != "startup-manifest")
        } else {
            inherited_prefetch
        }
    });

    let kernel_path = match args.kernel {
        Some(ref p) => Some(absolutize_path(p)?),
        None => inherited_kernel_path.filter(|p| p.is_file()),
    };
    let lineage = nai_protocol::ImageLineage {
        os_version: args.os_version.or(inherited_lineage.os_version),
        os_build: args.os_build.or(inherited_lineage.os_build),
        dyld_uuid: args.dyld_uuid.or(inherited_lineage.dyld_uuid),
        variant: args.variant.or(inherited_lineage.variant),
        kernel_type: args.kernel_type.or(inherited_lineage.kernel_type),
        kernel_digest: inherited_lineage.kernel_digest,
    };

    struct SplitStagingGuard(Option<PathBuf>);
    impl Drop for SplitStagingGuard {
        fn drop(&mut self) {
            if let Some(ref dir) = self.0 {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }
    let mut split_guard = SplitStagingGuard(None);
    let (layers, layer_refs) = if let Some(ref raw_limit) = args.max_layer_size {
        let max_bytes = crate::parse::parse_byte_size(raw_limit)?;
        if max_bytes < 64 * 1024 * 1024 {
            bail!(
                "invalid --max-layer-size '{raw_limit}' ({max_bytes} bytes): must be at least 64M"
            );
        }
        let split_dir = client
            .data_dir()
            .join("staging")
            .join(format!("push-split-{}", uuid::Uuid::new_v4()));
        let mut created_dir = false;
        let mut new_layers: Vec<PathBuf> = Vec::new();
        let mut new_refs: Vec<nai_protocol::LayerRef> = Vec::new();

        if !layer_refs.is_empty() {
            for (idx, lref) in layer_refs.into_iter().enumerate() {
                match lref {
                    nai_protocol::LayerRef::Local {
                        path,
                        digest,
                        size_bytes,
                    } => {
                        let actual_len = std::fs::metadata(&path)
                            .with_context(|| format!("stat local layer {}", path.display()))?
                            .len();
                        if actual_len > max_bytes {
                            if !created_dir {
                                std::fs::create_dir_all(&split_dir)?;
                                split_guard.0 = Some(split_dir.clone());
                                created_dir = true;
                            }
                            eprintln!(
                                "[push] splitting oversized local layer[{idx}] ({:.2} GiB > {:.2} GiB) into disjoint LBA shards...",
                                actual_len as f64 / (1024.0 * 1024.0 * 1024.0),
                                max_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
                            );
                            let shards = nai_storage::split_obd_layer_if_needed(
                                &path,
                                &split_dir,
                                &format!("layer-{idx:02}"),
                                "zstd",
                                max_bytes,
                            )?;
                            for shard in shards {
                                let sz = std::fs::metadata(&shard)?.len();
                                eprintln!(
                                    "[push]   shard {} ({:.2} GiB)",
                                    shard.file_name().unwrap_or_default().to_string_lossy(),
                                    sz as f64 / (1024.0 * 1024.0 * 1024.0),
                                );
                                new_layers.push(shard.clone());
                                new_refs.push(nai_protocol::LayerRef::Local {
                                    path: shard,
                                    digest: None,
                                    size_bytes: Some(sz),
                                });
                            }
                        } else {
                            new_layers.push(path.clone());
                            new_refs.push(nai_protocol::LayerRef::Local {
                                path,
                                digest,
                                size_bytes,
                            });
                        }
                    }
                    ext => {
                        new_refs.push(ext);
                    }
                }
            }
        } else {
            for (idx, path) in layers.into_iter().enumerate() {
                let actual_len = std::fs::metadata(&path)
                    .with_context(|| format!("stat local layer {}", path.display()))?
                    .len();
                if actual_len > max_bytes {
                    if !created_dir {
                        std::fs::create_dir_all(&split_dir)?;
                        split_guard.0 = Some(split_dir.clone());
                        created_dir = true;
                    }
                    eprintln!(
                        "[push] splitting oversized layer[{idx}] ({:.2} GiB > {:.2} GiB) into disjoint LBA shards...",
                        actual_len as f64 / (1024.0 * 1024.0 * 1024.0),
                        max_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
                    );
                    let shards = nai_storage::split_obd_layer_if_needed(
                        &path,
                        &split_dir,
                        &format!("layer-{idx:02}"),
                        "zstd",
                        max_bytes,
                    )?;
                    for shard in shards {
                        let sz = std::fs::metadata(&shard)?.len();
                        eprintln!(
                            "[push]   shard {} ({:.2} GiB)",
                            shard.file_name().unwrap_or_default().to_string_lossy(),
                            sz as f64 / (1024.0 * 1024.0 * 1024.0),
                        );
                        new_layers.push(shard);
                    }
                } else {
                    new_layers.push(path);
                }
            }
        }
        (new_layers, new_refs)
    } else {
        (layers, layer_refs)
    };
    let _keep_split_staging = &split_guard;

    let animate = crate::progress::progress_enabled(&out);
    let bars = std::sync::Arc::new(crate::progress::LayerBars::new(true));
    let sink = animate.then(|| crate::progress::layer_sink(std::sync::Arc::clone(&bars)));
    let res = oci::push_oci_image_with_progress(
        client.data_dir(),
        PushArgs {
            reference: push_ref,
            layers,
            layer_refs,
            aux_disk,
            kernel_path,
            lineage,
            ecid: parsed_ecid,
            boot_args,
            extra_tags: args.extra_tags,
            devices: profile,
            runtime_config,
            recommend,
            image_kind,
            rootfs_fs,
            machine_type,
            block_size_hint,
            prefetch_hint,
            startup_manifest_path,
            extra_annotations: std::collections::BTreeMap::new(),
            username: args.username,
            password: args.password,
        },
        sink,
    )
    .await?;
    if animate {
        bars.clear();
    }

    if out.quiet {
        if let Some(d) = res["manifest_digest"].as_str() {
            out.print_id(d);
        }
    } else {
        out.print_value(&res)?;
    }
    Ok(())
}

pub async fn handle_rmi(client: &NaiClient, args: RmiArgs, out: OutputCtx) -> Result<()> {
    let mut results: Vec<Value> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for img in args.images {
        let url = format!("/v1/images/{}?force={}", percent_encode(&img), args.force);
        match client.delete_json(&url).await {
            Ok(v) => {
                if !out.is_json() {
                    out.print_id(&img);
                }
                results.push(v);
            }
            Err(e) => errors.push(format!("{img}: {e}")),
        }
    }
    if out.is_json() && !results.is_empty() {
        if results.len() == 1 {
            out.print_value(&results[0])?;
        } else {
            out.print_json(&results)?;
        }
    }
    if !errors.is_empty() {
        bail!("{}", errors.join("; "));
    }
    Ok(())
}

pub async fn handle_tag(client: &NaiClient, args: TagArgs, out: OutputCtx) -> Result<()> {
    let detail: ImageDetail = client
        .post_typed(
            "/v1/images/tag",
            &json!({
                "source": args.source,
                "target": args.target,
            }),
        )
        .await?;
    if out.is_json() {
        out.print_json(&detail)?;
    } else if out.quiet {
        out.print_id(&detail.image_id);
    } else {
        println!("Tagged {} -> {}", args.source, detail.image_id);
    }
    Ok(())
}

pub async fn handle(client: &NaiClient, sub: ImageCmd, out: OutputCtx) -> Result<()> {
    match sub {
        ImageCmd::Init(args) => handle_init(client, args, out).await,
        ImageCmd::Ipsw { sub } => handle_ipsw(client, sub, out).await,
        ImageCmd::Ls => handle_images(client, out).await,
        ImageCmd::Pull(args) => handle_pull(client, args, out).await,
        ImageCmd::Push(args) => handle_push(client, *args, out).await,
        ImageCmd::Tag(args) => handle_tag(client, args, out).await,
        ImageCmd::Rm(args) => handle_rmi(client, args, out).await,
        ImageCmd::Inspect { image } => {
            let url = format!("/v1/images/{}", percent_encode(&image));
            let val = client.get_json(&url).await?;
            out.print_value(&val)
        }
        ImageCmd::Materialize { image } => {
            let url = format!("/v1/images/{}/materialize", percent_encode(&image));
            let accepted: TaskAccepted = client.post_typed(&url, &json!({})).await?;
            let task = client
                .wait_for_task(&accepted.task_id, crate::progress::progress_enabled(&out))
                .await?;
            if out.quiet || !out.is_json() {
                out.print_id(&image);
            } else if let Some(ref res) = task.result {
                out.print_value(res)?;
            } else {
                out.print_json(&task)?;
            }
            Ok(())
        }
        ImageCmd::Warm {
            image,
            timeout,
            force,
        } => {
            let url = format!("/v1/images/{}/warm", percent_encode(&image));
            let body = json!({"timeout_secs":timeout,"force":force});
            let val = client.post_json(&url, &body).await?;
            if out.is_json() {
                out.print_value(&val)
            } else if out.quiet {
                if let Some(sid) = val.get("warm_snapshot_id").and_then(|v| v.as_str()) {
                    out.print_id(sid);
                }
                Ok(())
            } else {
                let sid = val
                    .get("warm_snapshot_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("-");
                let reused = val.get("reused").and_then(|v| v.as_bool()).unwrap_or(false);
                if reused {
                    println!("Image {image} already has compatible warm snapshot {sid}");
                } else {
                    println!("Warmed image {image} -> snapshot {sid}");
                }
                Ok(())
            }
        }
        ImageCmd::CachePrune { max_bytes } => {
            let val = client
                .post_json(
                    "/v1/storage/cache/prune",
                    &json!({ "max_bytes": max_bytes }),
                )
                .await?;
            out.print_value(&val)
        }
        ImageCmd::ImportRaw {
            image_id,
            raw_path,
            compression,
            aux,
            ecid,
            boot_args,
            profile,
            inject_agent,
        } => {
            let abs_raw = absolutize_path(&raw_path)?;
            if aux.is_none()
                && ecid.is_none()
                && boot_args.is_none()
                && profile.is_none()
                && !inject_agent
            {
                let accepted: TaskAccepted = client
                    .post_typed(
                        "/v1/images/import-raw",
                        &json!({
                            "image_id": image_id,
                            "raw_path": abs_raw,
                            "compression": compression,
                        }),
                    )
                    .await?;
                let task = client
                    .wait_for_task(&accepted.task_id, crate::progress::progress_enabled(&out))
                    .await?;
                if out.quiet || !out.is_json() {
                    out.print_id(&image_id);
                } else if let Some(ref res) = task.result {
                    out.print_value(res)?;
                } else {
                    out.print_json(&task)?;
                }
                return Ok(());
            }

            // Rich import path: optionally inject `nai-agent`, compress locally via `nai-storage`,
            // and register full ImageRecord (aux + ecid + boot_args + profile) via `/v1/images/register`.
            #[cfg(not(target_os = "macos"))]
            {
                let _ = (aux, ecid, boot_args, profile, inject_agent);
                bail!("local rich `naiv image import-raw` (--aux/--ecid/--inject-agent) is only supported on Apple Silicon macOS hosts");
            }
            #[cfg(target_os = "macos")]
            {
                let staging = client
                    .data_dir()
                    .join("staging")
                    .join(format!("import-{}", &uuid::Uuid::new_v4().to_string()[..8]));
                std::fs::create_dir_all(&staging)?;
                let mut imported_lineage = nai_protocol::ImageLineage::default();
                let work_raw = if inject_agent {
                    let cloned = staging.join("root.raw");
                    nai_mkrootfs::fs::cow_clone_file(&abs_raw, &cloned)?;
                    let agent_bin = crate::client::find_internal_bin("nai-agent");
                    if !agent_bin.is_file() {
                        let _ = std::fs::remove_dir_all(&staging);
                        bail!(
                            "--inject-agent requires nai-agent binary at '{}'",
                            agent_bin.display()
                        );
                    }
                    let prep = nai_mkrootfs::prepare_stock_raw(&nai_mkrootfs::StockPrepareArgs {
                        root_disk: cloned.clone(),
                        is_block_dev: false,
                        agent_bin: Some(agent_bin),
                        inject_agent: true,
                        user: "nai".to_string(),
                        password: "nai".to_string(),
                    })?;
                    imported_lineage.os_version = prep.os_version;
                    imported_lineage.os_build = prep.os_build;
                    imported_lineage.dyld_uuid = prep.dyld_uuid;
                    imported_lineage.variant = Some("stock".to_string());
                    cloned
                } else {
                    abs_raw
                };
                let dst_dir = client.data_dir().join("images").join(&image_id);
                std::fs::create_dir_all(&dst_dir)?;
                let layer_path = dst_dir.join("base.obd");
                let virtual_size =
                    nai_storage::import_raw_to_layer(&work_raw, &layer_path, &compression)?;
                let aux_path = if let Some(ref a) = aux {
                    let abs_a = absolutize_path(a)?;
                    let dst_a = dst_dir.join("aux.img");
                    nai_mkrootfs::fs::cow_clone_file(&abs_a, &dst_a)?;
                    Some(dst_a)
                } else {
                    None
                };
                let parsed_ecid = ecid.as_deref().map(oci::parse_ecid).transpose()?;
                let eff_profile = match profile.as_deref() {
                    Some("headless" | "macos-headless") => nai_protocol::Devices::default(),
                    _ => nai_protocol::Devices::desktop(),
                };
                let rec = nai_protocol::ImageRecord {
                    content_version: None,
                    name: image_id.clone(),
                    backend: nai_protocol::DiskBackendKind::OverlayBd,
                    root_path: layer_path.clone(),
                    layers: vec![layer_path.clone()],
                    layer_refs: vec![nai_protocol::LayerRef::Local {
                        path: layer_path,
                        digest: None,
                        size_bytes: None,
                    }],
                    aux_path,
                    aux_digest: None,
                    storage_block_size: None,
                    storage_prefetch: None,
                    startup_manifest_path: None,
                    startup_manifest_digest: None,
                    ecid: parsed_ecid,
                    kernel_path: None,
                    lineage: imported_lineage,
                    boot_args,
                    oci_reference: None,
                    oci_digest: None,
                    devices: eff_profile,
                    kind: nai_protocol::ImageKind::System,
                    rootfs_fs: nai_protocol::RootfsFsKind::Apfs,
                    machine_type: nai_protocol::MachineType::VmappleV1,
                    runtime_config: Default::default(),
                    recommend: None,
                    warm_snapshot_id: None,
                    build_provenance: None,
                    virtual_size,
                    created_at_unix_ms: std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_millis() as u64)
                        .unwrap_or(0),
                };
                let _ = std::fs::remove_dir_all(&staging);
                let res = client
                    .post_json("/v1/images/register", &json!({ "record": &rec }))
                    .await?;
                if out.is_json() {
                    out.print_value(&res)
                } else {
                    out.print_id(&image_id);
                    Ok(())
                }
            }
        }
        ImageCmd::ImportIpsw {
            image_id,
            ipsw_path,
            disk_gb,
        } => {
            eprintln!(
                "`naiv image import-ipsw` is deprecated. Use `naiv image init <target> --from <path.ipsw>` instead."
            );
            let init_args = InitArgs {
                target: image_id.clone(),
                kernel: None,
                from: Some(ipsw_path.display().to_string()),
                builder_image: std::env::var("NAI_BUILDER_IMAGE").ok(),
                tags: vec![image_id],
                disk_size: format!("{disk_gb}G"),
                user: "nai".to_string(),
                password: "nai".to_string(),
                no_snapshot: false,
                no_agent: false,
                max_layer_size: None,
            };
            handle_init(client, init_args, out).await
        }
    }
}
