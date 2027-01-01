//! `naiv build` and `naiv builder prune`: unified local UDS + remote cluster HTTP/SSE build client.

use crate::client::{percent_encode, NaiClient};
use crate::cmd::image::{handle_push, PushCmdArgs};
use crate::error::ExitCodeError;
use crate::output::{format_bytes, OutputCtx};
use crate::parse::{parse_byte_size, parse_memory_mib};
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use clap::{Args, Subcommand, ValueEnum};
use nai_build::{
    collect_context_entries, parse_dockerfile, resolve_default_dockerfile, BaseSource, BindSource,
    BuildStep, ContextEntryKind, CopySource, DockerIgnore, ImportSource, ParseOptions, RunMount,
};
use nai_protocol::api::{
    BuildContextUploadResp, BuildEvent, BuildRequest, BuilderPruneReport, BuilderPruneRequest,
    ImageDetail,
};
use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};

#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
pub enum BuildProgress {
    Auto,
    Plain,
    Tty,
    Json,
}

#[derive(Args, Debug)]
pub struct BuildArgs {
    /// Build context directory or standard Docker Git/HTTP(S) URL (default `.`).
    ///
    /// Supports local paths (e.g. `.`), standard Docker Git URLs with optional `#ref:subdir`
    /// (e.g. `https://github.com/<org>/nai.git#main:images/macos`), and HTTP(S) tarballs or Dockerfiles.
    #[arg(default_value = ".")]
    pub context: PathBuf,
    /// Path to the Dockerfile (defaults to `Dockerfile.nai`, `nai.Dockerfile`, `Containerfile`, or `Dockerfile` in `<CONTEXT>`).
    #[arg(short = 'f', long = "file")]
    pub file: Option<PathBuf>,
    /// Name and optionally tag in `name:tag` format (repeatable).
    #[arg(short = 't', long = "tag")]
    pub tags: Vec<String>,
    /// Set build-time variables (`KEY=VALUE` or `KEY` inherited from host env, repeatable).
    #[arg(long = "build-arg")]
    pub build_args: Vec<String>,
    /// Secret file to expose to `RUN --mount=type=secret`: `id=<name>,src=<path>` (repeatable).
    #[arg(long = "secret")]
    pub secrets: Vec<String>,
    /// Set the target build stage to build.
    #[arg(long)]
    pub target: Option<String>,
    /// Do not use cache when building the image.
    #[arg(long)]
    pub no_cache: bool,
    /// Always pull the latest base image before building.
    #[arg(long)]
    pub pull: bool,
    /// Squash all changes relative to `FROM` into a single OverlayBD delta layer.
    #[arg(long, conflicts_with = "no_squash")]
    pub squash: bool,
    /// Disable squashing even if `# nai-squash=true` is declared in the Dockerfile.
    #[arg(long = "no-squash", conflicts_with = "squash")]
    pub no_squash: bool,
    /// Capture a clean standalone warm snapshot of the final output image after build completes.
    #[arg(long, conflicts_with = "no_snapshot")]
    pub snapshot: bool,
    /// Skip saving a warm snapshot even if `# nai-snapshot=true` is declared in the Dockerfile.
    #[arg(long, conflicts_with = "snapshot")]
    pub no_snapshot: bool,
    /// Type of progress output (`auto`, `plain`, `tty`, `json`).
    #[arg(long, value_enum, default_value_t = BuildProgress::Auto)]
    pub progress: BuildProgress,
    /// Override default machine profile of the built image (`headless` or `gui`).
    #[arg(long)]
    pub profile: Option<String>,
    /// Number of vCPUs allocated to the temporary builder VM.
    #[arg(long, alias = "cpu")]
    pub cpus: Option<u32>,
    /// Memory allocated to the temporary builder VM (e.g. `4G`, `4096M`, or MiB).
    #[arg(short = 'm', long = "memory", aliases = ["mem", "ram-mb"])]
    pub memory: Option<String>,
    /// Override # nai-compression for new layers: zstd (default, level 3), lz4, raw. Aliases: compressed, none.
    #[arg(long)]
    pub compression: Option<String>,
    /// Network mode for build VM (`nat` or `none`).
    #[arg(long)]
    pub network: Option<String>,
    /// Per-RUN step timeout in seconds.
    #[arg(long)]
    pub timeout: Option<u64>,
    /// Explicit target cluster node ID (`X-Nai-Target-Node`) when building via `nai-gateway`.
    #[arg(long = "node")]
    pub target_node: Option<String>,
    /// Preferred cluster region (`X-Nai-Prefer-Region`) when building via `nai-gateway`.
    #[arg(long)]
    pub region: Option<String>,
    /// Preferred cluster datacenter (`X-Nai-Prefer-DC`) when building via `nai-gateway`.
    #[arg(long)]
    pub dc: Option<String>,
    /// Keep the temporary builder VM if a build step fails (for debugging).
    #[arg(long)]
    pub keep_failed_vm: bool,
    /// Explicitly capture modified `aux.img` instead of inheriting from `FROM`.
    #[arg(long, conflicts_with = "no_capture_aux")]
    pub capture_aux: bool,
    /// Do not capture `aux.img` even if `# nai-capture-aux=true` is declared in the Dockerfile.
    #[arg(long = "no-capture-aux", conflicts_with = "capture_aux")]
    pub no_capture_aux: bool,
    /// Explicitly inherit the base image's Startup Manifest even if `# nai-startup-manifest=none` is set.
    #[arg(long = "startup-manifest", conflicts_with = "no_startup_manifest")]
    pub startup_manifest: bool,
    /// Disable automatically inheriting the base image's Startup Manifest into the built image.
    #[arg(long = "no-startup-manifest", conflicts_with = "startup_manifest")]
    pub no_startup_manifest: bool,
    /// Attach a custom kernelcache (registered kernel name like `naios` or path to `.im4p`) as a
    /// detached `kernel` OCI layer without invalidating upstream disk Stage BuildCache.
    #[arg(long)]
    pub kernel: Option<String>,
    /// Automatically push all `-t` tags to their OCI registries after build succeeds.
    #[arg(long)]
    pub push: bool,
}

#[derive(Subcommand, Debug)]
pub enum BuilderCmd {
    /// Remove unused build cache entries, unreferenced blobs, and internal builder snapshots.
    Prune(BuilderPruneArgs),
}

#[derive(Args, Debug)]
pub struct BuilderPruneArgs {
    /// Remove all unreferenced build cache entries (not just stale/dangling ones).
    #[arg(short = 'a', long)]
    pub all: bool,
    /// Target maximum build cache size to retain via LRU eviction (e.g. `10G`, `512M`).
    #[arg(long = "keep-storage")]
    pub keep_storage: Option<String>,
    /// Show what would be pruned without deleting any files.
    #[arg(long)]
    pub dry_run: bool,
    /// Target a specific cluster node ID (`X-Nai-Target-Node`) when using `nai-gateway`.
    #[arg(long = "node")]
    pub node: Option<String>,
}

pub fn parse_build_args_flags(raw: &[String]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for item in raw {
        if let Some((k, v)) = item.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        } else if let Ok(v) = std::env::var(item) {
            map.insert(item.clone(), v);
        }
    }
    map
}

pub fn parse_secret_flags(raw: &[String]) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    let b64 = base64::engine::general_purpose::STANDARD;
    for spec in raw {
        let mut id = None;
        let mut src = None;
        for part in spec.split(',') {
            if let Some((k, v)) = part.split_once('=') {
                match k.trim() {
                    "id" => id = Some(v.trim().to_string()),
                    "src" | "source" => src = Some(PathBuf::from(v.trim())),
                    other => bail!("unknown --secret option '{other}' in '{spec}'"),
                }
            }
        }
        let id = id.ok_or_else(|| anyhow!("--secret '{spec}' missing id=<name>"))?;
        let src = src.ok_or_else(|| anyhow!("--secret '{spec}' missing src=<file>"))?;
        let bytes = std::fs::read(&src)
            .with_context(|| format!("read secret '{id}' from '{}'", src.display()))?;
        map.insert(id, b64.encode(&bytes));
    }
    Ok(map)
}

pub async fn handle_build(client: &NaiClient, args: BuildArgs, out: OutputCtx) -> Result<()> {
    let (context_dir, _remote_ctx_guard) = resolve_build_context(&args.context).await?;
    let is_remote_context = _remote_ctx_guard.is_some();

    let dockerfile_path = match &args.file {
        Some(f) if f.is_absolute() => f.clone(),
        Some(f) => {
            if !is_remote_context && f.is_file() {
                f.clone()
            } else {
                context_dir.join(f)
            }
        }
        None => resolve_default_dockerfile(&context_dir),
    };
    let dockerfile_text = std::fs::read_to_string(&dockerfile_path)
        .with_context(|| format!("read Dockerfile '{}'", dockerfile_path.display()))?;

    let build_args = parse_build_args_flags(&args.build_args);
    let secrets = parse_secret_flags(&args.secrets)?;
    let memory_mib = match args.memory.as_deref() {
        Some(m) => Some(parse_memory_mib(m)?),
        None => None,
    };

    // Fail-fast local parse validation + check whether Dockerfile reads any files from context
    // + extract FROM base references for `X-Nai-Layer-Digests` cluster affinity!
    let plan = parse_dockerfile(
        &dockerfile_text,
        &ParseOptions {
            build_args: build_args.clone(),
            target: args.target.clone(),
            dockerfile_name: Some(dockerfile_path.display().to_string()),
        },
    )?;

    let compression = args
        .compression
        .as_deref()
        .map(nai_build::dockerfile::normalize_compression)
        .transpose()?
        .map(str::to_owned)
        .or_else(|| plan.directives.compression.clone());

    let needs_context = plan.required_stages().into_iter().any(|idx| {
        plan.stages[idx].steps.iter().any(|s| match s {
            BuildStep::Copy(cp) => matches!(cp.source, CopySource::Context { .. }),
            BuildStep::Run(r) => r.mounts.iter().any(|m| {
                matches!(
                    m,
                    RunMount::Bind {
                        from: BindSource::Context,
                        ..
                    }
                )
            }),
            BuildStep::Import(imp) => matches!(imp.from, ImportSource::Context),
            BuildStep::Meta(_) => false,
        })
    });

    // Best-effort affinity header `X-Nai-Layer-Digests` from local base image metadata if present.
    let mut layer_digests_hint = Vec::new();
    for &idx in &plan.required_stages() {
        if let BaseSource::ImageRef { ref reference } = plan.stages[idx].base {
            if let Ok(detail) = client
                .get_typed::<ImageDetail>(&format!("/v1/images/{}", percent_encode(reference)))
                .await
            {
                for l in detail.layer_refs {
                    if let Some(d) = l.digest() {
                        if !layer_digests_hint.contains(&d.to_string()) {
                            layer_digests_hint.push(d.to_string());
                        }
                    }
                }
            }
        }
    }

    let mut extra_headers_owned: Vec<(String, String)> = Vec::new();
    if let Some(ref node) = args.target_node {
        extra_headers_owned.push(("X-Nai-Target-Node".to_string(), node.clone()));
    }
    if let Some(region) = args.region.as_deref().or_else(|| client.default_region()) {
        if !region.trim().is_empty() {
            extra_headers_owned
                .push(("X-Nai-Prefer-Region".to_string(), region.trim().to_string()));
        }
    }
    if let Some(dc) = args.dc.as_deref().or_else(|| client.default_dc()) {
        if !dc.trim().is_empty() {
            extra_headers_owned.push(("X-Nai-Prefer-DC".to_string(), dc.trim().to_string()));
        }
    }
    if !layer_digests_hint.is_empty() {
        extra_headers_owned.push((
            "X-Nai-Layer-Digests".to_string(),
            layer_digests_hint.join(","),
        ));
    }

    // Step 1: Upload filtered build context when remote (or use zero-copy `context_path` over local UDS!).
    let (context_id, context_path) = if !needs_context {
        (None, None)
    } else if !client.is_remote() {
        (None, Some(context_dir.display().to_string()))
    } else {
        let tar_bytes = pack_filtered_context_tar(&context_dir, Some(&dockerfile_path))?;
        let header_refs: Vec<(&str, &str)> = extra_headers_owned
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let (_resp_hdrs, resp_val) = client
            .post_upload_stream(
                "/v1/build/contexts",
                "application/x-tar",
                &header_refs,
                std::io::Cursor::new(tar_bytes),
            )
            .await?;
        let uploaded: BuildContextUploadResp = serde_json::from_value(resp_val)?;
        (Some(uploaded.context_id), None)
    };

    // In remote cluster mode, execute `--push` directly on the builder Mac node inside the same
    // atomic `POST /v1/build` SSE stream (aligned with `aenv build` & BuildKit `push=true`),
    // forwarding client-saved registry credentials if present for the target tag's registry host.
    let remote_push = args.push && client.is_remote();
    let (push_username, push_password) = if remote_push {
        let cfg = nai_oci::load_nai_config(client.data_dir())?;
        resolve_client_push_auth(&cfg, &args.tags)
    } else {
        (None, None)
    };

    let tri_bool = |yes: bool, no: bool| -> Option<bool> {
        if yes {
            Some(true)
        } else if no {
            Some(false)
        } else {
            None
        }
    };

    // Step 2: Invoke `POST /v1/build` and stream real-time SSE `BuildEvent`s!
    let req = BuildRequest {
        context_id,
        context_path,
        dockerfile: Some(dockerfile_path.display().to_string()),
        dockerfile_inline: Some(dockerfile_text),
        tags: args.tags.clone(),
        build_args,
        target: args.target.clone(),
        no_cache: args.no_cache,
        pull: args.pull,
        cpus: args.cpus,
        memory_mib,
        compression,
        profile: args.profile.clone(),
        save_warm_snapshot: tri_bool(args.snapshot, args.no_snapshot),
        network_mode: args.network.clone(),
        step_timeout_secs: args.timeout,
        squash: tri_bool(args.squash, args.no_squash),
        keep_failed_vm: args.keep_failed_vm,
        capture_aux: tri_bool(args.capture_aux, args.no_capture_aux),
        no_startup_manifest: tri_bool(args.no_startup_manifest, args.startup_manifest),
        kernel: args.kernel.clone(),
        secrets,
        push: remote_push,
        push_username,
        push_password,
    };

    let header_refs: Vec<(&str, &str)> = extra_headers_owned
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let req_val = serde_json::to_value(&req)?;
    let (resp_headers, mut sse) = client.post_sse("/v1/build", &req_val, &header_refs).await?;
    let build_id = resp_headers.get("x-nai-build-id").cloned();

    let json_events = out.is_json() || args.progress == BuildProgress::Json;
    // `tty` renders a BuildKit-style live view; `plain`/non-TTY keeps line-based output.
    let tty_view = !json_events
        && match args.progress {
            BuildProgress::Tty => true,
            BuildProgress::Plain => false,
            BuildProgress::Auto => crate::progress::progress_enabled(&out),
            BuildProgress::Json => false,
        };
    let view = tty_view.then(crate::progress::BuildView::new);
    let mut final_summary = None;

    loop {
        let next_ev = tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                if let Some(ref bid) = build_id {
                    let _ = client.delete_json(&format!("/v1/builds/{}", percent_encode(bid))).await;
                }
                return Err(ExitCodeError::new(130, "build cancelled by SIGINT").into());
            }
            ev = sse.next_event() => ev?,
        };

        let Some(raw) = next_ev else {
            break;
        };
        if raw.data.trim().is_empty() {
            continue;
        }
        let Ok(ev) = serde_json::from_str::<BuildEvent>(&raw.data) else {
            continue;
        };

        if json_events {
            if !out.quiet {
                println!("{}", serde_json::to_string(&ev)?);
            }
        } else if !out.quiet {
            match view.as_ref() {
                Some(view) => view.on_event(&ev),
                None => render_build_event(&ev),
            }
        }

        match ev {
            BuildEvent::Done { summary } => {
                final_summary = Some(summary);
                break;
            }
            BuildEvent::Error {
                message,
                exit_code,
                kept_vm_id,
                ..
            } => {
                let code = exit_code.unwrap_or(1);
                if let Some(view) = view.as_ref() {
                    view.finish();
                }
                let mut err = ExitCodeError::new(code, message);
                if let Some(vm) = kept_vm_id {
                    err = err.with_hint(format!(
                        "failed builder VM retained as '{vm}'; inspect via `naiv exec {vm} /bin/sh` and remove via `naiv rm -f {vm}`"
                    ));
                }
                return Err(err.into());
            }
            _ => {}
        }
    }

    let Some(summary) = final_summary else {
        bail!("build SSE stream terminated unexpectedly before completion");
    };

    if let Some(view) = view.as_ref() {
        view.finish();
        if !out.quiet {
            eprintln!(
                "==> Built {} ({} layer(s), {} cached, {} executed, {:.2}s)",
                summary.image_names.join(", "),
                summary.layer_count,
                summary.cache_hits,
                summary.steps_executed,
                summary.total_duration_ms as f64 / 1000.0
            );
        }
    }

    if out.quiet {
        for tag in &summary.image_names {
            println!("{tag}");
        }
    }

    if args.push && !remote_push {
        for tag in &summary.image_names {
            handle_push(
                client,
                PushCmdArgs {
                    reference: tag.clone(),
                    target: None,
                    layers: Vec::new(),
                    aux_disk: None,
                    kernel: None,
                    os_version: None,
                    os_build: None,
                    dyld_uuid: None,
                    variant: None,
                    kernel_type: None,
                    ecid: None,
                    boot_args: None,
                    extra_tags: Vec::new(),
                    profile: args.profile.clone(),
                    block_size: None,
                    prefetch: None,
                    startup_manifest: None,
                    no_startup_manifest: args.no_startup_manifest,
                    max_layer_size: None,
                    username: None,
                    password: None,
                },
                out,
            )
            .await?;
        }
    }

    Ok(())
}

fn resolve_client_push_auth(
    cfg: &nai_oci::NaiRegistryConfig,
    tags: &[String],
) -> (Option<String>, Option<String>) {
    let Some(first_tag) = tags.first() else {
        return (None, None);
    };
    let Ok(parsed) = nai_oci::ImageRef::parse_with_config(first_tag, cfg) else {
        return (None, None);
    };
    match nai_oci::resolve_auth(&parsed.host, cfg, None, None) {
        Some(auth) => (Some(auth.username), Some(auth.password)),
        None => (None, None),
    }
}

fn render_build_event(ev: &BuildEvent) {
    match ev {
        BuildEvent::Started {
            build_id,
            total_steps,
            stage,
        } => {
            let st = stage.as_deref().unwrap_or("default");
            eprintln!("==> Building ({build_id}, stage={st}, {total_steps} step(s))");
        }
        BuildEvent::StepStart {
            step_index,
            total_steps,
            stage,
            instruction,
        } => {
            eprintln!(
                "[{}/{}] ({stage}) {instruction}",
                step_index + 1,
                total_steps
            );
        }
        BuildEvent::StepCached {
            step_index,
            layer_digest,
            ..
        } => {
            let dig = layer_digest
                .as_deref()
                .map(|d| format!(" ({})", &d[..d.len().min(19)]))
                .unwrap_or_default();
            eprintln!("  --> CACHED [step {}]{dig}", step_index + 1);
        }
        BuildEvent::StepProgress {
            phase,
            message,
            bytes_done,
            bytes_total,
            done,
            ..
        } => {
            let bytes = match (bytes_done, bytes_total) {
                (Some(d), Some(t)) if *t > 0 => {
                    format!(
                        " [{}/{}, {:.0}%]",
                        format_bytes(*d),
                        format_bytes(*t),
                        100.0 * *d as f64 / *t as f64
                    )
                }
                _ => String::new(),
            };
            eprintln!(
                "  --> [{phase}] {message}{bytes}{}",
                if *done { " (done)" } else { "" }
            );
        }
        BuildEvent::StepLog { stream, data, .. } => {
            if stream == "stderr" {
                let _ = std::io::stderr().write_all(data.as_bytes());
                let _ = std::io::stderr().flush();
            } else {
                let _ = std::io::stdout().write_all(data.as_bytes());
                let _ = std::io::stdout().flush();
            }
        }
        BuildEvent::StepSeal {
            layer_digest,
            size_bytes,
            empty,
            duration_ms,
            ..
        } => {
            if *empty {
                eprintln!("  --> sealed empty delta (skipped, {duration_ms}ms)");
            } else {
                let dig = layer_digest.as_deref().unwrap_or("sha256:unknown");
                eprintln!(
                    "  --> sealed layer {} ({}, {}ms)",
                    &dig[..dig.len().min(19)],
                    format_bytes(*size_bytes),
                    duration_ms
                );
            }
        }
        BuildEvent::StepDone { .. } => {}
        BuildEvent::Warning { message } => {
            eprintln!("warning: {message}");
        }
        BuildEvent::Done { summary } => {
            eprintln!(
                "==> Built {} ({} layer(s), {} cached, {} executed, {:.2}s)",
                summary.image_names.join(", "),
                summary.layer_count,
                summary.cache_hits,
                summary.steps_executed,
                summary.total_duration_ms as f64 / 1000.0
            );
        }
        BuildEvent::Error { .. } => {}
    }
}

/// Pack a `.dockerignore`-filtered tar archive of `context_dir` for remote `POST /v1/build/contexts`
/// using pure-Rust `tar::Builder` (cross-platform macOS & Linux, zero external `/usr/bin/tar` or
/// staging tempdir overhead). Honors BuildKit's per-Dockerfile `<dockerfile>.dockerignore` convention.
fn pack_filtered_context_tar(
    context_dir: &Path,
    dockerfile_path: Option<&Path>,
) -> Result<Vec<u8>> {
    let ignore = DockerIgnore::for_dockerfile(context_dir, dockerfile_path)?;
    let entries = collect_context_entries(context_dir, &ignore, &[".".to_string()])?;

    // Preserve active ignore rules inside the archive root as `.dockerignore` for remote server consistency.
    let active_ignore = dockerfile_path
        .and_then(|df| {
            let mut p = df.as_os_str().to_os_string();
            p.push(".dockerignore");
            let cand = PathBuf::from(p);
            cand.is_file().then_some(cand)
        })
        .or_else(|| {
            let def = context_dir.join(".dockerignore");
            def.is_file().then_some(def)
        });

    if entries.is_empty() && active_ignore.is_none() {
        return Ok(Vec::new());
    }

    let mut builder = tar::Builder::new(Vec::new());
    builder.follow_symlinks(false);

    for entry in &entries {
        if entry.staged_rel_path.is_empty() || entry.staged_rel_path == "." {
            continue;
        }
        if active_ignore.is_some() && entry.staged_rel_path == ".dockerignore" {
            continue;
        }
        match entry.kind {
            ContextEntryKind::Dir => {
                builder
                    .append_dir(&entry.staged_rel_path, &entry.host_path)
                    .with_context(|| {
                        format!("pack context directory '{}'", entry.staged_rel_path)
                    })?;
            }
            ContextEntryKind::File | ContextEntryKind::Symlink => {
                builder
                    .append_path_with_name(&entry.host_path, &entry.staged_rel_path)
                    .with_context(|| format!("pack context entry '{}'", entry.staged_rel_path))?;
            }
        }
    }

    if let Some(ig) = active_ignore {
        builder
            .append_path_with_name(&ig, ".dockerignore")
            .with_context(|| format!("pack active ignore file '{}'", ig.display()))?;
    }

    builder
        .into_inner()
        .context("finalize filtered build context tar")
}

pub async fn handle_builder(client: &NaiClient, sub: BuilderCmd, out: OutputCtx) -> Result<()> {
    match sub {
        BuilderCmd::Prune(args) => {
            let keep_storage_bytes = match args.keep_storage.as_deref() {
                Some(s) => Some(parse_byte_size(s)?),
                None => None,
            };
            let req = BuilderPruneRequest {
                all: args.all,
                keep_storage_bytes,
                dry_run: args.dry_run,
            };
            let req_val = serde_json::to_value(&req)?;
            let path = match args.node.as_deref() {
                Some(n) => format!("/v1/builder/prune?node_id={}", percent_encode(n)),
                None => "/v1/builder/prune".to_string(),
            };
            let report: BuilderPruneReport = client.post_typed(&path, &req_val).await?;
            if out.is_json() {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else if !out.quiet {
                let prefix = if report.dry_run { "[dry-run] " } else { "" };
                println!(
                    "{prefix}Removed {} cache entr(ies) and {} layer(s); reclaimed {} (skipped {} active lease(s)).",
                    report.entries_removed,
                    report.layers_removed,
                    format_bytes(report.bytes_reclaimed),
                    report.active_leases_skipped,
                );
            }
            Ok(())
        }
    }
}

/// Parsed components of a standard Docker BuildKit Git context URL (`<repo>[#<ref>[:<subdir>]]`).
#[derive(Clone, Debug, PartialEq, Eq)]
struct GitContextSpec {
    repo_url: String,
    git_ref: Option<String>,
    subdir: Option<String>,
}

fn parse_git_context_url(raw: &str) -> Option<GitContextSpec> {
    let s = raw.trim();
    let is_git_scheme = s.starts_with("git://") || s.starts_with("git@");
    let is_http = s.starts_with("https://") || s.starts_with("http://");
    let (base, frag) = match s.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (s, None),
    };
    let looks_like_git = is_git_scheme
        || (is_http && (base.ends_with(".git") || frag.is_some()))
        || (s.starts_with("file://") && (base.ends_with(".git") || frag.is_some()));
    if !looks_like_git {
        return None;
    }
    let (git_ref, subdir) = match frag {
        None => (None, None),
        Some(f) => match f.split_once(':') {
            Some((r, sub)) => (
                (!r.trim().is_empty()).then(|| r.trim().to_string()),
                (!sub.trim().is_empty()).then(|| sub.trim().trim_start_matches('/').to_string()),
            ),
            None => ((!f.trim().is_empty()).then(|| f.trim().to_string()), None),
        },
    };
    Some(GitContextSpec {
        repo_url: base.to_string(),
        git_ref,
        subdir,
    })
}

fn validate_safe_subdir(root: &Path, subdir: &str) -> Result<PathBuf> {
    let rel = Path::new(subdir);
    if rel.is_absolute()
        || rel
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        bail!("invalid build context subdirectory '{subdir}' (must be relative without '..')");
    }
    let joined = root.join(rel);
    if !joined.is_dir() {
        bail!("build context subdirectory '{subdir}' not found inside fetched context");
    }
    Ok(joined)
}

/// Resolve a local directory or standard Docker remote Git / HTTP(S) build context into a local
/// directory (returning a `TempDir` guard when materialized remotely).
async fn resolve_build_context(raw_path: &Path) -> Result<(PathBuf, Option<tempfile::TempDir>)> {
    let raw = raw_path.to_string_lossy();

    // 1. Standard Docker Git URL context (`https://...git#ref:subdir`, `git://...`, `git@...`)
    if let Some(spec) = parse_git_context_url(&raw) {
        let tmp = tempfile::tempdir().context("create tempdir for remote Git build context")?;
        let repo_dir = tmp.path().join("repo");
        eprintln!(
            "Fetching Git build context: {}{}{}",
            spec.repo_url,
            spec.git_ref
                .as_deref()
                .map(|r| format!("#{r}"))
                .unwrap_or_default(),
            spec.subdir
                .as_deref()
                .map(|s| format!(":{s}"))
                .unwrap_or_default()
        );

        let mut cloned = false;
        if let Some(ref r) = spec.git_ref {
            let st = std::process::Command::new("git")
                .args(["clone", "--depth", "1", "--branch", r, &spec.repo_url])
                .arg(&repo_dir)
                .status()
                .context("spawn `git clone` for remote build context")?;
            if st.success() {
                cloned = true;
            } else {
                let _ = std::fs::remove_dir_all(&repo_dir);
            }
        }
        if !cloned {
            let mut cmd = std::process::Command::new("git");
            cmd.arg("clone");
            if spec.git_ref.is_none() {
                cmd.args(["--depth", "1"]);
            }
            cmd.arg(&spec.repo_url).arg(&repo_dir);
            let st = cmd
                .status()
                .context("spawn `git clone` for remote build context")?;
            if !st.success() {
                bail!("git clone failed for build context '{}'", spec.repo_url);
            }
            if let Some(ref r) = spec.git_ref {
                let co = std::process::Command::new("git")
                    .arg("-C")
                    .arg(&repo_dir)
                    .args(["checkout", "--detach", r])
                    .status()
                    .context("spawn `git checkout` for build context ref")?;
                if !co.success() {
                    bail!("git checkout '{r}' failed in '{}'", spec.repo_url);
                }
            }
        }
        let ctx_dir = match spec.subdir.as_deref() {
            Some(sub) => validate_safe_subdir(&repo_dir, sub)?,
            None => repo_dir,
        };
        return Ok((std::fs::canonicalize(&ctx_dir)?, Some(tmp)));
    }

    // 2. Standard Docker HTTP(S) tarball or remote Dockerfile URL context
    if raw.starts_with("https://") || raw.starts_with("http://") {
        let tmp = tempfile::tempdir().context("create tempdir for HTTP build context")?;
        let ctx_dir = tmp.path().join("ctx");
        std::fs::create_dir_all(&ctx_dir)?;
        eprintln!("Fetching HTTP build context: {raw}");
        let resp = reqwest::get(raw.as_ref())
            .await
            .with_context(|| format!("fetch remote build context '{raw}'"))?
            .error_for_status()
            .with_context(|| format!("HTTP error fetching remote build context '{raw}'"))?;
        let bytes = resp.bytes().await?;

        let is_gzip = bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b;
        let is_tar = bytes.len() >= 263 && &bytes[257..262] == b"ustar";
        if is_gzip {
            let gz_path = tmp.path().join("context.tar.gz");
            std::fs::write(&gz_path, &bytes)?;
            let st = std::process::Command::new("tar")
                .args(["-xzf"])
                .arg(&gz_path)
                .arg("-C")
                .arg(&ctx_dir)
                .status()
                .context("extract gzipped tar build context")?;
            if !st.success() {
                bail!("failed to extract gzip tar build context from '{raw}'");
            }
        } else if is_tar {
            let mut archive = tar::Archive::new(bytes.as_ref());
            archive
                .unpack(&ctx_dir)
                .with_context(|| format!("unpack tar build context from '{raw}'"))?;
        } else {
            // Standard Docker behavior: plain text HTTP URL is treated as a standalone Dockerfile
            std::fs::write(ctx_dir.join("Dockerfile"), &bytes)?;
        }
        return Ok((std::fs::canonicalize(&ctx_dir)?, Some(tmp)));
    }

    // 3. Local filesystem directory context
    let context_dir = std::fs::canonicalize(raw_path)
        .with_context(|| format!("resolve build context directory '{}'", raw_path.display()))?;
    if !context_dir.is_dir() {
        bail!(
            "build context '{}' is not a directory",
            context_dir.display()
        );
    }
    Ok((context_dir, None))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_git_context_url_handles_docker_buildkit_variants() {
        assert_eq!(
            parse_git_context_url("https://github.com/org/nai.git#main:images/macos"),
            Some(GitContextSpec {
                repo_url: "https://github.com/org/nai.git".to_string(),
                git_ref: Some("main".to_string()),
                subdir: Some("images/macos".to_string()),
            })
        );
        assert_eq!(
            parse_git_context_url("https://github.com/org/nai.git#:images/macos"),
            Some(GitContextSpec {
                repo_url: "https://github.com/org/nai.git".to_string(),
                git_ref: None,
                subdir: Some("images/macos".to_string()),
            })
        );
        assert_eq!(
            parse_git_context_url("git@github.com:org/nai.git#v1.2.3:images/macos"),
            Some(GitContextSpec {
                repo_url: "git@github.com:org/nai.git".to_string(),
                git_ref: Some("v1.2.3".to_string()),
                subdir: Some("images/macos".to_string()),
            })
        );
        assert_eq!(
            parse_git_context_url("https://example.com/context.tar.gz"),
            None
        );
        assert_eq!(parse_git_context_url("./images/macos"), None);
    }

    #[test]
    fn validate_safe_subdir_rejects_traversal() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("images/macos")).unwrap();
        assert!(validate_safe_subdir(tmp.path(), "images/macos").is_ok());
        assert!(validate_safe_subdir(tmp.path(), "../outside").is_err());
        assert!(validate_safe_subdir(tmp.path(), "/etc").is_err());
    }

    #[tokio::test]
    async fn resolve_build_context_clones_git_url_with_branch_and_subdir() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src.git");
        std::fs::create_dir_all(src.join("images/macos")).unwrap();
        std::fs::write(
            src.join("images/macos/Dockerfile"),
            "FROM macos:26.5-base\nRUN echo ok\n",
        )
        .unwrap();
        for args in [
            vec!["init", "-b", "main"],
            vec!["config", "user.email", "test@example.com"],
            vec!["config", "user.name", "Test"],
            vec!["add", "."],
            vec!["commit", "-m", "init"],
        ] {
            let st = std::process::Command::new("git")
                .arg("-C")
                .arg(&src)
                .args(&args)
                .status()
                .unwrap();
            assert!(st.success(), "git {args:?} failed");
        }

        let url = format!("file://{}#main:images/macos", src.display());
        let (ctx_dir, guard) = resolve_build_context(Path::new(&url)).await.unwrap();
        assert!(guard.is_some());
        assert!(ctx_dir.join("Dockerfile").is_file());
    }
}
