//! Unified HTTP/1.1 + SSE + RFC 6455 WebSocket + Streaming Tar control-plane API server
//! listening on `<data_dir>/nai.sock` (mode `0600`), powered by `axum` / `hyper` / `tokio-tungstenite`.

use crate::services::LogSource;
use crate::state::ManagerState;
use anyhow::{anyhow, bail, Context, Result};
use axum::body::Body;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, Request, State};
use axum::http::header::{
    HeaderName, HeaderValue, AUTHORIZATION, CONNECTION, CONTENT_TYPE, UPGRADE,
};
use axum::http::{Method, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use bytes::Bytes;
use futures_util::StreamExt;
use hyper_util::rt::TokioIo;
use nai_net::dial_guest_tcp;
use nai_protocol::{
    decode_agent_frame_header, encode_agent_frame_header, AgentExecStreamParams, AgentStreamTag,
    ApiError, ImagePullRequest, AGENT_FRAME_HEADER_LEN, NAI_AGENT_GUEST_PORT,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::convert::Infallible;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::io::ReaderStream;

const MAX_JSON_BODY_BYTES: usize = 16 * 1024 * 1024;

// =============================================================================
// Error & Response Helpers
// =============================================================================

pub(crate) struct ApiErr {
    status: StatusCode,
    body: ApiError,
}

impl ApiErr {
    fn new(status: StatusCode, code: &str, message: impl Into<String>) -> Self {
        Self {
            status,
            body: ApiError {
                code: code.to_string(),
                message: message.into(),
            },
        }
    }

    fn from_anyhow(err: anyhow::Error) -> Self {
        let msg = format!("{err:#}");
        if err.is::<crate::state::VmFailure>() {
            return Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", msg);
        }
        let lower = msg.to_ascii_lowercase();
        let (status, code) = if lower.contains("unknown variant")
            || lower.contains("unknown field")
            || lower.contains("missing field")
            || lower.contains("missing ")
            || lower.contains("invalid ")
            || lower.contains("bad json")
            || lower.contains("unsupported ")
            || lower.contains("expected ")
        {
            (StatusCode::BAD_REQUEST, "bad_request")
        } else if lower.contains("unknown ")
            || lower.contains("not found")
            || lower.contains("no such file")
        {
            (StatusCode::NOT_FOUND, "not_found")
        } else if lower.contains("already exists")
            || lower.contains("is running")
            || lower.contains("is not running")
            || lower.contains("is not paused")
            || lower.contains("in use")
            || lower.contains("referenced by")
            || lower.contains("active lease")
            || lower.contains("child snapshot")
        {
            (StatusCode::CONFLICT, "conflict")
        } else {
            (StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
        };
        Self::new(status, code, msg)
    }
}

impl From<anyhow::Error> for ApiErr {
    fn from(err: anyhow::Error) -> Self {
        Self::from_anyhow(err)
    }
}

impl IntoResponse for ApiErr {
    fn into_response(self) -> Response {
        (self.status, Json(self.body)).into_response()
    }
}

pub(crate) type ApiResult<T> = std::result::Result<T, ApiErr>;

fn json_status<T: Serialize>(status: StatusCode, value: &T) -> Response {
    (status, Json(value)).into_response()
}

fn parse_optional_json(bytes: &[u8]) -> ApiResult<Value> {
    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(json!({}));
    }
    serde_json::from_slice(bytes).map_err(|e| {
        ApiErr::new(
            StatusCode::BAD_REQUEST,
            "bad_request",
            format!("bad JSON body: {e}"),
        )
    })
}

fn sse_response(rx: mpsc::Receiver<std::result::Result<Event, Infallible>>) -> impl IntoResponse {
    Sse::new(ReceiverStream::new(rx)).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keepalive"),
    )
}

// =============================================================================
// Socket Binding & Axum Router Entry Point
// =============================================================================

/// Bind `<data_dir>/nai.sock` with mode `0600` and return the `UnixListener`.
pub(crate) fn bind_api_socket(sock_path: &Path) -> Result<UnixListener> {
    if let Some(parent) = sock_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let _ = std::fs::remove_file(sock_path);
    let listener = UnixListener::bind(sock_path)
        .with_context(|| format!("bind nai.sock at {}", sock_path.display()))?;
    std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("chmod 0600 {}", sock_path.display()))?;
    Ok(listener)
}

/// Serve HTTP/1.1 + SSE + WebSocket + CONNECT connections over an already-bound `UnixListener`
/// until `state.shutdown` fires.
pub(crate) async fn serve_http_listener(listener: UnixListener, state: Arc<ManagerState>) {
    let shutdown = Arc::clone(&state.shutdown);
    let app = build_router(state).layer(axum::Extension(LocalSocket));
    if let Err(e) = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown.notified().await;
        })
        .await
    {
        tracing::error!(error = %e, "nai.sock axum server exited with error");
    }
}

/// Serve HTTP/1.1 + SSE + WebSocket + CONNECT connections over a TCP listener (direct LAN / VPN
/// cluster mode) until `state.shutdown` fires.
///
/// When `state.api_token` is configured, all control-plane endpoints require a matching `X-API-Key`
/// or `Authorization: Bearer <token>` header (constant-time comparison). `/healthz` and Mode A
/// data-plane routes (`CONNECT` and `/v1/vms/{id}/proxy/*`) are exempt, matching AgentENV.
pub(crate) async fn serve_tcp_listener(listener: TcpListener, state: Arc<ManagerState>) {
    let shutdown = Arc::clone(&state.shutdown);
    let auth_state = Arc::clone(&state);
    let app = build_router(state).layer(middleware::from_fn_with_state(
        auth_state,
        tcp_api_auth_middleware,
    ));
    if let Err(e) = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown.notified().await;
        })
        .await
    {
        tracing::error!(error = %e, "TCP axum server exited with error");
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_tcp_auth_exempt(method: &Method, path: &str) -> bool {
    if path == "/healthz" || path == "/metrics" || *method == Method::CONNECT {
        return true;
    }
    // Mode A guest data-plane HTTP/WS proxy: `/v1/vms/{id}/proxy/{port}[/...]`
    if let Some(rest) = path.strip_prefix("/v1/vms/") {
        let mut segs = rest.split('/');
        let _id = segs.next();
        if segs.next() == Some("proxy") && segs.next().is_some() {
            return true;
        }
    }
    false
}

async fn tcp_api_auth_middleware(
    State(state): State<Arc<ManagerState>>,
    req: Request,
    next: Next,
) -> Response {
    let Some(expected) = state.api_token.as_deref() else {
        return next.run(req).await;
    };
    if is_tcp_auth_exempt(req.method(), req.uri().path()) {
        return next.run(req).await;
    }

    let expected_bytes = expected.as_bytes();
    let api_key_ok = req
        .headers()
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .is_some_and(|k| constant_time_eq(k.as_bytes(), expected_bytes));

    let bearer_ok = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            let mut parts = v.split_whitespace();
            let scheme = parts.next()?;
            let token = parts.next()?;
            if parts.next().is_none() && scheme.eq_ignore_ascii_case("bearer") {
                Some(token)
            } else {
                None
            }
        })
        .is_some_and(|t| constant_time_eq(t.as_bytes(), expected_bytes));

    if api_key_ok || bearer_ok {
        next.run(req).await
    } else {
        ApiErr::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "valid X-API-Key or Authorization: Bearer token required",
        )
        .into_response()
    }
}

fn build_router(state: Arc<ManagerState>) -> Router {
    // Separate streaming `/cp`, `/proxy`, and `/build/contexts` routes so uploads & guest proxies aren't capped at 16 MiB.
    let streaming_routes = Router::new()
        .route(
            "/v1/build/contexts",
            post(crate::build::build_context_upload),
        )
        .route("/v1/vms/{id}/cp", get(vm_cp_download).put(vm_cp_upload))
        .route("/v1/vms/{id}/proxy/{port}", any(vm_guest_proxy_root))
        .route(
            "/v1/vms/{id}/proxy/{port}/{*rest}",
            any(vm_guest_proxy_path),
        )
        .layer(DefaultBodyLimit::disable());

    Router::new()
        // Health & Prometheus metrics probes (exempt from TCP API-key auth, aligned with AgentENV)
        .route("/healthz", get(healthz))
        .route("/metrics", get(prometheus_metrics))
        // System & Daemon
        .route("/v1/system/info", get(system_info))
        .route("/v1/system/doctor", get(system_doctor))
        .route("/v1/system/df", get(system_df))
        .route("/v1/events", get(system_events_sse))
        .route("/v1/daemon/shutdown", post(daemon_shutdown))
        // Images, Builder & Lazy Cache
        .route("/v1/build", post(crate::build::build_start))
        .route(
            "/v1/builds/{id}",
            axum::routing::delete(crate::build::build_cancel),
        )
        .route("/v1/builder/prune", post(crate::build::builder_prune))
        .route("/v1/images", get(images_list))
        .route("/v1/images/pull", post(images_pull))
        .route("/v1/images/tag", post(images_tag))
        .route("/v1/images/register", post(images_register))
        .route("/v1/images/import-raw", post(images_import_raw))
        .route("/v1/images/import-ipsw", post(images_import_ipsw))
        .route("/v1/images/{id}", get(image_get).delete(image_delete))
        .route("/v1/images/{id}/materialize", post(image_materialize))
        .route("/v1/images/{id}/warm", post(image_warm))
        .route(
            "/v1/images/{id}/layers/{digest}/bitmap",
            get(image_layer_bitmap),
        )
        .route("/v1/storage/cached", get(storage_cached))
        .route("/v1/storage/trace/start", post(storage_trace_start))
        .route("/v1/storage/trace/stop", post(storage_trace_stop))
        .route("/v1/storage/cache/prune", post(storage_cache_prune))
        // VMs: Lifecycle, Fork, Snapshots, Metrics, Ports, Mounts, Logs
        .route("/v1/vms", get(vms_list).post(vms_create))
        .route("/v1/vms/metrics", get(vms_batch_metrics))
        .route("/v1/vms/{id}", get(vm_get).delete(vm_delete))
        .route("/v1/vms/{id}/start", post(vm_start))
        .route("/v1/vms/{id}/stop", post(vm_stop))
        .route("/v1/vms/{id}/pause", post(vm_pause))
        .route("/v1/vms/{id}/resume", post(vm_resume))
        .route("/v1/vms/{id}/fork", post(vm_fork))
        .route("/v1/vms/{id}/snapshots", post(vm_create_snapshot))
        .route("/v1/vms/{id}/metrics", get(vm_metrics))
        .route("/v1/vms/{id}/stats", get(vm_stats_sse))
        .route("/v1/vms/{id}/ports", get(vm_ports))
        .route(
            "/v1/vms/{id}/network",
            get(vm_network_get).put(vm_network_update),
        )
        .route("/v1/vms/{id}/mounts", get(vm_mounts))
        .route("/v1/vms/{id}/mounts/sync", post(vm_mounts_sync))
        .route("/v1/vms/{id}/logs", get(vm_logs))
        // VMs: GUI / Display / Screenshot / Input / Recording / Camera
        .route(
            "/v1/vms/{id}/display",
            get(vm_display_get)
                .patch(vm_display_resize)
                .put(vm_display_resize),
        )
        .route("/v1/vms/{id}/display/events", get(vm_display_events_sse))
        .route(
            "/v1/vms/{id}/display/stream",
            get(crate::display_stream::vm_display_stream_ws),
        )
        .route("/v1/vms/{id}/screenshot", get(vm_screenshot))
        .route("/v1/vms/{id}/input", post(vm_input))
        .route(
            "/v1/vms/{id}/recording",
            get(vm_recording_status)
                .post(vm_recording_start)
                .delete(vm_recording_stop),
        )
        .route(
            "/v1/vms/{id}/camera",
            get(vm_camera).put(vm_camera).delete(vm_camera),
        )
        .route(
            "/v1/vms/{id}/camera/{index}",
            get(vm_camera).put(vm_camera).delete(vm_camera),
        )
        .route("/v1/vms/{id}/audio", get(vm_audio))
        .route(
            "/v1/vms/{id}/audio/input",
            axum::routing::put(vm_audio).delete(vm_audio),
        )
        // VMs: WebSocket Interactive Streams & `/cp/stat`
        .route("/v1/vms/{id}/exec", any(vm_ws_exec))
        .route("/v1/vms/{id}/console", any(vm_ws_console))
        .route("/v1/vms/{id}/tunnel", any(vm_ws_tunnel))
        .route("/v1/vms/{id}/cp/stat", get(vm_cp_stat))
        // Snapshots
        .route("/v1/snapshots", get(snapshots_list))
        .route("/v1/snapshots/tree", get(snapshots_tree))
        .route("/v1/snapshots/prune", post(snapshots_prune))
        .route(
            "/v1/snapshots/{id}",
            get(snapshot_get).delete(snapshot_delete),
        )
        .route("/v1/snapshots/{id}/promote", post(snapshot_promote))
        .route("/v1/snapshots/{id}/fork", post(snapshot_fork))
        // Volumes & Host Disks
        .route("/v1/volumes", get(volumes_list).post(volumes_create))
        .route("/v1/volumes/prune", post(volumes_prune))
        .route("/v1/volumes/{id}", get(volume_get).delete(volume_delete))
        .route("/v1/disks", post(disks_create))
        // Async Managed Tasks
        .route("/v1/tasks", get(tasks_list))
        .route("/v1/tasks/{id}", get(task_get).delete(task_cancel))
        .route("/v1/tasks/{id}/events", get(task_events_sse))
        .layer(DefaultBodyLimit::max(MAX_JSON_BODY_BYTES))
        .merge(streaming_routes)
        .fallback(fallback_handler)
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            http_metrics_middleware,
        ))
        .with_state(state)
}

async fn http_metrics_middleware(
    State(state): State<Arc<ManagerState>>,
    req: Request,
    next: Next,
) -> Response {
    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    let start = std::time::Instant::now();
    let resp = next.run(req).await;
    state.metrics.observe_http(
        &method,
        &path,
        resp.status().as_u16(),
        start.elapsed().as_secs_f64(),
    );
    resp
}

async fn healthz() -> impl IntoResponse {
    Json(json!({
        "status": "ok",
        "host_abi": nai_protocol::current_host_abi(),
        "host_os_version": nai_protocol::current_host_os_version(),
        "host_macos_major": nai_protocol::current_host_macos_major(),
    }))
}

async fn prometheus_metrics(State(state): State<Arc<ManagerState>>) -> impl IntoResponse {
    let sock = state.effective_storaged_sock();
    let storaged = crate::metrics::query_storaged_stats(sock.as_deref()).await;
    let body = state.metrics.render_prometheus(&state, storaged.as_ref());
    (
        StatusCode::OK,
        [(CONTENT_TYPE, crate::metrics::PROMETHEUS_CONTENT_TYPE)],
        body,
    )
}

async fn fallback_handler(State(state): State<Arc<ManagerState>>, req: Request) -> Response {
    if req.method() == Method::CONNECT {
        return handle_guest_connect(state, req).await;
    }
    ApiErr::new(
        StatusCode::NOT_FOUND,
        "not_found",
        format!("no route for {} {}", req.method(), req.uri().path()),
    )
    .into_response()
}

// =============================================================================
// Query Parameter Types
// =============================================================================

#[derive(Deserialize, Default)]
struct ForceQuery {
    #[serde(default)]
    force: bool,
}

#[derive(Deserialize, Default)]
struct EventsQuery {
    since_seq: Option<u64>,
    resource_type: Option<String>,
}

#[derive(Deserialize, Default)]
struct BitmapQuery {
    buckets: Option<usize>,
}

#[derive(Deserialize, Default)]
struct MetricsQuery {
    start_ms: Option<u64>,
    end_ms: Option<u64>,
}

#[derive(Deserialize, Default)]
struct BatchMetricsQuery {
    vm_ids: Option<String>,
    sandbox_ids: Option<String>,
    start_ms: Option<u64>,
    end_ms: Option<u64>,
}

#[derive(Deserialize, Default)]
struct LogsQuery {
    #[serde(default)]
    source: LogSource,
    tail: Option<usize>,
    #[serde(default)]
    follow: bool,
}

#[derive(Deserialize, Default)]
struct ConsoleQuery {
    tail_bytes: Option<u64>,
}

#[derive(Deserialize, Default)]
struct TunnelQuery {
    port: Option<u16>,
}

#[derive(Deserialize, Default)]
struct CpStatQuery {
    path: Option<String>,
    #[serde(default)]
    follow_link: bool,
}

#[derive(Deserialize, Default)]
struct CpDownloadQuery {
    path: Option<String>,
    #[serde(default)]
    archive: bool,
    #[serde(default)]
    follow_link: bool,
    #[serde(default)]
    raw: bool,
    user: Option<String>,
}

#[derive(Deserialize, Default)]
struct CpUploadQuery {
    path: Option<String>,
    #[serde(default)]
    archive: bool,
    #[serde(default)]
    raw: bool,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    mode: Option<u32>,
    user: Option<String>,
}

// =============================================================================
// System & Daemon Handlers
// =============================================================================

async fn system_info(State(state): State<Arc<ManagerState>>) -> impl IntoResponse {
    Json(state.system_info())
}

async fn system_doctor(State(state): State<Arc<ManagerState>>) -> impl IntoResponse {
    Json(state.system_doctor())
}

async fn system_df(State(state): State<Arc<ManagerState>>) -> ApiResult<Json<Value>> {
    let val = state.dispatch_rpc("system_df", json!({})).await?;
    Ok(Json(val))
}

async fn daemon_shutdown(State(state): State<Arc<ManagerState>>) -> impl IntoResponse {
    let st = Arc::clone(&state);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(25)).await;
        st.shutdown.notify_waiters();
    });
    (StatusCode::ACCEPTED, Json(json!({ "shutting_down": true })))
}

async fn system_events_sse(
    State(state): State<Arc<ManagerState>>,
    Query(q): Query<EventsQuery>,
) -> impl IntoResponse {
    let (backlog, mut rx) = state
        .events
        .subscribe(q.since_seq, q.resource_type.as_deref());
    let (tx, body_rx) = mpsc::channel::<std::result::Result<Event, Infallible>>(64);
    let st = Arc::clone(&state);
    let resource_type = q.resource_type;
    let since_seq = q.since_seq;

    tokio::spawn(async move {
        let mut last_seq = since_seq.unwrap_or(0);
        for env in backlog {
            last_seq = last_seq.max(env.seq);
            let data = serde_json::to_string(&env).unwrap_or_default();
            let ev = Event::default()
                .event(env.event_type)
                .id(env.seq.to_string())
                .data(data);
            if tx.send(Ok(ev)).await.is_err() {
                return;
            }
        }
        loop {
            tokio::select! {
                _ = st.shutdown.notified() => break,
                recv = rx.recv() => {
                    match recv {
                        Ok(env) => {
                            if env.seq <= last_seq {
                                continue;
                            }
                            if let Some(ref rt) = resource_type {
                                if &env.resource_type != rt {
                                    continue;
                                }
                            }
                            last_seq = env.seq;
                            let data = serde_json::to_string(&env).unwrap_or_default();
                            let ev = Event::default()
                                .event(env.event_type)
                                .id(env.seq.to_string())
                                .data(data);
                            if tx.send(Ok(ev)).await.is_err() {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    sse_response(body_rx)
}

// =============================================================================
// Images & Lazy Cache Handlers
// =============================================================================

async fn images_list(State(state): State<Arc<ManagerState>>) -> impl IntoResponse {
    Json(state.list_images_detailed())
}

async fn images_pull(State(state): State<Arc<ManagerState>>, body: Bytes) -> ApiResult<Response> {
    let val = parse_optional_json(&body)?;
    let pull_req: ImagePullRequest = serde_json::from_value(val)
        .map_err(|e| ApiErr::new(StatusCode::BAD_REQUEST, "bad_request", format!("{e}")))?;
    let accepted = state.start_pull_image_task(pull_req);
    Ok(json_status(StatusCode::ACCEPTED, &accepted))
}

async fn images_tag(State(state): State<Arc<ManagerState>>, body: Bytes) -> ApiResult<Response> {
    let val = parse_optional_json(&body)?;
    let res = state.dispatch_rpc("tag_image", val).await?;
    if let Ok(rec) = serde_json::from_value::<nai_protocol::ImageRecord>(res.clone()) {
        Ok(json_status(StatusCode::OK, &state.image_detail(&rec)))
    } else {
        Ok(json_status(StatusCode::OK, &res))
    }
}

async fn images_register(
    State(state): State<Arc<ManagerState>>,
    body: Bytes,
) -> ApiResult<Response> {
    let val = parse_optional_json(&body)?;
    let params = if val.get("record").is_some() {
        val
    } else {
        json!({ "record": val })
    };
    let res = state.dispatch_rpc("register_image", params).await?;
    if let Ok(rec) = serde_json::from_value::<nai_protocol::ImageRecord>(res.clone()) {
        Ok(json_status(StatusCode::CREATED, &state.image_detail(&rec)))
    } else {
        Ok(json_status(StatusCode::CREATED, &res))
    }
}

async fn images_import_raw(
    State(state): State<Arc<ManagerState>>,
    body: Bytes,
) -> ApiResult<Response> {
    let val = parse_optional_json(&body)?;
    let image_id = val
        .get("image_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            ApiErr::new(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "missing string parameter `image_id`",
            )
        })?;
    let raw_path = val
        .get("raw_path")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            ApiErr::new(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "missing string parameter `raw_path`",
            )
        })?;
    let compression = val
        .get("compression")
        .and_then(|v| v.as_str())
        .unwrap_or("zstd")
        .to_string();
    let accepted = state.start_import_raw_task(
        image_id.to_string(),
        std::path::PathBuf::from(raw_path),
        compression,
    );
    Ok(json_status(StatusCode::ACCEPTED, &accepted))
}

async fn images_import_ipsw() -> ApiErr {
    ApiErr::new(
        StatusCode::NOT_IMPLEMENTED,
        "not_implemented",
        "Use `naiv image init <target> --from <path.ipsw>` on the host to import and register the image.",
    )
}

async fn image_get(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Response> {
    let detail = state.get_image_detailed(&id)?;
    Ok(json_status(StatusCode::OK, &detail))
}

async fn image_delete(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<ForceQuery>,
) -> ApiResult<Json<Value>> {
    let val = state
        .dispatch_rpc("delete_image", json!({ "image_id": id, "force": q.force }))
        .await?;
    Ok(Json(val))
}

async fn image_materialize(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Response> {
    let accepted = state.start_materialize_image_task(id)?;
    Ok(json_status(StatusCode::ACCEPTED, &accepted))
}

async fn image_warm(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> ApiResult<Response> {
    let val = parse_optional_json(&body)?;
    let res = state.warm_image(&id, val).await?;
    Ok(json_status(StatusCode::OK, &res))
}

async fn image_layer_bitmap(
    State(state): State<Arc<ManagerState>>,
    AxumPath((id, digest)): AxumPath<(String, String)>,
    Query(q): Query<BitmapQuery>,
) -> ApiResult<Response> {
    let bm = state.get_image_layer_bitmap(&id, &digest, q.buckets.unwrap_or(256))?;
    Ok(json_status(StatusCode::OK, &bm))
}

async fn storage_cached(State(state): State<Arc<ManagerState>>) -> ApiResult<Json<Value>> {
    let sock = state.effective_storaged_sock();
    let res = crate::cluster::query_storaged_details(sock.as_deref()).await;
    Ok(Json(res))
}

async fn storage_trace_start(
    State(state): State<Arc<ManagerState>>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let val = parse_optional_json(&body)?;
    let stack_key = val
        .get("stack_key")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let sock = state.effective_storaged_sock().ok_or_else(|| {
        ApiErr::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "storaged_unavailable",
            "node-level nai-storaged socket is not configured or not running",
        )
    })?;
    let client = nai_storage::StorageDaemonClient::connect(&sock)
        .await
        .map_err(ApiErr::from_anyhow)?;
    let keys = client
        .start_trace(stack_key.as_deref())
        .await
        .map_err(ApiErr::from_anyhow)?;
    Ok(Json(
        json!({ "ok": true, "armed": stack_key.is_none(), "active_stacks": keys }),
    ))
}

async fn storage_trace_stop(
    State(state): State<Arc<ManagerState>>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let val = parse_optional_json(&body)?;
    let stack_key = val
        .get("stack_key")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let output_path = val
        .get("output_path")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            ApiErr::new(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "missing required `output_path` for Startup Manifest output",
            )
        })?;
    let sock = state.effective_storaged_sock().ok_or_else(|| {
        ApiErr::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "storaged_unavailable",
            "node-level nai-storaged socket is not configured or not running",
        )
    })?;
    let client = nai_storage::StorageDaemonClient::connect(&sock)
        .await
        .map_err(ApiErr::from_anyhow)?;
    let report = client
        .stop_trace(stack_key.as_deref(), std::path::Path::new(output_path))
        .await
        .map_err(ApiErr::from_anyhow)?;
    Ok(Json(serde_json::to_value(&report).map_err(|e| {
        ApiErr::from_anyhow(anyhow::anyhow!("{e}"))
    })?))
}

async fn storage_cache_prune(
    State(state): State<Arc<ManagerState>>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let val = parse_optional_json(&body)?;
    let max_bytes = val.get("max_bytes").and_then(|v| v.as_u64()).unwrap_or(0);
    let mut res = state.prune_lazy_cache(max_bytes)?;
    if let Some(sock) = state.effective_storaged_sock() {
        if let Some((evicted, remaining)) =
            crate::cluster::evict_storaged_cache(&sock, max_bytes).await
        {
            if let Some(obj) = res.as_object_mut() {
                let prev_reclaimed = obj
                    .get("bytes_reclaimed")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let prev_remaining = obj
                    .get("remaining_bytes")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                obj.insert(
                    "bytes_reclaimed".to_string(),
                    json!(prev_reclaimed.saturating_add(evicted)),
                );
                obj.insert(
                    "remaining_bytes".to_string(),
                    json!(prev_remaining.saturating_add(remaining)),
                );
                obj.insert("storaged_evicted_bytes".to_string(), json!(evicted));
                obj.insert("storaged_remaining_bytes".to_string(), json!(remaining));
            }
        }
    }
    Ok(Json(res))
}

// =============================================================================
// VMs: Lifecycle, Fork, Snapshots, Metrics, Ports, Mounts, Logs
// =============================================================================

async fn vms_list(State(state): State<Arc<ManagerState>>) -> ApiResult<Json<Value>> {
    Ok(Json(state.dispatch_rpc("list_vms", json!({})).await?))
}

async fn vms_create(
    State(state): State<Arc<ManagerState>>,
    local: Option<axum::Extension<LocalSocket>>,
    body: Bytes,
) -> ApiResult<Response> {
    let val = parse_optional_json(&body)?;
    let start_after = val.get("start").and_then(|v| v.as_bool()).unwrap_or(false);
    let cold = val.get("cold").and_then(|v| v.as_bool()).unwrap_or(false);
    let serial_boot_log = val
        .get("serial_boot_log")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let prefer_warm = val
        .get("prefer_warm_snapshot")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let display_size = crate::state::display_size(&val)?;
    let hidpi = val["hidpi"] == true;
    let pull_policy =
        crate::state::PullPolicyMode::parse_opt(val.get("pull_policy").and_then(|v| v.as_str()))?;
    let lazy_pull = val.get("lazy").and_then(|v| v.as_bool()).unwrap_or(true);
    let mut overrides = crate::state::device_overrides(&val)?;
    let mut config_val = val.get("config").cloned().unwrap_or(val);
    check_camera_source(local.is_some(), &config_val["camera"])?;
    check_camera_source(local.is_some(), &config_val["runtime"]["camera"])?;

    // Select the machine on the owning node before decoding the concrete launch contract.
    let default_boot = config_val
        .get("machine")
        .is_none_or(|v| v.as_object().is_some_and(|o| o.is_empty()));
    let image = match config_val["image_id"].as_str() {
        Some(id) => {
            state
                .ensure_vm_image_ready(id, pull_policy, lazy_pull)
                .await?
        }
        _ => None,
    };
    let cpus = serde_json::from_value::<Option<u32>>(config_val["cpus"].clone())
        .context("invalid cpus")?;
    let memory = serde_json::from_value::<Option<u64>>(config_val["memory_mib"].clone())
        .context("invalid memory_mib")?;
    if let Some(img) = &image {
        if !config_val["camera"].is_null() {
            overrides.push((nai_protocol::Device::Camera, true));
        }
        let (mut devices, cpus, memory_mib) = crate::state::resolve_image_hardware(
            img.machine_type,
            &img.devices,
            img.recommend.as_ref(),
            cpus,
            memory,
            &overrides,
        )?;
        devices
            .configure_display(display_size, hidpi)
            .map_err(anyhow::Error::msg)?;
        config_val["cpus"] = json!(cpus);
        config_val["memory_mib"] = json!(memory_mib);
        config_val["devices"] = json!(devices);
        if config_val["machine"].get("kind").is_none() {
            let options = match config_val.get("machine") {
                None => Default::default(),
                Some(v) => {
                    serde_json::from_value(v.clone()).context("invalid image boot overrides")?
                }
            };
            config_val["machine"] =
                serde_json::to_value(crate::state::image_machine(img, options)?)
                    .context("encode machine")?;
        }
    }
    let mut cfg: nai_protocol::LaunchConfig =
        serde_json::from_value(config_val).context("invalid VM launch configuration")?;
    cfg.image = None;
    if cfg.restore || cfg.disk_parent.is_some() {
        return Err(anyhow::anyhow!("use fork to restore a snapshot").into());
    }
    if let Some(img) = &image {
        crate::state::validate_image_machine(&cfg.vm.machine, &img)?;
        cfg.image_id = Some(img.name.clone());
        match &mut cfg.vm.machine {
            nai_protocol::MachineConfig::Vphone600apV1 {
                boot_args, ecid, ..
            }
            | nai_protocol::MachineConfig::VmappleV1 {
                boot_args, ecid, ..
            } => {
                *ecid = ecid.or(img.ecid);
                if boot_args.is_none() {
                    *boot_args = img.boot_args.clone();
                }
            }
            nai_protocol::MachineConfig::NaiVirtArm64V1 { boot_args, .. } => {
                if boot_args.is_none() {
                    *boot_args = img.boot_args.clone();
                }
            }
        }
        if start_after && prefer_warm && !cold && default_boot {
            if let Some(forked) = state.try_start_from_image_warm_snapshot(&cfg, img).await {
                return Ok(json_status(StatusCode::CREATED, &forked));
            }
        }
        state.bind_image(&mut cfg, img)?;
    }

    // Serial logging applies only on a cold boot and must not invalidate the warm cache.
    if serial_boot_log {
        let boot_args = match &mut cfg.vm.machine {
            nai_protocol::MachineConfig::VmappleV1 { boot_args, .. }
            | nai_protocol::MachineConfig::Vphone600apV1 { boot_args, .. }
            | nai_protocol::MachineConfig::NaiVirtArm64V1 { boot_args, .. } => boot_args,
        };
        let base = boot_args.as_deref().unwrap_or("").trim();
        if !base.split_whitespace().any(|t| t.starts_with("serial=")) {
            *boot_args = Some(format!("{base} serial=3").trim_start().to_owned());
        }
    }

    let created = state
        .dispatch_rpc("create_vm", json!({ "config": cfg }))
        .await?;
    if start_after {
        let vm_id = created
            .get("vm_id")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        let started = state
            .dispatch_rpc("start_vm", json!({ "vm_id": vm_id }))
            .await?;
        Ok(json_status(StatusCode::CREATED, &started))
    } else {
        Ok(json_status(StatusCode::CREATED, &created))
    }
}

async fn vm_get(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    Ok(Json(
        state
            .dispatch_rpc("inspect_vm", json!({ "vm_id": id }))
            .await?,
    ))
}

#[derive(Deserialize)]
struct VmDeleteQuery {
    #[serde(default)]
    force: bool,
    #[serde(default)]
    volumes: bool,
}

async fn vm_delete(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<VmDeleteQuery>,
) -> ApiResult<Json<Value>> {
    Ok(Json(
        state
            .dispatch_rpc(
                "delete_vm",
                json!({ "vm_id": id, "force": q.force, "volumes": q.volumes }),
            )
            .await?,
    ))
}

async fn vm_start(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    Ok(Json(
        state
            .dispatch_rpc("start_vm", json!({ "vm_id": id }))
            .await?,
    ))
}

async fn vm_stop(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let val = parse_optional_json(&body)?;
    let timeout_secs = val
        .get("timeout_secs")
        .or_else(|| val.get("timeout"))
        .and_then(|v| v.as_u64())
        .unwrap_or(15);
    let force = val.get("force").and_then(|v| v.as_bool()).unwrap_or(false);
    Ok(Json(
        state
            .dispatch_rpc(
                "stop_vm",
                json!({ "vm_id": id, "timeout_secs": timeout_secs, "force": force }),
            )
            .await?,
    ))
}

async fn vm_pause(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    Ok(Json(
        state
            .dispatch_rpc("pause_vm", json!({ "vm_id": id }))
            .await?,
    ))
}

async fn vm_resume(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    Ok(Json(
        state
            .dispatch_rpc("resume_vm", json!({ "vm_id": id }))
            .await?,
    ))
}

async fn vm_fork(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
    local: Option<axum::Extension<LocalSocket>>,
    body: Bytes,
) -> ApiResult<Response> {
    let val = parse_optional_json(&body)?;
    check_camera_source(local.is_some(), &val["camera"])?;
    let res = state.fork_running_vm(&id, val).await?;
    Ok(json_status(StatusCode::CREATED, &res))
}

async fn vm_create_snapshot(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> ApiResult<Response> {
    let val = parse_optional_json(&body)?;
    let res = state.create_vm_snapshot(&id, val).await?;
    Ok(json_status(StatusCode::CREATED, &res))
}

async fn vm_metrics(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<MetricsQuery>,
) -> ApiResult<Response> {
    if !state.vms.lock().contains_key(&id) {
        return Err(ApiErr::new(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("unknown vm '{id}'"),
        ));
    }
    let samples = state.metrics.history(&id, q.start_ms, q.end_ms);
    Ok(json_status(StatusCode::OK, &samples))
}

async fn vms_batch_metrics(
    State(state): State<Arc<ManagerState>>,
    Query(q): Query<BatchMetricsQuery>,
) -> ApiResult<Response> {
    let raw_ids = q.vm_ids.as_deref().or(q.sandbox_ids.as_deref());
    let target_ids: Vec<String> = match raw_ids {
        Some(raw) => {
            if raw.is_empty() {
                return Err(ApiErr::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_argument",
                    "vm_ids must be a non-empty comma-separated list",
                ));
            }
            let parts: Vec<&str> = raw.split(',').collect();
            if parts.len() > 100 {
                return Err(ApiErr::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_argument",
                    "vm_ids must contain at most 100 IDs",
                ));
            }
            let mut seen = std::collections::HashSet::with_capacity(parts.len());
            let mut ids = Vec::with_capacity(parts.len());
            for id in parts {
                if id.trim().is_empty() || id.trim() != id || !seen.insert(id) {
                    return Err(ApiErr::new(
                        StatusCode::BAD_REQUEST,
                        "invalid_argument",
                        "vm_ids must contain distinct, non-empty IDs without whitespace",
                    ));
                }
                ids.push(id.to_string());
            }
            ids
        }
        None => {
            let mut ids: Vec<String> = state.vms.lock().keys().cloned().collect();
            ids.sort();
            ids
        }
    };

    let existing: Vec<String> = {
        let vms = state.vms.lock();
        target_ids
            .into_iter()
            .filter(|id| vms.contains_key(id))
            .collect()
    };

    let mut out = serde_json::Map::with_capacity(existing.len());
    for id in existing {
        let samples = state.metrics.history(&id, q.start_ms, q.end_ms);
        out.insert(
            id,
            serde_json::to_value(samples).unwrap_or_else(|_| json!([])),
        );
    }
    Ok(json_status(StatusCode::OK, &json!({ "vms": out })))
}

async fn vm_stats_sse(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Response> {
    if !state.vms.lock().contains_key(&id) {
        return Err(ApiErr::new(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("unknown vm '{id}'"),
        ));
    }
    let (latest, mut rx) = state.metrics.subscribe(&id);
    let (tx, body_rx) = mpsc::channel::<std::result::Result<Event, Infallible>>(32);
    let st = Arc::clone(&state);

    tokio::spawn(async move {
        if let Some(sample) = latest {
            let data = serde_json::to_string(&sample).unwrap_or_default();
            if tx
                .send(Ok(Event::default().event("stats").data(data)))
                .await
                .is_err()
            {
                return;
            }
        }
        loop {
            tokio::select! {
                _ = st.shutdown.notified() => break,
                recv = rx.recv() => {
                    match recv {
                        Ok(sample) => {
                            let data = serde_json::to_string(&sample).unwrap_or_default();
                            if tx.send(Ok(Event::default().event("stats").data(data))).await.is_err() {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    Ok(sse_response(body_rx).into_response())
}

async fn vm_ports(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Response> {
    let ports = state.vm_ports(&id)?;
    Ok(json_status(StatusCode::OK, &ports))
}

async fn vm_network_get(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Response> {
    let info = state.get_vm_network(&id).await?;
    Ok(json_status(StatusCode::OK, &info))
}

async fn vm_network_update(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> ApiResult<Response> {
    let val = parse_optional_json(&body)?;
    let update: nai_protocol::VmNetworkPolicyUpdate = serde_json::from_value(val).map_err(|e| {
        ApiErr::new(
            StatusCode::BAD_REQUEST,
            "bad_request",
            format!("invalid network policy update payload: {e}"),
        )
    })?;
    let info = state.update_vm_network(&id, update).await?;
    Ok(json_status(StatusCode::OK, &info))
}

async fn vm_mounts(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    Ok(Json(
        state
            .dispatch_rpc("list_mounts", json!({ "vm_id": id }))
            .await?,
    ))
}

async fn vm_mounts_sync(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    Ok(Json(
        state
            .dispatch_rpc("sync_mounts", json!({ "vm_id": id }))
            .await?,
    ))
}

fn open_vm_log(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

// Seek backwards in blocks so a short tail never needs the full log in memory.
// A final newline terminates the last line, it doesn't start an extra one.
async fn seek_log_tail(
    file: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncSeek + Unpin),
    tail: Option<usize>,
) -> std::io::Result<u64> {
    use tokio::io::AsyncSeekExt;
    let Some(mut lines) = tail else { return Ok(0) };
    let end = file.seek(SeekFrom::End(0)).await?;
    if lines == 0 {
        return Ok(end);
    }
    let mut pos = end;
    let mut buf = [0; 8192];
    while pos > 0 {
        let n = pos.min(buf.len() as u64) as usize;
        pos -= n as u64;
        file.seek(SeekFrom::Start(pos)).await?;
        file.read_exact(&mut buf[..n]).await?;
        for i in (0..n).rev() {
            let next = pos + i as u64 + 1;
            if buf[i] == b'\n' && next < end {
                lines -= 1;
                if lines == 0 {
                    return file.seek(SeekFrom::Start(next)).await;
                }
            }
        }
    }
    file.seek(SeekFrom::Start(0)).await
}

// Only the last 1–3 bytes may be the start of a split UTF-8 character.
// Invalid native bytes elsewhere are still displayed with replacement characters.
fn complete_prefix(bytes: &[u8]) -> usize {
    for n in 1..=bytes.len().min(3) {
        let start = bytes.len() - n;
        if std::str::from_utf8(&bytes[start..]).is_err_and(|e| e.error_len().is_none()) {
            return start;
        }
    }
    bytes.len()
}

async fn follow_log_file(
    file: tokio::fs::File,
    mut offset: u64,
    tx: &mpsc::Sender<std::result::Result<Event, Infallible>>,
    state: &ManagerState,
    id: &str,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    const MAX_LINE: usize = 64 * 1024;
    loop {
        use tokio::io::AsyncSeekExt;
        let n = (&mut reader)
            .take((MAX_LINE - line.len()) as u64)
            .read_until(b'\n', &mut line)
            .await?;
        offset += n as u64;
        // A stopped VM may have left a final line without a newline.
        let flush = n == 0
            && !line.is_empty()
            && complete_prefix(&line) == line.len()
            && state.vms.lock().get(id).is_some_and(|vm| {
                matches!(
                    vm.record.state,
                    nai_protocol::VmState::Stopped | nai_protocol::VmState::Failed
                )
            });
        if n == 0 && !flush {
            tokio::time::sleep(Duration::from_millis(150)).await;
            if reader.get_ref().metadata().await?.len() < offset {
                reader.rewind().await?;
                offset = 0;
                line.clear();
            }
            continue;
        }
        // Keep a partial line (including incomplete UTF-8) across reads.
        let end = if line.ends_with(b"\n") {
            line.pop();
            line.len()
        } else if flush {
            line.len()
        } else if line.len() == MAX_LINE {
            // Keep the last character for the next line fragment.
            complete_prefix(&line[..MAX_LINE - 1])
        } else {
            continue;
        };
        let text = String::from_utf8_lossy(&line[..end]);
        let event = Event::default()
            .event("log")
            .data(text.trim_end_matches('\r'));
        if tx.send(Ok(event)).await.is_err() {
            return Ok(());
        }
        line.drain(..end);
    }
}

async fn vm_logs(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<LogsQuery>,
) -> ApiResult<Response> {
    let (path, removed) = state.vm_log(&id, q.source)?;
    let mut file = match open_vm_log(&path) {
        Ok(f) => Some(tokio::fs::File::from_std(f)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(anyhow::Error::from(e).into()),
    };
    if removed.is_cancelled() || (!q.follow && file.is_none()) {
        return Err(ApiErr::new(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("log for VM '{id}' not found at {}", path.display()),
        ));
    }
    let mut offset = 0;
    if let Some(f) = file.as_mut() {
        offset = seek_log_tail(f, q.tail)
            .await
            .map_err(anyhow::Error::from)?;
        if !q.follow {
            let mut bytes = Vec::new();
            f.read_to_end(&mut bytes)
                .await
                .map_err(anyhow::Error::from)?;
            return Ok((
                StatusCode::OK,
                [(CONTENT_TYPE, "text/plain; charset=utf-8")],
                String::from_utf8_lossy(&bytes).into_owned(),
            )
                .into_response());
        }
    }

    let (tx, body_rx) = mpsc::channel::<std::result::Result<Event, Infallible>>(64);
    tokio::spawn(async move {
        let follow = async {
            // A subscription may precede the first launch. Once open, keep the
            // descriptor across restarts, never switch to a replacement VM.
            let file = loop {
                if let Some(f) = file.take() {
                    break f;
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
                match open_vm_log(&path) {
                    Ok(f) if !removed.is_cancelled() => break tokio::fs::File::from_std(f),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Ok(_) => return Ok(()),
                    Err(e) => return Err(e),
                }
            };
            follow_log_file(file, offset, &tx, &state, &id).await
        };
        tokio::select! {
            _ = tx.closed() => (),
            _ = state.shutdown.notified() => (),
            _ = removed.cancelled() => (),
            result = follow => {
                if let Err(e) = result {
                    tracing::warn!(vm_id = %id, error = %e, "log follow ended");
                }
            }
        }
    });
    Ok(sse_response(body_rx).into_response())
}

// =============================================================================
// VMs: GUI / Display / Screenshot / HID Input / Recording / Virtual Camera
// =============================================================================

async fn vm_display_get(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    Ok(Json(
        state.proxy_vmm_rpc(&id, "display_info", json!({})).await?,
    ))
}

async fn vm_display_resize(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let val = parse_optional_json(&body)?;
    let res = state.proxy_vmm_rpc(&id, "display_resize", val).await?;
    state.events.emit("display.resized", "vm", &id, res.clone());
    Ok(Json(res))
}

async fn vm_display_events_sse(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
) -> impl IntoResponse {
    let (_, mut rx) = state.events.subscribe(None, Some("vm"));
    let (tx, body_rx) = mpsc::channel::<std::result::Result<Event, Infallible>>(32);
    let st = Arc::clone(&state);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = st.shutdown.notified() => break,
                recv = rx.recv() => {
                    match recv {
                        Ok(env) if env.resource_id == id => {
                            let data = serde_json::to_string(&env).unwrap_or_default();
                            let ev = Event::default()
                                .event(env.event_type)
                                .id(env.seq.to_string())
                                .data(data);
                            if tx.send(Ok(ev)).await.is_err() {
                                break;
                            }
                        }
                        Ok(_) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    sse_response(body_rx)
}

async fn vm_screenshot(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Response> {
    let png = state.screenshot_png(&id).await?;
    Ok((StatusCode::OK, [(CONTENT_TYPE, "image/png")], png).into_response())
}

async fn vm_input(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let mut val = parse_optional_json(&body)?;
    let rpc_method = if let Some(m) = val
        .as_object_mut()
        .and_then(|o| o.remove("method"))
        .and_then(|v| v.as_str().map(str::to_string))
    {
        if let Some(inner) = val.get("params").cloned() {
            val = inner;
        }
        m
    } else if let Some(k) = val
        .as_object_mut()
        .and_then(|o| o.remove("kind"))
        .and_then(|v| v.as_str().map(str::to_string))
    {
        if k.starts_with("input_") {
            k
        } else {
            format!("input_{k}")
        }
    } else {
        "input".to_string()
    };
    let res = state.proxy_vmm_rpc(&id, &rpc_method, val).await?;
    Ok(Json(res))
}

async fn vm_recording_status(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    Ok(Json(
        state.proxy_vmm_rpc(&id, "record_status", json!({})).await?,
    ))
}

async fn vm_recording_start(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let val = parse_optional_json(&body)?;
    Ok(Json(state.proxy_vmm_rpc(&id, "record_start", val).await?))
}

async fn vm_recording_stop(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    Ok(Json(
        state.proxy_vmm_rpc(&id, "record_stop", json!({})).await?,
    ))
}

#[derive(Clone, Copy)]
struct LocalSocket;

fn device_error(msg: &str) -> ApiErr {
    ApiErr::new(StatusCode::BAD_REQUEST, "bad_request", msg)
}

fn check_camera_source(local: bool, value: &Value) -> ApiResult<()> {
    if !local
        && !value.is_null()
        && !value
            .as_str()
            .is_some_and(|s| s.trim() == "test-pattern" || s.trim().starts_with("test-pattern:"))
    {
        return Err(device_error("remote cameras require a test-pattern source"));
    }
    Ok(())
}

#[derive(Deserialize)]
struct CameraPath {
    id: String,
    index: Option<u8>,
}

async fn vm_audio(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
    local: Option<axum::Extension<LocalSocket>>,
    method: Method,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let params = parse_optional_json(&body)?;
    let rpc = match method {
        Method::PUT => {
            let source = params["source"]
                .as_str()
                .ok_or_else(|| device_error("missing audio source"))?;
            if source != "test-tone" && !(local.is_some() && source.starts_with("shm:")) {
                return Err(device_error("expected test-tone or local shm:/path"));
            }
            "audio_attach_input"
        }
        Method::DELETE => "audio_detach_input",
        _ => "audio_status",
    };
    Ok(Json(state.proxy_vmm_rpc(&id, rpc, params).await?))
}

async fn vm_camera(
    State(state): State<Arc<ManagerState>>,
    AxumPath(path): AxumPath<CameraPath>,
    local: Option<axum::Extension<LocalSocket>>,
    method: Method,
    Query(query): Query<std::collections::HashMap<String, String>>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let mut params = parse_optional_json(&body)?;
    if !params.is_object() || query.contains_key("index") || params.get("index").is_some() {
        return Err(device_error("specify camera index only in the URL path"));
    }
    let action = match method {
        Method::GET | Method::HEAD => "status",
        Method::DELETE => "detach",
        _ if params.get("source").is_some() => {
            check_camera_source(local.is_some(), &params["source"])?;
            "attach"
        }
        _ if params.get("label").is_some() => "set_label",
        _ => return Err(device_error("expected source or label")),
    };
    let rpc = if let Some(index) = path.index {
        if index >= 8 {
            return Err(device_error("camera index must be 0..=7"));
        }
        params["index"] = json!(index);
        format!("camera_{action}_at")
    } else {
        format!("camera_{action}")
    };
    Ok(Json(state.proxy_vmm_rpc(&path.id, &rpc, params).await?))
}

// =============================================================================
// VMs: WebSocket Handlers (`/exec`, `/console`, `/tunnel`)
// =============================================================================

async fn dial_agent_with_retry(dial_sock: &Path) -> Result<UnixStream> {
    let mut last_err = None;
    for attempt in 0..10 {
        match dial_guest_tcp(dial_sock, NAI_AGENT_GUEST_PORT).await {
            Ok(s) => return Ok(s),
            Err(e) => {
                last_err = Some(e);
                if attempt < 9 {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("failed to dial nai-agent")))
}

async fn vm_ws_exec(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
    ws: WebSocketUpgrade,
) -> ApiResult<Response> {
    let dial_sock = state.running_vm_dial_sock(&id)?;
    let inherited_rc = state.vm_image_runtime_config(&id);
    Ok(ws
        .on_upgrade(move |mut socket| async move {
            if let Err(e) = bridge_ws_exec(&mut socket, &dial_sock, inherited_rc).await {
                tracing::debug!(vm_id = %id, error = %e, "ws /exec ended with error");
                let mut err_frame = vec![AgentStreamTag::Error as u8];
                err_frame.extend_from_slice(format!("{e:#}").as_bytes());
                let _ = socket.send(Message::Binary(err_frame.into())).await;
                let _ = socket
                    .send(Message::Close(Some(CloseFrame {
                        code: 1011,
                        reason: "exec error".into(),
                    })))
                    .await;
            }
        })
        .into_response())
}

async fn bridge_ws_exec(
    ws: &mut WebSocket,
    dial_sock: &Path,
    inherited_rc: Option<nai_protocol::ImageRuntimeConfig>,
) -> Result<()> {
    let mut params: AgentExecStreamParams = loop {
        match ws.recv().await {
            Some(Ok(Message::Text(text))) => {
                break serde_json::from_str(text.as_str())
                    .context("invalid initial AgentExecStreamParams JSON frame")?;
            }
            Some(Ok(Message::Ping(p))) => {
                ws.send(Message::Pong(p)).await?;
            }
            Some(Ok(Message::Pong(_))) => {}
            Some(Ok(Message::Close(_))) | None => return Ok(()),
            Some(Ok(other)) => {
                bail!("expected initial JSON text frame for /exec, got {other:?}")
            }
            Some(Err(e)) => return Err(anyhow!("ws read error: {e}")),
        }
    };

    // Inherit image runtime_config defaults (`ENV`, `WORKDIR`, `USER`) whenever caller didn't override.
    if let Some(rc) = inherited_rc {
        if !rc.env.is_empty() {
            let mut merged: std::collections::BTreeMap<String, String> = rc.env;
            for (k, v) in params.env {
                merged.insert(k, v);
            }
            params.env = merged.into_iter().collect();
        }
        if params.workdir.is_none() {
            params.workdir = rc.workdir;
        }
        if params.user.is_none() {
            params.user = rc.user;
        }
    }

    // The host dial socket can accept connections before the guest agent is listening.
    // Retry only a side-effect-free probe. Never replay an unacknowledged command.
    crate::mounts::push_agent_with_retry(dial_sock, json!({"op": "ping"}), Duration::from_secs(30))
        .await
        .context("wait for guest agent before exec")?;
    let agent_stream = dial_agent_with_retry(dial_sock)
        .await
        .with_context(|| format!("connect nai-agent via {}", dial_sock.display()))?;
    let (agent_r, mut agent_w) = agent_stream.into_split();
    let mut req_line = serde_json::to_vec(&json!({
        "op": "exec_stream",
        "cmd": params.cmd,
        "args": params.args,
        "env": params.env,
        "workdir": params.workdir,
        "user": params.user,
        "stdin": params.stdin,
        "tty": params.tty,
        "cols": params.cols,
        "rows": params.rows,
        "detach": params.detach,
    }))?;
    req_line.push(b'\n');
    agent_w.write_all(&req_line).await?;
    agent_w.flush().await?;

    let mut agent_br = BufReader::new(agent_r);
    let mut resp_line = String::new();
    if agent_br.read_line(&mut resp_line).await? == 0 {
        bail!("nai-agent closed connection before exec_stream ack");
    }
    let ack: Value = serde_json::from_str(resp_line.trim())
        .with_context(|| format!("invalid nai-agent ack: {}", resp_line.trim()))?;
    if !ack.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        let msg = ack
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown nai-agent exec_stream error");
        bail!("{msg}");
    }

    if params.detach {
        ws.send(Message::Text(serde_json::to_string(&ack)?.into()))
            .await?;
        let _ = ws
            .send(Message::Close(Some(CloseFrame {
                code: 1000,
                reason: "detached".into(),
            })))
            .await;
        return Ok(());
    }

    let (agent_tx, mut agent_rx) = mpsc::channel::<Result<Vec<u8>>>(64);
    let reader_task = tokio::spawn(async move {
        let mut hdr = [0u8; AGENT_FRAME_HEADER_LEN];
        loop {
            match agent_br.read_exact(&mut hdr).await {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => {
                    let _ = agent_tx.send(Err(e.into())).await;
                    break;
                }
            }
            let Some((tag, len)) = decode_agent_frame_header(hdr) else {
                let _ = agent_tx
                    .send(Err(anyhow!("invalid agent stream frame tag")))
                    .await;
                break;
            };
            let mut frame = vec![0u8; 1 + len];
            frame[0] = tag as u8;
            if len > 0 {
                if let Err(e) = agent_br.read_exact(&mut frame[1..]).await {
                    let _ = agent_tx.send(Err(e.into())).await;
                    break;
                }
            }
            let is_terminal = matches!(tag, AgentStreamTag::Exit | AgentStreamTag::Error);
            if agent_tx.send(Ok(frame)).await.is_err() || is_terminal {
                break;
            }
        }
    });

    let mut client_closed = false;
    loop {
        tokio::select! {
            biased;
            agent_msg = agent_rx.recv() => {
                match agent_msg {
                    Some(Ok(frame)) => {
                        let is_terminal = matches!(
                            frame.first().copied().and_then(AgentStreamTag::from_u8),
                            Some(AgentStreamTag::Exit | AgentStreamTag::Error)
                        );
                        ws.send(Message::Binary(frame.into())).await?;
                        if is_terminal {
                            let _ = ws.send(Message::Close(Some(CloseFrame {
                                code: 1000,
                                reason: "exec finished".into(),
                            }))).await;
                            break;
                        }
                    }
                    Some(Err(e)) => {
                        reader_task.abort();
                        return Err(e);
                    }
                    None => {
                        let _ = ws.send(Message::Close(Some(CloseFrame {
                            code: 1000,
                            reason: "eof".into(),
                        }))).await;
                        break;
                    }
                }
            }
            ws_msg = ws.recv(), if !client_closed => {
                match ws_msg {
                    Some(Ok(Message::Binary(buf))) if !buf.is_empty() => {
                        let Some(tag) = AgentStreamTag::from_u8(buf[0]) else {
                            continue;
                        };
                        let payload = &buf[1..];
                        let hdr = encode_agent_frame_header(tag, payload.len());
                        if agent_w.write_all(&hdr).await.is_err() {
                            break;
                        }
                        if !payload.is_empty() && agent_w.write_all(payload).await.is_err() {
                            break;
                        }
                        let _ = agent_w.flush().await;
                    }
                    Some(Ok(Message::Ping(p))) => {
                        let _ = ws.send(Message::Pong(p)).await;
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => {
                        client_closed = true;
                        let hdr = encode_agent_frame_header(AgentStreamTag::StdinEof, 0);
                        let _ = agent_w.write_all(&hdr).await;
                        let _ = agent_w.flush().await;
                    }
                    Some(Ok(_)) => {}
                }
            }
        }
    }

    reader_task.abort();
    Ok(())
}

async fn vm_ws_console(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<ConsoleQuery>,
    ws: WebSocketUpgrade,
) -> ApiResult<Response> {
    let (log_path, removed) = state.vm_log(&id, LogSource::Serial)?;
    let tail_bytes = q.tail_bytes.unwrap_or(64 * 1024);
    let st = Arc::clone(&state);

    Ok(ws
        .on_upgrade(move |mut socket| async move {
            let mut offset = 0u64;
            if let Ok(mut f) = open_vm_log(&log_path) {
                if removed.is_cancelled() {
                    return;
                }
                if let Ok(len) = f.metadata().map(|m| m.len()) {
                    let start = len.saturating_sub(tail_bytes);
                    if f.seek(SeekFrom::Start(start)).is_ok() {
                        let mut buf = Vec::new();
                        if f.read_to_end(&mut buf).is_ok() {
                            offset = start + buf.len() as u64;
                            if !buf.is_empty()
                                && socket.send(Message::Binary(buf.into())).await.is_err()
                            {
                                return;
                            }
                        }
                    }
                }
            }

            let mut tick = tokio::time::interval(Duration::from_millis(120));
            loop {
                tokio::select! {
                    _ = st.shutdown.notified() => break,
                    _ = removed.cancelled() => break,
                    _ = tick.tick() => {
                        if let Ok(mut f) = open_vm_log(&log_path) {
                            if removed.is_cancelled() { break; }
                            let len = f.metadata().map(|m| m.len()).unwrap_or(0);
                            if len < offset {
                                offset = 0;
                            }
                            if len > offset && f.seek(SeekFrom::Start(offset)).is_ok() {
                                let mut buf = Vec::new();
                                if f.read_to_end(&mut buf).is_ok() && !buf.is_empty() {
                                    offset += buf.len() as u64;
                                    if socket.send(Message::Binary(buf.into())).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    msg = socket.recv() => {
                        match msg {
                            Some(Ok(Message::Ping(p))) => {
                                if socket.send(Message::Pong(p)).await.is_err() {
                                    break;
                                }
                            }
                            Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                            Some(Ok(_)) => {}
                        }
                    }
                }
            }
        })
        .into_response())
}

async fn vm_ws_tunnel(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<TunnelQuery>,
    ws: WebSocketUpgrade,
) -> ApiResult<Response> {
    let dial_sock = state.running_vm_dial_sock(&id)?;
    let port = q.port.ok_or_else(|| {
        ApiErr::new(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "missing or invalid query parameter `port`",
        )
    })?;
    let guest_stream = dial_guest_tcp(&dial_sock, port).await?;

    Ok(ws
        .on_upgrade(move |mut socket| async move {
            let (mut guest_r, mut guest_w) = guest_stream.into_split();
            let (tx, mut rx) = mpsc::channel::<Bytes>(32);
            let read_task = tokio::spawn(async move {
                let mut buf = vec![0u8; 32 * 1024];
                loop {
                    match guest_r.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if tx.send(Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });

            loop {
                tokio::select! {
                    chunk = rx.recv() => {
                        match chunk {
                            Some(data) => {
                                if socket.send(Message::Binary(data)).await.is_err() {
                                    break;
                                }
                            }
                            None => {
                                let _ = socket.send(Message::Close(Some(CloseFrame {
                                    code: 1000,
                                    reason: "guest eof".into(),
                                }))).await;
                                break;
                            }
                        }
                    }
                    msg = socket.recv() => {
                        match msg {
                            Some(Ok(Message::Binary(data))) => {
                                if guest_w.write_all(&data).await.is_err() {
                                    break;
                                }
                            }
                            Some(Ok(Message::Ping(p))) => {
                                if socket.send(Message::Pong(p)).await.is_err() {
                                    break;
                                }
                            }
                            Some(Ok(Message::Close(_))) | None | Some(Err(_)) => {
                                let _ = guest_w.shutdown().await;
                                break;
                            }
                            Some(Ok(_)) => {}
                        }
                    }
                }
            }
            read_task.abort();
        })
        .into_response())
}

// =============================================================================
// VMs: Streaming `/cp` & `/cp/stat`
// =============================================================================

async fn agent_stat_path(dial_sock: &Path, path: &str, follow_link: bool) -> Result<Value> {
    let stream = dial_agent_with_retry(dial_sock).await?;
    let (r, mut w) = stream.into_split();
    let mut req = serde_json::to_vec(&json!({
        "op": "stat_path",
        "path": path,
        "follow_link": follow_link,
    }))?;
    req.push(b'\n');
    w.write_all(&req).await?;
    w.flush().await?;
    let mut br = BufReader::new(r);
    let mut line = String::new();
    if br.read_line(&mut line).await? == 0 {
        bail!("nai-agent closed connection during stat_path");
    }
    let val: Value = serde_json::from_str(line.trim())?;
    if !val.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        bail!(
            "{}",
            val.get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("stat_path failed")
        );
    }
    Ok(val.get("stat").cloned().unwrap_or(val))
}

async fn vm_cp_stat(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<CpStatQuery>,
) -> ApiResult<Json<Value>> {
    let dial_sock = state.running_vm_dial_sock(&id)?;
    let path = q.path.as_deref().ok_or_else(|| {
        ApiErr::new(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "missing query parameter `path`",
        )
    })?;
    let val = agent_stat_path(&dial_sock, path, q.follow_link).await?;
    Ok(Json(val))
}

const CP_STREAM_BUF_BYTES: usize = 256 * 1024;

async fn vm_cp_download(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<CpDownloadQuery>,
) -> ApiResult<Response> {
    let dial_sock = state.running_vm_dial_sock(&id)?;
    let path = q.path.ok_or_else(|| {
        ApiErr::new(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "missing query parameter `path`",
        )
    })?;

    // Fast path: when caller requests `raw=true`, attempt zero-tar `cp_get_file` first and
    // transparently fall back to `cp_download` tar stream for directories or legacy `nai-agent`s.
    if q.raw {
        let stream = dial_agent_with_retry(&dial_sock).await?;
        let (r, mut w) = stream.into_split();
        let mut req = serde_json::to_vec(&json!({
            "op": "cp_get_file",
            "path": path,
            "follow_link": q.follow_link,
            "user": q.user,
        }))
        .map_err(anyhow::Error::from)?;
        req.push(b'\n');
        if w.write_all(&req).await.is_ok() {
            let _ = w.flush().await;
            let mut br = BufReader::with_capacity(CP_STREAM_BUF_BYTES, r);
            let mut ack_line = String::new();
            if let Ok(n) = br.read_line(&mut ack_line).await {
                if n > 0 {
                    if let Ok(ack) = serde_json::from_str::<Value>(ack_line.trim()) {
                        if ack.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                            let mut builder = Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "application/octet-stream");
                            if let Some(stat) = ack.get("stat") {
                                if let Some(sz) = stat.get("size").and_then(|v| v.as_u64()) {
                                    builder = builder
                                        .header(axum::http::header::CONTENT_LENGTH, sz.to_string());
                                }
                                if let Ok(stat_json) = serde_json::to_string(stat) {
                                    if let Ok(hv) = HeaderValue::from_str(&stat_json) {
                                        builder = builder
                                            .header(HeaderName::from_static("x-nai-path-stat"), hv);
                                    }
                                }
                            }
                            let body = Body::from_stream(ReaderStream::with_capacity(
                                br,
                                CP_STREAM_BUF_BYTES,
                            ));
                            return builder
                                .body(body)
                                .map_err(|e| ApiErr::from_anyhow(anyhow!("{e}")));
                        } else {
                            let err_msg = ack.get("error").and_then(|v| v.as_str()).unwrap_or("");
                            // Only propagate definitive errors like ENOENT; fall back to tar on
                            // directories (`not_regular_file`) or legacy agents (`unknown variant`).
                            if err_msg.starts_with("no such file") {
                                return Err(ApiErr::from_anyhow(anyhow!("{err_msg}")));
                            }
                        }
                    }
                }
            }
        }
    }

    let stream = dial_agent_with_retry(&dial_sock).await?;
    let (r, mut w) = stream.into_split();
    let mut req = serde_json::to_vec(&json!({
        "op": "cp_download",
        "path": path,
        "archive": q.archive,
        "follow_link": q.follow_link,
        "user": q.user,
    }))
    .map_err(anyhow::Error::from)?;
    req.push(b'\n');
    w.write_all(&req).await.map_err(anyhow::Error::from)?;
    let _ = w.flush().await;

    let mut br = BufReader::with_capacity(CP_STREAM_BUF_BYTES, r);
    let mut ack_line = String::new();
    let n = br
        .read_line(&mut ack_line)
        .await
        .map_err(anyhow::Error::from)?;
    if n == 0 {
        return Err(ApiErr::new(
            StatusCode::BAD_GATEWAY,
            "agent_eof",
            "nai-agent closed connection before cp_download ack",
        ));
    }
    let ack: Value = serde_json::from_str(ack_line.trim()).map_err(anyhow::Error::from)?;
    if !ack.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        let msg = ack
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("cp_download failed");
        return Err(ApiErr::from_anyhow(anyhow!("{msg}")));
    }

    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/x-tar");
    if let Some(stat) = ack.get("stat") {
        if let Ok(stat_json) = serde_json::to_string(stat) {
            if let Ok(hv) = HeaderValue::from_str(&stat_json) {
                builder = builder.header(HeaderName::from_static("x-nai-path-stat"), hv);
            }
        }
    }

    // Stream tar bytes directly out of `nai-agent` using 256 KiB `ReaderStream`.
    let body = Body::from_stream(ReaderStream::with_capacity(br, CP_STREAM_BUF_BYTES));
    builder
        .body(body)
        .map_err(|e| ApiErr::from_anyhow(anyhow!("{e}")))
}

async fn vm_cp_upload(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<CpUploadQuery>,
    headers: axum::http::HeaderMap,
    body: Body,
) -> ApiResult<Json<Value>> {
    let dial_sock = state.running_vm_dial_sock(&id)?;
    let path = q.path.ok_or_else(|| {
        ApiErr::new(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "missing query parameter `path`",
        )
    })?;

    let is_raw_file = q.raw
        || headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| {
                ct.to_ascii_lowercase()
                    .starts_with("application/octet-stream")
            });

    let content_len = q.size.or_else(|| {
        headers
            .get(axum::http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
    });

    let stream = dial_agent_with_retry(&dial_sock).await?;
    let (r, mut w) = stream.into_split();
    let req_json = if is_raw_file {
        json!({
            "op": "cp_put_file",
            "path": path,
            "size": content_len,
            "mode": q.mode,
            "archive": q.archive,
            "user": q.user,
        })
    } else {
        json!({
            "op": "cp_upload",
            "dest_dir": path,
            "archive": q.archive,
            "user": q.user,
        })
    };
    let mut req = serde_json::to_vec(&req_json).map_err(anyhow::Error::from)?;
    req.push(b'\n');
    w.write_all(&req).await.map_err(anyhow::Error::from)?;
    let _ = w.flush().await;

    let mut br = BufReader::with_capacity(CP_STREAM_BUF_BYTES, r);
    let mut ready_line = String::new();
    let n = br
        .read_line(&mut ready_line)
        .await
        .map_err(anyhow::Error::from)?;
    if n == 0 {
        return Err(ApiErr::new(
            StatusCode::BAD_GATEWAY,
            "agent_eof",
            "nai-agent closed connection before cp_upload ready",
        ));
    }
    let ready: Value = serde_json::from_str(ready_line.trim()).map_err(anyhow::Error::from)?;
    if !ready.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        let msg = ready
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("cp_upload not ready");
        return Err(ApiErr::from_anyhow(anyhow!("{msg}")));
    }

    // Stream incoming HTTP body chunks straight into `nai-agent` through a 256 KiB BufWriter.
    let mut bw = tokio::io::BufWriter::with_capacity(CP_STREAM_BUF_BYTES, w);
    let mut bytes_written = 0u64;
    let mut data_stream = body.into_data_stream();
    while let Some(chunk_res) = data_stream.next().await {
        let chunk =
            chunk_res.map_err(|e| ApiErr::from_anyhow(anyhow!("read cp upload body: {e}")))?;
        if !chunk.is_empty() {
            bw.write_all(&chunk)
                .await
                .map_err(|e| ApiErr::from_anyhow(anyhow!("stream cp body to nai-agent: {e}")))?;
            bytes_written = bytes_written.saturating_add(chunk.len() as u64);
        }
    }
    bw.flush()
        .await
        .map_err(|e| ApiErr::from_anyhow(anyhow!("flush cp stream: {e}")))?;
    bw.into_inner()
        .shutdown()
        .await
        .map_err(|e| ApiErr::from_anyhow(anyhow!("finish cp stream: {e}")))?;

    let mut done_line = String::new();
    br.read_line(&mut done_line)
        .await
        .map_err(|e| ApiErr::from_anyhow(anyhow!("read cp_upload completion: {e}")))?;
    let done: Value = serde_json::from_str(done_line.trim())
        .map_err(|e| ApiErr::from_anyhow(anyhow!("invalid cp_upload completion: {e}")))?;
    if !done.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        let msg = done
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("cp_upload extract failed");
        return Err(ApiErr::from_anyhow(anyhow!("{msg}")));
    }

    Ok(Json(json!({ "ok": true, "bytes_written": bytes_written })))
}

// =============================================================================
// Snapshots Handlers
// =============================================================================

async fn snapshots_list(State(state): State<Arc<ManagerState>>) -> ApiResult<Response> {
    let list = state.list_snapshots_detailed()?;
    Ok(json_status(StatusCode::OK, &list))
}

async fn snapshots_tree(State(state): State<Arc<ManagerState>>) -> ApiResult<Response> {
    let tree = state.get_snapshot_tree()?;
    Ok(json_status(StatusCode::OK, &tree))
}

async fn snapshots_prune(
    State(state): State<Arc<ManagerState>>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let val = parse_optional_json(&body)?;
    let dry_run = val
        .get("dry_run")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    Ok(Json(
        state
            .dispatch_rpc("gc_snapshots", json!({ "dry_run": dry_run }))
            .await?,
    ))
}

async fn snapshot_get(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    Ok(Json(
        state
            .dispatch_rpc("inspect_snapshot", json!({ "snapshot_id": id }))
            .await?,
    ))
}

async fn snapshot_delete(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<ForceQuery>,
) -> ApiResult<Json<Value>> {
    Ok(Json(
        state
            .dispatch_rpc(
                "delete_snapshot",
                json!({ "snapshot_id": id, "force": q.force }),
            )
            .await?,
    ))
}

async fn snapshot_promote(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Response> {
    let accepted = state.start_promote_snapshot_task(id)?;
    Ok(json_status(StatusCode::ACCEPTED, &accepted))
}

async fn snapshot_fork(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
    local: Option<axum::Extension<LocalSocket>>,
    body: Bytes,
) -> ApiResult<Response> {
    let val = parse_optional_json(&body)?;
    check_camera_source(local.is_some(), &val["camera"])?;
    let res = state.fork_from_snapshot(&id, val).await?;
    Ok(json_status(StatusCode::CREATED, &res))
}

// =============================================================================
// Volumes & Host Disks Handlers
// =============================================================================

async fn volumes_list(State(state): State<Arc<ManagerState>>) -> ApiResult<Json<Value>> {
    Ok(Json(state.dispatch_rpc("list_volumes", json!({})).await?))
}

async fn volumes_create(
    State(state): State<Arc<ManagerState>>,
    body: Bytes,
) -> ApiResult<Response> {
    let val = parse_optional_json(&body)?;
    let res = state.dispatch_rpc("create_volume", val).await?;
    Ok(json_status(StatusCode::CREATED, &res))
}

async fn volume_get(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    Ok(Json(
        state
            .dispatch_rpc("inspect_volume", json!({ "name": id }))
            .await?,
    ))
}

async fn volume_delete(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<ForceQuery>,
) -> ApiResult<Json<Value>> {
    Ok(Json(
        state
            .dispatch_rpc("delete_volume", json!({ "name": id, "force": q.force }))
            .await?,
    ))
}

async fn volumes_prune(
    State(state): State<Arc<ManagerState>>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let val = parse_optional_json(&body)?;
    Ok(Json(state.dispatch_rpc("prune_volumes", val).await?))
}

async fn disks_create(State(state): State<Arc<ManagerState>>, body: Bytes) -> ApiResult<Response> {
    let val = parse_optional_json(&body)?;
    let res = state.dispatch_rpc("create_disk", val).await?;
    Ok(json_status(StatusCode::CREATED, &res))
}

// =============================================================================
// Async Managed Tasks Handlers
// =============================================================================

async fn tasks_list(State(state): State<Arc<ManagerState>>) -> impl IntoResponse {
    Json(state.tasks.list_tasks())
}

async fn task_get(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Response> {
    let info = state.tasks.get_task(&id).ok_or_else(|| {
        ApiErr::new(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("unknown task '{id}'"),
        )
    })?;
    Ok(json_status(StatusCode::OK, &info))
}

async fn task_cancel(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Response> {
    let info = state.tasks.cancel_task(&id)?;
    Ok(json_status(StatusCode::OK, &info))
}

async fn task_events_sse(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Response> {
    let (initial, mut rx) = state.tasks.subscribe(&id).ok_or_else(|| {
        ApiErr::new(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("unknown task '{id}'"),
        )
    })?;
    let (tx, body_rx) = mpsc::channel::<std::result::Result<Event, Infallible>>(32);
    let st = Arc::clone(&state);

    tokio::spawn(async move {
        let data = serde_json::to_string(&initial).unwrap_or_default();
        if tx
            .send(Ok(Event::default().event("task").data(data)))
            .await
            .is_err()
        {
            return;
        }
        if initial.status.is_terminal() {
            return;
        }
        loop {
            tokio::select! {
                _ = st.shutdown.notified() => break,
                recv = rx.recv() => {
                    match recv {
                        Ok(info) => {
                            let terminal = info.status.is_terminal();
                            let data = serde_json::to_string(&info).unwrap_or_default();
                            if tx.send(Ok(Event::default().event("task").data(data))).await.is_err() {
                                break;
                            }
                            if terminal {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    Ok(sse_response(body_rx).into_response())
}

// =============================================================================
// Mode A Data-Plane Proxy & Raw TCP CONNECT (used by nai-gateway)
// =============================================================================

fn resolve_guest_dial_sock(state: &ManagerState, vm_id: &str) -> Result<PathBuf, ApiErr> {
    if let Some(sock) = state.dial_registry.lookup(vm_id) {
        return Ok(sock);
    }
    state
        .running_vm_dial_sock(vm_id)
        .map_err(ApiErr::from_anyhow)
}

fn extract_traffic_token(headers: &axum::http::HeaderMap) -> Option<&str> {
    headers
        .get(nai_protocol::TRAFFIC_ACCESS_TOKEN_HEADER)
        .or_else(|| headers.get(nai_protocol::NAI_TRAFFIC_TOKEN_HEADER))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

async fn handle_guest_connect(state: Arc<ManagerState>, mut req: Request) -> Response {
    let target = req
        .uri()
        .authority()
        .map(|a| a.as_str().to_string())
        .unwrap_or_else(|| req.uri().path().trim_start_matches('/').to_string());

    let Some((vm_id, port_str)) = target.rsplit_once(':') else {
        return ApiErr::new(
            StatusCode::BAD_REQUEST,
            "bad_request",
            format!("CONNECT target must be <vm_id>:<port>, got '{target}'"),
        )
        .into_response();
    };
    let Ok(port) = port_str.parse::<u16>() else {
        return ApiErr::new(
            StatusCode::BAD_REQUEST,
            "bad_request",
            format!("invalid CONNECT port '{port_str}'"),
        )
        .into_response();
    };

    let token = extract_traffic_token(req.headers());
    if let Err(msg) = state.verify_ingress_access(vm_id, token) {
        return ApiErr::new(StatusCode::FORBIDDEN, "forbidden", msg).into_response();
    }

    let dial_sock = match resolve_guest_dial_sock(&state, vm_id) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let mut guest_stream = match dial_guest_tcp(&dial_sock, port).await {
        Ok(s) => s,
        Err(e) => {
            return ApiErr::new(
                StatusCode::BAD_GATEWAY,
                "bad_gateway",
                format!("dial guest {vm_id}:{port}: {e}"),
            )
            .into_response();
        }
    };

    let Some(on_upgrade) = req.extensions_mut().remove::<hyper::upgrade::OnUpgrade>() else {
        return ApiErr::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "CONNECT upgrade handle unavailable on connection",
        )
        .into_response();
    };

    tokio::spawn(async move {
        match on_upgrade.await {
            Ok(upgraded) => {
                let mut client_io = TokioIo::new(upgraded);
                let _ = tokio::io::copy_bidirectional_with_sizes(
                    &mut client_io,
                    &mut guest_stream,
                    256 * 1024,
                    256 * 1024,
                )
                .await;
            }
            Err(e) => {
                tracing::debug!(error = %e, "CONNECT upgrade failed");
            }
        }
    });

    Response::builder()
        .status(StatusCode::OK)
        .body(Body::empty())
        .unwrap_or_else(|_| StatusCode::OK.into_response())
}

async fn vm_guest_proxy_root(
    State(state): State<Arc<ManagerState>>,
    AxumPath((id, port)): AxumPath<(String, u16)>,
    req: Request,
) -> Response {
    proxy_to_guest_http(state, &id, port, "", req).await
}

async fn vm_guest_proxy_path(
    State(state): State<Arc<ManagerState>>,
    AxumPath((id, port, rest)): AxumPath<(String, u16, String)>,
    req: Request,
) -> Response {
    proxy_to_guest_http(state, &id, port, &rest, req).await
}

async fn proxy_to_guest_http(
    state: Arc<ManagerState>,
    vm_id: &str,
    port: u16,
    rest: &str,
    req: Request,
) -> Response {
    let token = extract_traffic_token(req.headers());
    if let Err(msg) = state.verify_ingress_access(vm_id, token) {
        return ApiErr::new(StatusCode::FORBIDDEN, "forbidden", msg).into_response();
    }

    let dial_sock = match resolve_guest_dial_sock(&state, vm_id) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let guest_stream = match dial_guest_tcp(&dial_sock, port).await {
        Ok(s) => s,
        Err(e) => {
            return ApiErr::new(
                StatusCode::BAD_GATEWAY,
                "bad_gateway",
                format!("dial guest {vm_id}:{port}: {e}"),
            )
            .into_response();
        }
    };

    let (mut parts, body) = req.into_parts();
    let client_upgrade = parts.extensions.remove::<hyper::upgrade::OnUpgrade>();
    let wants_upgrade = parts.headers.contains_key(UPGRADE);

    // Strip the 5 leading route segments (`/v1/vms/{id}/proxy/{port}`) from the raw URI path so
    // percent-encoding in `{id}` or in the forwarded suffix and query string is preserved verbatim.
    let raw_path = strip_n_path_segments(parts.uri.path(), 5).unwrap_or_else(|| {
        if rest.is_empty() {
            "/".to_string()
        } else {
            format!("/{rest}")
        }
    });
    let upstream_pq = match parts.uri.query() {
        Some(q) if !q.is_empty() => format!("{raw_path}?{q}"),
        _ => raw_path,
    };
    let upstream_uri: Uri = match upstream_pq.parse() {
        Ok(u) => u,
        Err(e) => {
            return ApiErr::new(
                StatusCode::BAD_REQUEST,
                "bad_request",
                format!("invalid proxy URI '{upstream_pq}': {e}"),
            )
            .into_response();
        }
    };

    let (mut sender, conn) =
        match hyper::client::conn::http1::handshake(TokioIo::new(guest_stream)).await {
            Ok(pair) => pair,
            Err(e) => {
                return ApiErr::new(
                    StatusCode::BAD_GATEWAY,
                    "bad_gateway",
                    format!("guest HTTP/1.1 handshake failed for {vm_id}:{port}: {e}"),
                )
                .into_response();
            }
        };
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });

    let mut out_builder = axum::http::Request::builder()
        .method(parts.method)
        .uri(upstream_uri);

    if let Some(hdrs) = out_builder.headers_mut() {
        let mgmt_token = state.api_token.as_deref();
        for (name, val) in &parts.headers {
            let lname = name.as_str();
            if lname.eq_ignore_ascii_case("keep-alive")
                || lname.eq_ignore_ascii_case("proxy-connection")
                || lname.eq_ignore_ascii_case("proxy-authenticate")
                || lname.eq_ignore_ascii_case("proxy-authorization")
                || lname.eq_ignore_ascii_case("te")
                || lname.eq_ignore_ascii_case("trailers")
                || lname.eq_ignore_ascii_case(nai_protocol::TRAFFIC_ACCESS_TOKEN_HEADER)
                || lname.eq_ignore_ascii_case(nai_protocol::NAI_TRAFFIC_TOKEN_HEADER)
            {
                continue;
            }
            if !wants_upgrade && lname.eq_ignore_ascii_case("connection") {
                continue;
            }
            // Never leak the node management API token into guest applications.
            if let Some(tok) = mgmt_token {
                if lname.eq_ignore_ascii_case("x-api-key")
                    && val
                        .to_str()
                        .ok()
                        .is_some_and(|v| constant_time_eq(v.trim().as_bytes(), tok.as_bytes()))
                {
                    continue;
                }
                if lname.eq_ignore_ascii_case("authorization")
                    && val
                        .to_str()
                        .ok()
                        .and_then(|v| v.split_whitespace().nth(1))
                        .is_some_and(|t| constant_time_eq(t.as_bytes(), tok.as_bytes()))
                {
                    continue;
                }
            }
            hdrs.append(name.clone(), val.clone());
        }
        if wants_upgrade && !hdrs.contains_key(CONNECTION) {
            hdrs.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
        }
    }

    let out_req = match out_builder.body(body) {
        Ok(r) => r,
        Err(e) => {
            return ApiErr::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                format!("build upstream proxy request: {e}"),
            )
            .into_response();
        }
    };

    let mut upstream_resp = match sender.send_request(out_req).await {
        Ok(r) => r,
        Err(e) => {
            return ApiErr::new(
                StatusCode::BAD_GATEWAY,
                "bad_gateway",
                format!("guest proxy request failed for {vm_id}:{port}: {e}"),
            )
            .into_response();
        }
    };

    if upstream_resp.status() == StatusCode::SWITCHING_PROTOCOLS {
        let upstream_upgrade = hyper::upgrade::on(&mut upstream_resp);
        if let Some(client_on_upgrade) = client_upgrade {
            tokio::spawn(async move {
                match tokio::try_join!(client_on_upgrade, upstream_upgrade) {
                    Ok((c_io, u_io)) => {
                        let mut c = TokioIo::new(c_io);
                        let mut u = TokioIo::new(u_io);
                        let _ = tokio::io::copy_bidirectional_with_sizes(
                            &mut c,
                            &mut u,
                            256 * 1024,
                            256 * 1024,
                        )
                        .await;
                    }
                    Err(e) => {
                        tracing::debug!(error = %e, "guest proxy 101 upgrade bridge failed");
                    }
                }
            });
        }
    }

    let (resp_parts, resp_body) = upstream_resp.into_parts();
    Response::from_parts(resp_parts, Body::new(resp_body))
}

fn strip_n_path_segments(raw_path: &str, count: usize) -> Option<String> {
    let mut rest = raw_path.strip_prefix('/')?;
    for _ in 0..count {
        match rest.split_once('/') {
            Some((_, tail)) => rest = tail,
            None => {
                rest = "";
                break;
            }
        }
    }
    if rest.is_empty() {
        Some("/".to_string())
    } else {
        Some(format!("/{rest}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpStream;

    fn test_state(tmp: &tempfile::TempDir) -> Arc<ManagerState> {
        test_state_with_token(tmp, None)
    }

    fn test_state_with_token(tmp: &tempfile::TempDir, token: Option<&str>) -> Arc<ManagerState> {
        ManagerState::new(
            tmp.path().to_path_buf(),
            "127.0.0.1:0".parse().unwrap(),
            None,
            token.map(str::to_string),
        )
        .unwrap()
    }

    fn log_test_vm(tmp: &tempfile::TempDir, id: &str) -> Value {
        json!({"config": {
            "vm_id":id, "name":id, "machine":{"kind":"vmapple-v1"},
            "cpus":2, "memory_mib":1024, "disk_backend":"overlay-bd",
            "root_disk":tmp.path().join("disk")
        }})
    }

    #[tokio::test]
    async fn log_tail_seeks_to_the_last_n_lines() -> Result<()> {
        for (text, n, expected) in [
            ("", 1, ""),
            ("a\nb\n", 0, ""),
            ("a\nb\n", 1, "b\n"),
            ("a\nb", 1, "b"),
            ("a\n\n", 1, "\n"),
            ("a\nb", usize::MAX, "a\nb"),
        ] {
            let mut f = std::io::Cursor::new(text.as_bytes());
            let start = seek_log_tail(&mut f, Some(n)).await?;
            assert_eq!(f.position(), start);
            assert_eq!(&text[start as usize..], expected);
        }
        // The delimiter can be on the other side of a read block.
        let mut f =
            std::io::Cursor::new(format!("skip\n{}\nlast\n", "a".repeat(8192)).into_bytes());
        assert_eq!(seek_log_tail(&mut f, Some(2)).await?, 5);
        Ok(())
    }

    #[test]
    fn log_chunks_keep_only_incomplete_utf8_suffixes() {
        for text in ["é", "中", "🦀"] {
            let mut bytes = vec![0xff, b' '];
            for &byte in text.as_bytes() {
                assert_eq!(complete_prefix(&bytes), 2);
                bytes.push(byte);
            }
            assert_eq!(complete_prefix(&bytes), bytes.len());
        }
    }

    #[tokio::test]
    async fn follow_buffers_split_utf8_and_ends_on_vm_replacement() -> Result<()> {
        use std::io::Write;
        use tokio::time::timeout;
        let tmp = tempfile::tempdir()?;
        let st = test_state(&tmp);
        let create = log_test_vm(&tmp, "reuse");
        st.dispatch_rpc("create_vm", create.clone()).await?;
        let response = vm_logs(
            State(st.clone()),
            AxumPath("reuse".into()),
            Query(LogsQuery {
                source: LogSource::Vmm,
                follow: true,
                tail: Some(1),
            }),
        )
        .await
        .map_err(|e| anyhow!(e.body.message))?;
        let mut events = response.into_body().into_data_stream();
        let path = tmp.path().join("run/reuse/vmm.log");
        let mut log = std::fs::File::create(&path)?;
        log.write_all(b"first\nutf8 \xe4")?;
        let wait = Duration::from_secs(3);
        let first = timeout(wait, events.next()).await?.unwrap()?;
        assert!(std::str::from_utf8(&first)?.contains("first"));
        // Even a terminal VM can have a final write split across polls.
        st.vms.lock().get_mut("reuse").unwrap().record.state = nai_protocol::VmState::Stopped;
        assert!(timeout(Duration::from_millis(300), events.next())
            .await
            .is_err());
        log.write_all(b"\xb8\xad\n")?;
        let line = timeout(wait, events.next()).await?.unwrap()?;
        assert!(std::str::from_utf8(&line)?.contains("utf8 中"));
        log.write_all(b"final diagnostic")?;
        let last = timeout(wait, events.next()).await?.unwrap()?;
        assert!(std::str::from_utf8(&last)?.contains("final diagnostic"));
        st.dispatch_rpc("delete_vm", json!({"vm_id":"reuse"}))
            .await?;
        st.dispatch_rpc("create_vm", create).await?;
        std::fs::write(path, b"second VM should never reach the old subscriber\n")?;
        assert!(timeout(wait, events.next()).await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn startup_stderr_does_not_classify_http_errors() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let vmm = tmp.path().join("vmm");
        let st = test_state(&tmp).with_vmm_bin(vmm.clone());
        st.dispatch_rpc("create_vm", log_test_vm(&tmp, "early"))
            .await?;
        for msg in ["missing config", "unknown option", "disk in use"] {
            std::fs::write(&vmm, format!("#!/bin/sh\necho '{msg}' >&2\nexit 1\n"))?;
            std::fs::set_permissions(&vmm, std::fs::Permissions::from_mode(0o700))?;
            let err = vm_start(State(st.clone()), AxumPath("early".into()))
                .await
                .unwrap_err();
            assert_eq!(err.status, StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(err.body.code, "internal_error");
            assert!(err.body.message.contains(msg), "{}", err.body.message);
        }
        Ok(())
    }

    /// Spawn a minimal mock guest dial UDS (`DIAL <port>\n` -> `OK\n` -> handler).
    fn spawn_mock_guest_dial_sock(
        sock_path: PathBuf,
        mode: &'static str,
    ) -> tokio::task::JoinHandle<()> {
        let listener = UnixListener::bind(&sock_path).unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut br = BufReader::new(stream);
                    let mut line = String::new();
                    if br.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let mut inner = br.into_inner();
                    let _ = inner.write_all(b"OK\n").await;
                    let _ = inner.flush().await;
                    if mode == "http" {
                        let mut req_buf = vec![0u8; 2048];
                        let n = inner.read(&mut req_buf).await.unwrap_or(0);
                        let first_line = String::from_utf8_lossy(&req_buf[..n])
                            .lines()
                            .next()
                            .unwrap_or("")
                            .to_string();
                        let body = format!("guest-saw:{first_line}");
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = inner.write_all(resp.as_bytes()).await;
                        let _ = inner.flush().await;
                    } else {
                        // Raw TCP echo for CONNECT verification
                        let mut buf = [0u8; 64];
                        if let Ok(n) = inner.read(&mut buf).await {
                            if n > 0 {
                                let mut out = b"tcp-echo:".to_vec();
                                out.extend_from_slice(&buf[..n]);
                                let _ = inner.write_all(&out).await;
                                let _ = inner.flush().await;
                            }
                        }
                    }
                });
            }
        })
    }

    #[tokio::test]
    async fn camera_paths_reject_ambiguous_indices_and_remote_files() {
        let tmp = tempfile::tempdir().unwrap();
        let state = test_state(&tmp);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(serve_tcp_listener(listener, state));
        for (path, body, bad) in [
            ("?index=1", r#"{"label":"x"}"#, true),
            ("/2", r#"{"index":2,"label":"x"}"#, true),
            ("/8", r#"{"source":"test-pattern"}"#, true),
            ("/1", r#"{"source":"shm:/tmp/cam"}"#, true),
            ("", r#"{"source":"/tmp/cam"}"#, true),
            ("/7", r#"{"source":"test-pattern"}"#, false),
            ("", r#"{"source":"test-pattern"}"#, false),
        ] {
            let mut sock = TcpStream::connect(addr).await.unwrap();
            let req=format!("PUT /v1/vms/missing/camera{path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",body.len());
            sock.write_all(req.as_bytes()).await.unwrap();
            let mut resp = String::new();
            sock.read_to_string(&mut resp).await.unwrap();
            assert!(
                resp.starts_with(if bad { "HTTP/1.1 400" } else { "HTTP/1.1 404" }),
                "{path} {resp}"
            );
        }
        srv.abort();
    }

    #[tokio::test]
    async fn tcp_healthz_guest_proxy_and_connect_tunnel_work() {
        let tmp = tempfile::tempdir().unwrap();
        let state = test_state(&tmp);

        let http_dial = tmp.path().join("vm-http.dial.sock");
        let _h1 = spawn_mock_guest_dial_sock(http_dial.clone(), "http");
        state
            .dial_registry
            .register("vm-http".to_string(), http_dial);

        let tcp_dial = tmp.path().join("vm-tcp.dial.sock");
        let _h2 = spawn_mock_guest_dial_sock(tcp_dial.clone(), "echo");
        state.dial_registry.register("vm-tcp".to_string(), tcp_dial);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_state = Arc::clone(&state);
        let srv = tokio::spawn(async move {
            serve_tcp_listener(listener, srv_state).await;
        });

        // 1. GET /healthz
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
        assert!(resp.contains("\"status\":\"ok\""), "resp={resp}");

        // 2. GET /v1/vms/vm-http/proxy/8080/api/ping?k=v
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(
            b"GET /v1/vms/vm-http/proxy/8080/api/ping?k=v HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
        assert!(
            resp.contains("guest-saw:GET /api/ping?k=v HTTP/1.1"),
            "resp={resp}"
        );

        // 3. CONNECT vm-tcp:2222 HTTP/1.1 -> 200 -> raw bidirectional echo
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(b"CONNECT vm-tcp:2222 HTTP/1.1\r\nHost: vm-tcp:2222\r\n\r\n")
            .await
            .unwrap();
        let mut br = BufReader::new(s);
        let mut status_line = String::new();
        br.read_line(&mut status_line).await.unwrap();
        assert!(
            status_line.starts_with("HTTP/1.1 200"),
            "status={status_line}"
        );
        // Drain response headers until blank line
        loop {
            let mut hdr = String::new();
            br.read_line(&mut hdr).await.unwrap();
            if hdr == "\r\n" || hdr == "\n" || hdr.is_empty() {
                break;
            }
        }
        let mut raw = br.into_inner();
        raw.write_all(b"hello-ssh").await.unwrap();
        raw.flush().await.unwrap();
        let mut echoed = [0u8; 18];
        raw.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"tcp-echo:hello-ssh");

        state.shutdown.notify_waiters();
        let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;
    }

    #[tokio::test]
    async fn tcp_api_token_protects_control_plane_and_preserves_encoded_proxy_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let state = test_state_with_token(&tmp, Some("node-secret-xyz"));

        let http_dial = tmp.path().join("vm-enc.dial.sock");
        let _h = spawn_mock_guest_dial_sock(http_dial.clone(), "http");
        state
            .dial_registry
            .register("vm-enc".to_string(), http_dial);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_state = Arc::clone(&state);
        let srv = tokio::spawn(async move {
            serve_tcp_listener(listener, srv_state).await;
        });

        // 1. Control-plane GET /v1/vms without API key -> 401 Unauthorized.
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(b"GET /v1/vms HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 401"), "resp={resp}");

        // 2. Control-plane GET /v1/vms with X-API-Key -> 200 OK.
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(
            b"GET /v1/vms HTTP/1.1\r\nHost: localhost\r\nX-API-Key: node-secret-xyz\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");

        // 3. Control-plane GET /v1/vms with Bearer token -> 200 OK.
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(
            b"GET /v1/vms HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer node-secret-xyz\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");

        // 4. Data-plane Mode A guest proxy is exempt from API key auth AND preserves percent-encoding
        //    even when the VM id segment itself is percent-encoded (`vm%2Denc`).
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(
            b"GET /v1/vms/vm%2Denc/proxy/8080/files/hello%20world%2F1?a=b HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
        assert!(
            resp.contains("guest-saw:GET /files/hello%20world%2F1?a=b HTTP/1.1"),
            "percent-encoding should be preserved verbatim: resp={resp}"
        );

        state.shutdown.notify_waiters();
        let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;
    }

    #[tokio::test]
    async fn storage_cached_and_prune_endpoints_wire_to_storaged() {
        let tmp = tempfile::tempdir().unwrap();
        let state = test_state(&tmp);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_state = Arc::clone(&state);
        let srv = tokio::spawn(async move {
            serve_tcp_listener(listener, srv_state).await;
        });

        // 1. Before nai-storaged starts, GET /v1/storage/cached returns connected=false cleanly.
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(
            b"GET /v1/storage/cached HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
        let body = resp.split("\r\n\r\n").nth(1).unwrap_or("");
        let v: Value = serde_json::from_str(body).unwrap();
        assert_eq!(v["connected"], false);

        // 2. Start an in-process nai-storaged listener on `<data_dir>/storaged.sock`.
        let cache_dir = tmp.path().join("storaged-cache");
        let shm_dir = cache_dir.join("shm");
        std::fs::create_dir_all(&shm_dir).unwrap();
        let cfg = nai_storage::SharedRemotePoolConfig::from_env(&cache_dir);
        let pool = nai_storage::SharedRemotePool::new(cfg).await.unwrap();
        let sock_path = tmp.path().join("storaged.sock");
        let uds = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let pool_srv = Arc::clone(&pool);
        let storaged_task = tokio::spawn(async move {
            while let Ok((stream, _)) = uds.accept().await {
                let p = Arc::clone(&pool_srv);
                let shm = shm_dir.clone();
                tokio::spawn(async move {
                    let _ = nai_storage::serve_storaged_connection(stream, p, shm).await;
                });
            }
        });

        // 3. GET /v1/storage/cached now returns connected=true + stats JSON.
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(
            b"GET /v1/storage/cached HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
        let body = resp.split("\r\n\r\n").nth(1).unwrap_or("");
        let v: Value = serde_json::from_str(body).unwrap();
        assert_eq!(v["connected"], true);
        assert!(v["stats"]["capacity_bytes"].as_u64().unwrap_or(0) > 0);
        assert!(v["cached_layers"].is_array());

        // 4. POST /v1/storage/cache/prune queries & evicts nai-storaged too.
        let req_body = r#"{"max_bytes":0}"#;
        let req = format!(
            "POST /v1/storage/cache/prune HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            req_body.len(),
            req_body
        );
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
        let body = resp.split("\r\n\r\n").nth(1).unwrap_or("");
        let v: Value = serde_json::from_str(body).unwrap();
        assert!(
            v.get("storaged_evicted_bytes").is_some(),
            "expected storaged_evicted_bytes field in prune response: {v}"
        );

        storaged_task.abort();
        state.shutdown.notify_waiters();
        let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;
    }

    #[tokio::test]
    async fn prometheus_metrics_and_batch_vm_metrics_work_with_tcp_auth() {
        let tmp = tempfile::tempdir().unwrap();
        let state = ManagerState::new(
            tmp.path().to_path_buf(),
            "127.0.0.1:0".parse().unwrap(),
            None,
            Some("node-metrics-secret".to_string()),
        )
        .unwrap();

        // Seed a synthetic running VM & metrics sample so per-VM gauges and batch metrics are exercised.
        {
            let vm_id = "vm-prom-1".to_string();
            let rec = nai_protocol::VmRecord {
                vm_id: vm_id.clone(),
                name: "prom-test".to_string(),
                devices: nai_protocol::Devices::default(),
                state: nai_protocol::VmState::Running,
                pid: None,
                cpus: 2,
                memory_mib: 1024,
                dial_sock: tmp.path().join("dial.sock"),
                control_sock: tmp.path().join("ctrl.sock"),
                network_mode: nai_protocol::NetworkMode::DynamicProxy,
                network_policy: Default::default(),
                network_airgapped: false,
                traffic_access_token: None,
                image_id: None,
                parent_snapshot: None,
                ports: Vec::new(),
                labels: std::collections::BTreeMap::new(),
                created_at_unix_ms: 1_700_000_000_000,
            };
            let cfg = nai_protocol::LaunchConfig {
                disk_parent: None,
                restore: false,
                image: None,
                vm_id: vm_id.clone(),
                name: "prom-test".to_string(),
                image_id: None,

                labels: std::collections::BTreeMap::new(),
                vm: nai_protocol::VmConfig {
                    devices: nai_protocol::Devices::default(),
                    machine: nai_protocol::MachineConfig::VmappleV1 {
                        firmware_path: PathBuf::from("/dev/null"),
                        boot_args: None,
                        ecid: None,
                        assets: Default::default(),
                    },
                    cpus: 2,
                    memory_mib: 1024,
                    network_interfaces: nai_protocol::default_network_interfaces(),
                    storage: nai_protocol::Storage::new(
                        nai_protocol::RootDrive {
                            disk_backend: nai_protocol::DiskBackendKind::RawApfs,
                            root_disk: PathBuf::from("/dev/null"),
                            overlaybd_lower_layers: Vec::new(),
                            overlaybd_upper_dir: None,
                        },
                        Vec::new(),
                    ),
                    reserved_fs_slots: 0,
                    kernel_digest: None,
                },
                runtime: nai_protocol::RuntimeConfig {
                    networks: Vec::new(),
                    network_mode: nai_protocol::NetworkMode::DynamicProxy,
                    network_policy: Default::default(),
                    network_airgapped: false,
                    always_denied_cidrs: Vec::new(),
                    serial_log: None,
                    control_sock: tmp.path().join("ctrl.sock"),
                    dial_sock: tmp.path().join("dial.sock"),
                    vsock_sock: None,
                    inherited_lease_fds: Vec::new(),
                    ports: Vec::new(),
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
            state.vms.lock().insert(
                vm_id.clone(),
                crate::state::PersistedVm {
                    record: rec,
                    config: cfg,
                    log_cancel: Default::default(),
                },
            );
            state.metrics.record(
                &vm_id,
                nai_protocol::VmMetricsSample {
                    timestamp_ms: 1_700_000_001_000,
                    cpu_percent: 33.5,
                    memory: nai_protocol::VmMemoryMetrics {
                        allocated_bytes: 1024 * 1024 * 1024,
                        host_rss_bytes: 256 * 1024 * 1024,
                        phys_footprint_bytes: Some(123456),
                        cow_shared_bytes: None,
                        cow_dirty_bytes: None,
                    },
                    storage: nai_protocol::VmStorageMetrics {
                        upper_disk_bytes: 4096,
                        lazy_cache_hit_bytes: 0,
                        lazy_cache_miss_bytes: 0,
                        lazy_cache_hits: 0,
                        lazy_cache_misses: 0,
                    },
                },
            );
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(serve_tcp_listener(listener, Arc::clone(&state)));

        // 1. Batch VM metrics requires TCP API key and returns samples map.
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(
            b"GET /v1/vms/metrics?vm_ids=vm-prom-1,vm-missing HTTP/1.1\r\nHost: localhost\r\nX-API-Key: node-metrics-secret\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200"), "batch resp={resp}");
        let body = resp.split("\r\n\r\n").nth(1).unwrap_or("");
        let v: Value = serde_json::from_str(body).unwrap();
        assert_eq!(
            v["vms"]["vm-prom-1"][0]["memory"]["phys_footprint_bytes"],
            123456
        );
        assert_eq!(v["vms"]["vm-prom-1"][0]["cpu_percent"], 33.5);
        assert!(v["vms"].get("vm-missing").is_none());

        // 2. Invalid duplicate vm_ids returns 400.
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(
            b"GET /v1/vms/metrics?vm_ids=vm-prom-1,vm-prom-1 HTTP/1.1\r\nHost: localhost\r\nX-API-Key: node-metrics-secret\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp_bad = String::new();
        s.read_to_string(&mut resp_bad).await.unwrap();
        assert!(resp_bad.starts_with("HTTP/1.1 400"), "dup resp={resp_bad}");

        // 3. GET /metrics is exempt from TCP API key auth and includes node + VM + HTTP histogram metrics.
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp_m = String::new();
        s.read_to_string(&mut resp_m).await.unwrap();
        assert!(resp_m.starts_with("HTTP/1.1 200"), "metrics resp={resp_m}");
        for want in [
            "nai_node_vcpus_total ",
            "nai_node_vms{state=\"running\"} 1",
            "nai_vm_vcpus{vm_id=\"vm-prom-1\",profile=\"headless\"} 2",
            "nai_vm_memory_rss_bytes{vm_id=\"vm-prom-1\",profile=\"headless\"} 268435456",
            "nai_vm_memory_phys_footprint_bytes{vm_id=\"vm-prom-1\",profile=\"headless\"} 123456",
            "nai_storaged_up 0",
            "nai_manager_http_request_duration_seconds_count{method=\"GET\",route=\"/v1/vms/metrics\",status=\"200\"} 1",
        ] {
            assert!(resp_m.contains(want), "missing {want} in:\n{resp_m}");
        }

        state.shutdown.notify_waiters();
        let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;
    }

    #[tokio::test]
    async fn vm_network_policy_api_and_private_ingress_proxy_enforced() {
        let tmp = tempfile::tempdir().unwrap();
        let state = ManagerState::new(
            tmp.path().to_path_buf(),
            "127.0.0.1:8000".parse().unwrap(),
            None,
            None,
        )
        .unwrap()
        .with_network(
            nai_protocol::NodeNetworkConfig::default(),
            Some("test-http-api-seed"),
        )
        .unwrap();

        // Start a mock guest HTTP server + per-VM dial socket
        let guest_svc = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let guest_port = guest_svc.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = guest_svc.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    assert!(
                        !req.to_ascii_lowercase()
                            .contains("e2b-traffic-access-token"),
                        "traffic token leaked to guest: {req}"
                    );
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nprivate")
                        .await;
                });
            }
        });

        let dial_sock = tmp.path().join("vm-net-1.dial.sock");
        let nat = nai_net::VmUserspaceNat::new(&dial_sock);
        nat.register_loopback_override(
            guest_port,
            std::net::SocketAddr::from(([127, 0, 0, 1], guest_port)),
        );
        let _nat_task = nat.spawn().unwrap();

        // Bind a mock `control_sock` listener that exercises real live `network_update_policy` RPCs!
        let ctrl_sock = tmp.path().join("vm-net-1.ctrl.sock");
        let ctrl_listener = tokio::net::UnixListener::bind(&ctrl_sock).unwrap();
        let nat_ctrl = Arc::clone(&nat);
        tokio::spawn(async move {
            use tokio::io::{AsyncBufReadExt, BufReader};
            loop {
                let Ok((stream, _)) = ctrl_listener.accept().await else {
                    break;
                };
                let nat_c = Arc::clone(&nat_ctrl);
                tokio::spawn(async move {
                    let (r, mut w) = stream.into_split();
                    let mut lines = BufReader::new(r).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let req: nai_protocol::RpcRequest = serde_json::from_str(&line).unwrap();
                        let resp = if req.method == "network_update_policy" {
                            let pol: nai_protocol::VmNetworkPolicy =
                                serde_json::from_value(req.params["policy"].clone()).unwrap();
                            let ag = req.params.get("airgapped").and_then(|v| v.as_bool());
                            let term = req
                                .params
                                .get("terminate_existing")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false);
                            let snap = nat_c.update_policy_applied(pol, ag, term).await.unwrap();
                            nai_protocol::RpcResponse::ok(
                                req.id,
                                json!({ "ok": true, "generation": snap.generation }),
                            )
                        } else {
                            nai_protocol::RpcResponse::ok(
                                req.id,
                                serde_json::to_value(nat_c.stats()).unwrap(),
                            )
                        };
                        let _ = w
                            .write_all(
                                format!("{}\n", serde_json::to_string(&resp).unwrap()).as_bytes(),
                            )
                            .await;
                    }
                });
            }
        });

        let vm_id = "vm-net-1".to_string();
        {
            let rec = nai_protocol::VmRecord {
                vm_id: vm_id.clone(),
                name: vm_id.clone(),
                devices: nai_protocol::Devices::default(),
                state: nai_protocol::VmState::Running,
                pid: None,
                cpus: 2,
                memory_mib: 1024,
                dial_sock: dial_sock.clone(),
                control_sock: ctrl_sock.clone(),
                network_mode: nai_protocol::NetworkMode::DynamicProxy,
                network_policy: Default::default(),
                network_airgapped: false,
                traffic_access_token: None,
                image_id: None,
                parent_snapshot: None,
                ports: vec![nai_protocol::PortMapping::parse_docker_spec("18080:8080").unwrap()],
                labels: Default::default(),
                created_at_unix_ms: 1_700_000_000_000,
            };
            let cfg = nai_protocol::LaunchConfig {
                disk_parent: None,
                restore: false,
                image: None,
                vm_id: vm_id.clone(),
                name: vm_id.clone(),
                image_id: None,

                labels: Default::default(),
                vm: nai_protocol::VmConfig {
                    devices: nai_protocol::Devices::default(),
                    machine: nai_protocol::MachineConfig::VmappleV1 {
                        firmware_path: PathBuf::from("/dev/null"),
                        boot_args: None,
                        ecid: None,
                        assets: Default::default(),
                    },
                    cpus: 2,
                    memory_mib: 1024,
                    network_interfaces: nai_protocol::default_network_interfaces(),
                    storage: nai_protocol::Storage::new(
                        nai_protocol::RootDrive {
                            disk_backend: nai_protocol::DiskBackendKind::RawApfs,
                            root_disk: PathBuf::from("/dev/null"),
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
                    network_mode: nai_protocol::NetworkMode::DynamicProxy,
                    network_policy: Default::default(),
                    network_airgapped: false,
                    always_denied_cidrs: vec![],
                    serial_log: None,
                    control_sock: ctrl_sock,
                    dial_sock: dial_sock.clone(),
                    vsock_sock: None,
                    inherited_lease_fds: vec![],
                    ports: rec.ports.clone(),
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
            state.vms.lock().insert(
                vm_id.clone(),
                crate::state::PersistedVm {
                    record: rec,
                    config: cfg,
                    log_cancel: Default::default(),
                },
            );
            state
                .dial_registry
                .register_with_access(vm_id.clone(), dial_sock, true);
        }

        // Verify fixed Mode A proxy URL ordering (`<guest_port>-<vm_id>.localhost:<proxy_port>`).
        let ports = state.vm_ports(&vm_id).unwrap();
        assert_eq!(ports[0].proxy_url, "http://8080-vm-net-1.localhost:8000");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(serve_tcp_listener(listener, Arc::clone(&state)));

        // 1. PUT /v1/vms/vm-net-1/network with AgentENV camelCase fields (private ingress + domain allowlist)
        let put_body = r#"{"allowInternetAccess":false,"allowOut":["*.github.com"],"denyOut":["0.0.0.0/0"],"allowPublicTraffic":false}"#;
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(
            format!(
                "PUT /v1/vms/vm-net-1/network HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                put_body.len(),
                put_body
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200"), "put resp={resp}");
        let info: nai_protocol::VmNetworkInfo =
            serde_json::from_str(resp.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert!(!info.policy.allow_internet_access);
        assert!(!info.policy.allow_public_traffic);
        assert_eq!(info.policy.allow_out, vec!["*.github.com"]);
        assert!(
            info.applied_generation >= 2,
            "live policy RPC must advance applied_generation"
        );
        let token = info
            .traffic_access_token
            .expect("private VM must return traffic_access_token");

        // 2. GET /v1/vms/vm-net-1/proxy/{guest_port} WITHOUT token -> 403 Forbidden
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(
            format!(
                "GET /v1/vms/vm-net-1/proxy/{guest_port} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut r_unauth = String::new();
        s.read_to_string(&mut r_unauth).await.unwrap();
        assert!(r_unauth.starts_with("HTTP/1.1 403"), "unauth={r_unauth}");

        // 3. GET /v1/vms/vm-net-1/proxy/{guest_port} WITH valid token -> 200 OK (and header stripped)
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(
            format!(
                "GET /v1/vms/vm-net-1/proxy/{guest_port} HTTP/1.1\r\nHost: localhost\r\ne2b-traffic-access-token: {token}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut r_ok = String::new();
        s.read_to_string(&mut r_ok).await.unwrap();
        assert!(r_ok.starts_with("HTTP/1.1 200"), "ok={r_ok}");
        assert!(r_ok.ends_with("private"));

        // 4. CONNECT vm-net-1:{guest_port} WITHOUT token -> 403 Forbidden
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(
            format!(
                "CONNECT vm-net-1:{guest_port} HTTP/1.1\r\nHost: vm-net-1:{guest_port}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut buf = [0u8; 256];
        let n = s.read(&mut buf).await.unwrap();
        assert!(
            String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 403"),
            "connect deny={}",
            String::from_utf8_lossy(&buf[..n])
        );

        state.shutdown.notify_waiters();
        let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;
    }

    #[tokio::test]
    async fn vms_create_auto_lazy_pulls_single_flight_and_inherits_profile() {
        use sha2::{Digest, Sha256};
        use std::sync::atomic::{AtomicUsize, Ordering};

        // 1. Start a minimal mock OCI Distribution v2 HTTP registry serving a GUI image manifest.
        let cfg_bytes = serde_json::to_vec(&json!({
            "architecture": "arm64",
            "os": "darwin",
            "config": {},
            "nai": {
                "imageKind": "system",
                "rootfsFs": "apfs",
                "boot": {"machine": "vmapple-v1"},
                "devices": [{"type":"display"},{"type":"gpu"}],
                "virtualSizeBytes": 68719476736u64
            }
        }))
        .unwrap();
        let cfg_digest = format!("sha256:{}", hex::encode(Sha256::digest(&cfg_bytes)));
        let layer_digest = format!("sha256:{}", hex::encode(Sha256::digest(b"mock-obd-layer")));
        let manifest_bytes = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": cfg_digest,
                "size": cfg_bytes.len()
            },
            "layers": [
                {
                    "mediaType": "application/vnd.nai.overlaybd.layer.v1",
                    "digest": layer_digest,
                    "size": 1024
                }
            ]
        }))
        .unwrap();
        let manifest_digest = format!("sha256:{}", hex::encode(Sha256::digest(&manifest_bytes)));
        let manifest_hits = Arc::new(AtomicUsize::new(0));

        let reg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reg_addr = reg_listener.local_addr().unwrap();
        let reg_hits = Arc::clone(&manifest_hits);
        let reg_cfg_digest = cfg_digest.clone();
        let reg_cfg_bytes = cfg_bytes.clone();
        let reg_manifest_bytes = manifest_bytes.clone();
        let reg_manifest_digest = manifest_digest.clone();
        let reg_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = reg_listener.accept().await else {
                    break;
                };
                let hits = Arc::clone(&reg_hits);
                let cd = reg_cfg_digest.clone();
                let cb = reg_cfg_bytes.clone();
                let mb = reg_manifest_bytes.clone();
                let md = reg_manifest_digest.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.contains("/manifests/v1") {
                        hits.fetch_add(1, Ordering::SeqCst);
                        // Small artificial delay so two concurrent `POST /v1/vms` overlap cleanly!
                        tokio::time::sleep(Duration::from_millis(80)).await;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.oci.image.manifest.v1+json\r\nDocker-Content-Digest: {md}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            mb.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                        let _ = s.write_all(&mb).await;
                    } else if first_line.contains(&format!("/blobs/{cd}")) {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.oci.image.config.v1+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            cb.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                        let _ = s.write_all(&cb).await;
                    } else {
                        let _ = s
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                            .await;
                    }
                });
            }
        });

        // 2. Start nai-manager HTTP API on loopback TCP.
        let tmp = tempfile::tempdir().unwrap();
        let state = ManagerState::new(
            tmp.path().to_path_buf(),
            "127.0.0.1:0".parse().unwrap(),
            None,
            None,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(serve_tcp_listener(listener, Arc::clone(&state)));
        tokio::time::sleep(Duration::from_millis(40)).await;

        let oci_ref = format!("oci+http://{reg_addr}/nai/gui-demo:v1");
        let make_create_req = |vm_id: &str, pull_policy: &str, headless: bool| {
            serde_json::to_vec(&json!({
                "start": false,
                "pull_policy": pull_policy,
                "lazy": true,
                "display": headless.then_some(false),
                "gpu": !headless,
                "config": {
                    "vm_id": vm_id,
                    "name": vm_id,
                    "devices": [],
                    "machine": { "kind": "vmapple-v1" },
                    "cpus": 4,
                    "memory_mib": 4096,
                    "disk_backend": "overlay-bd",
                    "image_id": oci_ref,
                }
            }))
            .unwrap()
        };

        let post_vms = |body: Vec<u8>| async move {
            let mut s = TcpStream::connect(api_addr).await.unwrap();
            let req = format!(
                "POST /v1/vms HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            s.write_all(req.as_bytes()).await.unwrap();
            s.write_all(&body).await.unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).await.unwrap();
            resp
        };

        // 3. `pull_policy=never` rejects missing OCI ref with 404 Not Found.
        let r_never = post_vms(make_create_req("vm-never", "never", false)).await;
        assert!(r_never.starts_with("HTTP/1.1 404"), "r_never={r_never}");
        assert_eq!(manifest_hits.load(Ordering::SeqCst), 0);

        // 4. Two concurrent `POST /v1/vms` (`pull_policy=missing`) single-flight into ONE pull
        //    and both inherit the image display by default.
        let (r1, r2) = tokio::join!(
            post_vms(make_create_req("vm-lazy-1", "missing", false)),
            post_vms(make_create_req("vm-lazy-2", "missing", false)),
        );
        assert!(r1.starts_with("HTTP/1.1 201"), "r1={r1}");
        assert!(r2.starts_with("HTTP/1.1 201"), "r2={r2}");
        assert_eq!(
            manifest_hits.load(Ordering::SeqCst),
            1,
            "single-flight pull must fetch manifest exactly once for concurrent cold creates"
        );
        let rec1: Value = serde_json::from_str(r1.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        let rec2: Value = serde_json::from_str(r2.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(rec1["devices"], json!([{"type":"display"},{"type":"gpu"}]));
        assert_eq!(rec2["devices"], json!([{"type":"display"},{"type":"gpu"}]));
        assert_eq!(rec1["image_id"], "gui-demo-v1");

        // 5. Scheme-normalized `find_image_record` hits whether queried with `oci+http://`, `http://`, or bare.
        assert!(state
            .find_image_record(&format!("http://{reg_addr}/nai/gui-demo:v1"))
            .is_some());
        assert!(state
            .find_image_record(&format!("{reg_addr}/nai/gui-demo:v1"))
            .is_some());

        // 6. Explicit headless mode overrides the image display.
        let r3 = post_vms(make_create_req("vm-explicit-headless", "missing", true)).await;
        assert!(r3.starts_with("HTTP/1.1 201"), "r3={r3}");
        let rec3: Value = serde_json::from_str(r3.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(rec3["devices"], json!([]));

        // 7. `pull_policy=always` re-checks registry manifest (2nd hit).
        let r4 = post_vms(make_create_req("vm-always", "always", false)).await;
        assert!(r4.starts_with("HTTP/1.1 201"), "r4={r4}");
        assert_eq!(manifest_hits.load(Ordering::SeqCst), 2);

        reg_task.abort();
        state.shutdown.notify_waiters();
        let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;
    }

    #[tokio::test]
    async fn vms_create_resolves_server_side_display_and_vphone_defaults() {
        let tmp = tempfile::tempdir().unwrap();
        let state = ManagerState::new(
            tmp.path().to_path_buf(),
            "127.0.0.1:0".parse().unwrap(),
            None,
            None,
        )
        .unwrap();

        let vp_root = tmp.path().join("vp-root.raw");
        let vp_aux = tmp.path().join("vp-aux.img");
        let mac_root = tmp.path().join("mac-root.raw");
        std::fs::write(&vp_root, vec![0u8; 4096]).unwrap();
        std::fs::write(&vp_aux, vec![0u8; 4096]).unwrap();
        std::fs::write(&mac_root, vec![0u8; 4096]).unwrap();

        {
            let mut imgs = state.images.lock();
            imgs.insert(
                "ios-vphone-v1".to_string(),
                nai_protocol::ImageRecord {
                    name: "ios-vphone-v1".to_string(),
                    backend: nai_protocol::DiskBackendKind::OverlayBd,
                    root_path: vp_root,
                    layers: vec![],
                    layer_refs: vec![],
                    aux_path: Some(vp_aux),
                    aux_digest: None,
                    storage_block_size: None,
                    storage_prefetch: None,
                    startup_manifest_path: None,
                    startup_manifest_digest: None,
                    ecid: Some(0x1234),
                    kernel_path: None,
                    lineage: Default::default(),
                    boot_args: Some("serial=3".to_string()),
                    oci_reference: None,
                    oci_digest: None,
                    devices: nai_protocol::Devices::vphone(),
                    content_version: None,
                    kind: nai_protocol::ImageKind::System,
                    rootfs_fs: Default::default(),
                    machine_type: nai_protocol::MachineType::Vphone600apV1,
                    runtime_config: Default::default(),
                    recommend: None,
                    warm_snapshot_id: None,
                    build_provenance: None,
                    virtual_size: 4096,
                    created_at_unix_ms: 1_700_000_000_000,
                },
            );
            imgs.insert(
                "macos-headless-v1".to_string(),
                nai_protocol::ImageRecord {
                    name: "macos-headless-v1".to_string(),
                    backend: nai_protocol::DiskBackendKind::OverlayBd,
                    root_path: mac_root,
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
                    devices: nai_protocol::Devices::default(),
                    content_version: None,
                    kind: nai_protocol::ImageKind::System,
                    rootfs_fs: Default::default(),
                    machine_type: Default::default(),
                    runtime_config: Default::default(),
                    recommend: None,
                    warm_snapshot_id: None,
                    build_provenance: None,
                    virtual_size: 4096,
                    created_at_unix_ms: 1_700_000_000_000,
                },
            );
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(serve_tcp_listener(listener, Arc::clone(&state)));
        tokio::time::sleep(Duration::from_millis(40)).await;

        let post_vms = |body: Value| async move {
            let bytes = serde_json::to_vec(&body).unwrap();
            let mut stream = tokio::net::TcpStream::connect(api_addr).await.unwrap();
            let req = format!(
                "POST /v1/vms HTTP/1.1
Host: localhost
Content-Type: application/json
Content-Length: {}
Connection: close

",
                bytes.len()
            );
            stream.write_all(req.as_bytes()).await.unwrap();
            stream.write_all(&bytes).await.unwrap();
            let mut out = String::new();
            stream.read_to_string(&mut out).await.unwrap();
            out
        };

        for (vm_id, image_id, size) in [
            ("vm-vp-default", "ios-vphone-v1", None),
            ("vm-vp-explicit", "ios-vphone-v1", Some((1280u32, 800u32))),
            ("vm-mac", "macos-headless-v1", None),
        ] {
            let response = post_vms(json!({"config":{
                "vm_id":vm_id,"name":vm_id,"image_id":image_id,"cpus":2,"memory_mib":2048,
                "disk_backend":"overlay-bd","root_disk":"root.raw","control_sock":"control.sock","dial_sock":"dial.sock"
            },"display_size":size})).await;
            assert!(response.starts_with("HTTP/1.1 201"), "{response}");
            let vms = state.vms.lock();
            let vm = &vms[vm_id].config.vm;
            assert_eq!(
                matches!(
                    vm.machine,
                    nai_protocol::MachineConfig::Vphone600apV1 { .. }
                ),
                image_id == "ios-vphone-v1"
            );
            assert_eq!(
                vm.devices
                    .get(nai_protocol::Device::Display)
                    .and_then(|d| d.width.zip(d.height)),
                size
            );
        }
        state.shutdown.notify_waiters();
        let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;
    }
}
