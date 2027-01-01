//! Line-delimited JSON-RPC 2.0 server over `control.sock` aligned with `nai-vmm`
//! (`status`, `display_info`, `display_subscribe`, `screenshot`,
//! `balloon_set_target`, `pause`, `resume`, `input_*`, and `shutdown`).

use crate::ffi::{save_surface_png, stop_main_runloop, ExportedFrameInfo};
use crate::input::{dispatch_host_input, macos_vk_to_key_name, resolve_norm_coords};
use crate::state::RuntimeState;
use anyhow::Context as _;
use nai_protocol::{RpcRequest, RpcResponse};
use nai_storage::{repoint_lower_layer_json, seal_layer_json, BlockBackend};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::watch;
use tokio::time::{Instant, MissedTickBehavior};

fn build_display_frame_info(state: &RuntimeState) -> Value {
    display_frame_json(state.current_frame_info(), state.screen_scale)
}

fn display_frame_json(fi: ExportedFrameInfo, scale: u32) -> Value {
    let slots = if fi.surface_ids.iter().any(|&s| s != 0) {
        fi.surface_ids
    } else {
        [fi.iosurface_id, 0, 0]
    };
    json!({
        "iosurface_id": fi.iosurface_id,
        "width": fi.width,
        "height": fi.height,
        "scale": scale,
        "scale_factor": scale,
        "frame_seq": fi.frame_seq,
        "epoch": fi.epoch,
        "pts_ns": SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0),
        "active_slot": fi.active_slot,
        "surface_ids": slots,
    })
}

fn build_status_json(state: &RuntimeState) -> Value {
    let fi = state.current_frame_info();
    let (running, paused, balloon) = match state.session.lock().as_ref() {
        Some(s) => (
            s.is_running(),
            s.is_paused(),
            serde_json::to_value(s.balloon_query()).unwrap_or_default(),
        ),
        None => (fi.iosurface_id != 0, false, json!({})),
    };
    json!({
        "vm_id": state.vm_id,
        "machine_type": state.machine_type,
        "running": running,
        "paused": paused,
        "state": if paused {"paused"} else if running {"running"} else {"stopped"},
        "pid": std::process::id(),
        "engine": "nai-vmm-vphone",
        "cpus": state.cpus,
        "memory_mib": state.memory_mib,
        "screen_width": fi.width,
        "screen_height": fi.height,
        "screen_scale": state.screen_scale,
        "screen_ppi": state.screen_ppi,
        "boot_mode": if state.snapshot_ctx.as_ref().is_some_and(|c| c.restored_from_snapshot) { "warm" } else { "cold" },
        "parent_snapshot": state.snapshot_ctx.as_ref().and_then(|c| c.parent_snapshot_id.clone()),
        "iosurface_id": fi.iosurface_id,
        "frame_seq": fi.frame_seq,
        "vmm_init_ms": state.vmm_init_ms,
        "uptime_ms": state.started_at.elapsed().as_secs_f64() * 1000.0,
        "balloon": balloon,
    })
}

/// Probe whether the peer has closed its read side without writing any bytes.
/// Tolerates clients that only half-close their request/write side after
/// sending `display_subscribe`.
fn subscriber_disconnected(wr: &tokio::net::unix::OwnedWriteHalf) -> bool {
    use std::io::ErrorKind::*;
    matches!(
        wr.try_write(&[]).map_err(|err| err.kind()),
        Err(BrokenPipe | NotConnected | ConnectionReset | ConnectionAborted)
    )
}

// Only frame RPCs pin the IOSurfaces. Hold the pin through a screenshot encode,
// the reply write, or the whole subscription (including slow readers).
struct FrameUse<'a>(&'a watch::Sender<usize>);

impl<'a> FrameUse<'a> {
    fn acquire(tx: &'a watch::Sender<usize>) -> Self {
        tx.send_modify(|users| *users += 1);
        Self(tx)
    }
}

impl Drop for FrameUse<'_> {
    fn drop(&mut self) {
        self.0.send_modify(|users| *users -= 1);
    }
}

fn frame_expiry(
    ttl: Duration,
    release: impl Fn() -> bool + Send + 'static,
) -> watch::Sender<usize> {
    let (tx, mut rx) = watch::channel(0usize);
    tokio::spawn(async move {
        let mut armed = false;
        loop {
            tokio::select! {
                changed = rx.changed() => {
                    if changed.is_err() { break; }
                    armed = *rx.borrow_and_update() == 0;
                }
                _ = tokio::time::sleep(ttl), if armed => {
                    // Hold the watch read lock through release so a new export
                    // cannot race expiry. A coalesced use restarts the timeout.
                    let users = rx.borrow();
                    if !users.has_changed() && *users == 0 {
                        armed = !release();
                    }
                }
            }
        }
    });
    tx
}

fn configure_frame_expiry(state: &Arc<RuntimeState>) -> Option<watch::Sender<usize>> {
    // Off by default for clients relying on stable IOSurface IDs after detach.
    let value = std::env::var("NAI_VPHONE_FRAME_IDLE_SECS").ok()?;
    let seconds = value.parse::<u32>().ok()?;
    if seconds == 0 {
        return None;
    }
    let state = Arc::downgrade(state);
    Some(frame_expiry(
        Duration::from_secs(seconds.into()),
        move || {
            let Some(state) = state.upgrade() else {
                return true;
            };
            let Some(mut guard) = state.session.try_lock() else {
                return false;
            };
            if let Some(session) = guard.as_mut() {
                session.release_frame_ring();
            }
            true
        },
    ))
}

// One display bridge per VMM process. Notifications are hints; each reader
// still checks `(epoch, frame_seq)` and skips superseded frames.
static FRAME_READY: tokio::sync::Notify = tokio::sync::Notify::const_new();

extern "C" fn frame_ready(_: u64, _: u32, _: u32, _: *mut std::ffi::c_void) {
    FRAME_READY.notify_waiters();
}

// Keep a steady rate for a continuously updating display. Reset the schedule
// after missing an entire period to avoid catch-up bursts.
fn next_display_tick(due: Instant, now: Instant, tick: Duration) -> Instant {
    if now >= due + tick {
        now + tick
    } else {
        due + tick
    }
}

async fn stream_display_subscribe(
    mut lines: tokio::io::Lines<BufReader<tokio::net::unix::OwnedReadHalf>>,
    mut wr: tokio::net::unix::OwnedWriteHalf,
    state: Arc<RuntimeState>,
    req: RpcRequest,
) {
    let max_fps = req
        .params
        .get("max_fps")
        .and_then(Value::as_u64)
        .unwrap_or(60)
        .clamp(1, 120);
    let tick = Duration::from_nanos(1_000_000_000u64.div_ceil(max_fps));
    let mut ticks = tokio::time::interval_at(Instant::now() + tick, tick);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut last_write = Instant::now();

    let mut pending = None;
    let mut due = Instant::now() + tick;
    let first = state.current_frame_info();
    let mut last = (first.epoch, first.frame_seq);
    let init = display_frame_json(first, state.screen_scale);
    let mut ack = serde_json::to_vec(&RpcResponse::ok(req.id, init.clone())).unwrap_or_default();
    ack.push(b'\n');
    if wr.write_all(&ack).await.is_err() {
        return;
    }

    // Only a live subscription renews the preview priority window. Quiet
    // displays, stalled writers, and disconnected readers let it expire.
    crate::ffi::note_preview();
    if first.frame_seq > 0 {
        let mut ev = serde_json::to_vec(&json!({
            "event": "frame",
            "frame": init,
        }))
        .unwrap_or_default();
        ev.push(b'\n');
        if wr.write_all(&ev).await.is_err() {
            return;
        }
    }

    let mut rd_closed = false;
    loop {
        if let Some(changed) = pending.take() {
            tokio::select! {
                _ = tokio::time::timeout(Duration::from_millis(180), changed) => {
                    if rd_closed && subscriber_disconnected(&wr) {
                        break;
                    }
                    if due > Instant::now() {
                        tokio::time::sleep_until(due).await;
                    }
                    pending = Some(FRAME_READY.notified());
                }
                res = lines.next_line(), if !rd_closed => {
                    match res {
                        Ok(None) | Err(_) => {
                            if subscriber_disconnected(&wr) {
                                break;
                            }
                            rd_closed = true;
                        }
                        Ok(Some(_)) => {}
                    }
                    pending = Some(FRAME_READY.notified());
                    continue;
                }
            }
        } else {
            if last.1 > 0 {
                if let Some(session) = state.session.lock().as_ref() {
                    session.watch_frames(frame_ready);
                    pending = Some(FRAME_READY.notified());
                }
            }
            tokio::select! {
                _ = ticks.tick() => {
                    if rd_closed && subscriber_disconnected(&wr) {
                        break;
                    }
                }
                res = lines.next_line(), if !rd_closed => {
                    match res {
                        Ok(None) | Err(_) => {
                            if subscriber_disconnected(&wr) {
                                break;
                            }
                            rd_closed = true;
                            continue;
                        }
                        Ok(Some(_)) => continue,
                    }
                }
            }
        }
        let sampled = Instant::now();
        let fi = state.current_frame_info();
        let key = (fi.epoch, fi.frame_seq);
        if fi.frame_seq == 0 || key == last {
            if last_write.elapsed() >= Duration::from_secs(1) {
                if subscriber_disconnected(&wr) {
                    break;
                }
                last_write = Instant::now();
            }
            continue;
        }
        if pending.is_some() {
            due = next_display_tick(due, sampled, tick);
        }
        last_write = Instant::now();
        last = key;
        let info = display_frame_json(fi, state.screen_scale);
        let mut ev = serde_json::to_vec(&json!({
            "event": "frame",
            "frame": info,
        }))
        .unwrap_or_default();
        ev.push(b'\n');
        if wr.write_all(&ev).await.is_err() {
            break;
        }
        crate::ffi::note_preview();
    }
}

pub async fn serve_nai_control_sock(listener: UnixListener, state: Arc<RuntimeState>) {
    let expiry = configure_frame_expiry(&state);
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            break;
        };
        let st = Arc::clone(&state);
        let expiry = expiry.clone();
        tokio::spawn(async move {
            let (rd, mut wr) = stream.into_split();
            let mut lines = BufReader::new(rd).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(req) = serde_json::from_str::<RpcRequest>(trimmed) else {
                    let _ = wr
                        .write_all(b"{\"id\":0,\"result\":null,\"error\":{\"code\":-32700,\"message\":\"parse error\"}}\n")
                        .await;
                    continue;
                };
                let _pin = match req.method.as_str() {
                    "display_subscribe" | "display_info" | "screenshot" | "status" => {
                        expiry.as_ref().map(FrameUse::acquire)
                    }
                    _ => None,
                };
                if req.method == "display_subscribe" {
                    stream_display_subscribe(lines, wr, st, req).await;
                    return;
                }
                let resp = handle_nai_rpc(&st, req).await;
                if let Ok(mut raw) = serde_json::to_vec(&resp) {
                    raw.push(b'\n');
                    if wr.write_all(&raw).await.is_err() {
                        break;
                    }
                }
            }
        });
    }
}

fn ok_or_rpc_err(id: u64, res: anyhow::Result<()>) -> RpcResponse {
    match res {
        Ok(()) => RpcResponse::ok(id, json!({ "ok": true })),
        Err(e) => RpcResponse::err(id, -32000, format!("{e:#}")),
    }
}

async fn handle_nai_rpc(state: &Arc<RuntimeState>, req: RpcRequest) -> RpcResponse {
    match req.method.as_str() {
        "network_sync" | "network_update_policy" | "network_stats" => {
            nai_net::network_rpc(&state.nat, req).await
        }
        "status" => RpcResponse::ok(req.id, build_status_json(state)),
        "display_info" => RpcResponse::ok(req.id, build_display_frame_info(state)),
        "screenshot" => {
            let Ok(permit) = Arc::clone(&state.screenshot_permits).acquire_owned().await else {
                return RpcResponse::err(req.id, -32000, "screenshot semaphore closed");
            };
            let out_path = req
                .params
                .get("path")
                .and_then(Value::as_str)
                .map(PathBuf::from)
                .unwrap_or_else(|| state.run_dir.join("screenshot.png"));
            let captured = state
                .session
                .lock()
                .as_ref()
                .map(|s| s.capture_frame_bgra());
            let mock_sid = state.mock_surface_id.load(Ordering::Relaxed);
            let path_for_task = out_path.clone();
            match tokio::task::spawn_blocking(move || {
                let _permit = permit;
                match captured {
                    Some(res) => res?.save_png(&path_for_task),
                    None => save_surface_png(mock_sid, &path_for_task),
                }
            })
            .await
            {
                Ok(Ok((w, h))) => RpcResponse::ok(
                    req.id,
                    json!({
                        "ok": true,
                        "path": out_path.display().to_string(),
                        "width": w,
                        "height": h,
                    }),
                ),
                Ok(Err(e)) => RpcResponse::err(req.id, -32000, format!("screenshot failed: {e:#}")),
                Err(e) => RpcResponse::err(req.id, -32000, format!("screenshot join failed: {e}")),
            }
        }
        "pause" => match state.session.lock().as_ref().map(|s| s.pause()) {
            Some(Ok(())) => RpcResponse::ok(req.id, json!({ "paused": true })),
            Some(Err(e)) => RpcResponse::err(req.id, -32000, format!("{e:#}")),
            None => RpcResponse::err(req.id, -32000, "VMM session not active"),
        },
        "resume" => match state.session.lock().as_ref().map(|s| s.resume()) {
            Some(Ok(())) => RpcResponse::ok(req.id, json!({ "paused": false })),
            Some(Err(e)) => RpcResponse::err(req.id, -32000, format!("{e:#}")),
            None => RpcResponse::err(req.id, -32000, "VMM session not active"),
        },
        "balloon_set_target" => {
            let target_mb = req
                .params
                .get("target_mb")
                .and_then(Value::as_i64)
                .or_else(|| {
                    req.params
                        .get("target_bytes")
                        .and_then(Value::as_i64)
                        .map(|b| b / (1024 * 1024))
                })
                .unwrap_or(0);
            let min_mb = req
                .params
                .get("min_mb")
                .and_then(Value::as_i64)
                .unwrap_or(-1);
            let auto_mode = req
                .params
                .get("auto")
                .and_then(Value::as_bool)
                .map(i32::from)
                .unwrap_or(0);
            let ok = state
                .session
                .lock()
                .as_ref()
                .is_some_and(|s| s.balloon_configure(target_mb, min_mb, auto_mode));
            if ok {
                RpcResponse::ok(req.id, json!({ "ok": true, "target_mb": target_mb }))
            } else {
                RpcResponse::err(req.id, -32000, "balloon_set_target failed")
            }
        }
        "snapshot" => {
            let Some(ref ctx) = state.snapshot_ctx else {
                return RpcResponse::err(
                    req.id,
                    -32000,
                    "snapshot context is not initialized on this VMM instance",
                );
            };
            let Ok(permit) = Arc::clone(&ctx.save_permits).try_acquire_owned() else {
                return RpcResponse::err(req.id, -32000, "snapshot save already in progress");
            };
            let st = Arc::clone(state);
            let params = req.params.clone();
            let res = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let ctx = st.snapshot_ctx.as_ref().expect("snapshot_ctx present");
                crate::snapshot::save_vphone_snapshot_guarded(&st, ctx, &params)
            })
            .await;
            match res {
                Ok(Ok(manifest)) => RpcResponse::ok(
                    req.id,
                    serde_json::to_value(manifest).unwrap_or(Value::Null),
                ),
                Ok(Err(e)) => RpcResponse::err(req.id, -32000, format!("snapshot failed: {e:#}")),
                Err(e) => RpcResponse::err(req.id, -32000, format!("snapshot join failed: {e}")),
            }
        }
        "seal_layer" => {
            let Some(dest_path) = req
                .params
                .get("dest_path")
                .and_then(Value::as_str)
                .map(PathBuf::from)
            else {
                return RpcResponse::err(req.id, -32602, "missing dest_path");
            };
            let compression = req
                .params
                .get("compression")
                .and_then(Value::as_str)
                .map(str::to_string);
            let Some(disk) = state.root_disk.clone().or_else(|| {
                state
                    .snapshot_ctx
                    .as_ref()
                    .map(|c| Arc::clone(&c.root_disk))
            }) else {
                return RpcResponse::err(req.id, -32000, "root_disk backend unavailable");
            };
            let permit = match state.snapshot_ctx.as_ref() {
                Some(ctx) => match Arc::clone(&ctx.save_permits).try_acquire_owned() {
                    Ok(p) => Some(p),
                    Err(_) => {
                        return RpcResponse::err(
                            req.id,
                            -32000,
                            "snapshot or layer seal already in progress",
                        );
                    }
                },
                None => None,
            };
            let st_c = Arc::clone(state);
            let res = tokio::task::spawn_blocking(move || -> anyhow::Result<Value> {
                let _permit = permit;
                let sess_guard = st_c.session.lock();
                let sess = sess_guard.as_ref().context("VMM session is not active")?;
                crate::snapshot::run_while_paused(sess, "seal_layer", |_drv| {
                    seal_layer_json(
                        disk.as_ref() as &dyn BlockBackend,
                        &dest_path,
                        compression.as_deref(),
                    )
                })
            })
            .await;
            match res {
                Ok(Ok(val)) => RpcResponse::ok(req.id, val),
                Ok(Err(e)) => RpcResponse::err(req.id, -32000, format!("seal_layer failed: {e:#}")),
                Err(e) => RpcResponse::err(req.id, -32000, format!("seal_layer join failed: {e}")),
            }
        }
        "repoint_lower_layer" => {
            let Some(old_path) = req
                .params
                .get("old_path")
                .and_then(Value::as_str)
                .map(PathBuf::from)
            else {
                return RpcResponse::err(req.id, -32602, "missing old_path");
            };
            let Some(new_path) = req
                .params
                .get("new_path")
                .and_then(Value::as_str)
                .map(PathBuf::from)
            else {
                return RpcResponse::err(req.id, -32602, "missing new_path");
            };
            let Some(disk) = state
                .root_disk
                .as_ref()
                .or_else(|| state.snapshot_ctx.as_ref().map(|c| &c.root_disk))
            else {
                return RpcResponse::err(req.id, -32000, "root_disk backend unavailable");
            };
            let permit = match state.snapshot_ctx.as_ref() {
                Some(ctx) => match Arc::clone(&ctx.save_permits).try_acquire_owned() {
                    Ok(p) => Some(p),
                    Err(_) => {
                        return RpcResponse::err(
                            req.id,
                            -32000,
                            "snapshot or layer seal already in progress",
                        );
                    }
                },
                None => None,
            };
            let _permit = permit;
            match repoint_lower_layer_json(disk.as_ref() as &dyn BlockBackend, &old_path, &new_path)
            {
                Ok(val) => RpcResponse::ok(req.id, val),
                Err(e) => {
                    RpcResponse::err(req.id, -32000, format!("repoint_lower_layer failed: {e:#}"))
                }
            }
        }
        "input_mouse_button" => {
            let (nx, ny) = resolve_norm_coords(state, &req.params);
            let p = match req
                .params
                .get("pressed")
                .or_else(|| req.params.get("down"))
                .and_then(Value::as_bool)
            {
                Some(down) => {
                    state.mouse_dragging.store(down, Ordering::Relaxed);
                    json!({ "type": "touch", "phase": if down { "down" } else { "up" }, "x": nx, "y": ny })
                }
                None => json!({ "type": "tap", "x": nx, "y": ny }),
            };
            ok_or_rpc_err(req.id, dispatch_host_input(state, &p).await)
        }
        "input_mouse_move" => {
            if !state.mouse_dragging.load(Ordering::Relaxed)
                && req.params.get("down").and_then(Value::as_bool) != Some(true)
            {
                return RpcResponse::ok(req.id, json!({ "ok": true, "ignored": true }));
            }
            let (nx, ny) = resolve_norm_coords(state, &req.params);
            let p = json!({ "type": "touch", "phase": "move", "x": nx, "y": ny });
            ok_or_rpc_err(req.id, dispatch_host_input(state, &p).await)
        }
        "input_mouse_scroll" | "input_scroll_precise" => {
            let dy = req
                .params
                .get("dy_lines")
                .or_else(|| req.params.get("dy"))
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            if dy.abs() < 0.05 {
                return RpcResponse::ok(req.id, json!({ "ok": true }));
            }
            let dir = if dy < 0.0 { "up" } else { "down" };
            let p = json!({ "type": "swipe", "direction": dir, "duration_ms": 120 });
            ok_or_rpc_err(req.id, dispatch_host_input(state, &p).await)
        }
        "input_key" => {
            if req
                .params
                .get("pressed")
                .or_else(|| req.params.get("down"))
                .and_then(Value::as_bool)
                == Some(false)
            {
                return RpcResponse::ok(req.id, json!({ "ok": true }));
            }
            if let Some(vk) = req.params.get("macos_vk").and_then(Value::as_u64) {
                let Some(name) = macos_vk_to_key_name(vk as u16) else {
                    return RpcResponse::ok(req.id, json!({ "ok": true, "ignored": true }));
                };
                return ok_or_rpc_err(
                    req.id,
                    dispatch_host_input(state, &json!({ "type": "key", "name": name })).await,
                );
            }
            let mut p = req.params;
            if let Some(obj) = p.as_object_mut() {
                obj.insert("type".to_string(), json!("key"));
            }
            ok_or_rpc_err(req.id, dispatch_host_input(state, &p).await)
        }
        m @ ("input" | "input_touch" | "input_tap" | "input_click" | "input_swipe"
        | "input_button" | "input_text") => {
            let mut p = req.params;
            if m != "input" {
                let kind = match m {
                    "input_touch" => "touch",
                    "input_swipe" => "swipe",
                    "input_button" => "button",
                    "input_text" => "text",
                    _ => "tap",
                };
                if let Some(obj) = p.as_object_mut() {
                    obj.insert("type".to_string(), json!(kind));
                }
            }
            ok_or_rpc_err(req.id, dispatch_host_input(state, &p).await)
        }
        "shutdown" => {
            // Keep destruction on the main thread, before NBD shutdown.
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(30)).await;
                stop_main_runloop();
            });
            RpcResponse::ok(req.id, json!({ "shutting_down": true }))
        }
        other => RpcResponse::err(req.id, -32601, format!("method not found: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_cadence_absorbs_jitter_and_skips_missed_periods() {
        let tick = Duration::from_millis(16);
        let due = Instant::now() + tick;
        for now in [due - tick / 4, due, due + tick / 3] {
            assert_eq!(next_display_tick(due, now, tick), due + tick);
        }
        for now in [due + tick, due + tick * 12] {
            assert_eq!(next_display_tick(due, now, tick), now + tick);
        }
    }

    #[tokio::test]
    async fn a_frame_wakes_all_armed_viewers_even_during_a_write() {
        let first = FRAME_READY.notified();
        let second = FRAME_READY.notified();
        frame_ready(7, 360, 640, std::ptr::null_mut());
        frame_ready(8, 360, 640, std::ptr::null_mut());
        tokio::time::timeout(Duration::from_secs(1), async {
            first.await;
            second.await;
        })
        .await
        .expect("both armed viewers should see the change before their first poll");
        tokio::select! {
            biased;
            _ = FRAME_READY.notified() => panic!("stale notification"),
            _ = std::future::ready(()) => {}
        }
    }
    use tokio::net::UnixStream;

    #[tokio::test]
    async fn display_subscribe_exits_promptly_on_client_close_with_static_screen() {
        use nai_net::VmUserspaceNat;
        use nai_protocol::MachineType;
        use parking_lot::Mutex;
        use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};
        use std::time::Instant;

        let dir = tempfile::tempdir().unwrap();
        let (server, mut client) = UnixStream::pair().unwrap();
        let (rd, wr) = server.into_split();
        let lines = BufReader::new(rd).lines();
        let state = Arc::new(RuntimeState {
            vm_id: "test-vm-sub".to_string(),
            machine_type: MachineType::Vphone600apV1,
            session: Mutex::new(None),
            nbd_disk: Mutex::new(None),
            root_disk: None,
            snapshot_ctx: None,
            memory_mib: 6144,
            storaged_sock: None,
            run_dir: dir.path().to_path_buf(),
            vsock_sock: dir.path().join("vsock.sock"),
            control_sock: dir.path().join("control.sock"),
            disk_path: dir.path().join("disk.obd"),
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
            screenshot_permits: Arc::new(tokio::sync::Semaphore::new(
                crate::state::MAX_CONCURRENT_SCREENSHOTS,
            )),
            nat: VmUserspaceNat::new(dir.path().join("dial.sock")),
        });
        let req = RpcRequest {
            id: 1,
            method: "display_subscribe".to_string(),
            // Use 1 fps (1000ms tick) so exiting in <100ms proves 0 extra poll ticks.
            params: json!({ "max_fps": 1 }),
        };

        let task = tokio::spawn(stream_display_subscribe(lines, wr, state, req));

        // Read the initial ack line while frame_seq remains 0 (static screen).
        let (client_rd, _client_wr) = client.split();
        let mut client_lines = BufReader::new(client_rd).lines();
        let ack = tokio::time::timeout(Duration::from_millis(200), client_lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(ack.contains("\"frame_seq\":0"), "unexpected ack: {ack}");

        // Drop the client completely; stream_display_subscribe must exit well before the 1s tick.
        drop(client_lines);
        drop(client);
        tokio::time::timeout(Duration::from_millis(100), task)
            .await
            .expect("stream_display_subscribe must exit promptly on peer close")
            .unwrap();
    }

    #[tokio::test]
    async fn probe_detects_disconnect_but_allows_half_close_without_sending_bytes() {
        use tokio::io::AsyncReadExt;
        let (server, mut peer) = tokio::net::UnixStream::pair().unwrap();
        let (_rd, mut wr) = server.into_split();
        wr.writable().await.unwrap();
        assert!(!subscriber_disconnected(&wr));
        peer.shutdown().await.unwrap();
        assert!(!subscriber_disconnected(&wr));
        wr.write_all(b"f").await.unwrap();
        assert_eq!(peer.read_u8().await.unwrap(), b'f');
        drop(peer);
        tokio::time::timeout(Duration::from_secs(2), async {
            while !subscriber_disconnected(&wr) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("a closed subscriber must not keep a static display alive");
    }

    #[tokio::test]
    async fn expiry_waits_for_all_viewers_then_retries_a_busy_session_once() {
        let ttl = Duration::from_millis(20);
        let (events, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let attempts = std::sync::atomic::AtomicUsize::new(0);
        let tx = frame_expiry(ttl, move || {
            let n = attempts.fetch_add(1, Ordering::Relaxed);
            let _ = events.send(n);
            n > 0
        });
        let viewer = FrameUse::acquire(&tx);
        let screenshot = FrameUse::acquire(&tx);
        drop(viewer);
        tokio::time::sleep(ttl * 3).await;
        assert!(rx.try_recv().is_err());
        drop(screenshot);
        tokio::time::timeout(Duration::from_secs(2), async {
            assert_eq!(rx.recv().await, Some(0));
            assert_eq!(rx.recv().await, Some(1));
        })
        .await
        .expect("idle frame ring was never released");
        tokio::time::sleep(ttl * 3).await;
        assert!(rx.try_recv().is_err());
        drop(tx);
        assert_eq!(rx.recv().await, None);
    }

    #[test]
    fn reports_replaced_ring_even_if_frame_sequence_is_unchanged() {
        let mut fi = ExportedFrameInfo::default();
        assert_eq!(display_frame_json(fi, 3)["epoch"], 0);
        fi.iosurface_id = 27;
        fi.frame_seq = 18;
        fi.epoch = 1;
        let first = display_frame_json(fi, 3);
        assert_eq!(first["surface_ids"], json!([27, 0, 0]));
        fi.iosurface_id = 30;
        fi.surface_ids = [29, 30, 31];
        fi.active_slot = 1;
        fi.epoch += 1;
        let next = display_frame_json(fi, 3);
        assert_eq!(next["epoch"], 2);
        assert_eq!(next["frame_seq"], first["frame_seq"]);
        assert_eq!(next["scale_factor"], 3);
        assert_eq!(next["surface_ids"], json!([29, 30, 31]));
        assert_eq!(next["iosurface_id"], next["surface_ids"][1]);
    }

    #[tokio::test]
    async fn screenshot_rpc_waits_for_bounded_permit_before_capturing_frame() {
        use nai_net::VmUserspaceNat;
        use nai_protocol::MachineType;
        use parking_lot::Mutex;
        use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};
        use std::time::Instant;

        let dir = tempfile::tempdir().unwrap();
        let permits = Arc::new(tokio::sync::Semaphore::new(
            crate::state::MAX_CONCURRENT_SCREENSHOTS,
        ));
        let held_1 = Arc::clone(&permits).acquire_owned().await.unwrap();
        let held_2 = Arc::clone(&permits).acquire_owned().await.unwrap();

        let state = Arc::new(RuntimeState {
            vm_id: "test-vm-shot-cap".to_string(),
            machine_type: MachineType::Vphone600apV1,
            session: Mutex::new(None),
            nbd_disk: Mutex::new(None),
            root_disk: None,
            snapshot_ctx: None,
            memory_mib: 6144,
            storaged_sock: None,
            run_dir: dir.path().to_path_buf(),
            vsock_sock: dir.path().join("vsock.sock"),
            control_sock: dir.path().join("control.sock"),
            disk_path: dir.path().join("disk.obd"),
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
            screenshot_permits: permits,
            nat: VmUserspaceNat::new(dir.path().join("dial.sock")),
        });

        let st = Arc::clone(&state);
        let mut shot_task = tokio::spawn(async move {
            handle_nai_rpc(
                &st,
                RpcRequest {
                    id: 7,
                    method: "screenshot".to_string(),
                    params: json!({}),
                },
            )
            .await
        });

        assert!(
            tokio::time::timeout(Duration::from_millis(40), &mut shot_task)
                .await
                .is_err(),
            "screenshot must queue on semaphore before allocating BGRA frame buffer"
        );

        drop(held_1);
        let resp = tokio::time::timeout(Duration::from_secs(1), shot_task)
            .await
            .expect("screenshot must proceed once a permit is freed")
            .unwrap();
        assert!(resp.error.is_some());
        drop(held_2);
    }
}
