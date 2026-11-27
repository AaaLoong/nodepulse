use bytes::Bytes;
use chrono::Utc;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::config::AppConfig;
use crate::cores::ApplyCoordinator;
use crate::db::{CoreGeneration, Database, TrafficBatchInput, TrafficPoint};

/// Confirmed hard constraint (SPEC v0.2 / v0.3): 3-second collection interval.
pub const COLLECTION_INTERVAL_SECS: u64 = 3;
const POLL_TIMEOUT_MS: u64 = 2500;
const STALE_SOURCE_THRESHOLD_SECS: i64 = 15;
const MAX_HTTP_BODY_BYTES: usize = 2 * 1024 * 1024; // 2 MiB safety cap

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SourceHealth {
    pub source: String,
    pub last_started_at: i64,
    pub last_finished_at: i64,
    pub last_success_at: i64,
    pub consecutive_failures: u32,
    pub last_error: String,
    pub degraded: bool,
    pub in_flight_skipped: u64,
    #[serde(default)]
    pub latency_ms: u64,
    #[serde(default)]
    pub status: String, // "ok" | "degraded" | "stale" | "unknown_generation" | "idle"
    #[serde(default)]
    pub gap_since: i64,
    #[serde(default)]
    pub error_code: String,
    #[serde(default)]
    pub core_generation: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SystemMetrics {
    pub cpu_percent: f64,
    pub mem_used_mb: f64,
    pub mem_total_mb: f64,
    /// Host NIC bytes/sec (independent of proxy billing bytes per SPEC TRA-02)
    pub live_up_bps: f64,
    pub live_down_bps: f64,
    /// Proxy billed user bytes/sec (Xray + Hysteria2 combined)
    pub proxy_up_bps: f64,
    pub proxy_down_bps: f64,
    pub uptime_secs: u64,
    pub poll_interval_secs: u64,
    pub collector_degraded: bool,
    pub sources: Vec<SourceHealth>,
    /// Legacy compatibility map populated ONLY with real HY2 online user counts (NEVER fake 0s for Xray)
    pub online_users: HashMap<String, i64>,
    #[serde(default)]
    pub hy2_online_users: HashMap<String, i64>,
    #[serde(default)]
    pub hy2_online_available: bool,
    /// Xray StatsService does not provide per-user online connection count
    #[serde(default)]
    pub xray_online_supported: bool,
    #[serde(default)]
    pub xray_online_unavailable_reason: String,
}

#[derive(Clone, Default)]
pub struct LiveTelemetry {
    pub inner: Arc<RwLock<SystemMetrics>>,
}

impl LiveTelemetry {
    pub fn snapshot(&self) -> SystemMetrics {
        self.inner.read().unwrap().clone()
    }
    pub fn update(&self, m: SystemMetrics) {
        *self.inner.write().unwrap() = m;
    }
}

fn read_cpu_totals() -> Option<(u64, u64)> {
    let raw = fs::read_to_string("/proc/stat").ok()?;
    let line = raw.lines().next()?;
    let nums: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|s| s.parse::<u64>().ok())
        .collect();
    if nums.len() < 4 {
        return None;
    }
    let idle = nums[3] + nums.get(4).copied().unwrap_or(0);
    let total: u64 = nums.iter().sum();
    Some((idle, total))
}

fn read_mem_mb() -> (f64, f64) {
    let Ok(raw) = fs::read_to_string("/proc/meminfo") else {
        return (0.0, 0.0);
    };
    let mut total_kb = 0.0_f64;
    let mut avail_kb = 0.0_f64;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0.0);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kb = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0.0);
        }
    }
    let used = (total_kb - avail_kb).max(0.0) / 1024.0;
    (used, total_kb / 1024.0)
}

fn read_uptime_secs() -> u64 {
    fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .map(|f| f as u64)
        .unwrap_or(0)
}

fn read_nic_bytes() -> Option<(u64, u64)> {
    let raw = fs::read_to_string("/proc/net/dev").ok()?;
    let mut rx_total = 0u64;
    let mut tx_total = 0u64;
    for line in raw.lines().skip(2) {
        let Some((iface, rest)) = line.split_once(':') else {
            continue;
        };
        let iface = iface.trim();
        if iface == "lo"
            || iface.starts_with("docker")
            || iface.starts_with("br-")
            || iface.starts_with("veth")
        {
            continue;
        }
        let cols: Vec<u64> = rest
            .split_whitespace()
            .filter_map(|s| s.parse::<u64>().ok())
            .collect();
        if cols.len() >= 9 {
            rx_total = rx_total.saturating_add(cols[0]);
            tx_total = tx_total.saturating_add(cols[8]);
        }
    }
    Some((tx_total, rx_total))
}

#[derive(Debug, Default, Clone)]
pub struct XrayStatsReading {
    pub users: HashMap<String, (i64, i64)>,
    pub inbounds: HashMap<String, (i64, i64)>,
}

/// Spawn a subprocess with `kill_on_drop(true)` and explicitly `kill().await` + `wait().await`
/// on timeout so timed-out child processes are always terminated and reaped (B02.7).
pub(crate) async fn run_command_with_reap_timeout(
    mut cmd: Command,
    timeout: Duration,
    label: &str,
) -> Result<std::process::Output, String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("{} exec error: {}", label, e))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let wait_and_drain = async {
        let read_stdout = async move {
            let mut buf = Vec::new();
            if let Some(out) = stdout_pipe {
                let _ = out
                    .take(MAX_HTTP_BODY_BYTES as u64)
                    .read_to_end(&mut buf)
                    .await;
            }
            buf
        };
        let read_stderr = async move {
            let mut buf = Vec::new();
            if let Some(err) = stderr_pipe {
                let _ = err.take(64 * 1024).read_to_end(&mut buf).await;
            }
            buf
        };
        let (status_res, stdout, stderr) = tokio::join!(child.wait(), read_stdout, read_stderr);
        (status_res, stdout, stderr)
    };

    match tokio::time::timeout(timeout, wait_and_drain).await {
        Ok((status_res, stdout, stderr)) => {
            let status = status_res.map_err(|e| format!("{} wait error: {}", label, e))?;
            Ok(std::process::Output {
                status,
                stdout,
                stderr,
            })
        }
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            Err(format!("{} timed out after {}ms", label, timeout.as_millis()))
        }
    }
}

pub(crate) async fn poll_xray_stats_with_timeout(
    cfg: &AppConfig,
    timeout: Duration,
) -> Result<XrayStatsReading, String> {
    let mut cmd = Command::new(&cfg.xray_bin);
    cmd.args([
        "api",
        "statsquery",
        "--server",
        &cfg.xray_api_addr,
        "--pattern",
        "",
    ]);

    let out = run_command_with_reap_timeout(cmd, timeout, "xray statsquery").await?;

    if !out.status.success() {
        return Err(format!(
            "xray statsquery exited {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }

    let val: Value = serde_json::from_slice(&out.stdout)
        .map_err(|e| format!("xray statsquery invalid json: {}", e))?;
    let mut reading = XrayStatsReading::default();
    let Some(arr) = val.get("stat").and_then(|v| v.as_array()) else {
        return Ok(reading);
    };

    for item in arr {
        let Some(name) = item.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let bytes = item
            .get("value")
            .and_then(|v| {
                v.as_i64()
                    .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
            })
            .unwrap_or(0);
        if bytes <= 0 {
            continue;
        }
        let parts: Vec<&str> = name.split(">>>").collect();
        if parts.len() == 4 && parts[2] == "traffic" {
            if parts[0] == "user" {
                let entry = reading.users.entry(parts[1].to_string()).or_insert((0, 0));
                if parts[3] == "uplink" {
                    entry.0 += bytes;
                } else if parts[3] == "downlink" {
                    entry.1 += bytes;
                }
            } else if parts[0] == "inbound" && parts[1] != "api" {
                let entry = reading.inbounds.entry(parts[1].to_string()).or_insert((0, 0));
                if parts[3] == "uplink" {
                    entry.0 += bytes;
                } else if parts[3] == "downlink" {
                    entry.1 += bytes;
                }
            }
        }
    }
    Ok(reading)
}

/// Non-destructive Xray statsquery reading BOTH user>>> and inbound>>> counters with timeout (TRA-01, F08, B02.7).
pub async fn poll_xray_stats(cfg: &AppConfig) -> Result<XrayStatsReading, String> {
    poll_xray_stats_with_timeout(cfg, Duration::from_millis(POLL_TIMEOUT_MS)).await
}

/// Standards-compliant HTTP/1.1 client over hyper supporting Transfer-Encoding: chunked,
/// Content-Length, HTTP status checking, timeout, and 2 MiB body cap (fixes F09).
async fn http1_local_request(
    addr: &str,
    method: Method,
    path: &str,
    auth_secret: &str,
    body_bytes: Option<Vec<u8>>,
) -> Result<(StatusCode, Bytes), String> {
    let stream =
        tokio::time::timeout(Duration::from_millis(POLL_TIMEOUT_MS), TcpStream::connect(addr))
            .await
            .map_err(|_| format!("connect to {} timed out", addr))?
            .map_err(|e| format!("connect to {} failed: {}", addr, e))?;

    let io = TokioIo::new(stream);
    let (mut sender, conn) = tokio::time::timeout(
        Duration::from_millis(POLL_TIMEOUT_MS),
        http1::handshake(io),
    )
    .await
    .map_err(|_| "http1 handshake timed out".to_string())?
    .map_err(|e| format!("http1 handshake failed: {}", e))?;

    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("host", addr)
        .header("connection", "close");
    if !auth_secret.is_empty() {
        builder = builder.header("authorization", auth_secret);
    }
    let body = if let Some(b) = body_bytes {
        builder = builder.header("content-type", "application/json");
        Full::new(Bytes::from(b))
    } else {
        Full::new(Bytes::new())
    };
    let req = builder
        .body(body)
        .map_err(|e| format!("build http request failed: {}", e))?;

    let resp = tokio::time::timeout(
        Duration::from_millis(POLL_TIMEOUT_MS),
        sender.send_request(req),
    )
    .await
    .map_err(|_| format!("http request {} timed out", path))?
    .map_err(|e| format!("http request {} failed: {}", path, e))?;

    let status = resp.status();
    let limited = Limited::new(resp.into_body(), MAX_HTTP_BODY_BYTES);
    let collected = tokio::time::timeout(Duration::from_millis(POLL_TIMEOUT_MS), limited.collect())
        .await
        .map_err(|_| format!("http body read {} timed out", path))?
        .map_err(|e| format!("http body read {} failed (or exceeded limit): {}", path, e))?;

    Ok((status, collected.to_bytes()))
}

/// Non-destructive Hysteria2 Traffic Stats API GET /traffic (NO clear=1; checkpoint-based delta, fixes F09).
pub async fn poll_hysteria_stats(
    addr: &str,
    secret: &str,
) -> Result<HashMap<String, (i64, i64)>, String> {
    let (status, bytes) =
        http1_local_request(addr, Method::GET, "/traffic", secret, None).await?;
    if !status.is_success() {
        return Err(format!("hysteria /traffic returned HTTP {}", status));
    }
    let val: Value = serde_json::from_slice(&bytes)
        .map_err(|e| format!("hysteria /traffic invalid json: {}", e))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "hysteria /traffic response is not a JSON object".to_string())?;
    let mut map = HashMap::new();
    for (user, stats) in obj {
        let tx = stats.get("tx").and_then(|v| v.as_i64()).unwrap_or(0);
        let rx = stats.get("rx").and_then(|v| v.as_i64()).unwrap_or(0);
        if tx > 0 || rx > 0 {
            // Verified empirically on Hysteria v2.14.0: tx = client upload, rx = client download
            map.insert(user.clone(), (tx, rx));
        }
    }
    Ok(map)
}

pub async fn poll_hysteria_online(addr: &str, secret: &str) -> Result<HashMap<String, i64>, String> {
    let (status, bytes) =
        http1_local_request(addr, Method::GET, "/online", secret, None).await?;
    if !status.is_success() {
        return Err(format!("hysteria /online returned HTTP {}", status));
    }
    let val: Value = serde_json::from_slice(&bytes)
        .map_err(|e| format!("hysteria /online invalid json: {}", e))?;
    let mut map = HashMap::new();
    if let Some(obj) = val.as_object() {
        for (k, v) in obj {
            if let Some(cnt) = v.as_i64() {
                if cnt > 0 {
                    map.insert(k.clone(), cnt);
                }
            }
        }
    }
    Ok(map)
}

pub async fn kick_hysteria_users(
    addr: &str,
    secret: &str,
    user_ids: &[String],
) -> Result<(), String> {
    if user_ids.is_empty() {
        return Ok(());
    }
    let payload = serde_json::to_vec(user_ids).map_err(|e| e.to_string())?;
    let (status, _) =
        http1_local_request(addr, Method::POST, "/kick", secret, Some(payload)).await?;
    if !status.is_success() {
        return Err(format!("hysteria /kick returned HTTP {}", status));
    }
    Ok(())
}

/// Flush pending Xray + Hysteria2 counters into SQLite before planned core restarts (SPEC CFG-03).
/// NOTE: Called by `ApplyCoordinator` while holding `apply_lock` (and possibly `Acquire()` write
/// barrier), so this function MUST NOT acquire `enter_mutation()` (which would violate lock order).
/// It snapshots `data_epoch` before polling and commits with `commit_traffic_batch_for_epoch`.
pub async fn flush_before_restart(
    cfg: &AppConfig,
    db: &Database,
    coordinator: &ApplyCoordinator,
) {
    if cfg.dry_run {
        return;
    }
    let now = Utc::now().timestamp();
    let sample_epoch = db.get_data_epoch().ok();
    let gen_before = coordinator.service_generation("xray");
    if let Ok(reading) = poll_xray_stats(cfg).await {
        let gen_after = coordinator.service_generation("xray");
        if gen_before == gen_after && CoreGeneration::parse(&gen_after).is_some() {
            let _ = db.commit_traffic_batch_for_epoch(
                &TrafficBatchInput {
                    batch_id: format!("flush-xray-{}", Uuid::new_v4().simple()),
                    source: "xray".into(),
                    protocol: "vless-reality".into(),
                    core_generation: gen_after,
                    now_ts: now,
                    tz_offset_secs: cfg.business_tz_offset_secs,
                    user_readings: reading.users,
                    inbound_readings: reading.inbounds,
                    cumulative: true,
                    default_inbound_tag: None,
                },
                sample_epoch,
            );
        }
    }
    if let Some((tag, secret)) = find_hy2_inbound_meta(db) {
        let sample_epoch = db.get_data_epoch().ok();
        let gen_before = coordinator.service_generation("hysteria-server");
        if let Ok(users) = poll_hysteria_stats(&cfg.hysteria_stats_addr, &secret).await {
            let gen_after = coordinator.service_generation("hysteria-server");
            if gen_before == gen_after && CoreGeneration::parse(&gen_after).is_some() {
                let _ = db.commit_traffic_batch_for_epoch(
                    &TrafficBatchInput {
                        batch_id: format!("flush-hy2-{}", Uuid::new_v4().simple()),
                        source: "hysteria2".into(),
                        protocol: "hysteria2".into(),
                        core_generation: gen_after,
                        now_ts: now,
                        tz_offset_secs: cfg.business_tz_offset_secs,
                        user_readings: users,
                        inbound_readings: HashMap::new(),
                        cumulative: true,
                        default_inbound_tag: Some(tag),
                    },
                    sample_epoch,
                );
            }
        }
    }
}

fn find_hy2_inbound_meta(db: &Database) -> Option<(String, String)> {
    let ib = db
        .list_inbounds()
        .ok()?
        .into_iter()
        .find(|i| i.enabled && i.protocol == "hysteria2")?;

    // Mirror `render_hysteria_config_for_clients`: when zero effective active HY2 clients exist,
    // `hysteria-server` is intentionally stopped (target=stopped), so collector reports idle
    // instead of raising false degraded alerts.
    let now = Utc::now().timestamp();
    let users = db.list_users().unwrap_or_default();
    let clients = db.list_clients(false).unwrap_or_default();
    let has_active = if !clients.is_empty() {
        let user_map: HashMap<i64, &crate::db::User> = users.iter().map(|u| (u.id, u)).collect();
        let grants = db.list_all_client_grants().unwrap_or_default();
        clients.iter().any(|c| {
            c.protocol == "hysteria2"
                && !c.hy2_password.trim().is_empty()
                && user_map
                    .get(&c.user_id)
                    .map(|u| c.is_effective_active(u, now))
                    .unwrap_or(false)
                && grants
                    .get(&c.id)
                    .map(|ids| ids.contains(&ib.id))
                    .unwrap_or(false)
        })
    } else {
        let grants = db.list_all_grants().unwrap_or_default();
        users.iter().any(|u| {
            u.is_active(now)
                && !u.hy2_password.trim().is_empty()
                && crate::cores::user_allowed_inbound(Some(&grants), u.id, ib.id)
        })
    };
    if !has_active {
        return None;
    }

    let secret = serde_json::from_str::<Value>(&ib.settings_json)
        .ok()
        .and_then(|v| {
            v.get("stats_secret")
                .and_then(|s| s.as_str())
                .map(String::from)
        })
        .unwrap_or_default();
    Some((ib.tag, secret))
}

fn classify_error_code(err: &str) -> &'static str {
    let low = err.to_ascii_lowercase();
    if low.contains("timed out") {
        "POLL_TIMEOUT"
    } else if low.contains("stale traffic batch") {
        "STALE_EPOCH"
    } else if low.contains("db commit failed") {
        "DB_COMMIT_FAILED"
    } else if low.contains("invalid json") || low.contains("not a json object") {
        "INVALID_RESPONSE"
    } else if low.contains("returned http") {
        "HTTP_ERROR"
    } else if low.contains("exec error") {
        "EXEC_ERROR"
    } else {
        "POLL_ERROR"
    }
}

fn update_source_health_ok(
    h: &mut SourceHealth,
    db: &Database,
    started: i64,
    finished: i64,
    latency_ms: u64,
    core_gen: &str,
) {
    let first_success = h.last_success_at == 0;
    let was_degraded = h.degraded || h.gap_since > 0;
    h.last_started_at = started;
    h.last_finished_at = finished;
    h.last_success_at = finished;
    h.consecutive_failures = 0;
    h.last_error.clear();
    h.degraded = false;
    h.latency_ms = latency_ms;
    h.status = "ok".to_string();
    h.gap_since = 0;
    h.error_code.clear();
    if !core_gen.is_empty() {
        h.core_generation = core_gen.to_string();
    }
    if was_degraded || first_success {
        let _ = db.close_collector_gaps(&h.source, finished);
        let dedup_key = format!("collector_degraded_{}", h.source);
        // B10: resolve_alert transactionally enqueues recovery event into alert_outbox
        let _ = db.resolve_alert(&dedup_key);
    }
}

fn update_source_health_err(
    h: &mut SourceHealth,
    db: &Database,
    started: i64,
    finished: i64,
    latency_ms: u64,
    err: String,
    core_gen: &str,
    force_status: Option<&str>,
    force_code: Option<&str>,
) {
    let was_degraded = h.degraded;
    h.last_started_at = started;
    h.last_finished_at = finished;
    h.latency_ms = latency_ms;
    h.consecutive_failures = h.consecutive_failures.saturating_add(1);
    h.last_error = err.clone();
    h.error_code = force_code
        .map(String::from)
        .unwrap_or_else(|| classify_error_code(&err).to_string());
    if !core_gen.is_empty() {
        h.core_generation = core_gen.to_string();
    }
    h.status = force_status
        .map(String::from)
        .unwrap_or_else(|| {
            if h.consecutive_failures >= 2 {
                "degraded".to_string()
            } else {
                "stale".to_string()
            }
        });

    // SPEC D02 / B02: degraded after >= 2 consecutive cycles; unknown_generation also opens gap
    if h.consecutive_failures >= 2 || force_status == Some("unknown_generation") {
        if h.consecutive_failures >= 2 {
            h.degraded = true;
        }
        if h.gap_since == 0 {
            h.gap_since = started;
            let _ = db.record_collector_gap(&h.source, started, &err, h.last_success_at);
        }
        if h.degraded {
            let dedup_key = format!("collector_degraded_{}", h.source);
            let msg = format!(
                "采集源 {} 连续 {} 次异常 [{}]: {}",
                h.source, h.consecutive_failures, h.error_code, err
            );
            // B10: raise_alert transactionally writes alert_outbox (never bypasses persistent queue)
            let _ = db.raise_alert(&dedup_key, "warn", "collector", &msg);
        }
    } else if !was_degraded && h.gap_since == 0 && force_code == Some("GENERATION_CHANGED") {
        h.gap_since = started;
        let _ = db.record_collector_gap(&h.source, started, &err, h.last_success_at);
    }
}

pub(crate) trait CollectorPollDriver: Send + Sync {
    fn poll_xray(
        &self,
        cfg: AppConfig,
    ) -> Pin<Box<dyn Future<Output = Result<XrayStatsReading, String>> + Send>>;
    fn poll_hy2_stats(
        &self,
        addr: String,
        secret: String,
    ) -> Pin<Box<dyn Future<Output = Result<HashMap<String, (i64, i64)>, String>> + Send>>;
    fn poll_hy2_online(
        &self,
        addr: String,
        secret: String,
    ) -> Pin<Box<dyn Future<Output = Result<HashMap<String, i64>, String>> + Send>>;
    fn run_apply(
        &self,
        cfg: AppConfig,
        db: Database,
        coordinator: ApplyCoordinator,
        trigger: String,
        req_id: String,
    ) -> Pin<Box<dyn Future<Output = bool> + Send>>;
    fn should_poll_cores(&self, cfg: &AppConfig) -> bool;
    fn stale_threshold_secs(&self) -> i64 {
        STALE_SOURCE_THRESHOLD_SECS
    }
    fn reset_check_interval_secs(&self) -> i64 {
        30
    }
}

struct ProdCollectorDriver;

impl CollectorPollDriver for ProdCollectorDriver {
    fn poll_xray(
        &self,
        cfg: AppConfig,
    ) -> Pin<Box<dyn Future<Output = Result<XrayStatsReading, String>> + Send>> {
        Box::pin(async move { poll_xray_stats(&cfg).await })
    }

    fn poll_hy2_stats(
        &self,
        addr: String,
        secret: String,
    ) -> Pin<Box<dyn Future<Output = Result<HashMap<String, (i64, i64)>, String>> + Send>> {
        Box::pin(async move { poll_hysteria_stats(&addr, &secret).await })
    }

    fn poll_hy2_online(
        &self,
        addr: String,
        secret: String,
    ) -> Pin<Box<dyn Future<Output = Result<HashMap<String, i64>, String>> + Send>> {
        Box::pin(async move { poll_hysteria_online(&addr, &secret).await })
    }

    fn run_apply(
        &self,
        cfg: AppConfig,
        db: Database,
        coordinator: ApplyCoordinator,
        trigger: String,
        req_id: String,
    ) -> Pin<Box<dyn Future<Output = bool> + Send>> {
        Box::pin(async move {
            coordinator
                .apply_from_db(&cfg, &db, &trigger, &req_id, true, false)
                .await
                .ok
        })
    }

    fn should_poll_cores(&self, cfg: &AppConfig) -> bool {
        !cfg.dry_run
    }
}

#[derive(Default)]
struct PendingBucketDelta {
    up: i64,
    down: i64,
    gap: bool,
}

fn publish_telemetry_snapshot(
    telemetry: &LiveTelemetry,
    cpu_pct: f64,
    mem_used_mb: f64,
    mem_total_mb: f64,
    nic_up_bps: f64,
    nic_down_bps: f64,
    proxy_up_bps: f64,
    proxy_down_bps: f64,
    xray_health: &Arc<RwLock<SourceHealth>>,
    hy2_health: &Arc<RwLock<SourceHealth>>,
    sys_health: &Arc<RwLock<SourceHealth>>,
    hy2_online: &Arc<RwLock<(bool, HashMap<String, i64>)>>,
    now: i64,
    dry_run: bool,
    stale_threshold: i64,
) {
    let mut xh = xray_health.read().unwrap().clone();
    let mut hh = hy2_health.read().unwrap().clone();
    let sh = sys_health.read().unwrap().clone();

    if !dry_run {
        for h in [&mut xh, &mut hh] {
            if h.status == "ok" && h.last_success_at > 0 && (now - h.last_success_at) > stale_threshold
            {
                h.status = "stale".to_string();
            }
        }
    }

    let collector_degraded = xh.degraded || hh.degraded;
    let (hy2_online_available, hy2_map) = hy2_online.read().unwrap().clone();

    telemetry.update(SystemMetrics {
        cpu_percent: (cpu_pct * 10.0).round() / 10.0,
        mem_used_mb: (mem_used_mb * 10.0).round() / 10.0,
        mem_total_mb: (mem_total_mb * 10.0).round() / 10.0,
        live_up_bps: nic_up_bps,
        live_down_bps: nic_down_bps,
        proxy_up_bps,
        proxy_down_bps,
        uptime_secs: read_uptime_secs(),
        poll_interval_secs: COLLECTION_INTERVAL_SECS,
        collector_degraded,
        sources: vec![xh, hh, sh],
        // online_users ONLY reflects real HY2 connections (never fabricated 0s for Xray!)
        online_users: hy2_map.clone(),
        hy2_online_users: hy2_map,
        hy2_online_available,
        xray_online_supported: false,
        xray_online_unavailable_reason: "xray_statsquery_no_per_user_online_count".to_string(),
    });
}

pub fn spawn_collector(
    cfg: AppConfig,
    db: Database,
    telemetry: LiveTelemetry,
    coordinator: ApplyCoordinator,
) {
    let driver: Arc<dyn CollectorPollDriver> = Arc::new(ProdCollectorDriver);
    tokio::spawn(async move {
        run_collector_loop(
            cfg,
            db,
            telemetry,
            coordinator,
            Duration::from_secs(COLLECTION_INTERVAL_SECS),
            None,
            driver,
        )
        .await;
    });
}

pub(crate) async fn run_collector_loop(
    cfg: AppConfig,
    db: Database,
    telemetry: LiveTelemetry,
    coordinator: ApplyCoordinator,
    tick_interval: Duration,
    max_ticks: Option<usize>,
    driver: Arc<dyn CollectorPollDriver>,
) {
    let mut prev_cpu = read_cpu_totals();
    let mut prev_nic = read_nic_bytes();
    let mut prev_tick_instant = Instant::now();

    let xray_busy = Arc::new(AtomicBool::new(false));
    let hy2_busy = Arc::new(AtomicBool::new(false));
    let reset_busy = Arc::new(AtomicBool::new(false));
    let maint_busy = Arc::new(AtomicBool::new(false));

    let init_status = if driver.should_poll_cores(&cfg) {
        "stale".to_string()
    } else {
        "idle".to_string()
    };

    let xray_health = Arc::new(RwLock::new(SourceHealth {
        source: "xray".into(),
        status: init_status.clone(),
        ..Default::default()
    }));
    let hy2_health = Arc::new(RwLock::new(SourceHealth {
        source: "hysteria2".into(),
        status: init_status,
        ..Default::default()
    }));
    let sys_health = Arc::new(RwLock::new(SourceHealth {
        source: "system".into(),
        status: "ok".into(),
        ..Default::default()
    }));

    let pending_bucket = Arc::new(StdMutex::new(PendingBucketDelta::default()));
    let latest_xray_bps = Arc::new(RwLock::new((0.0_f64, 0.0_f64)));
    let latest_hy2_bps = Arc::new(RwLock::new((0.0_f64, 0.0_f64)));
    let last_xray_commit_inst = Arc::new(StdMutex::new(Instant::now()));
    let last_hy2_commit_inst = Arc::new(StdMutex::new(Instant::now()));
    let latest_hy2_online = Arc::new(RwLock::new((false, HashMap::<String, i64>::new())));

    // Startup periodic auto-reset catch-up (USR-03) guarded by Level 1 mutation barrier (Supervisor Check 001).
    {
        let mut_guard = coordinator.enter_mutation().await;
        let _ = crate::reset::run_due_auto_resets(
            &db,
            Utc::now().timestamp(),
            cfg.business_tz_offset_secs,
        );
        drop(mut_guard);
    }

    // Decoupled bounded apply worker (B02.7): `needs_config_sync` + `apply_from_db` NEVER run in the 3s loop!
    let (apply_tx, mut apply_rx) = mpsc::channel::<()>(1);
    if driver.should_poll_cores(&cfg) {
        let cfg_w = cfg.clone();
        let db_w = db.clone();
        let coord_w = coordinator.clone();
        let driver_w = driver.clone();
        tokio::spawn(async move {
            let _ = driver_w
                .run_apply(
                    cfg_w.clone(),
                    db_w.clone(),
                    coord_w.clone(),
                    "startup-reconcile".to_string(),
                    format!("startup-{}", Uuid::new_v4().simple()),
                )
                .await;

            let mut retry_backoff_secs: u64 = 0;
            let mut next_retry_at: Option<Instant> = None;

            while apply_rx.recv().await.is_some() {
                if let Some(t) = next_retry_at {
                    if Instant::now() < t {
                        continue;
                    }
                }
                if needs_config_sync(&cfg_w, &db_w, &coord_w) {
                    let ok = driver_w
                        .run_apply(
                            cfg_w.clone(),
                            db_w.clone(),
                            coord_w.clone(),
                            "collector-enforce".to_string(),
                            format!("col-{}", Uuid::new_v4().simple()),
                        )
                        .await;
                    if ok {
                        retry_backoff_secs = 0;
                        next_retry_at = None;
                    } else {
                        retry_backoff_secs = if retry_backoff_secs == 0 {
                            3
                        } else {
                            (retry_backoff_secs * 2).min(12)
                        };
                        next_retry_at =
                            Some(Instant::now() + Duration::from_secs(retry_backoff_secs));
                    }
                }
            }
        });
    }

    let mut last_reset_check_ts: i64 = Utc::now().timestamp();
    let mut last_access_cleanup_ts: i64 = Utc::now().timestamp();
    let mut last_disk_check_ts: i64 = Utc::now().timestamp();

    let mut ticker = tokio::time::interval(tick_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut tick_count: usize = 0;
    loop {
        ticker.tick().await;
        tick_count += 1;
        if let Some(limit) = max_ticks {
            if tick_count > limit {
                break;
            }
        }

        let now = Utc::now().timestamp();
        let now_inst = Instant::now();
        let elapsed_secs = now_inst
            .duration_since(prev_tick_instant)
            .as_secs_f64()
            .max(0.05);
        prev_tick_instant = now_inst;

        // 1. System CPU / RAM / NIC live bandwidth (fast non-blocking local reads)
        let sys_start = Instant::now();
        let cur_cpu = read_cpu_totals();
        let cpu_pct = match (prev_cpu, cur_cpu) {
            (Some((pi, pt)), Some((ci, ct))) if ct > pt => {
                let dt = (ct - pt) as f64;
                let di = ci.saturating_sub(pi) as f64;
                ((dt - di) / dt * 100.0).clamp(0.0, 100.0)
            }
            _ => 0.0,
        };
        prev_cpu = cur_cpu;

        let cur_nic = read_nic_bytes();
        let (nic_up_bps, nic_down_bps) = match (prev_nic, cur_nic) {
            (Some((ptx, prx)), Some((ctx, crx))) => {
                let dtx = ctx.saturating_sub(ptx) as f64;
                let drx = crx.saturating_sub(prx) as f64;
                (dtx * 8.0 / elapsed_secs, drx * 8.0 / elapsed_secs)
            }
            _ => (0.0, 0.0),
        };
        prev_nic = cur_nic;
        {
            let mut sh = sys_health.write().unwrap();
            update_source_health_ok(
                &mut sh,
                &db,
                now,
                Utc::now().timestamp(),
                sys_start.elapsed().as_millis() as u64,
                "host",
            );
        }

        // 2. Independent, non-blocking per-source async tasks (max 1 in-flight per source; slow source NEVER stalls others)
        if driver.should_poll_cores(&cfg) {
            // 2a. Xray independent task
            if xray_busy
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                xray_health.write().unwrap().in_flight_skipped += 1;
            } else {
                let cfg_c = cfg.clone();
                let db_c = db.clone();
                let coord_c = coordinator.clone();
                let xh_c = xray_health.clone();
                let busy_c = xray_busy.clone();
                let driver_c = driver.clone();
                let pending_c = pending_bucket.clone();
                let rate_c = latest_xray_bps.clone();
                let last_inst_c = last_xray_commit_inst.clone();
                tokio::spawn(async move {
                    let started = Utc::now().timestamp();
                    let t0 = Instant::now();
                    let sample_epoch = db_c.get_data_epoch().unwrap_or(1);
                    let gen_before = coord_c.service_generation("xray");
                    let res = driver_c.poll_xray(cfg_c.clone()).await;
                    let gen_after = coord_c.service_generation("xray");
                    let finished = Utc::now().timestamp();
                    let latency_ms = t0.elapsed().as_millis() as u64;

                    match res {
                        Ok(reading) => {
                            if gen_before != gen_after {
                                pending_c.lock().unwrap().gap = true;
                                update_source_health_err(
                                    &mut xh_c.write().unwrap(),
                                    &db_c,
                                    started,
                                    finished,
                                    latency_ms,
                                    "core generation changed during poll; discarded ambiguous reading".to_string(),
                                    &gen_after,
                                    Some("stale"),
                                    Some("GENERATION_CHANGED"),
                                );
                            } else if CoreGeneration::parse(&gen_after).is_none() {
                                pending_c.lock().unwrap().gap = true;
                                update_source_health_err(
                                    &mut xh_c.write().unwrap(),
                                    &db_c,
                                    started,
                                    finished,
                                    latency_ms,
                                    format!("unconfirmed core generation '{}'; isolated reading", gen_after),
                                    &gen_after,
                                    Some("unknown_generation"),
                                    Some("UNKNOWN_GENERATION"),
                                );
                            } else {
                                let mut_guard = coord_c.enter_mutation().await;
                                let commit_res = db_c.commit_traffic_batch_for_epoch(
                                    &TrafficBatchInput {
                                        batch_id: format!(
                                            "xray-{}-{}",
                                            finished,
                                            Uuid::new_v4().simple()
                                        ),
                                        source: "xray".into(),
                                        protocol: "vless-reality".into(),
                                        core_generation: gen_after.clone(),
                                        now_ts: finished,
                                        tz_offset_secs: cfg_c.business_tz_offset_secs,
                                        user_readings: reading.users,
                                        inbound_readings: reading.inbounds,
                                        cumulative: true,
                                        default_inbound_tag: None,
                                    },
                                    Some(sample_epoch),
                                );
                                drop(mut_guard);

                                match commit_res {
                                    Ok(committed) => {
                                        {
                                            let mut pb = pending_c.lock().unwrap();
                                            pb.up = pb.up.saturating_add(committed.total_user_up);
                                            pb.down =
                                                pb.down.saturating_add(committed.total_user_down);
                                        }
                                        let dt = {
                                            let mut guard = last_inst_c.lock().unwrap();
                                            let now_i = Instant::now();
                                            let d = now_i.duration_since(*guard).as_secs_f64().max(0.2);
                                            *guard = now_i;
                                            d
                                        };
                                        *rate_c.write().unwrap() = (
                                            (committed.total_user_up as f64) * 8.0 / dt,
                                            (committed.total_user_down as f64) * 8.0 / dt,
                                        );
                                        update_source_health_ok(
                                            &mut xh_c.write().unwrap(),
                                            &db_c,
                                            started,
                                            finished,
                                            latency_ms,
                                            &gen_after,
                                        );
                                    }
                                    Err(e) => {
                                        pending_c.lock().unwrap().gap = true;
                                        let is_stale = e.contains("stale traffic batch");
                                        update_source_health_err(
                                            &mut xh_c.write().unwrap(),
                                            &db_c,
                                            started,
                                            finished,
                                            latency_ms,
                                            format!("db commit failed: {}", e),
                                            &gen_after,
                                            if is_stale { Some("stale") } else { None },
                                            if is_stale { Some("STALE_EPOCH") } else { None },
                                        );
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            pending_c.lock().unwrap().gap = true;
                            update_source_health_err(
                                &mut xh_c.write().unwrap(),
                                &db_c,
                                started,
                                finished,
                                latency_ms,
                                e,
                                &gen_after,
                                None,
                                None,
                            );
                        }
                    }
                    busy_c.store(false, Ordering::SeqCst);
                });
            }

            // 2b. Hysteria2 independent task
            if let Some((tag, secret)) = find_hy2_inbound_meta(&db) {
                if hy2_busy
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_err()
                {
                    hy2_health.write().unwrap().in_flight_skipped += 1;
                } else {
                    let cfg_c = cfg.clone();
                    let db_c = db.clone();
                    let coord_c = coordinator.clone();
                    let hh_c = hy2_health.clone();
                    let busy_c = hy2_busy.clone();
                    let driver_c = driver.clone();
                    let pending_c = pending_bucket.clone();
                    let rate_c = latest_hy2_bps.clone();
                    let last_inst_c = last_hy2_commit_inst.clone();
                    let online_c = latest_hy2_online.clone();
                    tokio::spawn(async move {
                        let started = Utc::now().timestamp();
                        let t0 = Instant::now();
                        let sample_epoch = db_c.get_data_epoch().unwrap_or(1);
                        let gen_before = coord_c.service_generation("hysteria-server");
                        let (stats_res, online_res) = tokio::join!(
                            driver_c.poll_hy2_stats(cfg_c.hysteria_stats_addr.clone(), secret.clone()),
                            driver_c.poll_hy2_online(cfg_c.hysteria_stats_addr.clone(), secret)
                        );
                        let gen_after = coord_c.service_generation("hysteria-server");
                        let finished = Utc::now().timestamp();
                        let latency_ms = t0.elapsed().as_millis() as u64;

                        match online_res {
                            Ok(ol) => {
                                *online_c.write().unwrap() = (true, ol);
                            }
                            Err(_) => {
                                *online_c.write().unwrap() = (false, HashMap::new());
                            }
                        }

                        match stats_res {
                            Ok(users_map) => {
                                if gen_before != gen_after {
                                    pending_c.lock().unwrap().gap = true;
                                    update_source_health_err(
                                        &mut hh_c.write().unwrap(),
                                        &db_c,
                                        started,
                                        finished,
                                        latency_ms,
                                        "core generation changed during poll; discarded ambiguous reading".to_string(),
                                        &gen_after,
                                        Some("stale"),
                                        Some("GENERATION_CHANGED"),
                                    );
                                } else if CoreGeneration::parse(&gen_after).is_none() {
                                    pending_c.lock().unwrap().gap = true;
                                    update_source_health_err(
                                        &mut hh_c.write().unwrap(),
                                        &db_c,
                                        started,
                                        finished,
                                        latency_ms,
                                        format!("unconfirmed core generation '{}'; isolated reading", gen_after),
                                        &gen_after,
                                        Some("unknown_generation"),
                                        Some("UNKNOWN_GENERATION"),
                                    );
                                } else {
                                    let mut_guard = coord_c.enter_mutation().await;
                                    let commit_res = db_c.commit_traffic_batch_for_epoch(
                                        &TrafficBatchInput {
                                            batch_id: format!(
                                                "hy2-{}-{}",
                                                finished,
                                                Uuid::new_v4().simple()
                                            ),
                                            source: "hysteria2".into(),
                                            protocol: "hysteria2".into(),
                                            core_generation: gen_after.clone(),
                                            now_ts: finished,
                                            tz_offset_secs: cfg_c.business_tz_offset_secs,
                                            user_readings: users_map,
                                            inbound_readings: HashMap::new(),
                                            cumulative: true,
                                            default_inbound_tag: Some(tag),
                                        },
                                        Some(sample_epoch),
                                    );
                                    drop(mut_guard);

                                    match commit_res {
                                        Ok(committed) => {
                                            {
                                                let mut pb = pending_c.lock().unwrap();
                                                pb.up = pb.up.saturating_add(committed.total_user_up);
                                                pb.down =
                                                    pb.down.saturating_add(committed.total_user_down);
                                            }
                                            let dt = {
                                                let mut guard = last_inst_c.lock().unwrap();
                                                let now_i = Instant::now();
                                                let d = now_i.duration_since(*guard).as_secs_f64().max(0.2);
                                                *guard = now_i;
                                                d
                                            };
                                            *rate_c.write().unwrap() = (
                                                (committed.total_user_up as f64) * 8.0 / dt,
                                                (committed.total_user_down as f64) * 8.0 / dt,
                                            );
                                            update_source_health_ok(
                                                &mut hh_c.write().unwrap(),
                                                &db_c,
                                                started,
                                                finished,
                                                latency_ms,
                                                &gen_after,
                                            );
                                        }
                                        Err(e) => {
                                            pending_c.lock().unwrap().gap = true;
                                            let is_stale = e.contains("stale traffic batch");
                                            update_source_health_err(
                                                &mut hh_c.write().unwrap(),
                                                &db_c,
                                                started,
                                                finished,
                                                latency_ms,
                                                format!("db commit failed: {}", e),
                                                &gen_after,
                                                if is_stale { Some("stale") } else { None },
                                                if is_stale { Some("STALE_EPOCH") } else { None },
                                            );
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                pending_c.lock().unwrap().gap = true;
                                update_source_health_err(
                                    &mut hh_c.write().unwrap(),
                                    &db_c,
                                    started,
                                    finished,
                                    latency_ms,
                                    e,
                                    &gen_after,
                                    None,
                                    None,
                                );
                            }
                        }
                        busy_c.store(false, Ordering::SeqCst);
                    });
                }
            } else {
                *latest_hy2_online.write().unwrap() = (false, HashMap::new());
                let mut hh = hy2_health.write().unwrap();
                hh.status = "idle".to_string();
                hh.degraded = false;
                hh.last_error.clear();
                hh.error_code.clear();
                hh.gap_since = 0;
            }

            // 3a. Evaluate calendar-month auto-resets asynchronously under Level 1 mutation barrier
            if now - last_reset_check_ts >= driver.reset_check_interval_secs() {
                last_reset_check_ts = now;
                if reset_busy
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                {
                    let db_c = db.clone();
                    let coord_c = coordinator.clone();
                    let tz = cfg.business_tz_offset_secs;
                    let apply_tx_c = apply_tx.clone();
                    let rbusy_c = reset_busy.clone();
                    tokio::spawn(async move {
                        let mut_guard = coord_c.enter_mutation().await;
                        let res = crate::reset::run_due_auto_resets(&db_c, now, tz);
                        drop(mut_guard);
                        if matches!(res, Ok(ref list) if !list.is_empty()) {
                            let _ = apply_tx_c.try_send(());
                        }
                        rbusy_c.store(false, Ordering::SeqCst);
                    });
                }
            }

            // 3b. Trigger decoupled async config sync / apply worker (non-blocking)
            let _ = apply_tx.try_send(());
        }

        // Drain committed bucket deltas & publish updated telemetry on fixed 3s cadence
        let drained = {
            let mut pb = pending_bucket.lock().unwrap();
            let out = (pb.up, pb.down, pb.gap);
            pb.up = 0;
            pb.down = 0;
            pb.gap = false;
            out
        };

        let (x_up_bps, x_down_bps) = *latest_xray_bps.read().unwrap();
        let (h_up_bps, h_down_bps) = *latest_hy2_bps.read().unwrap();
        let proxy_up_bps = x_up_bps + h_up_bps;
        let proxy_down_bps = x_down_bps + h_down_bps;
        let (mem_used_mb, mem_total_mb) = read_mem_mb();

        publish_telemetry_snapshot(
            &telemetry,
            cpu_pct,
            mem_used_mb,
            mem_total_mb,
            nic_up_bps,
            nic_down_bps,
            proxy_up_bps,
            proxy_down_bps,
            &xray_health,
            &hy2_health,
            &sys_health,
            &latest_hy2_online,
            now,
            !driver.should_poll_cores(&cfg),
            driver.stale_threshold_secs(),
        );

        let collector_degraded = telemetry.snapshot().collector_degraded;
        let bucket = (now / 300) * 300;
        let _ = db.record_traffic_sample(&TrafficPoint {
            ts: bucket,
            up_bps: nic_up_bps,
            down_bps: nic_down_bps,
            up_delta: drained.0,
            down_delta: drained.1,
            proxy_up_bps,
            proxy_down_bps,
            gap: drained.2 || collector_degraded,
        });

        // 5. Periodic OBS-01 maintenance in bounded non-blocking background task.
        //    `check_disk_pressure_alert` internally uses `db.raise_alert` / `db.resolve_alert` ->
        //    transactional `alert_outbox` (B10: NEVER bypasses outbox with direct webhook calls).
        let need_cleanup = now - last_access_cleanup_ts >= 3600;
        let need_disk = now - last_disk_check_ts >= 300;
        if need_cleanup || need_disk {
            if need_cleanup {
                last_access_cleanup_ts = now;
            }
            if need_disk {
                last_disk_check_ts = now;
            }
            if maint_busy
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                let db_c = db.clone();
                let data_dir = cfg.data_dir.clone();
                let mbusy_c = maint_busy.clone();
                tokio::spawn(async move {
                    if need_cleanup {
                        let _ = crate::obs_audit::cleanup_expired_access_details(&db_c, now);
                    }
                    if need_disk {
                        let _ = crate::obs_audit::check_disk_pressure_alert(&db_c, &data_dir);
                    }
                    mbusy_c.store(false, Ordering::SeqCst);
                });
            }
        }
    }
}

pub(crate) fn needs_config_sync(
    cfg: &AppConfig,
    db: &Database,
    coordinator: &ApplyCoordinator,
) -> bool {
    let Ok(inbounds) = db.list_inbounds() else {
        return false;
    };
    let Ok(users) = db.list_users() else {
        return false;
    };
    let Ok(clients) = db.list_clients(false) else {
        return false;
    };
    let grants = db.list_all_grants().unwrap_or_default();
    let Ok(client_grants) = db.list_all_client_grants() else {
        return false;
    };
    let exceptions = crate::cores::load_acl_exceptions(db);

    let xray_val = crate::cores::render_xray_config_for_clients(
        cfg,
        &inbounds,
        &users,
        &clients,
        Some(&grants),
        Some(&client_grants),
        &exceptions,
    );
    let xray_json = serde_json::to_string_pretty(&xray_val).unwrap_or_default();
    let xray_hash = crate::cores::sha256_bytes(xray_json.as_bytes());

    let hy2_opt = match crate::cores::render_hysteria_config_for_clients(
        cfg,
        &inbounds,
        &users,
        &clients,
        Some(&grants),
        Some(&client_grants),
        &exceptions,
    ) {
        Ok(value) => value,
        Err(_) => return true, // Let the apply coordinator report invalid desired config.
    };
    let hy2_hash = hy2_opt
        .as_ref()
        .map(|y| crate::cores::sha256_bytes(y.as_bytes()))
        .unwrap_or_default();

    // B03.1: Explicit target-stopped state for Hysteria2 when no enabled HY2 inbound exists
    if hy2_opt.is_none()
        && (Path::new(&cfg.hysteria_config_path).exists()
            || coordinator.is_service_active("hysteria-server"))
    {
        return true;
    }

    let latest_applied = db.get_applied_config_version().ok().flatten();
    let latest_target = db.get_latest_config_version().ok().flatten();

    if let (Some(t), Some(a)) = (&latest_target, &latest_applied) {
        if t.version > a.version {
            return true;
        }
    } else if latest_applied.is_none() {
        return true;
    }

    if let Some(a) = latest_applied {
        if a.xray_hash != xray_hash || a.hy2_hash != hy2_hash {
            return true;
        }
    }

    let disk_xray_match = fs::read(&cfg.xray_config_path)
        .ok()
        .map(|b| crate::cores::sha256_bytes(&b) == xray_hash)
        .unwrap_or(false);
    if !disk_xray_match {
        return true;
    }
    if hy2_opt.is_some() {
        let disk_hy2_match = fs::read(&cfg.hysteria_config_path)
            .ok()
            .map(|b| crate::cores::sha256_bytes(&b) == hy2_hash)
            .unwrap_or(false);
        if !disk_hy2_match {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod review_collector_tests {
    use super::*;
    use crate::cores::MockServiceController;
    use crate::db::{Inbound, User};
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Regression test for F09: chunked HTTP/1.1 responses MUST be parsed accurately.
    #[tokio::test]
    async fn regression_chunked_traffic_response_is_parsed_correctly() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 2048];
            let _ = socket.read(&mut req).await.unwrap();
            let body = r#"{"review-user":{"tx":100,"rx":200}}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                body.len(),
                body
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        });
        let parsed = poll_hysteria_stats(&addr, "review-secret").await.unwrap();
        server.await.unwrap();
        assert_eq!(parsed.get("review-user"), Some(&(100, 200)));
    }

    /// Regression test for F09: non-200 HTTP responses MUST return Err (not silent empty).
    #[tokio::test]
    async fn regression_hysteria_http_500_returns_error() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 2048];
            let _ = socket.read(&mut req).await.unwrap();
            let response = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfail";
            socket.write_all(response.as_bytes()).await.unwrap();
        });
        let res = poll_hysteria_stats(&addr, "review-secret").await;
        server.await.unwrap();
        assert!(res.is_err());
    }

    /// B02.7: Timed-out subprocess MUST be killed and reaped promptly (not just dropped future).
    #[tokio::test]
    async fn b02_subprocess_timeout_kills_and_reaps_child() {
        #[cfg(windows)]
        let cmd = {
            let mut c = Command::new("powershell");
            c.args(["-NoProfile", "-Command", "Start-Sleep -Seconds 15"]);
            c
        };
        #[cfg(not(windows))]
        let cmd = {
            let mut c = Command::new("sleep");
            c.arg("15");
            c
        };

        let start = Instant::now();
        let res = run_command_with_reap_timeout(
            cmd,
            Duration::from_millis(120),
            "test-slow-subproc",
        )
        .await;
        let elapsed = start.elapsed();
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("timed out"));
        assert!(
            elapsed < Duration::from_secs(3),
            "timed out subprocess must be killed & reaped quickly, took {:?}",
            elapsed
        );
    }

    struct MockSlowCollectorDriver {
        xray_polls: AtomicUsize,
        hy2_polls: AtomicUsize,
        apply_calls: AtomicUsize,
        xray_mode: StdMutex<String>, // "slow_ok" | "fail" | "ok"
        apply_delay: Duration,
    }

    impl CollectorPollDriver for MockSlowCollectorDriver {
        fn poll_xray(
            &self,
            _cfg: AppConfig,
        ) -> Pin<Box<dyn Future<Output = Result<XrayStatsReading, String>> + Send>> {
            let idx = self.xray_polls.fetch_add(1, Ordering::SeqCst) + 1;
            let mode = self.xray_mode.lock().unwrap().clone();
            Box::pin(async move {
                if mode == "slow_ok" {
                    // Takes ~140ms (several 15ms ticks) -> triggers in_flight_skipped without stalling HY2!
                    tokio::time::sleep(Duration::from_millis(140)).await;
                } else if mode == "fail" {
                    return Err("xray statsquery timed out after 2500ms".to_string());
                }
                let mut r = XrayStatsReading::default();
                r.users
                    .insert("u1".to_string(), (idx as i64 * 100, idx as i64 * 200));
                Ok(r)
            })
        }

        fn poll_hy2_stats(
            &self,
            _addr: String,
            _secret: String,
        ) -> Pin<Box<dyn Future<Output = Result<HashMap<String, (i64, i64)>, String>> + Send>>
        {
            let idx = self.hy2_polls.fetch_add(1, Ordering::SeqCst) + 1;
            Box::pin(async move {
                let mut m = HashMap::new();
                m.insert("u1".to_string(), (idx as i64 * 10, idx as i64 * 20));
                Ok(m)
            })
        }

        fn poll_hy2_online(
            &self,
            _addr: String,
            _secret: String,
        ) -> Pin<Box<dyn Future<Output = Result<HashMap<String, i64>, String>> + Send>> {
            Box::pin(async move {
                let mut m = HashMap::new();
                m.insert("u1".to_string(), 2);
                Ok(m)
            })
        }

        fn run_apply(
            &self,
            _cfg: AppConfig,
            _db: Database,
            _coordinator: ApplyCoordinator,
            _trigger: String,
            _req_id: String,
        ) -> Pin<Box<dyn Future<Output = bool> + Send>> {
            self.apply_calls.fetch_add(1, Ordering::SeqCst);
            let d = self.apply_delay;
            Box::pin(async move {
                if !d.is_zero() {
                    tokio::time::sleep(d).await;
                }
                true
            })
        }

        fn should_poll_cores(&self, _cfg: &AppConfig) -> bool {
            true
        }

        fn stale_threshold_secs(&self) -> i64 {
            15
        }

        fn reset_check_interval_secs(&self) -> i64 {
            3600
        }
    }

    fn seed_test_user_and_hy2(db: &Database) {
        db.create_inbound(&Inbound {
            id: 0,
            tag: "in-hy2".into(),
            remark: "HY2".into(),
            protocol: "hysteria2".into(),
            listen: "0.0.0.0".into(),
            port: 443,
            enabled: true,
            settings_json: r#"{"stats_secret":"sec"}"#.into(),
            total_up: 0,
            total_down: 0,
            version: 1,
        })
        .unwrap();
        db.create_user(&User {
            id: 0,
            name: "u1".into(),
            core_id: "u1".into(),
            sub_token: "tok_u1_1234567890".into(),
            vless_uuid: "11111111-2222-4333-8444-555555555555".into(),
            vless_flow: "xtls-rprx-vision".into(),
            hy2_password: "pw1".into(),
            enabled: true,
            up_bytes: 0,
            down_bytes: 0,
            quota_bytes: 0,
            expire_at: 0,
            note: String::new(),
            created_at: 1_750_000_000,
            version: 1,
            total_up_lifetime: 0,
            total_down_lifetime: 0,
            last_active_at: 0,
            last_sub_at: 0,
            auto_reset_enabled: false,
            reset_day: 1,
            last_reset_period: String::new(),
            last_reset_at: 0,
        })
        .unwrap();
    }

    /// B02-D: Over 60 ticks with slow Xray source AND long-running apply, fast HY2/system sources
    /// MUST keep polling cleanly with bounded concurrency (in_flight_skipped > 0) and visible errors/alerts.
    #[tokio::test]
    async fn b02_slow_source_and_long_apply_never_stall_other_sources_60_cycles() {
        let db = Database::open(":memory:").unwrap();
        seed_test_user_and_hy2(&db);
        // Configure enabled webhook so raise_alert also writes persistent alert_outbox
        db.with_conn(|c| {
            c.execute(
                "INSERT INTO webhook_configs (id, name, url, secret, enabled, min_severity, max_retries, dedup_window_secs, timeout_secs, updated_at)
                 VALUES (1, 'test', 'https://example.com/wh', '', 1, 'warning', 5, 300, 5, 1)",
                [],
            ).map_err(|e| e.to_string())?;
            Ok(())
        }).unwrap();

        let mut cfg = AppConfig::default();
        cfg.dry_run = false;
        let telemetry = LiveTelemetry::default();
        let mock_ctl = Arc::new(MockServiceController::new());
        let coord = ApplyCoordinator::with_controller(mock_ctl);

        let driver = Arc::new(MockSlowCollectorDriver {
            xray_polls: AtomicUsize::new(0),
            hy2_polls: AtomicUsize::new(0),
            apply_calls: AtomicUsize::new(0),
            xray_mode: StdMutex::new("slow_ok".to_string()),
            apply_delay: Duration::from_millis(250),
        });

        // Phase 1: 65 fast ticks with slow Xray + slow apply
        run_collector_loop(
            cfg.clone(),
            db.clone(),
            telemetry.clone(),
            coord.clone(),
            Duration::from_millis(12),
            Some(65),
            driver.clone(),
        )
        .await;

        let snap = telemetry.snapshot();
        assert!(!snap.xray_online_supported);
        assert!(snap.hy2_online_available);
        assert_eq!(snap.hy2_online_users.get("u1"), Some(&2));
        let hy2_polls = driver.hy2_polls.load(Ordering::SeqCst);
        let xray_polls = driver.xray_polls.load(Ordering::SeqCst);
        assert!(
            hy2_polls >= 55,
            "HY2 fast source must not be stalled by slow Xray or apply; got {} polls",
            hy2_polls
        );
        assert!(
            xray_polls < hy2_polls,
            "slow Xray must stay bounded in-flight; xray_polls={}, hy2_polls={}",
            xray_polls,
            hy2_polls
        );
        let xh = snap.sources.iter().find(|s| s.source == "xray").unwrap();
        assert!(
            xh.in_flight_skipped > 0,
            "slow Xray must increment in_flight_skipped instead of spawning unbounded tasks"
        );

        // Phase 2: Inject Xray failures -> degraded + collector_gaps + transactional alert_outbox!
        *driver.xray_mode.lock().unwrap() = "fail".to_string();
        run_collector_loop(
            cfg.clone(),
            db.clone(),
            telemetry.clone(),
            coord.clone(),
            Duration::from_millis(15),
            Some(5),
            driver.clone(),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        let snap2 = telemetry.snapshot();
        let xh2 = snap2.sources.iter().find(|s| s.source == "xray").unwrap();
        assert!(xh2.degraded);
        assert_eq!(xh2.status, "degraded");
        assert_eq!(xh2.error_code, "POLL_TIMEOUT");
        assert!(xh2.gap_since > 0);
        assert!(!db.list_collector_gaps(10).unwrap().is_empty());
        let outbox = db.list_alert_outbox(None, None, 20).unwrap();
        assert!(
            outbox
                .iter()
                .any(|o| o.alert_dedup_key == "collector_degraded_xray" && o.event_type == "firing"),
            "collector degradation must enqueue transactional alert_outbox firing event"
        );

        // Phase 3: Recover Xray -> gap closed & resolved alert enqueued in outbox!
        *driver.xray_mode.lock().unwrap() = "ok".to_string();
        run_collector_loop(
            cfg,
            db.clone(),
            telemetry.clone(),
            coord,
            Duration::from_millis(15),
            Some(4),
            driver,
        )
        .await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        let snap3 = telemetry.snapshot();
        let xh3 = snap3.sources.iter().find(|s| s.source == "xray").unwrap();
        assert!(!xh3.degraded);
        assert_eq!(xh3.status, "ok");
        assert_eq!(xh3.gap_since, 0);
        let outbox3 = db.list_alert_outbox(None, None, 20).unwrap();
        assert!(
            outbox3
                .iter()
                .any(|o| o.alert_dedup_key == "collector_degraded_xray" && o.event_type == "resolved"),
            "collector recovery must enqueue transactional alert_outbox resolved event"
        );
    }

    /// B02.1/2 + B08.8: Unknown core generation is isolated with gap, and stale pre-restore epoch batches are rejected.
    #[tokio::test]
    async fn b02_unknown_generation_isolated_and_stale_epoch_rejected() {
        let db = Database::open(":memory:").unwrap();
        seed_test_user_and_hy2(&db);
        let mock_ctl = Arc::new(MockServiceController::new());
        mock_ctl.set_generation("xray", "unknown");
        let coord = ApplyCoordinator::with_controller(mock_ctl.clone());
        let telemetry = LiveTelemetry::default();
        let mut cfg = AppConfig::default();
        cfg.dry_run = false;

        let driver = Arc::new(MockSlowCollectorDriver {
            xray_polls: AtomicUsize::new(0),
            hy2_polls: AtomicUsize::new(0),
            apply_calls: AtomicUsize::new(0),
            xray_mode: StdMutex::new("ok".to_string()),
            apply_delay: Duration::ZERO,
        });

        run_collector_loop(
            cfg,
            db.clone(),
            telemetry.clone(),
            coord,
            Duration::from_millis(15),
            Some(3),
            driver,
        )
        .await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        let snap = telemetry.snapshot();
        let xh = snap.sources.iter().find(|s| s.source == "xray").unwrap();
        assert_eq!(xh.status, "unknown_generation");
        assert_eq!(xh.error_code, "UNKNOWN_GENERATION");
        assert!(xh.gap_since > 0);
        // No Xray traffic should be billed for unconfirmed generation (HY2 billed 30 up from its 3 polls, Xray's 100..300 was isolated)
        let xray_ckpt_cnt: i64 = db
            .with_conn(|c| {
                c.query_row(
                    "SELECT COUNT(*) FROM collector_checkpoints WHERE source = 'xray'",
                    [],
                    |r| r.get(0),
                )
                .map_err(|e| e.to_string())
            })
            .unwrap();
        assert_eq!(xray_ckpt_cnt, 0);
        let u = db.list_users().unwrap().remove(0);
        assert_eq!(u.up_bytes, 30);

        // B08.8: Epoch check rejects pre-restore batch
        let old_epoch = db.get_data_epoch().unwrap();
        let new_epoch = db.bump_data_epoch().unwrap();
        assert!(new_epoch > old_epoch);
        let stale_res = db.commit_traffic_batch_for_epoch(
            &TrafficBatchInput {
                batch_id: "stale-ep-1".into(),
                source: "xray".into(),
                protocol: "vless-reality".into(),
                core_generation: "boot=mock;mono=1000;pid=1;seq=1:xray".into(),
                now_ts: 1_760_000_000,
                tz_offset_secs: 8 * 3600,
                user_readings: HashMap::from([("u1".to_string(), (500, 1000))]),
                inbound_readings: HashMap::new(),
                cumulative: true,
                default_inbound_tag: None,
            },
            Some(old_epoch),
        );
        assert!(stale_res.is_err());
        assert!(stale_res.unwrap_err().contains("stale traffic batch"));
    }

    /// B03.1 + B13: `needs_config_sync` uses B13 client config rendering and detects HY2 target-stopped transition.
    #[test]
    fn b02_b03_needs_config_sync_detects_hy2_stopped_and_uses_client_model() {
        let dir = std::env::temp_dir().join(format!("np-sync-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        let mut cfg = AppConfig::default();
        cfg.xray_config_path = dir.join("xray.json").to_string_lossy().into_owned();
        cfg.hysteria_config_path = dir.join("hy2.yaml").to_string_lossy().into_owned();
        let db = Database::open(":memory:").unwrap();
        let mock_ctl = Arc::new(MockServiceController::new());
        let coord = ApplyCoordinator::with_controller(mock_ctl.clone());

        // No HY2 inbound in DB, but stale HY2 file exists on disk -> MUST need sync!
        fs::write(&cfg.hysteria_config_path, "stale hy2 yaml").unwrap();
        assert!(needs_config_sync(&cfg, &db, &coord));

        // Remove stale file, mark hysteria-server active in mock -> STILL needs sync to stop service!
        fs::remove_file(&cfg.hysteria_config_path).unwrap();
        mock_ctl.set_active("hysteria-server", true);
        assert!(needs_config_sync(&cfg, &db, &coord));

        let _ = fs::remove_dir_all(&dir);
    }
}
