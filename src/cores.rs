use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::config::AppConfig;
use crate::db::{Client, Database, Inbound, OperationRecord, User};
use crate::validate::verify_tls_cert_and_key;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreStatus {
    pub name: String,
    pub service: String,
    pub version: String,
    pub active: bool,
    pub state_text: String,
    pub config_path: String,
    pub pid: u32,
    pub api_reachable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertInfo {
    pub path: String,
    pub subject: String,
    pub not_after: String,
    pub days_remaining: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AclException {
    pub target: String,
    #[serde(default)]
    pub ports: String,
    #[serde(default)]
    pub reason: String,
}

pub const APPLIED_SNAPSHOT_MODEL_V2: i64 = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppliedSnapshot {
    pub version: i64,
    #[serde(default)]
    pub model_version: i64,
    #[serde(default)]
    pub desired_revision: i64,
    pub inbounds: Vec<Inbound>,
    pub users: Vec<User>,
    #[serde(default)]
    pub grants: HashMap<i64, Vec<i64>>,
    #[serde(default)]
    pub clients: Vec<Client>,
    #[serde(default)]
    pub client_grants: HashMap<i64, Vec<i64>>,
}

impl AppliedSnapshot {
    /// Explicit V5 client-model discriminator (Supervisor Check 006):
    /// An empty `clients` list is a valid V5 state (`model_version >= 2`) and MUST NOT fall back
    /// to the pre-V5 legacy user-grant branch! Legacy compatibility applies ONLY to genuine
    /// pre-V5 snapshots (`model_version < 2 && clients.is_empty()`).
    pub fn uses_client_model(&self) -> bool {
        self.model_version >= APPLIED_SNAPSHOT_MODEL_V2 || !self.clients.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyOutcome {
    pub ok: bool,
    pub target_version: i64,
    pub applied_version: i64,
    #[serde(default)]
    pub desired_revision: i64,
    #[serde(default)]
    pub applied_revision: i64,
    #[serde(default)]
    pub runtime_verified_at: i64,
    #[serde(default)]
    pub operation_id: String,
    #[serde(default)]
    pub operation_status: String,
    pub status: String,
    pub xray_changed: bool,
    pub hy2_changed: bool,
    pub xray_restarted: bool,
    pub hy2_restarted: bool,
    #[serde(default)]
    pub hy2_stopped: bool,
    pub rolled_back: bool,
    pub message: String,
    pub error: Option<String>,
    pub request_id: String,
}

/// Abstraction over OS service lifecycle control so unit/integration tests NEVER invoke real
/// `systemctl` on production services while production uses `SystemdServiceController`.
pub trait CoreServiceController: Send + Sync {
    fn restart_service(&self, name: &str) -> Result<(), String>;
    fn stop_service(&self, name: &str) -> Result<(), String>;
    fn health_check_core(
        &self,
        cfg: &AppConfig,
        service: &str,
        endpoint_addr: &str,
        hy2_secret: Option<&str>,
    ) -> Result<(), String>;
    fn service_generation(&self, service: &str) -> String;

    fn is_service_active(&self, _name: &str) -> bool {
        false
    }

    fn verify_udp_port_closed(&self, _port: u16) -> Result<(), String> {
        Ok(())
    }
}

#[derive(Clone, Default)]
#[cfg_attr(test, allow(dead_code))]
pub struct SystemdServiceController;

impl CoreServiceController for SystemdServiceController {
    fn restart_service(&self, name: &str) -> Result<(), String> {
        restart_service(name)
    }

    fn stop_service(&self, name: &str) -> Result<(), String> {
        stop_service(name)
    }

    fn health_check_core(
        &self,
        cfg: &AppConfig,
        service: &str,
        endpoint_addr: &str,
        hy2_secret: Option<&str>,
    ) -> Result<(), String> {
        health_check_core(cfg, service, endpoint_addr, hy2_secret)
    }

    fn service_generation(&self, service: &str) -> String {
        get_service_generation(service)
    }

    fn is_service_active(&self, name: &str) -> bool {
        read_systemd_service_state(name).0
    }

    fn verify_udp_port_closed(&self, port: u16) -> Result<(), String> {
        verify_udp_listener_absent(port)
    }
}

/// In-memory mock service controller for isolated tests (never touches host systemd).
#[derive(Clone, Default)]
#[allow(dead_code)]
pub struct MockServiceController {
    restarts: Arc<StdMutex<Vec<String>>>,
    stops: Arc<StdMutex<Vec<String>>>,
    fail_restarts: Arc<StdMutex<HashSet<String>>>,
    fail_stops: Arc<StdMutex<HashSet<String>>>,
    fail_health: Arc<StdMutex<HashSet<String>>>,
    active_services: Arc<StdMutex<HashSet<String>>>,
    generations: Arc<StdMutex<HashMap<String, String>>>,
}

#[allow(dead_code)]
impl MockServiceController {
    pub fn new() -> Self {
        Self::default()
    }

    #[allow(dead_code)]
    pub fn set_fail_restart(&self, service: &str, fail: bool) {
        let mut g = self.fail_restarts.lock().unwrap();
        if fail {
            g.insert(service.to_string());
        } else {
            g.remove(service);
        }
    }

    #[allow(dead_code)]
    pub fn set_fail_stop(&self, service: &str, fail: bool) {
        let mut g = self.fail_stops.lock().unwrap();
        if fail {
            g.insert(service.to_string());
        } else {
            g.remove(service);
        }
    }

    #[allow(dead_code)]
    pub fn set_active(&self, service: &str, active: bool) {
        let mut g = self.active_services.lock().unwrap();
        if active {
            g.insert(service.to_string());
        } else {
            g.remove(service);
        }
    }

    #[allow(dead_code)]
    pub fn set_fail_health(&self, service: &str, fail: bool) {
        let mut g = self.fail_health.lock().unwrap();
        if fail {
            g.insert(service.to_string());
        } else {
            g.remove(service);
        }
    }

    #[allow(dead_code)]
    pub fn set_generation(&self, service: &str, gen: &str) {
        self.generations
            .lock()
            .unwrap()
            .insert(service.to_string(), gen.to_string());
    }

    #[allow(dead_code)]
    pub fn restart_count(&self, service: &str) -> usize {
        self.restarts
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.as_str() == service)
            .count()
    }

    #[allow(dead_code)]
    pub fn stop_count(&self, service: &str) -> usize {
        self.stops
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.as_str() == service)
            .count()
    }

    #[allow(dead_code)]
    pub fn total_restarts(&self) -> usize {
        self.restarts.lock().unwrap().len()
    }
}

impl CoreServiceController for MockServiceController {
    fn restart_service(&self, name: &str) -> Result<(), String> {
        self.restarts.lock().unwrap().push(name.to_string());
        if self.fail_restarts.lock().unwrap().contains(name) {
            return Err(format!("mock restart {} failed", name));
        }
        self.active_services.lock().unwrap().insert(name.to_string());
        Ok(())
    }

    fn stop_service(&self, name: &str) -> Result<(), String> {
        self.stops.lock().unwrap().push(name.to_string());
        if self.fail_stops.lock().unwrap().contains(name) {
            return Err(format!("mock stop {} failed", name));
        }
        self.active_services.lock().unwrap().remove(name);
        Ok(())
    }

    fn health_check_core(
        &self,
        _cfg: &AppConfig,
        service: &str,
        _endpoint_addr: &str,
        _hy2_secret: Option<&str>,
    ) -> Result<(), String> {
        if self.fail_health.lock().unwrap().contains(service) {
            return Err(format!("mock health check {} failed", service));
        }
        Ok(())
    }

    fn service_generation(&self, service: &str) -> String {
        self.generations
            .lock()
            .unwrap()
            .get(service)
            .cloned()
            .unwrap_or_else(|| format!("boot=mock;mono=1000;pid=1;seq=1:{}", service))
    }

    fn is_service_active(&self, name: &str) -> bool {
        self.active_services.lock().unwrap().contains(name)
    }
}

fn default_service_controller() -> Arc<dyn CoreServiceController> {
    #[cfg(test)]
    {
        Arc::new(MockServiceController::new())
    }
    #[cfg(not(test))]
    {
        Arc::new(SystemdServiceController)
    }
}

#[derive(Clone)]
pub struct ApplyCoordinator {
    lock: Arc<Mutex<()>>,
    /// Exclusive maintenance barrier (B05/B08): normal mutations & collector commits take a shared
    /// read guard; backup restore / maintenance acquires the exclusive write guard via `acquire()`.
    mutation_barrier: Arc<tokio::sync::RwLock<()>>,
    maintenance_active: Arc<std::sync::atomic::AtomicBool>,
    /// Distinguishes "startup recovery scan finished" from "startup recovery succeeded cleanly"
    /// (B05 / B08 / B12 / Supervisor Check 005).
    recovery_scan_finished: Arc<std::sync::atomic::AtomicBool>,
    recovery_succeeded: Arc<std::sync::atomic::AtomicBool>,
    recovery_degraded_reason: Arc<std::sync::Mutex<Option<String>>>,
    controller: Arc<dyn CoreServiceController>,
}

/// Fault injection hooks for isolated crash-window tests (Supervisor Check 005).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum ConfigApplyFaultInjection {
    None,
    FailJournalWrite,
    /// Simulates process death immediately after swapping Xray config BEFORE swapping Hysteria2 config.
    CrashAfterFirstCoreSwap,
    /// Simulates process death immediately after swapping BOTH core configs BEFORE service verify / DB commit.
    CrashAfterSecondCoreSwap,
}

/// Persisted config_apply journal written under `{data_dir}/ops-journal/{op_id}/journal.json` (B05.4).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigApplyJournal {
    pub operation_id: String,
    pub kind: String,
    pub target_version: i64,
    pub prev_applied_version: i64,
    pub xray_hash: String,
    pub hy2_hash: String,
    pub hy2_target_stopped: bool,
    /// "preparing" | "swapping" | "restarting" | "verifying" | "succeeded" | "rolled_back" | "degraded"
    pub phase: String,
    pub prev_xray_existed: bool,
    pub prev_xray_backup_path: Option<String>,
    pub prev_xray_sha256: Option<String>,
    pub prev_hy2_existed: bool,
    pub prev_hy2_backup_path: Option<String>,
    pub prev_hy2_sha256: Option<String>,
    pub reload_services: bool,
    pub started_at: i64,
    pub updated_at: i64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ConfigRecoveryReport {
    pub recovered_ops: Vec<String>,
    pub degraded_ops: Vec<String>,
}

pub struct MaintenanceGuard<'a> {
    // Drop order is reverse of declaration order: drop apply_lock first, then barrier write lock.
    _barrier_guard: tokio::sync::RwLockWriteGuard<'a, ()>,
    _apply_guard: tokio::sync::MutexGuard<'a, ()>,
    flag: Arc<std::sync::atomic::AtomicBool>,
}

impl<'a> Drop for MaintenanceGuard<'a> {
    fn drop(&mut self) {
        self.flag.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Default for ApplyCoordinator {
    fn default() -> Self {
        Self {
            lock: Arc::new(Mutex::new(())),
            mutation_barrier: Arc::new(tokio::sync::RwLock::new(())),
            maintenance_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            recovery_scan_finished: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            recovery_succeeded: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            recovery_degraded_reason: Arc::new(std::sync::Mutex::new(None)),
            controller: default_service_controller(),
        }
    }
}

const PRIVATE_CIDRS_V4: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "0.0.0.0/8",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

const PRIVATE_CIDRS_V6: &[&str] = &[
    "::1/128",
    "::/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

pub fn user_allowed_inbound(grants: Option<&HashMap<i64, Vec<i64>>>, user_id: i64, inbound_id: i64) -> bool {
    let Some(map) = grants else {
        return true;
    };
    if let Some(allowed) = map.get(&user_id) {
        allowed.contains(&inbound_id)
    } else {
        // Users without a persisted grant entry (e.g. unsaved test fixture id=0) default to allowed
        user_id == 0
    }
}

/// Check whether an IP address is publicly routable (excluding loopback, RFC1918, link-local,
/// CGNAT, unspecified, multicast, broadcast, and IPv6 ULA/link-local).
pub fn is_public_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            let is_cgnat = oct[0] == 100 && (oct[1] & 0b1100_0000) == 0b0100_0000;
            !v4.is_loopback()
                && !v4.is_private()
                && !v4.is_link_local()
                && !v4.is_unspecified()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && !is_cgnat
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_unicast_ll = (seg0 & 0xffc0) == 0xfe80;
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && !is_ula
                && !is_unicast_ll
        }
    }
}

/// Detect host's non-loopback IP addresses (or use configured self_ips) for SEC-01 self-port blocking.
pub fn detect_self_ips(cfg: &AppConfig) -> Vec<String> {
    if !cfg.self_ips.is_empty() {
        return cfg.self_ips.clone();
    }
    let mut ips = Vec::new();
    if let Ok(out) = Command::new("hostname").arg("-I").output() {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            for tok in text.split_whitespace() {
                if let Ok(ip) = tok.parse::<IpAddr>() {
                    if !ip.is_loopback() {
                        let s = ip.to_string();
                        if !ips.contains(&s) {
                            ips.push(s);
                        }
                    }
                }
            }
        }
    }
    ips
}

/// Return publicly routable server IPs (cached for 60s when auto-detected via `hostname -I`)
/// so client subscriptions route direct to the server's web/admin/sub ports without leaking
/// internal interfaces like Docker bridges (`172.17.0.1`).
pub fn detect_public_self_ips(cfg: &AppConfig) -> Vec<String> {
    if !cfg.self_ips.is_empty() {
        let mut out = Vec::new();
        for raw in &cfg.self_ips {
            if let Ok(ip) = raw.trim().parse::<IpAddr>() {
                if is_public_routable_ip(ip) {
                    let s = ip.to_string();
                    if !out.contains(&s) {
                        out.push(s);
                    }
                }
            }
        }
        return out;
    }

    static CACHE: std::sync::OnceLock<StdMutex<(Instant, Vec<String>)>> =
        std::sync::OnceLock::new();
    let lock = CACHE.get_or_init(|| {
        StdMutex::new((Instant::now() - Duration::from_secs(3600), Vec::new()))
    });
    if let Ok(mut guard) = lock.lock() {
        if guard.0.elapsed() < Duration::from_secs(60) {
            return guard.1.clone();
        }
        let detected: Vec<String> = detect_self_ips(cfg)
            .into_iter()
            .filter_map(|raw| raw.parse::<IpAddr>().ok())
            .filter(|ip| is_public_routable_ip(*ip))
            .map(|ip| ip.to_string())
            .collect();
        *guard = (Instant::now(), detected.clone());
        return detected;
    }
    Vec::new()
}

pub fn load_acl_exceptions(db: &Database) -> Vec<AclException> {
    db.get_setting("acl_exceptions")
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str::<Vec<AclException>>(&s).ok())
        .unwrap_or_default()
}

pub fn sha256_bytes(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

/// Create a unique temporary file in the target's parent directory with mode 0600 from birth (SEC-02).
pub fn write_private_temp(target_path: &Path, content: &[u8]) -> Result<std::path::PathBuf, String> {
    let parent = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("create dir {} failed: {}", parent.display(), e))?;
    let stem = target_path
        .file_stem()
        .and_then(|n| n.to_str())
        .unwrap_or("config");
    let ext = target_path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{}", e))
        .unwrap_or_default();
    let tmp_name = format!(".{}.tmp.{}.{}{}", stem, std::process::id(), Uuid::new_v4().simple(), ext);
    let tmp_path = parent.join(tmp_name);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut f = opts
        .open(&tmp_path)
        .map_err(|e| format!("create private temp {} failed: {}", tmp_path.display(), e))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
    }

    f.write_all(content)
        .map_err(|e| format!("write temp {} failed: {}", tmp_path.display(), e))?;
    f.sync_all()
        .map_err(|e| format!("sync temp {} failed: {}", tmp_path.display(), e))?;
    Ok(tmp_path)
}

pub fn write_private_file_atomic(target_path: &Path, content: &[u8]) -> Result<(), String> {
    let tmp = write_private_temp(target_path, content)?;
    if let Err(e) = fs::rename(&tmp, target_path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("atomic replace {} failed: {}", target_path.display(), e));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(target_path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn render_xray_config(cfg: &AppConfig, inbounds: &[Inbound], users: &[User]) -> Value {
    render_xray_config_with_grants(cfg, inbounds, users, None, &[])
}

pub fn render_xray_config_with_grants(
    cfg: &AppConfig,
    inbounds: &[Inbound],
    users: &[User],
    grants: Option<&HashMap<i64, Vec<i64>>>,
    exceptions: &[AclException],
) -> Value {
    render_xray_config_for_clients(cfg, inbounds, users, &[], grants, None, exceptions)
}

/// Render Xray config from the authoritative B13 `users -> clients -> client_inbounds -> inbounds` model.
/// Each VLESS client entry receives a per-inbound email `"{core_identity}@ib{inbound_id}"` so Xray
/// StatsService natively records exact `(client_id, inbound_id)` traffic (B02.4, fixes R08).
/// Falls back to legacy `users` fields ONLY when `clients` is empty (unit tests without DB).
pub fn render_xray_config_for_clients(
    cfg: &AppConfig,
    inbounds: &[Inbound],
    users: &[User],
    clients_list: &[Client],
    legacy_grants: Option<&HashMap<i64, Vec<i64>>>,
    client_grants: Option<&HashMap<i64, Vec<i64>>>,
    exceptions: &[AclException],
) -> Value {
    let now = Utc::now().timestamp();
    let user_map: HashMap<i64, &User> = users.iter().map(|u| (u.id, u)).collect();
    let active_users: Vec<&User> = users.iter().filter(|u| u.is_active(now)).collect();
    let use_client_model = !clients_list.is_empty() || client_grants.is_some();

    let (api_host, api_port) = cfg
        .xray_api_addr
        .rsplit_once(':')
        .unwrap_or(("127.0.0.1", "10085"));
    let api_port_num: u16 = api_port.parse().unwrap_or(10085);

    let mut xray_inbounds = vec![json!({
        "tag": "api",
        "listen": api_host,
        "port": api_port_num,
        "protocol": "dokodemo-door",
        "settings": { "address": "127.0.0.1" }
    })];

    for ib in inbounds {
        if !ib.enabled || ib.protocol != "vless-reality" {
            continue;
        }
        let s: Value = serde_json::from_str(&ib.settings_json).unwrap_or_else(|_| json!({}));
        let dest = s
            .get("dest")
            .and_then(|v| v.as_str())
            .unwrap_or("127.0.0.1:45153");
        let xver = s.get("xver").and_then(|v| v.as_u64()).unwrap_or(0);
        let server_name = s
            .get("server_name")
            .and_then(|v| v.as_str())
            .unwrap_or(&cfg.public_host);
        let private_key = s.get("private_key").and_then(|v| v.as_str()).unwrap_or("");
        let short_ids: Vec<Value> = s
            .get("short_ids")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_else(|| vec![json!("")]);
        let min_client_ver = s
            .get("min_client_ver")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .unwrap_or("1.8.2");

        let clients: Vec<Value> = if use_client_model {
            clients_list
                .iter()
                .filter(|c| {
                    if c.protocol != "vless-reality" || c.vless_uuid.trim().is_empty() {
                        return false;
                    }
                    let Some(owner) = user_map.get(&c.user_id) else {
                        return false;
                    };
                    if !c.is_effective_active(owner, now) {
                        return false;
                    }
                    // B01.4: missing client grant defaults to DENY (never "empty == all")
                    client_grants
                        .and_then(|m| m.get(&c.id))
                        .map(|ids| ids.contains(&ib.id))
                        .unwrap_or(false)
                })
                .map(|c| {
                    let mut obj = json!({
                        "id": c.vless_uuid,
                        "email": c.xray_inbound_email(ib.id),
                        "level": 0
                    });
                    if !c.vless_flow.is_empty() {
                        obj["flow"] = json!(c.vless_flow);
                    }
                    obj
                })
                .collect()
        } else {
            active_users
                .iter()
                .filter(|u| user_allowed_inbound(legacy_grants, u.id, ib.id))
                .map(|u| {
                    let mut obj = json!({
                        "id": u.vless_uuid,
                        "email": u.effective_core_id(),
                        "level": 0
                    });
                    if !u.vless_flow.is_empty() {
                        obj["flow"] = json!(u.vless_flow);
                    }
                    obj
                })
                .collect()
        };

        xray_inbounds.push(json!({
            "tag": ib.tag,
            "listen": ib.listen,
            "port": ib.port,
            "protocol": "vless",
            "settings": {
                "clients": clients,
                "decryption": "none"
            },
            "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                    "show": false,
                    "dest": dest,
                    "xver": xver,
                    "serverNames": [server_name],
                    "privateKey": private_key,
                    "shortIds": short_ids,
                    "minClientVer": min_client_ver
                }
            },
            "sniffing": {
                "enabled": true,
                "destOverride": ["http", "tls", "quic"]
            }
        }));
    }

    // Build routing rules with SEC-01 destination isolation + auditable exceptions
    let mut rules = vec![json!({
        "type": "field",
        "inboundTag": ["api"],
        "outboundTag": "api"
    })];

    for ex in exceptions {
        let target = ex.target.trim();
        if target.is_empty() {
            continue;
        }
        let mut rule = json!({
            "type": "field",
            "outboundTag": "direct"
        });
        if target.contains('/') || target.parse::<IpAddr>().is_ok() {
            rule["ip"] = json!([target]);
        } else {
            rule["domain"] = json!([format!("full:{}", target)]);
        }
        if !ex.ports.trim().is_empty() {
            rule["port"] = json!(ex.ports.trim());
        }
        rules.push(rule);
    }

    // Block all private, loopback, link-local, CGNAT, cloud metadata, and IPv6 ULA ranges
    let mut blocked_ips: Vec<String> = Vec::new();
    for cidr in PRIVATE_CIDRS_V4.iter().chain(PRIVATE_CIDRS_V6.iter()) {
        blocked_ips.push((*cidr).to_string());
    }
    rules.push(json!({
        "type": "field",
        "ip": blocked_ips,
        "outboundTag": "blocked"
    }));

    // Block access to host's own management/stats/maintenance ports via public IP or public_host
    let protected_ports = cfg.all_protected_ports();
    if !protected_ports.is_empty() {
        let port_csv = protected_ports
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let self_ips = detect_self_ips(cfg);
        if !self_ips.is_empty() {
            rules.push(json!({
                "type": "field",
                "ip": self_ips,
                "port": port_csv,
                "outboundTag": "blocked"
            }));
        }
        if !cfg.public_host.trim().is_empty() {
            rules.push(json!({
                "type": "field",
                "domain": [format!("full:{}", cfg.public_host.trim())],
                "port": port_csv,
                "outboundTag": "blocked"
            }));
        }
    }

    json!({
        "log": {
            "loglevel": "warning"
        },
        "stats": {},
        "api": {
            "tag": "api",
            "services": ["StatsService", "HandlerService"]
        },
        "policy": {
            "levels": {
                "0": {
                    "statsUserUplink": true,
                    "statsUserDownlink": true,
                    "statsUserOnline": true
                }
            },
            "system": {
                "statsInboundUplink": true,
                "statsInboundDownlink": true
            }
        },
        "inbounds": xray_inbounds,
        "outbounds": [
            { "tag": "direct", "protocol": "freedom" },
            { "tag": "blocked", "protocol": "blackhole" }
        ],
        "routing": {
            // IPIfNonMatch ensures domains resolving to private/loopback/metadata/self IPs are also blocked (SEC-01)
            "domainStrategy": "IPIfNonMatch",
            "rules": rules
        }
    })
}

pub fn render_hysteria_config(cfg: &AppConfig, inbounds: &[Inbound], users: &[User]) -> Result<Option<String>, String> {
    render_hysteria_config_with_grants(cfg, inbounds, users, None, &[])
}

pub fn render_hysteria_config_with_grants(
    cfg: &AppConfig,
    inbounds: &[Inbound],
    users: &[User],
    grants: Option<&HashMap<i64, Vec<i64>>>,
    exceptions: &[AclException],
) -> Result<Option<String>, String> {
    render_hysteria_config_for_clients(cfg, inbounds, users, &[], grants, None, exceptions)
}

pub fn render_hysteria_config_for_clients(
    cfg: &AppConfig,
    inbounds: &[Inbound],
    users: &[User],
    clients_list: &[Client],
    legacy_grants: Option<&HashMap<i64, Vec<i64>>>,
    client_grants: Option<&HashMap<i64, Vec<i64>>>,
    exceptions: &[AclException],
) -> Result<Option<String>, String> {
    let Some(ib) = inbounds
        .iter()
        .find(|i| i.enabled && i.protocol == "hysteria2") else {
            return Ok(None);
        };
    let s: Value = serde_json::from_str(&ib.settings_json)
        .map_err(|_| "HY2 settings JSON 无效".to_string())?;
    let congestion = crate::hy2_congestion::Hy2Congestion::parse(&s)
        .map_err(|e| format!("{}: {}", e.field, e.message))?;
    let now = Utc::now().timestamp();
    let user_map: HashMap<i64, &User> = users.iter().map(|u| (u.id, u)).collect();
    let use_client_model = !clients_list.is_empty() || client_grants.is_some();

    let cert = s
        .get("cert_path")
        .and_then(|v| v.as_str())
        .filter(|x| !x.is_empty())
        .unwrap_or(&cfg.cert_fullchain_path);
    let key = s
        .get("key_path")
        .and_then(|v| v.as_str())
        .filter(|x| !x.is_empty())
        .unwrap_or(&cfg.cert_privkey_path);
    let masq_url = s
        .get("masquerade_url")
        .and_then(|v| v.as_str())
        .filter(|x| !x.is_empty())
        .unwrap_or("https://127.0.0.1:45153");
    let stats_secret = s
        .get("stats_secret")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    let mut userpass = serde_yaml::Mapping::new();
    if use_client_model {
        for c in clients_list {
            if c.protocol != "hysteria2" || c.hy2_password.trim().is_empty() {
                continue;
            }
            let Some(owner) = user_map.get(&c.user_id) else {
                continue;
            };
            if !c.is_effective_active(owner, now) {
                continue;
            }
            let allowed = client_grants
                .and_then(|m| m.get(&c.id))
                .map(|ids| ids.contains(&ib.id))
                .unwrap_or(false);
            if allowed {
                userpass.insert(
                    serde_yaml::Value::String(c.core_identity.clone()),
                    serde_yaml::Value::String(c.hy2_password.clone()),
                );
            }
        }
    } else {
        let active_users: Vec<&User> = users
            .iter()
            .filter(|u| u.is_active(now) && user_allowed_inbound(legacy_grants, u.id, ib.id))
            .collect();
        for u in active_users {
            userpass.insert(
                serde_yaml::Value::String(u.effective_core_id().to_string()),
                serde_yaml::Value::String(u.hy2_password.clone()),
            );
        }
    }

    // Hysteria2 v2.x rejects empty `auth.userpass: {}`. When zero effective active HY2 clients
    // remain (e.g., last user/client disabled, expired, over-quota, or deleted), returning `None`
    // transitions `hysteria-server` into the unified target=stopped path (stops service, removes
    // config, verifies UDP listener absent) so a revoked last user is NEVER left allowed by
    // rolling back to an old config, and restarts automatically once a valid client returns.
    if userpass.is_empty() {
        return Ok(None);
    }

    let listen_addr = if ib.listen == "0.0.0.0" || ib.listen == "::" || ib.listen.is_empty() {
        format!(":{}", ib.port)
    } else {
        format!("{}:{}", ib.listen, ib.port)
    };

    let mut doc = serde_yaml::Mapping::new();
    doc.insert("listen".into(), listen_addr.into());

    let mut tls = serde_yaml::Mapping::new();
    tls.insert("cert".into(), cert.into());
    tls.insert("key".into(), key.into());
    doc.insert("tls".into(), serde_yaml::Value::Mapping(tls));

    let mut auth = serde_yaml::Mapping::new();
    auth.insert("type".into(), "userpass".into());
    auth.insert("userpass".into(), serde_yaml::Value::Mapping(userpass));
    doc.insert("auth".into(), serde_yaml::Value::Mapping(auth));

    // SEC-01: Server-side ACL blocking private, loopback, link-local, metadata, IPv6 ULA,
    // domains resolving to those IPs, and host's own management/stats/maintenance ports.
    let mut acl_lines: Vec<serde_yaml::Value> = Vec::new();
    for ex in exceptions {
        let target = ex.target.trim();
        if target.is_empty() {
            continue;
        }
        if ex.ports.trim().is_empty() {
            acl_lines.push(format!("direct({})", target).into());
        } else {
            acl_lines.push(format!("direct({}, {})", target, ex.ports.trim()).into());
        }
    }

    for cidr in PRIVATE_CIDRS_V4.iter().chain(PRIVATE_CIDRS_V6.iter()) {
        acl_lines.push(format!("reject({})", cidr).into());
    }

    let protected_ports = cfg.all_protected_ports();
    let self_ips = detect_self_ips(cfg);
    for ip in &self_ips {
        let cidr = if ip.contains(':') {
            format!("{}/128", ip)
        } else {
            format!("{}/32", ip)
        };
        for p in &protected_ports {
            acl_lines.push(format!("reject({}, tcp/{})", cidr, p).into());
            acl_lines.push(format!("reject({}, udp/{})", cidr, p).into());
        }
    }
    if !cfg.public_host.trim().is_empty() {
        let host = cfg.public_host.trim();
        for p in &protected_ports {
            acl_lines.push(format!("reject({}, tcp/{})", host, p).into());
            acl_lines.push(format!("reject({}, udp/{})", host, p).into());
        }
    }
    acl_lines.push("direct(all)".into());

    let mut acl = serde_yaml::Mapping::new();
    acl.insert("inline".into(), serde_yaml::Value::Sequence(acl_lines));
    doc.insert("acl".into(), serde_yaml::Value::Mapping(acl));

    let mut masq = serde_yaml::Mapping::new();
    masq.insert("type".into(), "proxy".into());
    let mut proxy = serde_yaml::Mapping::new();
    proxy.insert("url".into(), masq_url.into());
    proxy.insert("rewriteHost".into(), serde_yaml::Value::Bool(true));
    proxy.insert("insecure".into(), serde_yaml::Value::Bool(true));
    masq.insert("proxy".into(), serde_yaml::Value::Mapping(proxy));
    doc.insert("masquerade".into(), serde_yaml::Value::Mapping(masq));

    let mut stats = serde_yaml::Mapping::new();
    stats.insert("listen".into(), cfg.hysteria_stats_addr.clone().into());
    if !stats_secret.is_empty() {
        stats.insert("secret".into(), stats_secret.into());
    }
    doc.insert("trafficStats".into(), serde_yaml::Value::Mapping(stats));
    congestion.apply(&mut doc);

    serde_yaml::to_string(&serde_yaml::Value::Mapping(doc))
        .map(Some)
        .map_err(|e| format!("HY2 YAML 渲染失败: {}", e))
}

pub(crate) fn validate_xray_candidate(cfg: &AppConfig, tmp_xray_path: &Path) -> Result<(), String> {
    if !Path::new(&cfg.xray_bin).exists() {
        return Err(format!("xray binary not found at {}", cfg.xray_bin));
    }
    let out = Command::new(&cfg.xray_bin)
        .env("XRAY_LOCATION_ASSET", "/usr/local/share/xray")
        .args(["run", "-test", "-c", &tmp_xray_path.to_string_lossy()])
        .output()
        .map_err(|e| format!("xray test exec failed: {}", e))?;
    if !out.status.success() {
        let msg = format!(
            "{} {}",
            String::from_utf8_lossy(&out.stderr).trim(),
            String::from_utf8_lossy(&out.stdout).trim()
        );
        return Err(format!("xray config test failed: {}", msg.trim()));
    }
    Ok(())
}

pub(crate) fn validate_hy2_candidate(
    cfg: &AppConfig,
    hy2_yaml: &str,
    check_certs: bool,
) -> Result<(), String> {
    let parsed: serde_yaml::Value =
        serde_yaml::from_str(hy2_yaml).map_err(|e| format!("hysteria2 yaml parse failed: {}", e))?;
    if check_certs {
        if let Some(tls) = parsed.get("tls") {
            let cert = tls.get("cert").and_then(|v| v.as_str()).unwrap_or("");
            let key = tls.get("key").and_then(|v| v.as_str()).unwrap_or("");
            verify_tls_cert_and_key(cert, key).map_err(|e| e.message)?;
        }
        if !Path::new(&cfg.hysteria_bin).exists() {
            return Err(format!("hysteria binary not found at {}", cfg.hysteria_bin));
        }
    }
    Ok(())
}

/// Run a subprocess with a strict wall-clock deadline so non-responsive plain TCP listeners or
/// hung binaries can never block health checks indefinitely.
pub(crate) fn run_command_with_timeout(
    mut cmd: Command,
    timeout: Duration,
) -> Result<std::process::Output, String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawn subprocess failed: {}", e))?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                return child
                    .wait_with_output()
                    .map_err(|e| format!("collect subprocess output failed: {}", e));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("subprocess timed out after {}ms", timeout.as_millis()));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                return Err(format!("wait subprocess failed: {}", e));
            }
        }
    }
}

fn parse_proc_net_tcp_addr(hex_addr: &str, is_v6: bool) -> Option<(IpAddr, u16)> {
    let (ip_hex, port_hex) = hex_addr.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if !is_v6 {
        if ip_hex.len() != 8 {
            return None;
        }
        let raw = u32::from_str_radix(ip_hex, 16).ok()?;
        let octets = raw.to_ne_bytes();
        Some((IpAddr::V4(Ipv4Addr::from(octets)), port))
    } else {
        if ip_hex.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for word_idx in 0..4 {
            let chunk = &ip_hex[word_idx * 8..(word_idx + 1) * 8];
            let w = u32::from_str_radix(chunk, 16).ok()?;
            let ne = w.to_ne_bytes();
            bytes[word_idx * 4..(word_idx + 1) * 4].copy_from_slice(&ne);
        }
        Some((IpAddr::V6(Ipv6Addr::from(bytes)), port))
    }
}

/// Inspect `/proc/{pid}/fd` + `/proc/net/tcp{,6}` to list TCP sockets in `TCP_LISTEN` (`0A`)
/// genuinely owned by `pid`. Returns `Ok(Some(sockets))` on Linux, `Ok(None)` when `/proc` is absent.
pub(crate) fn read_pid_listening_tcp_sockets(pid: u32) -> Result<Option<Vec<(IpAddr, u16)>>, String> {
    if pid == 0 {
        return Err("invalid pid 0".to_string());
    }
    let fd_dir = Path::new("/proc").join(pid.to_string()).join("fd");
    if !fd_dir.exists() {
        if Path::new("/proc/net/tcp").exists() {
            return Err(format!("process /proc/{}/fd does not exist", pid));
        }
        return Ok(None);
    }
    let mut inodes: HashSet<u64> = HashSet::new();
    let entries = fs::read_dir(&fd_dir)
        .map_err(|e| format!("read {} failed: {}", fd_dir.display(), e))?;
    for entry in entries.flatten() {
        if let Ok(target) = fs::read_link(entry.path()) {
            let s = target.to_string_lossy();
            if let Some(inner) = s.strip_prefix("socket:[").and_then(|x| x.strip_suffix(']')) {
                if let Ok(ino) = inner.parse::<u64>() {
                    inodes.insert(ino);
                }
            }
        }
    }
    let mut listeners = Vec::new();
    for (proc_path, is_v6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
        let Ok(content) = fs::read_to_string(proc_path) else {
            continue;
        };
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 {
                continue;
            }
            // 0A == TCP_LISTEN
            if cols[3] != "0A" {
                continue;
            }
            let Ok(inode) = cols[9].parse::<u64>() else {
                continue;
            };
            if !inodes.contains(&inode) {
                continue;
            }
            if let Some((ip, port)) = parse_proc_net_tcp_addr(cols[1], is_v6) {
                listeners.push((ip, port));
            }
        }
    }
    Ok(Some(listeners))
}

fn listener_covers_target(bound_ip: IpAddr, bound_port: u16, target: SocketAddr) -> bool {
    if bound_port != target.port() {
        return false;
    }
    if bound_ip.is_unspecified() {
        return true;
    }
    match (bound_ip, target.ip()) {
        (IpAddr::V4(b), IpAddr::V4(t)) => b == t || t.is_unspecified(),
        (IpAddr::V6(b), IpAddr::V6(t)) => b == t || t.is_unspecified(),
        (IpAddr::V6(b), IpAddr::V4(t)) => {
            b.to_ipv4_mapped().map(|m| m == t).unwrap_or(false)
        }
        (IpAddr::V4(b), IpAddr::V6(t)) => {
            t.to_ipv4_mapped().map(|m| m == b).unwrap_or(false)
        }
    }
}

/// Verify that `pid` itself owns a listening TCP socket covering `addr`.
/// Prevents an unrelated plain TCP listener from falsely passing core/upgrade health checks.
pub(crate) fn pid_owns_tcp_endpoint(pid: u32, addr: &str) -> Result<bool, String> {
    let target: SocketAddr = addr
        .parse()
        .map_err(|e| format!("invalid socket address '{}': {}", addr, e))?;
    match read_pid_listening_tcp_sockets(pid)? {
        Some(sockets) => Ok(sockets
            .into_iter()
            .any(|(ip, port)| listener_covers_target(ip, port, target))),
        None => Ok(false),
    }
}

/// Verify that the currently running process `pid` is executing the exact on-disk binary `disk_bin`
/// (not a `(deleted)` unlinked older binary and not a different inode).
pub(crate) fn running_exe_matches_binary(pid: u32, disk_bin: &Path) -> Result<bool, String> {
    if pid == 0 {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let exe_path = Path::new("/proc").join(pid.to_string()).join("exe");
        let link_target = fs::read_link(&exe_path)
            .map_err(|e| format!("readlink {} failed: {}", exe_path.display(), e))?;
        if link_target.to_string_lossy().ends_with(" (deleted)") {
            return Ok(false);
        }
        let exe_meta = fs::metadata(&exe_path)
            .map_err(|e| format!("stat {} failed: {}", exe_path.display(), e))?;
        let disk_meta = fs::metadata(disk_bin)
            .map_err(|e| format!("stat {} failed: {}", disk_bin.display(), e))?;
        Ok(exe_meta.dev() == disk_meta.dev() && exe_meta.ino() == disk_meta.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = disk_bin;
        Ok(false)
    }
}

fn parse_version_output(stdout: &[u8]) -> String {
    let s = String::from_utf8_lossy(stdout);
    for line in s.lines() {
        let l = line.trim();
        if l.starts_with("Xray ") || l.starts_with("Version:") {
            return l.to_string();
        }
    }
    s.lines().next().unwrap_or("").trim().to_string()
}

/// Execute `/proc/{pid}/exe <ver_args>` to obtain the TRUE version of the running process image
/// (even when the binary file on disk was replaced by an unstarted candidate).
pub(crate) fn read_running_process_version(pid: u32, ver_args: &[&str]) -> Result<String, String> {
    if pid == 0 {
        return Err("service pid is 0 (not running)".to_string());
    }
    let exe_path = Path::new("/proc").join(pid.to_string()).join("exe");
    if !exe_path.exists() {
        return Err(format!("running executable {} not found", exe_path.display()));
    }
    let mut cmd = Command::new(&exe_path);
    cmd.args(ver_args);
    let out = run_command_with_timeout(cmd, Duration::from_secs(2))?;
    if !out.status.success() {
        return Err(format!(
            "{} {:?} exited {}: {}",
            exe_path.display(),
            ver_args,
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let parsed = parse_version_output(&out.stdout);
    if parsed.is_empty() {
        return Err("running process version output is empty".to_string());
    }
    Ok(parsed)
}

/// Perform a genuine Xray gRPC StatsService `statssys` RPC against `api_addr` with a strict timeout.
/// A plain TCP listener (non-HTTP/2 gRPC server) MUST fail this check.
pub(crate) fn probe_xray_grpc_sys_stats(xray_bin: &str, api_addr: &str) -> Result<Value, String> {
    if !Path::new(xray_bin).exists() {
        return Err(format!("xray binary not found at {}", xray_bin));
    }
    let mut cmd = Command::new(xray_bin);
    cmd.args(["api", "statssys", "--server", api_addr]);
    let out = run_command_with_timeout(cmd, Duration::from_millis(1800))?;
    if !out.status.success() {
        return Err(format!(
            "xray api statssys failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let val: Value = serde_json::from_slice(&out.stdout)
        .map_err(|e| format!("xray api statssys returned invalid JSON: {}", e))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "xray api statssys response is not a JSON object".to_string())?;
    let has_sys_field = obj.contains_key("Uptime")
        || obj.contains_key("NumGoroutine")
        || obj.contains_key("Alloc")
        || obj.contains_key("Sys");
    if !has_sys_field {
        return Err("xray api statssys response missing expected Xray runtime fields".to_string());
    }
    Ok(val)
}

/// Perform a genuine HTTP/1.1 probe against Hysteria2's Traffic Stats API.
/// A plain TCP listener that does not speak HTTP MUST fail this check.
pub(crate) fn probe_hysteria_http_api(addr: &str, secret: Option<&str>) -> Result<(), String> {
    let sa: SocketAddr = addr
        .parse()
        .map_err(|e| format!("invalid hysteria stats addr '{}': {}", addr, e))?;
    let mut stream = TcpStream::connect_timeout(&sa, Duration::from_millis(500))
        .map_err(|e| format!("connect {} failed: {}", addr, e))?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1000)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(1000)));

    let mut req = format!("GET /traffic HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n", addr);
    if let Some(sec) = secret.filter(|s| !s.is_empty()) {
        req.push_str(&format!("Authorization: {}\r\n", sec));
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write hysteria probe failed: {}", e))?;

    let mut buf = [0u8; 4096];
    let n = stream
        .read(&mut buf)
        .map_err(|e| format!("read hysteria probe response failed: {}", e))?;
    if n == 0 {
        return Err("hysteria stats endpoint closed connection without HTTP response".to_string());
    }
    let resp_str = String::from_utf8_lossy(&buf[..n]);
    let status_line = resp_str.lines().next().unwrap_or("");
    if !status_line.starts_with("HTTP/1.") {
        return Err(format!(
            "hysteria stats endpoint did not return HTTP/1.x response: '{}'",
            status_line
        ));
    }
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    match secret.filter(|s| !s.is_empty()) {
        Some(_) if status_code == 200 => Ok(()),
        Some(_) => Err(format!(
            "hysteria stats endpoint returned unexpected HTTP {} with configured secret",
            status_code
        )),
        None if status_code == 200 || status_code == 401 => Ok(()),
        None => Err(format!(
            "hysteria stats endpoint returned unexpected HTTP {}",
            status_code
        )),
    }
}

fn probe_tcp_endpoint(addr: &str) -> bool {
    let Ok(sa) = addr.parse::<SocketAddr>() else {
        return false;
    };
    TcpStream::connect_timeout(&sa, Duration::from_millis(400)).is_ok()
}

fn read_systemd_service_state(service: &str) -> (bool, String, u32) {
    let state = Command::new("systemctl")
        .args(["is-active", service])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let active = state == "active";
    let pid = Command::new("systemctl")
        .args(["show", "-p", "ExecMainPID", "--value", service])
        .output()
        .ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u32>().ok())
        .unwrap_or(0);
    (active, state, pid)
}

#[cfg_attr(test, allow(dead_code))]
fn health_check_core(
    cfg: &AppConfig,
    service: &str,
    endpoint_addr: &str,
    hy2_secret: Option<&str>,
) -> Result<(), String> {
    let mut last_err = format!("health check timed out for {}", service);
    for _ in 0..20 {
        let (active, state, pid) = read_systemd_service_state(service);
        if !active || pid == 0 {
            last_err = format!("service {} not active (state={}, pid={})", service, state, pid);
            std::thread::sleep(Duration::from_millis(200));
            continue;
        }
        if endpoint_addr.is_empty() {
            return Ok(());
        }
        let check_res = match service {
            "xray" => {
                let exe_ok = running_exe_matches_binary(pid, Path::new(&cfg.xray_bin))
                    .unwrap_or(false);
                if !exe_ok {
                    Err(format!(
                        "xray pid {} is not running current on-disk binary {}",
                        pid, cfg.xray_bin
                    ))
                } else if !pid_owns_tcp_endpoint(pid, endpoint_addr).unwrap_or(false) {
                    Err(format!(
                        "xray pid {} does not own stats API listener {}",
                        pid, endpoint_addr
                    ))
                } else {
                    probe_xray_grpc_sys_stats(&cfg.xray_bin, endpoint_addr).map(|_| ())
                }
            }
            "hysteria-server" => {
                let exe_ok = running_exe_matches_binary(pid, Path::new(&cfg.hysteria_bin))
                    .unwrap_or(false);
                if !exe_ok {
                    Err(format!(
                        "hysteria pid {} is not running current on-disk binary {}",
                        pid, cfg.hysteria_bin
                    ))
                } else if !pid_owns_tcp_endpoint(pid, endpoint_addr).unwrap_or(false) {
                    Err(format!(
                        "hysteria pid {} does not own stats API listener {}",
                        pid, endpoint_addr
                    ))
                } else {
                    probe_hysteria_http_api(endpoint_addr, hy2_secret)
                }
            }
            _ => {
                if probe_tcp_endpoint(endpoint_addr) {
                    Ok(())
                } else {
                    Err(format!("endpoint {} unreachable", endpoint_addr))
                }
            }
        };
        match check_res {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = e;
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }
    Err(format!(
        "health check failed for {} (endpoint {}): {}",
        service, endpoint_addr, last_err
    ))
}

fn read_file_hash(path: &Path) -> Option<String> {
    fs::read(path).ok().map(|b| sha256_bytes(&b))
}

/// Core atomic dual-config candidate validate + swap + rollback implementation (SPEC CFG-01, SEC-02).
/// Never modifies EITHER live config unless BOTH candidates pass validation and staging succeeds.
pub fn apply_configs_detailed(
    cfg: &AppConfig,
    inbounds: &[Inbound],
    users: &[User],
    grants: Option<&HashMap<i64, Vec<i64>>>,
    exceptions: &[AclException],
    reload_services: bool,
    force_write: bool,
) -> Result<(bool, bool, bool, bool, String), (String, bool)> {
    let controller = default_service_controller();
    apply_configs_detailed_with_controller(
        cfg,
        inbounds,
        users,
        grants,
        exceptions,
        reload_services,
        force_write,
        controller.as_ref(),
    )
}

/// Verify that no UDP listener remains bound on `port` in `/proc/net/udp{,6}` (Linux, B03.1).
#[allow(dead_code)]
pub(crate) fn verify_udp_listener_absent(port: u16) -> Result<(), String> {
    if port == 0 {
        return Ok(());
    }
    let mut found = false;
    for (proc_path, is_v6) in [("/proc/net/udp", false), ("/proc/net/udp6", true)] {
        let Ok(content) = fs::read_to_string(proc_path) else {
            continue;
        };
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 4 {
                continue;
            }
            if let Some((_, bound_port)) = parse_proc_net_tcp_addr(cols[1], is_v6) {
                if bound_port == port {
                    found = true;
                    break;
                }
            }
        }
    }
    if found {
        Err(format!("UDP port {} still has an active listener after stopping hysteria-server", port))
    } else {
        Ok(())
    }
}

fn extract_hy2_listen_port_from_yaml(raw: &str) -> Option<u16> {
    let parsed: serde_yaml::Value = serde_yaml::from_str(raw).ok()?;
    let listen = parsed.get("listen")?.as_str()?;
    listen.rsplit_once(':')?.1.trim().parse::<u16>().ok()
}

#[allow(clippy::too_many_arguments)]
pub fn apply_configs_detailed_with_controller(
    cfg: &AppConfig,
    inbounds: &[Inbound],
    users: &[User],
    grants: Option<&HashMap<i64, Vec<i64>>>,
    exceptions: &[AclException],
    reload_services: bool,
    force_write: bool,
    controller: &dyn CoreServiceController,
) -> Result<(bool, bool, bool, bool, String), (String, bool)> {
    apply_configs_for_clients_with_controller(
        cfg,
        inbounds,
        users,
        &[],
        grants,
        None,
        exceptions,
        reload_services,
        force_write,
        controller,
    )
    .map(|(xc, hc, xr, hr, _hs, msg)| (xc, hc, xr, hr, msg))
}

#[allow(clippy::too_many_arguments)]
pub fn apply_configs_for_clients_with_controller(
    cfg: &AppConfig,
    inbounds: &[Inbound],
    users: &[User],
    clients: &[Client],
    legacy_grants: Option<&HashMap<i64, Vec<i64>>>,
    client_grants: Option<&HashMap<i64, Vec<i64>>>,
    exceptions: &[AclException],
    reload_services: bool,
    force_write: bool,
    controller: &dyn CoreServiceController,
) -> Result<(bool, bool, bool, bool, bool, String), (String, bool)> {
    apply_configs_for_clients_with_controller_and_fault(
        cfg,
        inbounds,
        users,
        clients,
        legacy_grants,
        client_grants,
        exceptions,
        reload_services,
        force_write,
        controller,
        ConfigApplyFaultInjection::None,
    )
    .map_err(|(e, rb, _swapped)| (e, rb))
}

/// Returns `Err((message, rolled_back_cleanly, live_files_touched))`.
/// When `live_files_touched == false` (pre-swap validation/staging error), live configs & cores
/// were never modified so the failure is `failed`, NOT `degraded`!
#[allow(clippy::too_many_arguments)]
fn apply_configs_for_clients_with_controller_and_fault(
    cfg: &AppConfig,
    inbounds: &[Inbound],
    users: &[User],
    clients: &[Client],
    legacy_grants: Option<&HashMap<i64, Vec<i64>>>,
    client_grants: Option<&HashMap<i64, Vec<i64>>>,
    exceptions: &[AclException],
    reload_services: bool,
    force_write: bool,
    controller: &dyn CoreServiceController,
    fault: ConfigApplyFaultInjection,
) -> Result<(bool, bool, bool, bool, bool, String), (String, bool, bool)> {
    let xray_val = render_xray_config_for_clients(
        cfg,
        inbounds,
        users,
        clients,
        legacy_grants,
        client_grants,
        exceptions,
    );
    let xray_json = serde_json::to_string_pretty(&xray_val).map_err(|e| (e.to_string(), false, false))?;
    let xray_hash = sha256_bytes(xray_json.as_bytes());

    let hy2_yaml_opt = render_hysteria_config_for_clients(
        cfg,
        inbounds,
        users,
        clients,
        legacy_grants,
        client_grants,
        exceptions,
    ).map_err(|e| (e, false, false))?;
    let hy2_hash = hy2_yaml_opt
        .as_ref()
        .map(|y| sha256_bytes(y.as_bytes()))
        .unwrap_or_default();

    if cfg.dry_run {
        return Ok((
            false,
            false,
            false,
            false,
            false,
            "dry-run: rendered & validated xray & hysteria2 configs".to_string(),
        ));
    }

    let xray_path = Path::new(&cfg.xray_config_path);
    let hy2_path = Path::new(&cfg.hysteria_config_path);

    let xray_changed = force_write || read_file_hash(xray_path).as_deref() != Some(&xray_hash);
    // R01 / B03.1 FIX: Disabling or deleting the last HY2 inbound is an EXPLICIT "target = stopped"
    // state transition whenever an old HY2 config file exists OR hysteria-server is still running.
    let hy2_should_stop =
        hy2_yaml_opt.is_none() && (hy2_path.exists() || controller.is_service_active("hysteria-server"));
    let hy2_changed = match &hy2_yaml_opt {
        Some(_) => force_write || read_file_hash(hy2_path).as_deref() != Some(&hy2_hash),
        None => hy2_should_stop,
    };

    if !xray_changed && !hy2_changed {
        return Ok((
            false,
            false,
            false,
            false,
            false,
            "configs unchanged; cores kept running without interruption".to_string(),
        ));
    }

    // Stage BOTH candidates as unique 0600 temp files BEFORE touching live files
    let tmp_xray = if xray_changed {
        Some(write_private_temp(xray_path, xray_json.as_bytes()).map_err(|e| (e, false, false))?)
    } else {
        None
    };

    let tmp_hy2 = if let Some(ref hy2_yaml) = hy2_yaml_opt {
        if hy2_changed {
            match write_private_temp(hy2_path, hy2_yaml.as_bytes()) {
                Ok(p) => Some(p),
                Err(e) => {
                    if let Some(ref tx) = tmp_xray {
                        let _ = fs::remove_file(tx);
                    }
                    return Err((e, false, false));
                }
            }
        } else {
            None
        }
    } else {
        None
    };

    // Validate BOTH candidates BEFORE swapping either file
    if let Some(ref tx) = tmp_xray {
        if let Err(e) = validate_xray_candidate(cfg, tx) {
            let _ = fs::remove_file(tx);
            if let Some(ref th) = tmp_hy2 {
                let _ = fs::remove_file(th);
            }
            return Err((e, false, false));
        }
    }
    if let Some(ref hy2_yaml) = hy2_yaml_opt {
        if tmp_hy2.is_some() {
            if let Err(e) = validate_hy2_candidate(cfg, hy2_yaml, reload_services) {
                if let Some(ref tx) = tmp_xray {
                    let _ = fs::remove_file(tx);
                }
                if let Some(ref th) = tmp_hy2 {
                    let _ = fs::remove_file(th);
                }
                return Err((e, false, false));
            }
        }
    }

    // Preserve previous live bytes in memory for rollback
    let prev_xray = if tmp_xray.is_some() {
        fs::read(xray_path).ok()
    } else {
        None
    };
    let prev_hy2 = if tmp_hy2.is_some() || hy2_should_stop {
        fs::read(hy2_path).ok()
    } else {
        None
    };
    let prev_hy2_port = prev_hy2
        .as_deref()
        .and_then(|b| std::str::from_utf8(b).ok())
        .and_then(extract_hy2_listen_port_from_yaml)
        .or_else(|| inbounds.iter().find(|i| i.protocol == "hysteria2").map(|i| i.port));

    let rollback_files = |did_xray: bool, did_hy2: bool| -> bool {
        let mut ok = true;
        if did_xray {
            if let Some(ref old) = prev_xray {
                if write_private_file_atomic(xray_path, old).is_err() {
                    ok = false;
                }
            } else {
                let _ = fs::remove_file(xray_path);
            }
        }
        if did_hy2 {
            if let Some(ref old) = prev_hy2 {
                if write_private_file_atomic(hy2_path, old).is_err() {
                    ok = false;
                }
            } else {
                let _ = fs::remove_file(hy2_path);
            }
        }
        ok
    };

    // Commit atomic swaps
    let mut swapped_xray = false;
    let mut swapped_hy2 = false;

    if let Some(ref tx) = tmp_xray {
        if let Err(e) = fs::rename(tx, xray_path) {
            let _ = fs::remove_file(tx);
            if let Some(ref th) = tmp_hy2 {
                let _ = fs::remove_file(th);
            }
            return Err((format!("atomic replace xray config failed: {}", e), false, false));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(xray_path, fs::Permissions::from_mode(0o600));
        }
        swapped_xray = true;
    }

    if fault == ConfigApplyFaultInjection::CrashAfterFirstCoreSwap {
        return Err(("__SIMULATED_CRASH_AFTER_FIRST_CORE_SWAP__".to_string(), false, true));
    }

    if let Some(ref th) = tmp_hy2 {
        if let Err(e) = fs::rename(th, hy2_path) {
            let _ = fs::remove_file(th);
            let rb = rollback_files(swapped_xray, false);
            return Err((format!("atomic replace hy2 config failed: {}", e), rb, true));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(hy2_path, fs::Permissions::from_mode(0o600));
        }
        swapped_hy2 = true;
    }

    if fault == ConfigApplyFaultInjection::CrashAfterSecondCoreSwap {
        return Err(("__SIMULATED_CRASH_AFTER_SECOND_CORE_SWAP__".to_string(), false, true));
    }

    let mut xray_restarted = false;
    let mut hy2_restarted = false;
    let mut hy2_stopped = false;

    let hy2_secret = inbounds
        .iter()
        .find(|i| i.enabled && i.protocol == "hysteria2")
        .and_then(|i| serde_json::from_str::<Value>(&i.settings_json).ok())
        .and_then(|v| v.get("stats_secret").and_then(|s| s.as_str()).map(String::from));

    if reload_services {
        if swapped_xray {
            if let Err(e) = controller
                .restart_service("xray")
                .and_then(|_| controller.health_check_core(cfg, "xray", &cfg.xray_api_addr, None))
            {
                let mut rb = rollback_files(swapped_xray, swapped_hy2);
                if rb {
                    rb = controller
                        .restart_service("xray")
                        .and_then(|_| {
                            controller.health_check_core(cfg, "xray", &cfg.xray_api_addr, None)
                        })
                        .is_ok();
                }
                return Err((e, rb, true));
            }
            xray_restarted = true;
        }

        if hy2_yaml_opt.is_some() {
            if swapped_hy2 {
                if let Err(e) = controller.restart_service("hysteria-server").and_then(|_| {
                    controller.health_check_core(
                        cfg,
                        "hysteria-server",
                        &cfg.hysteria_stats_addr,
                        hy2_secret.as_deref(),
                    )
                }) {
                    let mut rb = rollback_files(swapped_xray, swapped_hy2);
                    if rb {
                        if swapped_xray {
                            rb = rb && controller.restart_service("xray").is_ok();
                        }
                        if prev_hy2.is_some() {
                            rb = rb
                                && controller
                                    .restart_service("hysteria-server")
                                    .and_then(|_| {
                                        controller.health_check_core(
                                            cfg,
                                            "hysteria-server",
                                            &cfg.hysteria_stats_addr,
                                            None,
                                        )
                                    })
                                    .is_ok();
                        }
                    }
                    return Err((e, rb, true));
                }
                hy2_restarted = true;
            }
        } else if hy2_should_stop {
            // R01 / B03.1-3 FIX: Explicitly stop hysteria-server, verify inactive & UDP listener gone,
            // and remove stale HY2 config. NEVER swallow stop failures!
            if let Err(e) = controller.stop_service("hysteria-server") {
                let mut rb = rollback_files(swapped_xray, false);
                if rb && swapped_xray {
                    rb = controller.restart_service("xray").is_ok();
                }
                return Err((format!("failed to stop hysteria-server: {}", e), rb, true));
            }
            if controller.is_service_active("hysteria-server") {
                return Err((
                    "hysteria-server reported still active after stop_service".to_string(),
                    false,
                    true,
                ));
            }
            if let Some(port) = prev_hy2_port {
                if let Err(e) = controller.verify_udp_port_closed(port) {
                    return Err((e, false, true));
                }
            }
            if hy2_path.exists() {
                let _ = fs::remove_file(hy2_path);
            }
            hy2_stopped = true;
        }
    } else if hy2_should_stop && hy2_path.exists() {
        let _ = fs::remove_file(hy2_path);
        hy2_stopped = true;
    }

    Ok((
        swapped_xray,
        swapped_hy2 || hy2_stopped,
        xray_restarted,
        hy2_restarted,
        hy2_stopped,
        if hy2_stopped {
            "configs validated and applied (hysteria-server stopped)".to_string()
        } else {
            "configs validated and applied".to_string()
        },
    ))
}

/// Simple synchronous wrapper for CLI & unit tests.
pub fn apply_configs(
    cfg: &AppConfig,
    inbounds: &[Inbound],
    users: &[User],
    reload_services: bool,
) -> Result<String, String> {
    apply_configs_detailed(cfg, inbounds, users, None, &[], reload_services, true)
        .map(|(_, _, _, _, msg)| msg)
        .map_err(|(e, _)| e)
}

impl ApplyCoordinator {
    /// Create a coordinator backed by an explicit service controller (used for isolated tests).
    #[allow(dead_code)]
    pub fn with_controller(controller: Arc<dyn CoreServiceController>) -> Self {
        Self {
            lock: Arc::new(Mutex::new(())),
            mutation_barrier: Arc::new(tokio::sync::RwLock::new(())),
            maintenance_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            recovery_scan_finished: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            recovery_succeeded: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            recovery_degraded_reason: Arc::new(std::sync::Mutex::new(None)),
            controller,
        }
    }

    pub fn service_generation(&self, service: &str) -> String {
        self.controller.service_generation(service)
    }

    pub fn is_service_active(&self, service: &str) -> bool {
        self.controller.is_service_active(service)
    }

    pub fn is_maintenance_active(&self) -> bool {
        self.maintenance_active.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn set_recovery_completed(&self, done: bool) {
        self.set_recovery_state(done, done, None);
    }

    /// Explicitly set startup recovery scan status vs clean convergence status (Supervisor Check 005).
    pub fn set_recovery_state(&self, scan_finished: bool, succeeded: bool, degraded_reason: Option<String>) {
        self.recovery_scan_finished
            .store(scan_finished, std::sync::atomic::Ordering::SeqCst);
        self.recovery_succeeded
            .store(succeeded, std::sync::atomic::Ordering::SeqCst);
        if let Ok(mut guard) = self.recovery_degraded_reason.lock() {
            *guard = if succeeded { None } else { degraded_reason };
        }
    }

    pub fn is_recovery_scan_finished(&self) -> bool {
        self.recovery_scan_finished
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn is_recovery_succeeded(&self) -> bool {
        self.recovery_succeeded
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn recovery_degraded_reason(&self) -> Option<String> {
        self.recovery_degraded_reason
            .lock()
            .ok()
            .and_then(|g| g.clone())
    }

    pub fn is_recovery_completed(&self) -> bool {
        self.is_recovery_scan_finished() && self.is_recovery_succeeded()
    }

    /// Acquire shared mutation guard for normal API writes, resets, and collector traffic commits.
    ///
    /// LOCK ORDERING CONTRACT (Supervisor Check 001):
    /// - Level 1: `mutation_barrier` (read for normal DB mutations; write for exclusive maintenance)
    /// - Level 2: `lock` (apply serialization lock)
    /// Callers MUST drop the returned read guard BEFORE calling `apply_from_db()` (which acquires Level 2),
    /// and `acquire()` ALWAYS acquires Level 1 (write) BEFORE Level 2 (`lock`), making lock-order inversion
    /// deadlocks structurally impossible.
    pub async fn enter_mutation(&self) -> tokio::sync::RwLockReadGuard<'_, ()> {
        self.mutation_barrier.read().await
    }

    /// Non-blocking check used when callers prefer immediate 423 Locked during maintenance barrier.
    pub fn try_enter_mutation(&self) -> Result<tokio::sync::RwLockReadGuard<'_, ()>, ()> {
        self.mutation_barrier.try_read().map_err(|_| ())
    }

    /// Acquire the exclusive maintenance barrier AND apply lock (used by backup restore, upgrade switch,
    /// and recovery). Strict lock order: Level 1 (`mutation_barrier.write()`) -> Level 2 (`lock.lock()`).
    /// Blocks ALL concurrent business mutations, traffic commits, and config applies (R05 / B05 / B08).
    pub async fn acquire(&self) -> MaintenanceGuard<'_> {
        let barrier_guard = self.mutation_barrier.write().await;
        self.maintenance_active.store(true, std::sync::atomic::Ordering::SeqCst);
        let apply_guard = self.lock.lock().await;
        MaintenanceGuard {
            _barrier_guard: barrier_guard,
            _apply_guard: apply_guard,
            flag: self.maintenance_active.clone(),
        }
    }

    /// Unified serialized entry point for Admin API, Collector, Startup Reconciliation & CLI (CFG-01/02/03, B05).
    pub async fn apply_from_db(
        &self,
        cfg: &AppConfig,
        db: &Database,
        trigger_source: &str,
        request_id: &str,
        reload_services: bool,
        force_write: bool,
    ) -> ApplyOutcome {
        let _guard = self.lock.lock().await;
        self.apply_from_db_unlocked(
            cfg,
            db,
            trigger_source,
            request_id,
            reload_services,
            force_write,
        )
        .await
    }

    /// Apply configs from DB when the caller already holds `ApplyCoordinator::acquire()`.
    pub async fn apply_from_db_unlocked(
        &self,
        cfg: &AppConfig,
        db: &Database,
        trigger_source: &str,
        request_id: &str,
        reload_services: bool,
        force_write: bool,
    ) -> ApplyOutcome {
        self.apply_from_db_unlocked_with_fault(
            cfg,
            db,
            trigger_source,
            request_id,
            reload_services,
            force_write,
            ConfigApplyFaultInjection::None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn apply_from_db_unlocked_with_fault(
        &self,
        cfg: &AppConfig,
        db: &Database,
        trigger_source: &str,
        request_id: &str,
        reload_services: bool,
        force_write: bool,
        fault: ConfigApplyFaultInjection,
    ) -> ApplyOutcome {
        let now = Utc::now().timestamp();
        let op_id = format!("op_apply_{}", &Uuid::new_v4().simple().to_string()[..12]);

        // B05.3 / Supervisor Check 002: Read ALL config inputs, grants, ACLs, latest_applied,
        // and desired_revision inside ONE database connection lock & ONE read transaction so
        // render/validate/record/publish never observe mixed revisions across concurrent writes.
        let snap_in = match db.read_apply_snapshot() {
            Ok(v) => v,
            Err(e) => {
                return ApplyOutcome {
                    ok: false,
                    target_version: 0,
                    applied_version: 0,
                    desired_revision: 0,
                    applied_revision: 0,
                    runtime_verified_at: 0,
                    operation_id: op_id,
                    operation_status: "failed".into(),
                    status: "failed".into(),
                    xray_changed: false,
                    hy2_changed: false,
                    xray_restarted: false,
                    hy2_restarted: false,
                    hy2_stopped: false,
                    rolled_back: false,
                    message: "读取一致配置快照失败".into(),
                    error: Some(e),
                    request_id: request_id.to_string(),
                };
            }
        };

        let prev_applied_ver = snap_in.prev_applied_version;
        let desired_rev = snap_in.desired_revision;
        let latest_applied = snap_in.latest_applied;
        let inbounds = snap_in.inbounds;
        let users = snap_in.users;
        let clients = snap_in.clients;
        let client_grants = snap_in.client_grants;
        let grants = snap_in.grants;
        let exceptions = snap_in.acl_exceptions;

        let fail_early = |msg: &str, err: String| ApplyOutcome {
            ok: false,
            target_version: prev_applied_ver,
            applied_version: prev_applied_ver,
            desired_revision: desired_rev,
            applied_revision: prev_applied_ver,
            runtime_verified_at: 0,
            operation_id: op_id.clone(),
            operation_status: "failed".into(),
            status: "failed".into(),
            xray_changed: false,
            hy2_changed: false,
            xray_restarted: false,
            hy2_restarted: false,
            hy2_stopped: false,
            rolled_back: false,
            message: msg.into(),
            error: Some(err),
            request_id: request_id.to_string(),
        };

        let user_map: HashMap<i64, &User> = users.iter().map(|u| (u.id, u)).collect();

        // Identify newly revoked HY2 client identities (user/client disabled, expired, over-quota, rotated, or grant removed)
        let hy2_ib_id = inbounds
            .iter()
            .find(|i| i.enabled && i.protocol == "hysteria2")
            .map(|i| i.id);
        let cur_active_hy2_ids: HashSet<String> = clients
            .iter()
            .filter(|c| {
                c.protocol == "hysteria2"
                    && user_map
                        .get(&c.user_id)
                        .map(|u| c.is_effective_active(u, now))
                        .unwrap_or(false)
                    && hy2_ib_id
                        .map(|iid| {
                            client_grants
                                .get(&c.id)
                                .map(|ids| ids.contains(&iid))
                                .unwrap_or(false)
                        })
                        .unwrap_or(false)
            })
            .map(|c| c.core_identity.clone())
            .collect();
        let prev_active_hy2_ids: HashSet<String> = latest_applied
            .as_ref()
            .and_then(|r| serde_json::from_str::<AppliedSnapshot>(&r.snapshot_json).ok())
            .map(|snap| {
                let prev_hy2_id = snap
                    .inbounds
                    .iter()
                    .find(|i| i.enabled && i.protocol == "hysteria2")
                    .map(|i| i.id);
                if snap.uses_client_model() {
                    let prev_um: HashMap<i64, &User> = snap.users.iter().map(|u| (u.id, u)).collect();
                    snap.clients
                        .iter()
                        .filter(|c| {
                            c.protocol == "hysteria2"
                                && prev_um
                                    .get(&c.user_id)
                                    .map(|u| c.is_effective_active(u, now))
                                    .unwrap_or(false)
                                && prev_hy2_id
                                    .map(|iid| {
                                        snap.client_grants
                                            .get(&c.id)
                                            .map(|ids| ids.contains(&iid))
                                            .unwrap_or(false)
                                    })
                                    .unwrap_or(false)
                        })
                        .map(|c| c.core_identity.clone())
                        .collect()
                } else {
                    let g_opt = if snap.grants.is_empty() { None } else { Some(&snap.grants) };
                    snap.users
                        .iter()
                        .filter(|u| {
                            u.is_active(now)
                                && prev_hy2_id
                                    .map(|iid| user_allowed_inbound(g_opt, u.id, iid))
                                    .unwrap_or(false)
                        })
                        .map(|u| u.effective_core_id().to_string())
                        .collect()
                }
            })
            .unwrap_or_default();
        let revoked_ids: Vec<String> = prev_active_hy2_ids
            .difference(&cur_active_hy2_ids)
            .cloned()
            .collect();

        let xray_val = render_xray_config_for_clients(
            cfg,
            &inbounds,
            &users,
            &clients,
            Some(&grants),
            Some(&client_grants),
            &exceptions,
        );
        let xray_json = serde_json::to_string_pretty(&xray_val).unwrap_or_default();
        let xray_hash = sha256_bytes(xray_json.as_bytes());
        let hy2_yaml_opt = match render_hysteria_config_for_clients(
            cfg,
            &inbounds,
            &users,
            &clients,
            Some(&grants),
            Some(&client_grants),
            &exceptions,
        ) {
            Ok(value) => value,
            Err(error) => return fail_early("HY2 配置渲染失败", error),
        };
        let hy2_hash = hy2_yaml_opt
            .as_ref()
            .map(|y| sha256_bytes(y.as_bytes()))
            .unwrap_or_default();

        let hy2_needs_stop = !cfg.dry_run
            && hy2_yaml_opt.is_none()
            && (Path::new(&cfg.hysteria_config_path).exists()
                || self.controller.is_service_active("hysteria-server"));
        let disk_matches = if cfg.dry_run {
            true
        } else {
            let x_ok = read_file_hash(Path::new(&cfg.xray_config_path)).as_deref() == Some(&xray_hash);
            let h_ok = match &hy2_yaml_opt {
                Some(_) => read_file_hash(Path::new(&cfg.hysteria_config_path)).as_deref() == Some(&hy2_hash),
                None => !hy2_needs_stop,
            };
            x_ok && h_ok
        };

        let snapshot_obj = AppliedSnapshot {
            version: prev_applied_ver + 1,
            model_version: APPLIED_SNAPSHOT_MODEL_V2,
            desired_revision: desired_rev,
            inbounds: inbounds.clone(),
            users: users.clone(),
            grants: grants.clone(),
            clients: clients.clone(),
            client_grants: client_grants.clone(),
        };
        let snapshot_json = serde_json::to_string(&snapshot_obj).unwrap_or_else(|_| "{}".into());

        // Persist unified operation record (B05.4)
        let _ = db.create_operation(&OperationRecord {
            id: op_id.clone(),
            kind: "config_apply".into(),
            status: "applying".into(),
            phase: "preparing".into(),
            actor: trigger_source.to_string(),
            request_id: request_id.to_string(),
            idempotency_key: String::new(),
            desired_revision: snapshot_obj.desired_revision,
            applied_revision: prev_applied_ver,
            target_summary: format!("xray={} hy2={}", &xray_hash[..xray_hash.len().min(8)], &hy2_hash[..hy2_hash.len().min(8)]),
            journal_path: String::new(),
            payload_json: json!({"trigger_source": trigger_source, "force_write": force_write}).to_string(),
            result_json: "{}".into(),
            error_code: String::new(),
            error_message: String::new(),
            created_at: now,
            updated_at: now,
            finished_at: 0,
            version: 1,
        });

        if !force_write && !hy2_needs_stop {
            if let Some(ref la) = latest_applied {
                if la.xray_hash == xray_hash && la.hy2_hash == hy2_hash && disk_matches {
                    let ver = match db.create_config_version(
                        &snapshot_json,
                        &xray_hash,
                        &hy2_hash,
                        "applied",
                        trigger_source,
                        request_id,
                    ) {
                        Ok(v) => v,
                        Err(e) => {
                            let _ = db.update_operation_state(
                                &op_id, "failed", "db_commit_failed", None, None,
                                Some("DB_ERROR"), Some(&e), true,
                            );
                            return fail_early("保存配置版本记录失败", e);
                        }
                    };
                    if let Err(e) = db.update_config_version_status(ver, "applied", "", true) {
                        let _ = db.update_operation_state(
                            &op_id, "failed", "db_commit_failed", None, None,
                            Some("DB_ERROR"), Some(&e), true,
                        );
                        return fail_early("提交已生效版本状态失败", e);
                    }
                    let _ = db.resolve_alert("config_apply_failed");
                    let verified_at = Utc::now().timestamp();
                    let _ = db.update_operation_state(
                        &op_id,
                        "succeeded",
                        "verified",
                        Some(ver),
                        Some(&json!({"noop": true, "xray_changed": false, "hy2_changed": false}).to_string()),
                        None,
                        None,
                        true,
                    );
                    return ApplyOutcome {
                        ok: true,
                        target_version: ver,
                        applied_version: ver,
                        desired_revision: ver,
                        applied_revision: ver,
                        runtime_verified_at: verified_at,
                        operation_id: op_id,
                        operation_status: "succeeded".into(),
                        status: "applied".into(),
                        xray_changed: false,
                        hy2_changed: false,
                        xray_restarted: false,
                        hy2_restarted: false,
                        hy2_stopped: false,
                        rolled_back: false,
                        message: "元数据已保存，核心配置无变更（未中断连接）".into(),
                        error: None,
                        request_id: request_id.to_string(),
                    };
                }
            }
        }

        let target_ver = match db.create_config_version(
            &snapshot_json,
            &xray_hash,
            &hy2_hash,
            "applying",
            trigger_source,
            request_id,
        ) {
            Ok(v) => v,
            Err(e) => {
                let _ = db.update_operation_state(
                    &op_id, "failed", "create_version_failed", None, None,
                    Some("DB_ERROR"), Some(&e), true,
                );
                return fail_early("创建配置版本记录失败", e);
            }
        };

        // Persist apply journal + BOTH previous live config files in restricted private directory
        // BEFORE touching any live file (B05.4 / Supervisor Check 005).
        // If persisting the journal or rollback backups fails, abort cleanly BEFORE modifying live files!
        let journal_dir = Path::new(&cfg.data_dir).join("ops-journal").join(&op_id);
        let journal_file = journal_dir.join("journal.json");
        let mut apply_journal = ConfigApplyJournal {
            operation_id: op_id.clone(),
            kind: "config_apply".into(),
            target_version: target_ver,
            prev_applied_version: prev_applied_ver,
            xray_hash: xray_hash.clone(),
            hy2_hash: hy2_hash.clone(),
            hy2_target_stopped: hy2_yaml_opt.is_none(),
            phase: "preparing".into(),
            prev_xray_existed: false,
            prev_xray_backup_path: None,
            prev_xray_sha256: None,
            prev_hy2_existed: false,
            prev_hy2_backup_path: None,
            prev_hy2_sha256: None,
            reload_services,
            started_at: now,
            updated_at: now,
            last_error: None,
        };

        if !cfg.dry_run {
            let persist_res: Result<(), String> = (|| {
                if fault == ConfigApplyFaultInjection::FailJournalWrite {
                    return Err("injected config_apply journal write failure".to_string());
                }
                fs::create_dir_all(&journal_dir)
                    .map_err(|e| format!("create ops-journal dir failed: {}", e))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&journal_dir, fs::Permissions::from_mode(0o700));
                }

                let xray_live = Path::new(&cfg.xray_config_path);
                if xray_live.exists() {
                    let bytes = fs::read(xray_live)
                        .map_err(|e| format!("read previous xray config failed: {}", e))?;
                    let sha = sha256_bytes(&bytes);
                    let bak = journal_dir.join("prev-xray.json");
                    write_private_file_atomic(&bak, &bytes)?;
                    apply_journal.prev_xray_existed = true;
                    apply_journal.prev_xray_backup_path = Some(bak.to_string_lossy().to_string());
                    apply_journal.prev_xray_sha256 = Some(sha);
                }

                let hy2_live = Path::new(&cfg.hysteria_config_path);
                if hy2_live.exists() {
                    let bytes = fs::read(hy2_live)
                        .map_err(|e| format!("read previous hy2 config failed: {}", e))?;
                    let sha = sha256_bytes(&bytes);
                    let bak = journal_dir.join("prev-hy2.yaml");
                    write_private_file_atomic(&bak, &bytes)?;
                    apply_journal.prev_hy2_existed = true;
                    apply_journal.prev_hy2_backup_path = Some(bak.to_string_lossy().to_string());
                    apply_journal.prev_hy2_sha256 = Some(sha);
                }

                apply_journal.phase = "swapping".into();
                apply_journal.updated_at = Utc::now().timestamp();
                let payload = serde_json::to_string_pretty(&apply_journal)
                    .map_err(|e| format!("serialize apply journal failed: {}", e))?;
                write_private_file_atomic(&journal_file, payload.as_bytes())?;
                Ok(())
            })();

            if let Err(e) = persist_res {
                let _ = fs::remove_dir_all(&journal_dir);
                let _ = db.update_config_version_status(target_ver, "failed", &e, false);
                let _ = db.update_operation_state(
                    &op_id,
                    "failed",
                    "journal_write_failed",
                    Some(prev_applied_ver),
                    None,
                    Some("APPLY_JOURNAL_ERROR"),
                    Some(&e),
                    true,
                );
                let _ = db.raise_alert("config_apply_failed", "critical", "config", &e);
                return fail_early("持久化配置应用恢复日志失败（未改动线上文件）", e);
            }

            let jpath_str = journal_file.to_string_lossy().to_string();
            let _ = db.with_conn(|c| {
                let _ = c.execute(
                    "UPDATE operations SET journal_path = ?1, phase = 'swapping' WHERE id = ?2",
                    rusqlite::params![jpath_str, op_id],
                );
                let _ = c.execute(
                    "UPDATE config_versions SET operation_id = ?1, phase = 'swapping', journal_path = ?2 WHERE version = ?3",
                    rusqlite::params![op_id, jpath_str, target_ver],
                );
                Ok(())
            });
        }

        // Pre-restart flush of pending traffic stats when core reload is expected (CFG-03)
        if reload_services && !cfg.dry_run {
            crate::collector::flush_before_restart(cfg, db, self).await;
        }

        let cfg_clone = cfg.clone();
        let inbounds_clone = inbounds.clone();
        let users_clone = users.clone();
        let clients_clone = clients.clone();
        let grants_clone = grants.clone();
        let client_grants_clone = client_grants.clone();
        let exceptions_clone = exceptions.clone();
        let controller_clone = self.controller.clone();

        let apply_res = tokio::task::spawn_blocking(move || {
            apply_configs_for_clients_with_controller_and_fault(
                &cfg_clone,
                &inbounds_clone,
                &users_clone,
                &clients_clone,
                Some(&grants_clone),
                Some(&client_grants_clone),
                &exceptions_clone,
                reload_services,
                force_write,
                controller_clone.as_ref(),
                fault,
            )
        })
        .await;

        match apply_res {
            Ok(Ok((xc, hc, xr, hr, hs, msg))) => {
                // Kick revoked HY2 clients via /kick API as belt-and-suspenders active connection revocation (B03.2)
                let mut kick_warning: Option<String> = None;
                if !revoked_ids.is_empty() && !cfg.dry_run && reload_services && !hs && hy2_yaml_opt.is_some() {
                    let hy2_secret = inbounds
                        .iter()
                        .find(|i| i.enabled && i.protocol == "hysteria2")
                        .and_then(|i| serde_json::from_str::<Value>(&i.settings_json).ok())
                        .and_then(|v| v.get("stats_secret").and_then(|s| s.as_str()).map(String::from))
                        .unwrap_or_default();
                    if let Err(e) = crate::collector::kick_hysteria_users(
                        &cfg.hysteria_stats_addr,
                        &hy2_secret,
                        &revoked_ids,
                    )
                    .await
                    {
                        kick_warning = Some(format!("HY2 踢出已撤销连接失败: {}", e));
                        let _ = db.raise_alert(
                            "hy2_kick_failed",
                            "warn",
                            "revocation",
                            kick_warning.as_deref().unwrap_or(""),
                        );
                    }
                }

                // B05.5: Do NOT report success if persisting applied status to DB fails!
                if let Err(e) = db.update_config_version_status(target_ver, "applied", "", true) {
                    let _ = db.update_operation_state(
                        &op_id, "degraded", "db_commit_failed", None, None,
                        Some("DB_COMMIT_FAILED"), Some(&e), true,
                    );
                    let _ = db.raise_alert("config_apply_failed", "critical", "config", &e);
                    return fail_early("核心已切换但写入数据库生效状态失败", e);
                }
                let verified_at = Utc::now().timestamp();
                let _ = db.with_conn(|c| {
                    let _ = c.execute(
                        "UPDATE config_versions SET operation_id = ?1, phase = 'verified', runtime_verified_at = ?2 WHERE version = ?3",
                        rusqlite::params![op_id, verified_at, target_ver],
                    );
                    Ok(())
                });
                let _ = db.resolve_alert("config_apply_failed");
                if !cfg.dry_run {
                    let _ = fs::remove_dir_all(&journal_dir);
                }
                let _ = db.update_operation_state(
                    &op_id,
                    "succeeded",
                    "verified",
                    Some(target_ver),
                    Some(&json!({
                        "xray_changed": xc,
                        "hy2_changed": hc,
                        "xray_restarted": xr,
                        "hy2_restarted": hr,
                        "hy2_stopped": hs,
                        "revoked_hy2_clients": revoked_ids.len(),
                        "kick_warning": kick_warning
                    }).to_string()),
                    None,
                    None,
                    true,
                );
                if self.is_recovery_scan_finished()
                    && !self.is_recovery_succeeded()
                    && db.list_degraded_recovery_operations().map(|v| v.is_empty()).unwrap_or(false)
                {
                    self.set_recovery_state(true, true, None);
                }
                ApplyOutcome {
                    ok: true,
                    target_version: target_ver,
                    applied_version: target_ver,
                    desired_revision: target_ver,
                    applied_revision: target_ver,
                    runtime_verified_at: verified_at,
                    operation_id: op_id,
                    operation_status: "succeeded".into(),
                    status: "applied".into(),
                    xray_changed: xc,
                    hy2_changed: hc,
                    xray_restarted: xr,
                    hy2_restarted: hr,
                    hy2_stopped: hs,
                    rolled_back: false,
                    message: msg,
                    error: None,
                    request_id: request_id.to_string(),
                }
            }
            Ok(Err((err_msg, rolled_back, live_files_touched))) => {
                // Simulated hard crash mid-switch (Supervisor Check 005 test hook):
                // Leave journal, config_version='applying', and operation='applying' untouched
                // so startup recovery (`recover_pending_config_applies`) must converge the real half-switched state.
                if err_msg == "__SIMULATED_CRASH_AFTER_FIRST_CORE_SWAP__"
                    || err_msg == "__SIMULATED_CRASH_AFTER_SECOND_CORE_SWAP__"
                {
                    return fail_early("simulated crash during config_apply swap", err_msg);
                }
                let status = if !live_files_touched {
                    "failed"
                } else if rolled_back {
                    "rolled_back"
                } else {
                    "degraded"
                };
                let phase = if !live_files_touched {
                    "validation_failed"
                } else if rolled_back {
                    "rolled_back"
                } else {
                    "rollback_failed"
                };
                let _ = db.update_config_version_status(target_ver, status, &err_msg, false);
                let _ = db.update_operation_state(
                    &op_id,
                    status,
                    phase,
                    Some(prev_applied_ver),
                    None,
                    Some("CONFIG_APPLY_FAILED"),
                    Some(&err_msg),
                    true,
                );
                if !cfg.dry_run {
                    if status != "degraded" {
                        let _ = fs::remove_dir_all(&journal_dir);
                    } else {
                        apply_journal.phase = "degraded".into();
                        apply_journal.updated_at = Utc::now().timestamp();
                        apply_journal.last_error = Some(err_msg.clone());
                        if let Ok(payload) = serde_json::to_string_pretty(&apply_journal) {
                            let _ = write_private_file_atomic(&journal_file, payload.as_bytes());
                        }
                        self.set_recovery_state(
                            self.is_recovery_scan_finished(),
                            false,
                            Some(format!("config_apply {} 进入 degraded: {}", op_id, err_msg)),
                        );
                    }
                }
                let _ = db.raise_alert(
                    "config_apply_failed",
                    if status == "degraded" { "critical" } else { "warn" },
                    "config",
                    &format!("配置版本 v{} 应用失败 ({}): {}", target_ver, status, err_msg),
                );
                ApplyOutcome {
                    ok: false,
                    target_version: target_ver,
                    applied_version: prev_applied_ver,
                    desired_revision: target_ver,
                    applied_revision: prev_applied_ver,
                    runtime_verified_at: 0,
                    operation_id: op_id,
                    operation_status: status.into(),
                    status: status.into(),
                    xray_changed: false,
                    hy2_changed: false,
                    xray_restarted: false,
                    hy2_restarted: false,
                    hy2_stopped: false,
                    rolled_back,
                    message: format!("配置应用失败: {}", err_msg),
                    error: Some(err_msg),
                    request_id: request_id.to_string(),
                }
            }
            Err(join_err) => {
                let err_msg = format!("apply worker join error: {}", join_err);
                let _ = db.update_config_version_status(target_ver, "failed", &err_msg, false);
                let _ = db.update_operation_state(
                    &op_id, "failed", "worker_panic", Some(prev_applied_ver), None,
                    Some("APPLY_WORKER_ERROR"), Some(&err_msg), true,
                );
                let _ = db.raise_alert("config_apply_failed", "critical", "config", &err_msg);
                ApplyOutcome {
                    ok: false,
                    target_version: target_ver,
                    applied_version: prev_applied_ver,
                    desired_revision: target_ver,
                    applied_revision: prev_applied_ver,
                    runtime_verified_at: 0,
                    operation_id: op_id,
                    operation_status: "failed".into(),
                    status: "failed".into(),
                    xray_changed: false,
                    hy2_changed: false,
                    xray_restarted: false,
                    hy2_restarted: false,
                    hy2_stopped: false,
                    rolled_back: false,
                    message: err_msg.clone(),
                    error: Some(err_msg),
                    request_id: request_id.to_string(),
                }
            }
        }
    }

    pub async fn restart_core_serialized(
        &self,
        cfg: &AppConfig,
        db: &Database,
        service: &str,
    ) -> Result<(), String> {
        let _guard = self.lock.lock().await;
        self.restart_core_unlocked(cfg, db, service).await
    }

    /// Restart a core service when the caller already holds `ApplyCoordinator::acquire()`.
    pub async fn restart_core_unlocked(
        &self,
        cfg: &AppConfig,
        db: &Database,
        service: &str,
    ) -> Result<(), String> {
        if cfg.dry_run {
            return Ok(());
        }
        crate::collector::flush_before_restart(cfg, db, self).await;
        let svc = service.to_string();
        let cfg_clone = cfg.clone();
        let ep = match service {
            "xray" => cfg.xray_api_addr.clone(),
            "hysteria-server" => cfg.hysteria_stats_addr.clone(),
            _ => String::new(),
        };
        let hy2_secret = if service == "hysteria-server" {
            db.list_inbounds()
                .ok()
                .and_then(|list| {
                    list.into_iter()
                        .find(|i| i.enabled && i.protocol == "hysteria2")
                })
                .and_then(|i| serde_json::from_str::<Value>(&i.settings_json).ok())
                .and_then(|v| {
                    v.get("stats_secret")
                        .and_then(|s| s.as_str())
                        .map(String::from)
                })
        } else {
            None
        };
        let controller = self.controller.clone();
        tokio::task::spawn_blocking(move || {
            controller.restart_service(&svc)?;
            if !ep.is_empty() {
                controller.health_check_core(&cfg_clone, &svc, &ep, hy2_secret.as_deref())?;
            }
            Ok(())
        })
        .await
        .map_err(|e| format!("restart task error: {}", e))?
    }
}

/// Startup interrupted `config_apply` reconciler (B05.4 / B05.5 / Supervisor Check 005).
/// Runs during server boot BEFORE accepting business writes.
/// Scans both pending `config_apply` rows in `operations` and `{data_dir}/ops-journal/*/journal.json`,
/// rolls back any half-switched dual-core config files to their verified pre-apply snapshots, restarts
/// & health-checks affected cores, and converges every interrupted operation to `rolled_back`, `failed`,
/// or `degraded` (keeping journals & reporting `degraded_ops` whenever clean convergence is impossible).
pub async fn recover_pending_config_applies(
    cfg: &AppConfig,
    db: &Database,
    coordinator: &ApplyCoordinator,
) -> ConfigRecoveryReport {
    let _barrier = coordinator.acquire().await;
    let mut report = ConfigRecoveryReport::default();
    let mut seen: HashSet<String> = HashSet::new();

    let ops_journal_root = Path::new(&cfg.data_dir).join("ops-journal");
    let mut pending: Vec<(String, Option<crate::db::OperationRecord>, Option<(std::path::PathBuf, ConfigApplyJournal)>)> =
        Vec::new();

    if let Ok(ops) = db.list_pending_operations() {
        for op in ops {
            if op.kind == "config_apply" {
                let jdir = ops_journal_root.join(&op.id);
                let jfile = jdir.join("journal.json");
                let journal = fs::read_to_string(&jfile)
                    .ok()
                    .and_then(|s| serde_json::from_str::<ConfigApplyJournal>(&s).ok())
                    .map(|j| (jdir, j));
                seen.insert(op.id.clone());
                pending.push((op.id.clone(), Some(op), journal));
            }
        }
    }

    if let Ok(entries) = fs::read_dir(&ops_journal_root) {
        for entry in entries.flatten() {
            let jdir = entry.path();
            if !jdir.is_dir() {
                continue;
            }
            let jfile = jdir.join("journal.json");
            let Ok(raw) = fs::read_to_string(&jfile) else {
                continue;
            };
            let Ok(journal) = serde_json::from_str::<ConfigApplyJournal>(&raw) else {
                continue;
            };
            if journal.kind != "config_apply" {
                continue;
            }
            let is_terminal = matches!(
                journal.phase.as_str(),
                "succeeded" | "rolled_back" | "degraded" | "failed"
            );
            if !is_terminal && seen.insert(journal.operation_id.clone()) {
                let db_op = db.get_operation(&journal.operation_id).ok().flatten();
                pending.push((journal.operation_id.clone(), db_op, Some((jdir, journal))));
            }
        }
    }

    for (op_id, db_op, journal_opt) in pending {
        match journal_opt {
            None => {
                // Missing or unreadable journal for a pending config_apply
                let pre_swap = db_op
                    .as_ref()
                    .map(|o| matches!(o.phase.as_str(), "preparing" | "validating" | "queued"))
                    .unwrap_or(false);
                if pre_swap {
                    let msg = "配置应用任务在切换文件前因进程中断终止（未修改核心配置）";
                    let _ = db.update_operation_state(
                        &op_id,
                        "failed",
                        "failed",
                        None,
                        Some(&json!({"ok": false, "interrupted_before_swap": true}).to_string()),
                        Some("INTERRUPTED_BEFORE_SWAP"),
                        Some(msg),
                        true,
                    );
                    report.recovered_ops.push(op_id);
                } else {
                    let msg = format!(
                        "配置应用任务 {} 在切换阶段中断且缺少或损坏 ops-journal 回退材料",
                        op_id
                    );
                    let _ = db.update_operation_state(
                        &op_id,
                        "degraded",
                        "degraded",
                        None,
                        Some(&json!({"ok": false, "missing_journal": true}).to_string()),
                        Some("APPLY_JOURNAL_MISSING"),
                        Some(&msg),
                        true,
                    );
                    let _ = db.raise_alert("config_apply_failed", "critical", "config", &msg);
                    report.degraded_ops.push(op_id);
                }
            }
            Some((jdir, mut journal)) => {
                if db_op.is_none() {
                    let now = Utc::now().timestamp();
                    let _ = db.create_operation(&crate::db::OperationRecord {
                        id: op_id.clone(),
                        kind: "config_apply".into(),
                        status: "rolling_back".into(),
                        phase: journal.phase.clone(),
                        actor: "startup_recovery".into(),
                        request_id: format!("recover-{}", op_id),
                        idempotency_key: String::new(),
                        desired_revision: journal.target_version,
                        applied_revision: journal.prev_applied_version,
                        target_summary: format!("config_version={}", journal.target_version),
                        journal_path: jdir.join("journal.json").to_string_lossy().to_string(),
                        payload_json: "{}".into(),
                        result_json: "{}".into(),
                        error_code: String::new(),
                        error_message: String::new(),
                        created_at: journal.started_at,
                        updated_at: now,
                        finished_at: 0,
                        version: 1,
                    });
                }

                if journal.phase == "preparing" {
                    let msg = "配置应用任务在切换文件前中断（未修改线上文件）";
                    let _ = db.update_config_version_status(journal.target_version, "failed", msg, false);
                    let _ = db.update_operation_state(
                        &op_id,
                        "failed",
                        "failed",
                        Some(journal.prev_applied_version),
                        Some(&json!({"ok": false, "interrupted_before_swap": true}).to_string()),
                        Some("INTERRUPTED_BEFORE_SWAP"),
                        Some(msg),
                        true,
                    );
                    let _ = fs::remove_dir_all(&jdir);
                    report.recovered_ops.push(op_id);
                    continue;
                }

                // Interrupted during swapping / restarting / verifying:
                // Verify backed-up previous live files by SHA-256 and atomically restore BOTH cores!
                let mut errors: Vec<String> = Vec::new();
                let mut prev_xray_bytes: Option<Vec<u8>> = None;
                let mut prev_hy2_bytes: Option<Vec<u8>> = None;

                if journal.prev_xray_existed {
                    match (&journal.prev_xray_backup_path, &journal.prev_xray_sha256) {
                        (Some(p), Some(expected_sha)) => match fs::read(p) {
                            Ok(b) if sha256_bytes(&b) == *expected_sha => prev_xray_bytes = Some(b),
                            Ok(_) => errors.push("prev-xray.json SHA-256 校验不匹配".into()),
                            Err(e) => errors.push(format!("读取 prev-xray.json 失败: {}", e)),
                        },
                        _ => errors.push("journal 缺少 prev-xray.json 备份路径或摘要".into()),
                    }
                }
                if journal.prev_hy2_existed {
                    match (&journal.prev_hy2_backup_path, &journal.prev_hy2_sha256) {
                        (Some(p), Some(expected_sha)) => match fs::read(p) {
                            Ok(b) if sha256_bytes(&b) == *expected_sha => prev_hy2_bytes = Some(b),
                            Ok(_) => errors.push("prev-hy2.yaml SHA-256 校验不匹配".into()),
                            Err(e) => errors.push(format!("读取 prev-hy2.yaml 失败: {}", e)),
                        },
                        _ => errors.push("journal 缺少 prev-hy2.yaml 备份路径或摘要".into()),
                    }
                }

                let mut rollback_ok = errors.is_empty();
                if rollback_ok {
                    let xray_live = Path::new(&cfg.xray_config_path);
                    let hy2_live = Path::new(&cfg.hysteria_config_path);
                    if let Some(ref b) = prev_xray_bytes {
                        if let Err(e) = write_private_file_atomic(xray_live, b) {
                            rollback_ok = false;
                            errors.push(format!("回写 xray 配置失败: {}", e));
                        }
                    } else if xray_live.exists() {
                        if let Err(e) = fs::remove_file(xray_live) {
                            rollback_ok = false;
                            errors.push(format!("清理新增 xray 配置失败: {}", e));
                        }
                    }
                    if let Some(ref b) = prev_hy2_bytes {
                        if let Err(e) = write_private_file_atomic(hy2_live, b) {
                            rollback_ok = false;
                            errors.push(format!("回写 hy2 配置失败: {}", e));
                        }
                    } else if hy2_live.exists() {
                        if let Err(e) = fs::remove_file(hy2_live) {
                            rollback_ok = false;
                            errors.push(format!("清理新增 hy2 配置失败: {}", e));
                        }
                    }
                }

                if rollback_ok && !cfg.dry_run && journal.reload_services {
                    let ctl = coordinator.controller.clone();
                    let cfg_c = cfg.clone();
                    let had_xray = journal.prev_xray_existed;
                    let had_hy2 = journal.prev_hy2_existed;
                    let restart_res = tokio::task::spawn_blocking(move || -> Result<(), String> {
                        if had_xray {
                            ctl.restart_service("xray")?;
                            ctl.health_check_core(&cfg_c, "xray", &cfg_c.xray_api_addr, None)?;
                        }
                        if had_hy2 {
                            ctl.restart_service("hysteria-server")?;
                            ctl.health_check_core(&cfg_c, "hysteria-server", &cfg_c.hysteria_stats_addr, None)?;
                        } else if ctl.is_service_active("hysteria-server") {
                            ctl.stop_service("hysteria-server")?;
                        }
                        Ok(())
                    })
                    .await;
                    match restart_res {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => {
                            rollback_ok = false;
                            errors.push(format!("回退后核心验证失败: {}", e));
                        }
                        Err(e) => {
                            rollback_ok = false;
                            errors.push(format!("回退任务异常: {}", e));
                        }
                    }
                }

                if rollback_ok {
                    let msg = format!(
                        "启动恢复检测到配置应用 v{} 在 {} 阶段中断，已回退双核心文件并验证通过",
                        journal.target_version, journal.phase
                    );
                    let _ = db.update_config_version_status(
                        journal.target_version,
                        "rolled_back",
                        &msg,
                        false,
                    );
                    let _ = db.update_operation_state(
                        &op_id,
                        "rolled_back",
                        "rolled_back",
                        Some(journal.prev_applied_version),
                        Some(&json!({
                            "ok": false,
                            "rolled_back": true,
                            "interrupted_phase": journal.phase,
                            "prev_applied_version": journal.prev_applied_version
                        }).to_string()),
                        Some("INTERRUPTED_CONFIG_APPLY_ROLLED_BACK"),
                        Some(&msg),
                        true,
                    );
                    let _ = fs::remove_dir_all(&jdir);
                    report.recovered_ops.push(op_id);
                } else {
                    let err_joined = errors.join("; ");
                    let msg = format!(
                        "启动恢复无法安全回退中断的配置应用 v{}: {}",
                        journal.target_version, err_joined
                    );
                    journal.phase = "degraded".into();
                    journal.updated_at = Utc::now().timestamp();
                    journal.last_error = Some(msg.clone());
                    if let Ok(payload) = serde_json::to_string_pretty(&journal) {
                        let _ = write_private_file_atomic(&jdir.join("journal.json"), payload.as_bytes());
                    }
                    let _ = db.update_config_version_status(journal.target_version, "degraded", &msg, false);
                    let _ = db.update_operation_state(
                        &op_id,
                        "degraded",
                        "degraded",
                        Some(journal.prev_applied_version),
                        Some(&json!({
                            "ok": false,
                            "rolled_back": false,
                            "errors": errors,
                            "journal_retained": true
                        }).to_string()),
                        Some("APPLY_RECOVERY_DEGRADED"),
                        Some(&msg),
                        true,
                    );
                    let _ = db.raise_alert("config_apply_failed", "critical", "config", &msg);
                    report.degraded_ops.push(op_id);
                }
            }
        }
    }

    // Also reconcile any stale `config_versions` rows stuck in `applying` without a matching pending op
    if let Ok(stale_vers) = db.with_conn(|conn| {
        let mut stmt = conn
            .prepare("SELECT version, COALESCE(operation_id, '') FROM config_versions WHERE status = 'applying'")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
            .map_err(|e| e.to_string())?;
        let mut v = Vec::new();
        for r in rows {
            v.push(r.map_err(|e| e.to_string())?);
        }
        Ok(v)
    }) {
        for (ver, op_ref) in stale_vers {
            let msg = format!("启动恢复发现孤立的 applying 配置版本 v{} (op={})", ver, op_ref);
            let _ = db.update_config_version_status(ver, "degraded", &msg, false);
            let _ = db.raise_alert("config_apply_failed", "critical", "config", &msg);
            if !op_ref.is_empty() && !report.degraded_ops.contains(&op_ref) {
                report.degraded_ops.push(op_ref);
            } else if op_ref.is_empty() {
                report.degraded_ops.push(format!("orphan_config_version_{}", ver));
            }
        }
    }

    report
}

pub fn restart_service(name: &str) -> Result<(), String> {
    if !matches!(name, "xray" | "hysteria-server" | "nginx") {
        return Err("unsupported service".to_string());
    }
    #[cfg(test)]
    {
        return Err(format!(
            "blocked real systemctl restart {} during unit tests (inject MockServiceController)",
            name
        ));
    }
    #[cfg(not(test))]
    {
        let out = Command::new("systemctl")
            .args(["restart", name])
            .output()
            .map_err(|e| format!("systemctl restart {} failed: {}", name, e))?;
        if !out.status.success() {
            return Err(format!(
                "systemctl restart {} error: {}",
                name,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(())
    }
}

pub fn stop_service(name: &str) -> Result<(), String> {
    if !matches!(name, "xray" | "hysteria-server" | "nginx") {
        return Err("unsupported service".to_string());
    }
    #[cfg(test)]
    {
        return Err(format!(
            "blocked real systemctl stop {} during unit tests (inject MockServiceController)",
            name
        ));
    }
    #[cfg(not(test))]
    {
        let out = Command::new("systemctl")
            .args(["stop", name])
            .output()
            .map_err(|e| format!("systemctl stop {} failed: {}", name, e))?;
        if !out.status.success() {
            return Err(format!(
                "systemctl stop {} error: {}",
                name,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(())
    }
}

fn read_host_boot_id() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "host".to_string())
}

/// Read structured service generation by named systemd properties (fixes R02 / B02.1):
/// NEVER relies on `--value` line order; parses `ExecMainStartTimestampMonotonic=` and `ExecMainPID=`
/// explicitly and includes `/proc/sys/kernel/random/boot_id`.
#[cfg_attr(test, allow(dead_code))]
pub fn get_service_generation(service: &str) -> String {
    let out = match Command::new("systemctl")
        .args([
            "show",
            "-p",
            "ExecMainPID",
            "-p",
            "ExecMainStartTimestampMonotonic",
            service,
        ])
        .output()
    {
        Ok(o) if o.status.success() => o,
        _ => return "unknown".to_string(),
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut pid: u32 = 0;
    let mut mono: u64 = 0;
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "ExecMainPID" => pid = v.trim().parse::<u32>().unwrap_or(0),
                "ExecMainStartTimestampMonotonic" => mono = v.trim().parse::<u64>().unwrap_or(0),
                _ => {}
            }
        }
    }
    if pid == 0 && mono == 0 {
        return "unknown".to_string();
    }
    let boot_id = read_host_boot_id();
    crate::db::CoreGeneration {
        boot_id,
        start_monotonic_us: mono,
        pid,
        seq: 0,
    }
    .format_canonical()
}

pub fn get_core_statuses(cfg: &AppConfig) -> Vec<CoreStatus> {
    if cfg.dry_run {
        return vec![
            CoreStatus {
                name: "Xray-core".into(),
                service: "xray".into(),
                version: "v26.11.x (dev)".into(),
                active: true,
                state_text: "active".into(),
                config_path: cfg.xray_config_path.clone(),
                pid: 1001,
                api_reachable: true,
            },
            CoreStatus {
                name: "Hysteria2".into(),
                service: "hysteria-server".into(),
                version: "v2.14.x (dev)".into(),
                active: true,
                state_text: "active".into(),
                config_path: cfg.hysteria_config_path.clone(),
                pid: 1002,
                api_reachable: true,
            },
        ];
    }
    vec![
        probe_core(
            "Xray-core",
            "xray",
            &cfg.xray_bin,
            &["version"],
            &cfg.xray_config_path,
            &cfg.xray_api_addr,
        ),
        probe_core(
            "Hysteria2",
            "hysteria-server",
            &cfg.hysteria_bin,
            &["version"],
            &cfg.hysteria_config_path,
            &cfg.hysteria_stats_addr,
        ),
    ]
}

fn probe_core(
    name: &str,
    service: &str,
    bin: &str,
    ver_args: &[&str],
    config_path: &str,
    api_addr: &str,
) -> CoreStatus {
    let (active, state, pid) = read_systemd_service_state(service);

    // Verify real PID socket ownership + protocol-aware API probe (a plain TCP listener MUST NOT pass).
    let api_reachable = if active && pid > 0 {
        let owns_socket = pid_owns_tcp_endpoint(pid, api_addr).unwrap_or(false);
        if !owns_socket {
            false
        } else if service == "xray" {
            let bin_for_probe = Path::new("/proc").join(pid.to_string()).join("exe");
            let probe_bin = if bin_for_probe.exists() {
                bin_for_probe.to_string_lossy().into_owned()
            } else {
                bin.to_string()
            };
            probe_xray_grpc_sys_stats(&probe_bin, api_addr).is_ok()
        } else if service == "hysteria-server" {
            probe_hysteria_http_api(api_addr, None).is_ok()
        } else {
            probe_tcp_endpoint(api_addr)
        }
    } else {
        false
    };

    // Always read the ACTUALLY RUNNING process binary version from `/proc/{pid}/exe` when active,
    // NEVER mistaking an unstarted on-disk candidate binary for the running version!
    let version = if active && pid > 0 {
        read_running_process_version(pid, ver_args).unwrap_or_else(|_| "unknown".to_string())
    } else if Path::new(bin).exists() {
        "not running".to_string()
    } else {
        "not installed".to_string()
    };

    CoreStatus {
        name: name.to_string(),
        service: service.to_string(),
        version,
        active,
        state_text: state,
        config_path: config_path.to_string(),
        pid,
        api_reachable,
    }
}

pub fn sanitize_log_line(line: &str) -> String {
    let low = line.to_ascii_lowercase();
    if low.contains("np_session")
        || low.contains("authorization:")
        || low.contains("privatekey")
        || low.contains("private_key")
        || low.contains("stats_secret")
        || low.contains("password")
    {
        "[redacted sensitive credential line]".to_string()
    } else {
        line.to_string()
    }
}

pub fn read_sanitized_logs(cfg: &AppConfig, service: &str, lines: usize) -> Result<Vec<String>, String> {
    if !matches!(service, "xray" | "hysteria-server" | "nodepulse" | "nginx") {
        return Err("invalid log service".to_string());
    }
    if cfg.dry_run {
        return Ok(vec![
            format!("[dev] {} service running cleanly", service),
            "[dev] stats collector heartbeat OK (3s interval)".into(),
        ]);
    }
    let n = lines.clamp(10, 200).to_string();
    let out = Command::new("journalctl")
        .args(["-u", service, "-n", &n, "--no-pager", "-o", "short-iso"])
        .output()
        .map_err(|e| format!("journalctl error: {}", e))?;
    let raw = String::from_utf8_lossy(&out.stdout);
    let sanitized = raw.lines().map(sanitize_log_line).collect();
    Ok(sanitized)
}

pub fn read_cert_info(cert_path: &str) -> Option<CertInfo> {
    if !Path::new(cert_path).exists() {
        return None;
    }
    let out = Command::new("openssl")
        .args(["x509", "-in", cert_path, "-noout", "-subject", "-enddate"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut subject = String::new();
    let mut not_after = String::new();
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("subject=") {
            subject = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("notAfter=") {
            not_after = v.trim().to_string();
        }
    }
    let days_remaining = Command::new("date")
        .args(["-d", &not_after, "+%s"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<i64>().ok())
        .map(|exp| (exp - Utc::now().timestamp()) / 86400)
        .unwrap_or(-1);

    Some(CertInfo {
        path: cert_path.to_string(),
        subject,
        not_after,
        days_remaining,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_quota_enforced_and_sec01_acl_in_rendered_configs() {
        let mut cfg = AppConfig::default();
        cfg.self_ips = vec!["203.0.113.10".into()];
        let ibs = vec![
            Inbound {
                id: 1,
                tag: "in-443-tcp".into(),
                remark: "Node-VLESS".into(),
                protocol: "vless-reality".into(),
                listen: "0.0.0.0".into(),
                port: 443,
                enabled: true,
                settings_json: json!({
                    "dest": "127.0.0.1:45153",
                    "server_name": "node.example.com",
                    "private_key": "priv",
                    "public_key": "pub",
                    "short_ids": ["1234"]
                })
                .to_string(),
                total_up: 0,
                total_down: 0,
                version: 1,
            },
            Inbound {
                id: 2,
                tag: "in-443-udp".into(),
                remark: "Node-HY2".into(),
                protocol: "hysteria2".into(),
                listen: "0.0.0.0".into(),
                port: 443,
                enabled: true,
                settings_json: json!({"stats_secret": "sec"}).to_string(),
                total_up: 0,
                total_down: 0,
                version: 1,
            },
        ];
        let users = vec![
            User {
                id: 1,
                name: "active_u".into(),
                core_id: "active_u".into(),
                sub_token: "tok1_12345678".into(),
                vless_uuid: "11111111-2222-4333-8444-555555555555".into(),
                vless_flow: "xtls-rprx-vision".into(),
                hy2_password: "pw1".into(),
                enabled: true,
                up_bytes: 100,
                down_bytes: 100,
                quota_bytes: 1000,
                expire_at: 0,
                note: "".into(),
                created_at: 0,
                version: 1,
                total_up_lifetime: 100,
                total_down_lifetime: 100,
                last_active_at: 0,
                last_sub_at: 0,
                auto_reset_enabled: false,
                reset_day: 1,
                last_reset_period: String::new(),
                last_reset_at: 0,
            },
            User {
                id: 2,
                name: "overquota_u".into(),
                core_id: "overquota_u".into(),
                sub_token: "tok2_12345678".into(),
                vless_uuid: "22222222-2222-4333-8444-555555555555".into(),
                vless_flow: "".into(),
                hy2_password: "pw2".into(),
                enabled: true,
                up_bytes: 600,
                down_bytes: 500,
                quota_bytes: 1000,
                expire_at: 0,
                note: "".into(),
                created_at: 0,
                version: 1,
                total_up_lifetime: 600,
                total_down_lifetime: 500,
                last_active_at: 0,
                last_sub_at: 0,
                auto_reset_enabled: false,
                reset_day: 1,
                last_reset_period: String::new(),
                last_reset_at: 0,
            },
        ];

        let xray = render_xray_config(&cfg, &ibs, &users);
        assert_eq!(xray["routing"]["domainStrategy"], "IPIfNonMatch");
        assert_eq!(
            xray["inbounds"][1]["streamSettings"]["realitySettings"]["minClientVer"],
            "1.8.2"
        );
        let clients = xray["inbounds"][1]["settings"]["clients"].as_array().unwrap();
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0]["email"], "active_u");

        let hy2 = render_hysteria_config(&cfg, &ibs, &users).unwrap().unwrap();
        assert!(hy2.contains("active_u: pw1"));
        assert!(!hy2.contains("overquota_u"));
        // Verify SEC-01 ACL rules present in HY2 config
        assert!(hy2.contains("reject(127.0.0.0/8)"));
        assert!(hy2.contains("reject(169.254.0.0/16)"));
        assert!(hy2.contains("reject(fc00::/7)"));
        assert!(hy2.contains("reject(203.0.113.10/32, tcp/8443)"));
        assert!(hy2.contains("direct(all)"));
    }

    #[cfg(unix)]
    #[test]
    fn test_health_probes_reject_plain_tcp_listener_and_verify_pid_and_exe() {
        use std::net::TcpListener;
        use std::os::unix::fs::PermissionsExt;

        // 1. Bind a plain TCP listener that accepts and holds connections without speaking HTTP or gRPC
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let _accept_thread = std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let _s = stream;
                std::thread::sleep(Duration::from_secs(3));
            }
        });

        // Plain TCP listener MUST FAIL Hysteria HTTP probe
        assert!(
            probe_hysteria_http_api(&addr, Some("secret")).is_err(),
            "plain TCP listener must not pass hysteria HTTP health probe"
        );

        // Plain TCP listener MUST FAIL Xray gRPC statssys probe (even if real /usr/local/bin/xray exists)
        if Path::new("/usr/local/bin/xray").exists() {
            assert!(
                probe_xray_grpc_sys_stats("/usr/local/bin/xray", &addr).is_err(),
                "plain TCP listener must not pass xray gRPC statssys probe"
            );
        } else {
            // Verify timeout & non-JSON rejection with a local mock script
            let dir = std::env::temp_dir().join(format!("np-probe-{}", Uuid::new_v4().simple()));
            fs::create_dir_all(&dir).unwrap();
            let fake = dir.join("fake-xray.sh");
            fs::write(&fake, "#!/bin/sh\necho 'not-json'\nexit 1\n").unwrap();
            fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(probe_xray_grpc_sys_stats(&fake.to_string_lossy(), &addr).is_err());
            let _ = fs::remove_dir_all(&dir);
        }

        // 2. On Linux, verify PID socket ownership and running /proc/pid/exe vs disk candidate distinction
        if Path::new("/proc/net/tcp").exists() {
            let my_pid = std::process::id();
            assert_eq!(
                pid_owns_tcp_endpoint(my_pid, &addr).unwrap(),
                true,
                "current process must own its bound TCP listener"
            );
            assert_eq!(
                pid_owns_tcp_endpoint(my_pid, "127.0.0.1:1").unwrap(),
                false,
                "unbound port must not report owned by PID"
            );

            // Running exe matches its own /proc/self/exe, but MUST NOT match a different disk candidate file!
            let self_exe = fs::read_link("/proc/self/exe").unwrap();
            assert_eq!(running_exe_matches_binary(my_pid, &self_exe).unwrap(), true);

            let dir = std::env::temp_dir().join(format!("np-exe-{}", Uuid::new_v4().simple()));
            fs::create_dir_all(&dir).unwrap();
            let candidate = dir.join("candidate-bin");
            fs::write(&candidate, b"different-candidate-binary").unwrap();
            assert_eq!(
                running_exe_matches_binary(my_pid, &candidate).unwrap(),
                false,
                "unstarted on-disk candidate binary must not match running process exe"
            );
            let _ = fs::remove_dir_all(&dir);
        }
    }
}
