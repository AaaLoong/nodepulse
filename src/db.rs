use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use crate::validate::{business_day_key, business_month_key};

#[derive(Debug, Clone)]
pub enum DbError {
    BadRequest { code: String, field: String, message: String },
    Conflict { code: String, field: String, message: String },
    NotFound(String),
    Internal(String),
}

impl std::fmt::Display for DbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DbError::BadRequest { message, .. } => write!(f, "{}", message),
            DbError::Conflict { message, .. } => write!(f, "{}", message),
            DbError::NotFound(m) => write!(f, "{}", m),
            DbError::Internal(m) => write!(f, "{}", m),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Client {
    pub id: i64,
    pub user_id: i64,
    pub name: String,
    /// "vless-reality" | "hysteria2"
    pub protocol: String,
    /// Server-generated immutable non-reusable core billing/auth identity
    pub core_identity: String,
    /// Client-scoped subscription token (isolated to this client only)
    pub sub_token: String,
    pub vless_uuid: String,
    pub vless_flow: String,
    pub hy2_password: String,
    pub cred_version: i64,
    pub enabled: bool,
    /// Optional client-specific expiry (only tightens parent user expiry)
    pub expire_at: i64,
    pub up_bytes: i64,
    pub down_bytes: i64,
    pub total_up_lifetime: i64,
    pub total_down_lifetime: i64,
    pub last_active_at: i64,
    pub last_sub_at: i64,
    pub note: String,
    pub is_default: bool,
    pub version: i64,
    pub created_at: i64,
    pub deleted_at: i64,
}

impl Client {
    pub fn is_deleted(&self) -> bool {
        self.deleted_at > 0
    }

    pub fn is_expired(&self, now_ts: i64) -> bool {
        self.expire_at > 0 && now_ts >= self.expire_at
    }

    pub fn is_self_active(&self, now_ts: i64) -> bool {
        !self.is_deleted() && self.enabled && !self.is_expired(now_ts)
    }

    pub fn is_effective_active(&self, user: &User, now_ts: i64) -> bool {
        user.is_active(now_ts) && self.is_self_active(now_ts)
    }

    pub fn effective_expire_at(&self, user: &User) -> i64 {
        match (user.expire_at > 0, self.expire_at > 0) {
            (true, true) => user.expire_at.min(self.expire_at),
            (true, false) => user.expire_at,
            (false, true) => self.expire_at,
            (false, false) => 0,
        }
    }

    pub fn used_bytes(&self) -> i64 {
        self.up_bytes.saturating_add(self.down_bytes)
    }

    /// Xray per-inbound billing email for exact (client_id, inbound_id) StatsService attribution (B02.4).
    pub fn xray_inbound_email(&self, inbound_id: i64) -> String {
        format!("{}@ib{}", self.core_identity, inbound_id)
    }
}

#[derive(Debug, Clone)]
pub struct ClientPatch {
    pub name: Option<String>,
    pub enabled: Option<bool>,
    pub expire_at: Option<i64>,
    pub vless_flow: Option<String>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityTombstone {
    pub entity_type: String,
    pub entity_id: i64,
    pub label: String,
    pub core_identity: String,
    pub user_id: i64,
    pub protocol: String,
    pub deleted_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LegacyTrafficBaseline {
    pub user_id: i64,
    pub legacy_up_cycle: i64,
    pub legacy_down_cycle: i64,
    pub legacy_up_lifetime: i64,
    pub legacy_down_lifetime: i64,
    pub migrated_at: i64,
}

#[derive(Debug, Clone)]
pub struct ApplySnapshotInput {
    pub desired_revision: i64,
    pub prev_applied_version: i64,
    pub latest_applied: Option<ConfigVersionRecord>,
    pub inbounds: Vec<Inbound>,
    pub users: Vec<User>,
    pub clients: Vec<Client>,
    pub client_grants: HashMap<i64, Vec<i64>>,
    pub grants: HashMap<i64, Vec<i64>>,
    pub acl_exceptions: Vec<crate::cores::AclException>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperationRecord {
    pub id: String,
    pub kind: String,
    pub status: String,
    pub phase: String,
    pub actor: String,
    pub request_id: String,
    pub idempotency_key: String,
    pub desired_revision: i64,
    pub applied_revision: i64,
    pub target_summary: String,
    pub journal_path: String,
    pub payload_json: String,
    pub result_json: String,
    pub error_code: String,
    pub error_message: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub finished_at: i64,
    pub version: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertOutboxRecord {
    pub id: i64,
    pub event_id: String,
    pub alert_dedup_key: String,
    pub alert_state_version: i64,
    pub event_type: String,
    pub severity: String,
    pub category: String,
    pub message: String,
    pub status: String,
    pub attempts: u32,
    pub max_retries: u32,
    pub next_retry_at: i64,
    pub last_http_status: u16,
    pub last_error: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub delivered_at: i64,
}

#[derive(Debug, Clone)]
pub enum IdempotencyClaim {
    Claimed,
    ReplayCompleted {
        status_code: u16,
        response_json: String,
        operation_id: String,
    },
    /// Business DB mutation already committed durably, but core apply failed or process exited
    /// before apply finished. Retry MUST skip business mutation and ONLY retry/check apply (B06 / Supervisor Check 004).
    PendingApply {
        status_code: u16,
        response_json: String,
        operation_id: String,
    },
    InProgress {
        operation_id: String,
    },
    PayloadMismatch,
    Expired,
}

#[derive(Debug, Clone, Copy)]
pub struct IdemTxMeta<'a> {
    pub actor: &'a str,
    pub action: &'a str,
    pub object_id: &'a str,
    pub idem_key: &'a str,
    pub operation_id: &'a str,
    pub success_status: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreGeneration {
    pub boot_id: String,
    pub start_monotonic_us: u64,
    pub pid: u32,
    pub seq: u64,
}

impl CoreGeneration {
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() || s.eq_ignore_ascii_case("unknown") {
            return None;
        }
        // Structured format: boot=<boot_id>;mono=<us>;pid=<pid>;seq=<n>
        if s.contains(';') && s.contains("mono=") {
            let mut boot_id = String::new();
            let mut mono = None;
            let mut pid = 0u32;
            let mut seq = 0u64;
            for part in s.split(';') {
                if let Some((k, v)) = part.split_once('=') {
                    match k.trim() {
                        "boot" => boot_id = v.trim().to_string(),
                        "mono" => mono = v.trim().parse::<u64>().ok(),
                        "pid" => pid = v.trim().parse::<u32>().unwrap_or(0),
                        "seq" => seq = v.trim().parse::<u64>().unwrap_or(0),
                        _ => {}
                    }
                }
            }
            let start_monotonic_us = mono?;
            if start_monotonic_us == 0 && pid == 0 {
                return None;
            }
            return Some(Self {
                boot_id,
                start_monotonic_us,
                pid,
                seq,
            });
        }
        // Legacy systemctl --value order: <start_monotonic_us>:<pid>
        if let Some((left, right)) = s.split_once(':') {
            let l = left.trim();
            let r = right.trim();
            if let (Ok(mono), Ok(pid)) = (l.parse::<u64>(), r.parse::<u32>()) {
                if mono == 0 && pid == 0 {
                    return None;
                }
                return Some(Self {
                    boot_id: String::new(),
                    start_monotonic_us: mono,
                    pid,
                    seq: 0,
                });
            }
            // Synthetic test generations such as "gen-1:100" or "mock-xray:1"
            if let Ok(n) = r.parse::<u64>() {
                return Some(Self {
                    boot_id: l.to_string(),
                    start_monotonic_us: n,
                    pid: 0,
                    seq: n,
                });
            }
        }
        None
    }

    pub fn format_canonical(&self) -> String {
        format!(
            "boot={};mono={};pid={};seq={}",
            self.boot_id, self.start_monotonic_us, self.pid, self.seq
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Inbound {
    pub id: i64,
    pub tag: String,
    pub remark: String,
    /// "vless-reality" | "hysteria2"
    pub protocol: String,
    pub listen: String,
    pub port: u16,
    pub enabled: bool,
    /// Protocol-specific JSON settings
    pub settings_json: String,
    pub total_up: i64,
    pub total_down: i64,
    #[serde(default = "default_version")]
    pub version: i64,
}

fn default_version() -> i64 {
    1
}

fn default_reset_day() -> i32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: i64,
    pub name: String,
    /// Immutable internal billing/core identifier (preserves legacy name for migrated users)
    #[serde(default)]
    pub core_id: String,
    pub sub_token: String,
    pub vless_uuid: String,
    pub vless_flow: String,
    pub hy2_password: String,
    pub enabled: bool,
    pub up_bytes: i64,
    pub down_bytes: i64,
    /// Total quota in bytes; 0 means unlimited
    pub quota_bytes: i64,
    /// Unix timestamp in seconds; 0 means never expires
    pub expire_at: i64,
    pub note: String,
    pub created_at: i64,
    #[serde(default = "default_version")]
    pub version: i64,
    #[serde(default)]
    pub total_up_lifetime: i64,
    #[serde(default)]
    pub total_down_lifetime: i64,
    #[serde(default)]
    pub last_active_at: i64,
    #[serde(default)]
    pub last_sub_at: i64,
    #[serde(default)]
    pub auto_reset_enabled: bool,
    #[serde(default = "default_reset_day")]
    pub reset_day: i32,
    #[serde(default)]
    pub last_reset_period: String,
    #[serde(default)]
    pub last_reset_at: i64,
}

impl User {
    pub fn effective_core_id(&self) -> &str {
        if self.core_id.is_empty() {
            &self.name
        } else {
            &self.core_id
        }
    }

    pub fn used_bytes(&self) -> i64 {
        self.up_bytes.saturating_add(self.down_bytes)
    }

    pub fn is_over_quota(&self) -> bool {
        self.quota_bytes > 0 && self.used_bytes() >= self.quota_bytes
    }

    pub fn is_expired(&self, now_ts: i64) -> bool {
        self.expire_at > 0 && now_ts >= self.expire_at
    }

    pub fn is_active(&self, now_ts: i64) -> bool {
        self.enabled && !self.is_over_quota() && !self.is_expired(now_ts)
    }

    pub fn disable_reasons(&self, now_ts: i64) -> Vec<&'static str> {
        let mut reasons = Vec::new();
        if !self.enabled {
            reasons.push("disabled");
        }
        if self.is_expired(now_ts) {
            reasons.push("expired");
        }
        if self.is_over_quota() {
            reasons.push("over_quota");
        }
        reasons
    }
}

#[derive(Debug, Clone)]
pub struct UserProfileUpdate {
    pub name: String,
    pub sub_token: String,
    pub vless_uuid: String,
    pub vless_flow: String,
    pub hy2_password: String,
    pub enabled: bool,
    pub quota_bytes: i64,
    pub expire_at: i64,
    pub note: String,
    pub auto_reset_enabled: bool,
    pub reset_day: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResetHistoryRecord {
    pub id: i64,
    pub user_id: i64,
    pub period_key: String,
    pub trigger_type: String,
    pub prev_up: i64,
    pub prev_down: i64,
    pub missed_periods: i64,
    pub executed_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleTemplateRecord {
    pub version: i64,
    pub name: String,
    pub status: String,
    pub config_json: String,
    pub checksum: String,
    pub note: String,
    pub created_by: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficPoint {
    pub ts: i64,
    pub up_bps: f64,
    pub down_bps: f64,
    pub up_delta: i64,
    pub down_delta: i64,
    #[serde(default)]
    pub proxy_up_bps: f64,
    #[serde(default)]
    pub proxy_down_bps: f64,
    #[serde(default)]
    pub gap: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigVersionRecord {
    pub version: i64,
    pub snapshot_json: String,
    pub xray_hash: String,
    pub hy2_hash: String,
    pub status: String,
    pub error_message: String,
    pub trigger_source: String,
    pub request_id: String,
    pub created_at: i64,
    pub applied_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionInfo {
    pub id: String,
    pub username: String,
    pub created_at: i64,
    pub last_seen_at: i64,
    #[serde(default)]
    pub last_user_activity_at: i64,
    pub expires_at: i64,
    #[serde(default)]
    pub absolute_expires_at: i64,
    #[serde(default)]
    pub idle_expires_at: i64,
    #[serde(default)]
    pub policy_version: i64,
    pub client_ip: String,
    pub user_agent: String,
    pub is_current: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertRecord {
    pub id: i64,
    pub dedup_key: String,
    pub severity: String,
    pub category: String,
    pub message: String,
    pub active: bool,
    pub first_seen_at: i64,
    pub last_seen_at: i64,
    pub resolved_at: i64,
    pub occurrences: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogRecord {
    pub id: i64,
    pub ts: i64,
    pub actor: String,
    pub action: String,
    pub object_type: String,
    pub object_id: String,
    pub result: String,
    pub request_id: String,
    pub config_version: i64,
    pub detail_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectorGapRecord {
    pub id: i64,
    pub source: String,
    pub started_at: i64,
    pub ended_at: i64,
    pub reason: String,
    pub last_checkpoint_at: i64,
}

#[derive(Debug, Clone)]
pub struct TrafficBatchInput {
    pub batch_id: String,
    pub source: String,
    pub protocol: String,
    pub core_generation: String,
    pub now_ts: i64,
    pub tz_offset_secs: i32,
    /// Map of user core_id (or legacy name) -> cumulative or delta (up, down)
    pub user_readings: HashMap<String, (i64, i64)>,
    /// Map of inbound tag -> cumulative or delta (up, down)
    pub inbound_readings: HashMap<String, (i64, i64)>,
    /// If true, readings are cumulative since core_generation started (delta computed against checkpoint).
    /// If false, readings are already exact deltas.
    pub cumulative: bool,
    /// Optional default inbound tag for protocols like HY2 where per-user stats map to a single inbound tag
    pub default_inbound_tag: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct TrafficBatchResult {
    pub already_committed: bool,
    pub total_user_up: i64,
    pub total_user_down: i64,
    pub total_inbound_up: i64,
    pub total_inbound_down: i64,
    pub counter_resets: usize,
}

#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
}

impl Database {
    pub fn open(path: &str) -> Result<Self, String> {
        if path != ":memory:" {
            if let Some(parent) = Path::new(path).parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
                }
            }
        }
        let mut conn = Connection::open(path).map_err(|e| format!("sqlite open failed: {}", e))?;
        #[cfg(unix)]
        if path != ":memory:" {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;",
        )
        .map_err(|e| e.to_string())?;
        #[cfg(unix)]
        if path != ":memory:" {
            use std::os::unix::fs::PermissionsExt;
            for suffix in ["-wal", "-shm"] {
                let p = format!("{}{}", path, suffix);
                if Path::new(&p).exists() {
                    let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
                }
            }
        }
        crate::migrations::run_migrations(&mut conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn schema_version(&self) -> Result<i64, String> {
        let conn = self.conn.lock().unwrap();
        let list = crate::migrations::list_applied_migrations(&conn)?;
        Ok(list.last().map(|m| m.version).unwrap_or(0))
    }

    pub fn list_migrations(&self) -> Result<Vec<crate::migrations::MigrationRecord>, String> {
        let conn = self.conn.lock().unwrap();
        crate::migrations::list_applied_migrations(&conn)
    }

    pub fn with_conn<F, R>(&self, f: F) -> Result<R, String>
    where
        F: FnOnce(&mut Connection) -> Result<R, String>,
    {
        let mut conn = self.conn.lock().unwrap();
        f(&mut conn)
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>, String> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT value FROM kv_settings WHERE key = ?1",
            params![key],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| e.to_string())
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO kv_settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn list_inbounds(&self) -> Result<Vec<Inbound>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT id, tag, remark, protocol, listen, port, enabled, settings_json, total_up, total_down, version
                 FROM inbounds ORDER BY id ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok(Inbound {
                    id: r.get(0)?,
                    tag: r.get(1)?,
                    remark: r.get(2)?,
                    protocol: r.get(3)?,
                    listen: r.get(4)?,
                    port: r.get::<_, i64>(5)? as u16,
                    enabled: r.get::<_, i64>(6)? != 0,
                    settings_json: r.get(7)?,
                    total_up: r.get(8)?,
                    total_down: r.get(9)?,
                    version: r.get(10)?,
                })
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    pub fn find_inbound_by_id(&self, id: i64) -> Result<Option<Inbound>, String> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, tag, remark, protocol, listen, port, enabled, settings_json, total_up, total_down, version
             FROM inbounds WHERE id = ?1",
            params![id],
            |r| {
                Ok(Inbound {
                    id: r.get(0)?,
                    tag: r.get(1)?,
                    remark: r.get(2)?,
                    protocol: r.get(3)?,
                    listen: r.get(4)?,
                    port: r.get::<_, i64>(5)? as u16,
                    enabled: r.get::<_, i64>(6)? != 0,
                    settings_json: r.get(7)?,
                    total_up: r.get(8)?,
                    total_down: r.get(9)?,
                    version: r.get(10)?,
                })
            },
        )
        .optional()
        .map_err(|e| e.to_string())
    }

    /// Strict insert for new inbound (never silently overwrites duplicate tag).
    pub fn create_inbound(&self, ib: &Inbound) -> Result<i64, DbError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| DbError::Internal(e.to_string()))?;
        let res = tx.execute(
            "INSERT INTO inbounds (tag, remark, protocol, listen, port, enabled, settings_json, total_up, total_down, version)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 1)",
            params![
                ib.tag,
                ib.remark,
                ib.protocol,
                ib.listen,
                ib.port as i64,
                if ib.enabled { 1 } else { 0 },
                ib.settings_json,
                ib.total_up,
                ib.total_down
            ],
        );
        match res {
            Ok(_) => {
                let id = tx.last_insert_rowid();
                Self::bump_desired_revision_in_tx(&tx).map_err(DbError::Internal)?;
                tx.commit().map_err(|e| DbError::Internal(e.to_string()))?;
                Ok(id)
            }
            Err(e) => {
                let s = e.to_string();
                if s.contains("UNIQUE constraint failed: inbounds.tag") {
                    Err(DbError::Conflict {
                        code: "INBOUND_TAG_EXISTS".into(),
                        field: "tag".into(),
                        message: format!("入站标签 '{}' 已存在", ib.tag),
                    })
                } else {
                    Err(DbError::Internal(s))
                }
            }
        }
    }

    pub fn update_inbound_profile(
        &self,
        ib: &Inbound,
        expected_version: Option<i64>,
    ) -> Result<(), DbError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| DbError::Internal(e.to_string()))?;
        let changed = if let Some(ver) = expected_version {
            tx.execute(
                "UPDATE inbounds SET tag=?1, remark=?2, protocol=?3, listen=?4, port=?5, enabled=?6, settings_json=?7, version=version+1
                 WHERE id=?8 AND version=?9",
                params![
                    ib.tag,
                    ib.remark,
                    ib.protocol,
                    ib.listen,
                    ib.port as i64,
                    if ib.enabled { 1 } else { 0 },
                    ib.settings_json,
                    ib.id,
                    ver
                ],
            )
        } else {
            tx.execute(
                "UPDATE inbounds SET tag=?1, remark=?2, protocol=?3, listen=?4, port=?5, enabled=?6, settings_json=?7, version=version+1
                 WHERE id=?8",
                params![
                    ib.tag,
                    ib.remark,
                    ib.protocol,
                    ib.listen,
                    ib.port as i64,
                    if ib.enabled { 1 } else { 0 },
                    ib.settings_json,
                    ib.id
                ],
            )
        };
        match changed {
            Ok(0) => {
                let exists: bool = tx
                    .query_row("SELECT 1 FROM inbounds WHERE id=?1", params![ib.id], |_| Ok(true))
                    .optional()
                    .unwrap_or(None)
                    .unwrap_or(false);
                if exists {
                    Err(DbError::Conflict {
                        code: "VERSION_CONFLICT".into(),
                        field: "version".into(),
                        message: "入站已被其他会话修改，请刷新后重试".into(),
                    })
                } else {
                    Err(DbError::NotFound("入站不存在".into()))
                }
            }
            Ok(_) => {
                Self::bump_desired_revision_in_tx(&tx).map_err(DbError::Internal)?;
                tx.commit().map_err(|e| DbError::Internal(e.to_string()))?;
                Ok(())
            }
            Err(e) => {
                let s = e.to_string();
                if s.contains("UNIQUE constraint failed: inbounds.tag") {
                    Err(DbError::Conflict {
                        code: "INBOUND_TAG_EXISTS".into(),
                        field: "tag".into(),
                        message: format!("入站标签 '{}' 已存在", ib.tag),
                    })
                } else {
                    Err(DbError::Internal(s))
                }
            }
        }
    }

    /// Legacy helper preserved for import-xui / seed-dev; routes through insert/update without clobbering traffic.
    pub fn upsert_inbound(&self, ib: &Inbound) -> Result<i64, String> {
        let conn = self.conn.lock().unwrap();
        if ib.id > 0 {
            conn.execute(
                "UPDATE inbounds SET tag=?1, remark=?2, protocol=?3, listen=?4, port=?5, enabled=?6, settings_json=?7, version=version+1
                 WHERE id=?8",
                params![
                    ib.tag,
                    ib.remark,
                    ib.protocol,
                    ib.listen,
                    ib.port as i64,
                    if ib.enabled { 1 } else { 0 },
                    ib.settings_json,
                    ib.id
                ],
            )
            .map_err(|e| e.to_string())?;
            Ok(ib.id)
        } else {
            conn.execute(
                "INSERT INTO inbounds (tag, remark, protocol, listen, port, enabled, settings_json, total_up, total_down, version)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 1)
                 ON CONFLICT(tag) DO UPDATE SET
                   remark=excluded.remark, protocol=excluded.protocol, listen=excluded.listen,
                   port=excluded.port, enabled=excluded.enabled, settings_json=excluded.settings_json,
                   version=inbounds.version+1",
                params![
                    ib.tag,
                    ib.remark,
                    ib.protocol,
                    ib.listen,
                    ib.port as i64,
                    if ib.enabled { 1 } else { 0 },
                    ib.settings_json,
                    ib.total_up,
                    ib.total_down
                ],
            )
            .map_err(|e| e.to_string())?;
            Ok(conn.last_insert_rowid())
        }
    }

    pub fn delete_inbound(&self, id: i64) -> Result<bool, String> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        let existing: Option<(String, String)> = tx
            .query_row(
                "SELECT tag, protocol FROM inbounds WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let Some((tag, protocol)) = existing else {
            return Ok(false);
        };
        let now = Utc::now().timestamp();
        tx.execute(
            "INSERT OR REPLACE INTO identity_tombstones
                (entity_type, entity_id, label, core_identity, user_id, protocol, deleted_at)
             VALUES ('inbound', ?1, ?2, ?2, 0, ?3, ?4)",
            params![id, tag, protocol, now],
        )
        .map_err(|e| e.to_string())?;
        tx.execute("DELETE FROM user_inbounds WHERE inbound_id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        tx.execute("DELETE FROM client_inbounds WHERE inbound_id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        let n = tx
            .execute("DELETE FROM inbounds WHERE id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        if n > 0 {
            Self::bump_desired_revision_in_tx(&tx)?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    /// Attribute traffic strictly to a single inbound by its unique tag (fixes F08).
    pub fn add_inbound_traffic_by_tag(&self, tag: &str, up: i64, down: i64) -> Result<(), String> {
        if up == 0 && down == 0 {
            return Ok(());
        }
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE inbounds SET total_up = total_up + ?1, total_down = total_down + ?2 WHERE tag = ?3",
            params![up, down, tag],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    fn map_user_row(r: &rusqlite::Row) -> rusqlite::Result<User> {
        Ok(User {
            id: r.get(0)?,
            name: r.get(1)?,
            core_id: r.get(2)?,
            sub_token: r.get(3)?,
            vless_uuid: r.get(4)?,
            vless_flow: r.get(5)?,
            hy2_password: r.get(6)?,
            enabled: r.get::<_, i64>(7)? != 0,
            up_bytes: r.get(8)?,
            down_bytes: r.get(9)?,
            quota_bytes: r.get(10)?,
            expire_at: r.get(11)?,
            note: r.get(12)?,
            created_at: r.get(13)?,
            version: r.get(14)?,
            total_up_lifetime: r.get(15)?,
            total_down_lifetime: r.get(16)?,
            last_active_at: r.get(17)?,
            last_sub_at: r.get(18)?,
            auto_reset_enabled: r.get::<_, i64>(19)? != 0,
            reset_day: r.get(20)?,
            last_reset_period: r.get(21)?,
            last_reset_at: r.get(22)?,
        })
    }

    const USER_SELECT_COLS: &'static str =
        "id, name, core_id, sub_token, vless_uuid, vless_flow, hy2_password, enabled,
         up_bytes, down_bytes, quota_bytes, expire_at, note, created_at, version,
         total_up_lifetime, total_down_lifetime, last_active_at, last_sub_at,
         auto_reset_enabled, reset_day, last_reset_period, last_reset_at";

    pub fn list_users(&self) -> Result<Vec<User>, String> {
        let conn = self.conn.lock().unwrap();
        let sql = format!("SELECT {} FROM users ORDER BY id ASC", Self::USER_SELECT_COLS);
        let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], Self::map_user_row)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for u in rows {
            out.push(u.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    pub fn find_user_by_id(&self, id: i64) -> Result<Option<User>, String> {
        let conn = self.conn.lock().unwrap();
        let sql = format!("SELECT {} FROM users WHERE id = ?1", Self::USER_SELECT_COLS);
        conn.query_row(&sql, params![id], Self::map_user_row)
            .optional()
            .map_err(|e| e.to_string())
    }

    pub fn find_user_by_token(&self, token: &str) -> Result<Option<User>, String> {
        let conn = self.conn.lock().unwrap();
        let sql = format!("SELECT {} FROM users WHERE sub_token = ?1", Self::USER_SELECT_COLS);
        conn.query_row(&sql, params![token], Self::map_user_row)
            .optional()
            .map_err(|e| e.to_string())
    }

    pub fn touch_user_sub_access(&self, id: i64, now_ts: i64) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE users SET last_sub_at = ?1 WHERE id = ?2",
            params![now_ts, id],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Generate a guaranteed globally unique, non-reusable core identity (never collides with active rows or tombstones).
    fn allocate_unique_core_identity(tx: &rusqlite::Transaction<'_>, prefix: &str) -> Result<String, String> {
        for _ in 0..8 {
            let candidate = format!("{}_{}", prefix, &uuid::Uuid::new_v4().simple().to_string()[..14]);
            let exists_user: bool = tx
                .query_row("SELECT 1 FROM users WHERE core_id = ?1", params![candidate], |_| Ok(true))
                .optional()
                .map_err(|e| e.to_string())?
                .unwrap_or(false);
            let exists_client: bool = tx
                .query_row("SELECT 1 FROM clients WHERE core_identity = ?1", params![candidate], |_| Ok(true))
                .optional()
                .map_err(|e| e.to_string())?
                .unwrap_or(false);
            let exists_tomb: bool = tx
                .query_row(
                    "SELECT 1 FROM identity_tombstones WHERE core_identity = ?1",
                    params![candidate],
                    |_| Ok(true),
                )
                .optional()
                .map_err(|e| e.to_string())?
                .unwrap_or(false);
            if !exists_user && !exists_client && !exists_tomb {
                return Ok(candidate);
            }
        }
        Err("failed to allocate unique core_identity".to_string())
    }

    /// Strict user creation: NEVER overwrites duplicate name or sub_token (fixes F04),
    /// allocates an immutable non-reusable core_id independent of display name (fixes R03 / B01),
    /// and atomically creates default VLESS/HY2 clients (B13).
    pub fn create_user(&self, u: &User) -> Result<i64, DbError> {
        self.create_user_with_inbounds_atomic(u, None)
    }

    /// Atomic user + default clients + validated inbound grants creation (B01, B06, B13; fixes R03 & R07).
    /// If `inbound_ids` is `Some`, validates every ID is > 0, deduplicated, and exists in `inbounds`
    /// BEFORE committing anything; any error rolls back completely with zero partial state.
    pub fn create_user_with_inbounds_atomic(
        &self,
        u: &User,
        inbound_ids: Option<&[i64]>,
    ) -> Result<i64, DbError> {
        self.create_user_with_inbounds_atomic_idem(u, inbound_ids, None, "", "")
            .map(|(uid, _)| uid)
    }

    /// Single-transaction user + default clients + validated inbound grants + desired_revision +
    /// idempotency `pending_apply` + `committed` audit log (B01 / B06 / B13 / Supervisor Check 004).
    /// Any error (including idempotency slot transition failure) rolls back the entire transaction.
    pub fn create_user_with_inbounds_atomic_idem(
        &self,
        u: &User,
        inbound_ids: Option<&[i64]>,
        idem: Option<IdemTxMeta<'_>>,
        actor: &str,
        req_id: &str,
    ) -> Result<(i64, i64), DbError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction()
            .map_err(|e| DbError::Internal(e.to_string()))?;

        // Validate inbound_ids strictly before inserting user (fixes R07 / B01-B)
        let mut validated_inbounds: Vec<(i64, String)> = Vec::new();
        if let Some(ids) = inbound_ids {
            let mut seen = std::collections::HashSet::new();
            for &iid in ids {
                if iid <= 0 {
                    return Err(DbError::BadRequest {
                        code: "INVALID_INBOUND_ID".into(),
                        field: "inbound_ids".into(),
                        message: format!("入站 ID {} 无效，必须为正整数", iid),
                    });
                }
                if !seen.insert(iid) {
                    return Err(DbError::BadRequest {
                        code: "DUPLICATE_INBOUND_ID".into(),
                        field: "inbound_ids".into(),
                        message: format!("入站 ID {} 重复", iid),
                    });
                }
                let proto: Option<String> = tx
                    .query_row(
                        "SELECT protocol FROM inbounds WHERE id = ?1",
                        params![iid],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| DbError::Internal(e.to_string()))?;
                match proto {
                    Some(p) => validated_inbounds.push((iid, p)),
                    None => {
                        return Err(DbError::NotFound(format!("入站 ID {} 不存在", iid)));
                    }
                }
            }
        }

        let now = if u.created_at > 0 { u.created_at } else { Utc::now().timestamp() };
        // B01: Display name MUST NOT be reused as core_id. If caller passes empty or equal to name
        // (or already taken/tombstoned), allocate a fresh random immutable core_id.
        let requested_core = u.core_id.trim();
        let core_id = if requested_core.is_empty() || requested_core == u.name.trim() {
            Self::allocate_unique_core_identity(&tx, "usr")
                .map_err(DbError::Internal)?
        } else {
            let taken: bool = tx
                .query_row(
                    "SELECT 1 FROM users WHERE core_id = ?1
                     UNION SELECT 1 FROM identity_tombstones WHERE core_identity = ?1",
                    params![requested_core],
                    |_| Ok(true),
                )
                .optional()
                .map_err(|e| DbError::Internal(e.to_string()))?
                .unwrap_or(false);
            if taken {
                Self::allocate_unique_core_identity(&tx, "usr")
                    .map_err(DbError::Internal)?
            } else {
                requested_core.to_string()
            }
        };

        // Supervisor Check 006: Enforce global sub_token uniqueness across users U clients in same tx
        Self::ensure_global_sub_token_available_in_tx(&tx, &u.sub_token, None, None)?;

        let res = tx.execute(
            "INSERT INTO users (name, core_id, sub_token, vless_uuid, vless_flow, hy2_password, enabled,
                                up_bytes, down_bytes, quota_bytes, expire_at, note, created_at, version,
                                total_up_lifetime, total_down_lifetime, last_active_at, last_sub_at,
                                auto_reset_enabled, reset_day, last_reset_period, last_reset_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 1, ?14, ?15, 0, 0, ?16, ?17, '', 0)",
            params![
                u.name,
                core_id,
                u.sub_token,
                u.vless_uuid,
                u.vless_flow,
                u.hy2_password,
                if u.enabled { 1 } else { 0 },
                u.up_bytes,
                u.down_bytes,
                u.quota_bytes,
                u.expire_at,
                u.note,
                now,
                u.up_bytes.max(u.total_up_lifetime),
                u.down_bytes.max(u.total_down_lifetime),
                if u.auto_reset_enabled { 1 } else { 0 },
                u.reset_day.clamp(1, 31),
            ],
        );
        let uid = match res {
            Ok(_) => tx.last_insert_rowid(),
            Err(e) => {
                let s = e.to_string();
                if s.contains("UNIQUE constraint failed: users.name") {
                    return Err(DbError::Conflict {
                        code: "USER_NAME_EXISTS".into(),
                        field: "name".into(),
                        message: format!("用户名 '{}' 已存在", u.name),
                    });
                } else if s.contains("UNIQUE constraint failed: users.sub_token") {
                    return Err(DbError::Conflict {
                        code: "SUB_TOKEN_EXISTS".into(),
                        field: "sub_token".into(),
                        message: "订阅 Token 已被其他用户使用".into(),
                    });
                } else if s.contains("UNIQUE constraint failed: users.core_id") {
                    return Err(DbError::Conflict {
                        code: "CORE_ID_EXISTS".into(),
                        field: "core_id".into(),
                        message: "核心身份标识冲突".into(),
                    });
                } else {
                    return Err(DbError::Internal(s));
                }
            }
        };

        // B13: Create default VLESS & HY2 client entities in the same transaction
        if !u.vless_uuid.trim().is_empty() {
            let cid_identity = Self::allocate_unique_core_identity(&tx, "cli_v")
                .map_err(DbError::Internal)?;
            let c_token = Self::allocate_unique_sub_token_in_tx(&tx)?;
            tx.execute(
                "INSERT INTO clients
                    (user_id, name, protocol, core_identity, sub_token, vless_uuid, vless_flow,
                     hy2_password, cred_version, enabled, expire_at, note, is_default, version, created_at, deleted_at)
                 VALUES (?1, ?2, 'vless-reality', ?3, ?4, ?5, ?6, '', 1, ?7, 0, '', 1, 1, ?8, 0)",
                params![
                    uid,
                    format!("{}-VLESS", u.name),
                    cid_identity,
                    c_token,
                    u.vless_uuid,
                    u.vless_flow,
                    if u.enabled { 1 } else { 0 },
                    now
                ],
            )
            .map_err(|e| DbError::Internal(e.to_string()))?;
            let cid = tx.last_insert_rowid();
            tx.execute(
                "INSERT OR IGNORE INTO core_identity_aliases
                    (protocol, alias, client_id, user_id, inbound_id, is_legacy, conflict_flagged, created_at)
                 VALUES ('vless-reality', ?1, ?2, ?3, 0, 0, 0, ?4)",
                params![cid_identity, cid, uid, now],
            )
            .map_err(|e| DbError::Internal(e.to_string()))?;
            for &(iid, ref proto) in &validated_inbounds {
                if proto == "vless-reality" {
                    tx.execute(
                        "INSERT OR IGNORE INTO client_inbounds (client_id, inbound_id, created_at) VALUES (?1, ?2, ?3)",
                        params![cid, iid, now],
                    )
                    .map_err(|e| DbError::Internal(e.to_string()))?;
                    tx.execute(
                        "INSERT OR IGNORE INTO core_identity_aliases
                            (protocol, alias, client_id, user_id, inbound_id, is_legacy, conflict_flagged, created_at)
                         VALUES ('vless-reality', ?1, ?2, ?3, ?4, 0, 0, ?5)",
                        params![format!("{}@ib{}", cid_identity, iid), cid, uid, iid, now],
                    )
                    .map_err(|e| DbError::Internal(e.to_string()))?;
                }
            }
        }

        if !u.hy2_password.trim().is_empty() {
            let cid_identity = Self::allocate_unique_core_identity(&tx, "cli_h")
                .map_err(DbError::Internal)?;
            let c_token = Self::allocate_unique_sub_token_in_tx(&tx)?;
            tx.execute(
                "INSERT INTO clients
                    (user_id, name, protocol, core_identity, sub_token, vless_uuid, vless_flow,
                     hy2_password, cred_version, enabled, expire_at, note, is_default, version, created_at, deleted_at)
                 VALUES (?1, ?2, 'hysteria2', ?3, ?4, '', '', ?5, 1, ?6, 0, '', 1, 1, ?7, 0)",
                params![
                    uid,
                    format!("{}-HY2", u.name),
                    cid_identity,
                    c_token,
                    u.hy2_password,
                    if u.enabled { 1 } else { 0 },
                    now
                ],
            )
            .map_err(|e| DbError::Internal(e.to_string()))?;
            let cid = tx.last_insert_rowid();
            let hy2_iids: Vec<i64> = validated_inbounds
                .iter()
                .filter(|(_, p)| p == "hysteria2")
                .map(|(iid, _)| *iid)
                .collect();
            let single_hy2 = if hy2_iids.len() == 1 { hy2_iids[0] } else { 0 };
            tx.execute(
                "INSERT OR IGNORE INTO core_identity_aliases
                    (protocol, alias, client_id, user_id, inbound_id, is_legacy, conflict_flagged, created_at)
                 VALUES ('hysteria2', ?1, ?2, ?3, ?4, 0, 0, ?5)",
                params![cid_identity, cid, uid, single_hy2, now],
            )
            .map_err(|e| DbError::Internal(e.to_string()))?;
            for iid in hy2_iids {
                tx.execute(
                    "INSERT OR IGNORE INTO client_inbounds (client_id, inbound_id, created_at) VALUES (?1, ?2, ?3)",
                    params![cid, iid, now],
                )
                .map_err(|e| DbError::Internal(e.to_string()))?;
            }
        }

        // Maintain legacy user_inbounds projection for backwards compatibility
        for &(iid, _) in &validated_inbounds {
            tx.execute(
                "INSERT OR IGNORE INTO user_inbounds (user_id, inbound_id, created_at) VALUES (?1, ?2, ?3)",
                params![uid, iid, now],
            )
            .map_err(|e| DbError::Internal(e.to_string()))?;
        }

        let rev = Self::bump_desired_revision_in_tx(&tx).map_err(DbError::Internal)?;
        let granted_ids_vec: Vec<i64> = validated_inbounds.iter().map(|(iid, _)| *iid).collect();
        if let Some(meta) = idem {
            let committed_extra = serde_json::json!({
                "id": uid,
                "version": 1,
                "inbound_ids": granted_ids_vec,
                "desired_revision": rev
            })
            .to_string();
            Self::mark_idempotency_pending_apply_in_tx(&tx, meta, &committed_extra)
                .map_err(DbError::Internal)?;
        }
        if !actor.is_empty() {
            let audit_detail = serde_json::json!({
                "user_id": uid,
                "name": u.name,
                "quota_bytes": u.quota_bytes,
                "expire_at": u.expire_at,
                "added_inbound_ids": granted_ids_vec,
                "desired_revision": rev
            })
            .to_string();
            tx.execute(
                "INSERT INTO audit_logs (ts, actor, action, object_type, object_id, result, request_id, config_version, detail_json)
                 VALUES (?1, ?2, 'create_user', 'user', ?3, 'committed', ?4, ?5, ?6)",
                params![now, actor, uid.to_string(), req_id, rev, audit_detail],
            )
            .map_err(|e| DbError::Internal(e.to_string()))?;
        }
        tx.commit().map_err(|e| DbError::Internal(e.to_string()))?;
        Ok((uid, rev))
    }

    /// Enforce global subscription token uniqueness across BOTH `users` and `clients`
    /// inside the active write transaction (B01 / B13 / Supervisor Check 006).
    fn ensure_global_sub_token_available_in_tx(
        tx: &rusqlite::Transaction<'_>,
        token: &str,
        exclude_user_id: Option<i64>,
        exclude_client_id: Option<i64>,
    ) -> Result<(), DbError> {
        let tok = token.trim();
        if tok.is_empty() {
            return Ok(());
        }
        let user_taken: bool = tx
            .query_row(
                "SELECT 1 FROM users WHERE sub_token = ?1 AND (?2 IS NULL OR id != ?2) LIMIT 1",
                params![tok, exclude_user_id],
                |_| Ok(true),
            )
            .optional()
            .map_err(|e| DbError::Internal(e.to_string()))?
            .unwrap_or(false);
        if user_taken {
            return Err(DbError::Conflict {
                code: "SUB_TOKEN_EXISTS".into(),
                field: "sub_token".into(),
                message: "订阅 Token 已被其他用户使用".into(),
            });
        }
        let client_taken: bool = tx
            .query_row(
                "SELECT 1 FROM clients WHERE sub_token = ?1 AND (?2 IS NULL OR id != ?2) LIMIT 1",
                params![tok, exclude_client_id],
                |_| Ok(true),
            )
            .optional()
            .map_err(|e| DbError::Internal(e.to_string()))?
            .unwrap_or(false);
        if client_taken {
            return Err(DbError::Conflict {
                code: "SUB_TOKEN_EXISTS".into(),
                field: "sub_token".into(),
                message: "订阅 Token 已被其他客户端使用".into(),
            });
        }
        Ok(())
    }

    fn allocate_unique_sub_token_in_tx(tx: &rusqlite::Transaction<'_>) -> Result<String, DbError> {
        for _ in 0..16 {
            let tok = crate::auth::generate_sub_token();
            if Self::ensure_global_sub_token_available_in_tx(tx, &tok, None, None).is_ok() {
                return Ok(tok);
            }
        }
        Err(DbError::Internal("无法分配全局唯一订阅 Token".into()))
    }

    /// Update ONLY profile metadata fields by stable ID + optional optimistic lock.
    /// NEVER touches up_bytes or down_bytes (fixes F05).
    pub fn update_user_profile(
        &self,
        id: i64,
        expected_version: Option<i64>,
        patch: &UserProfileUpdate,
    ) -> Result<User, DbError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| DbError::Internal(e.to_string()))?;
        Self::ensure_global_sub_token_available_in_tx(&tx, &patch.sub_token, Some(id), None)?;
        let res = if let Some(ver) = expected_version {
            tx.execute(
                "UPDATE users SET name=?1, sub_token=?2, vless_uuid=?3, vless_flow=?4, hy2_password=?5,
                                  enabled=?6, quota_bytes=?7, expire_at=?8, note=?9,
                                  auto_reset_enabled=?10, reset_day=?11, version=version+1
                 WHERE id=?12 AND version=?13",
                params![
                    patch.name,
                    patch.sub_token,
                    patch.vless_uuid,
                    patch.vless_flow,
                    patch.hy2_password,
                    if patch.enabled { 1 } else { 0 },
                    patch.quota_bytes,
                    patch.expire_at,
                    patch.note,
                    if patch.auto_reset_enabled { 1 } else { 0 },
                    patch.reset_day.clamp(1, 31),
                    id,
                    ver
                ],
            )
        } else {
            tx.execute(
                "UPDATE users SET name=?1, sub_token=?2, vless_uuid=?3, vless_flow=?4, hy2_password=?5,
                                  enabled=?6, quota_bytes=?7, expire_at=?8, note=?9,
                                  auto_reset_enabled=?10, reset_day=?11, version=version+1
                 WHERE id=?12",
                params![
                    patch.name,
                    patch.sub_token,
                    patch.vless_uuid,
                    patch.vless_flow,
                    patch.hy2_password,
                    if patch.enabled { 1 } else { 0 },
                    patch.quota_bytes,
                    patch.expire_at,
                    patch.note,
                    if patch.auto_reset_enabled { 1 } else { 0 },
                    patch.reset_day.clamp(1, 31),
                    id
                ],
            )
        };
        match res {
            Ok(0) => {
                let exists: bool = tx
                    .query_row("SELECT 1 FROM users WHERE id=?1", params![id], |_| Ok(true))
                    .optional()
                    .unwrap_or(None)
                    .unwrap_or(false);
                if exists {
                    Err(DbError::Conflict {
                        code: "VERSION_CONFLICT".into(),
                        field: "version".into(),
                        message: "该用户已被其他会话修改，请刷新页面后重试".into(),
                    })
                } else {
                    Err(DbError::NotFound("用户不存在".into()))
                }
            }
            Ok(_) => {
                Self::bump_desired_revision_in_tx(&tx).map_err(DbError::Internal)?;
                let sql = format!("SELECT {} FROM users WHERE id = ?1", Self::USER_SELECT_COLS);
                let u = tx
                    .query_row(&sql, params![id], Self::map_user_row)
                    .map_err(|e| DbError::Internal(e.to_string()))?;
                tx.commit().map_err(|e| DbError::Internal(e.to_string()))?;
                Ok(u)
            }
            Err(e) => {
                let s = e.to_string();
                if s.contains("UNIQUE constraint failed: users.name") {
                    Err(DbError::Conflict {
                        code: "USER_NAME_EXISTS".into(),
                        field: "name".into(),
                        message: format!("用户名 '{}' 已被占用", patch.name),
                    })
                } else if s.contains("UNIQUE constraint failed: users.sub_token") {
                    Err(DbError::Conflict {
                        code: "SUB_TOKEN_EXISTS".into(),
                        field: "sub_token".into(),
                        message: "订阅 Token 已被其他用户使用".into(),
                    })
                } else {
                    Err(DbError::Internal(s))
                }
            }
        }
    }

    /// Compatibility helper for CLI seed/import and tests:
    /// - If u.id > 0: updates ONLY profile fields (NEVER overwrites up_bytes/down_bytes!).
    /// - If u.id == 0: inserts new user (fails on conflict).
    pub fn upsert_user(&self, u: &User) -> Result<i64, String> {
        if u.id > 0 {
            let patch = UserProfileUpdate {
                name: u.name.clone(),
                sub_token: u.sub_token.clone(),
                vless_uuid: u.vless_uuid.clone(),
                vless_flow: u.vless_flow.clone(),
                hy2_password: u.hy2_password.clone(),
                enabled: u.enabled,
                quota_bytes: u.quota_bytes,
                expire_at: u.expire_at,
                note: u.note.clone(),
                auto_reset_enabled: u.auto_reset_enabled,
                reset_day: u.reset_day,
            };
            self.update_user_profile(u.id, None, &patch)
                .map(|_| u.id)
                .map_err(|e| e.to_string())
        } else {
            self.create_user(u).map_err(|e| e.to_string())
        }
    }

    pub fn delete_user(&self, id: i64) -> Result<bool, String> {
        self.delete_user_atomic_idem(id, None, "", "")
            .map(|opt| opt.is_some())
    }

    /// Single-transaction user + child client tombstoning + desired_revision +
    /// idempotency `pending_apply` + `committed` audit log (B06 / Supervisor Check 004).
    pub fn delete_user_atomic_idem(
        &self,
        id: i64,
        idem: Option<IdemTxMeta<'_>>,
        actor: &str,
        req_id: &str,
    ) -> Result<Option<(String, i64)>, String> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        let existing: Option<(String, String)> = tx
            .query_row(
                "SELECT name, core_id FROM users WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let Some((name, core_id)) = existing else {
            return Ok(None);
        };
        let now = Utc::now().timestamp();
        tx.execute(
            "INSERT OR REPLACE INTO identity_tombstones
                (entity_type, entity_id, label, core_identity, user_id, protocol, deleted_at)
             VALUES ('user', ?1, ?2, ?3, ?1, '', ?4)",
            params![id, name, core_id, now],
        )
        .map_err(|e| e.to_string())?;

        // Tombstone & scrub secrets on all child clients (B13.12)
        let mut c_rows = Vec::new();
        {
            let mut stmt = tx
                .prepare("SELECT id, name, core_identity, protocol FROM clients WHERE user_id = ?1 AND deleted_at = 0")
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(params![id], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })
                .map_err(|e| e.to_string())?;
            for r in rows {
                c_rows.push(r.map_err(|e| e.to_string())?);
            }
        }
        for (cid, cname, ccore, cproto) in c_rows {
            tx.execute(
                "INSERT OR REPLACE INTO identity_tombstones
                    (entity_type, entity_id, label, core_identity, user_id, protocol, deleted_at)
                 VALUES ('client', ?1, ?2, ?3, ?4, ?5, ?6)",
                params![cid, cname, ccore, id, cproto, now],
            )
            .map_err(|e| e.to_string())?;
            tx.execute("DELETE FROM client_inbounds WHERE client_id = ?1", params![cid])
                .map_err(|e| e.to_string())?;
            let tombstone_tok = format!("deleted-client-{}-{}", cid, &uuid::Uuid::new_v4().simple().to_string()[..8]);
            tx.execute(
                "UPDATE clients
                 SET enabled = 0, deleted_at = ?1, vless_uuid = '', hy2_password = '', sub_token = ?2, version = version + 1
                 WHERE id = ?3",
                params![now, tombstone_tok, cid],
            )
            .map_err(|e| e.to_string())?;
        }

        tx.execute("DELETE FROM user_inbounds WHERE user_id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        let n = tx
            .execute("DELETE FROM users WHERE id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(None);
        }
        let rev = Self::bump_desired_revision_in_tx(&tx)?;
        let committed_extra = serde_json::json!({
            "id": id,
            "tombstoned": true,
            "desired_revision": rev
        })
        .to_string();
        if let Some(meta) = idem {
            Self::mark_idempotency_pending_apply_in_tx(&tx, meta, &committed_extra)?;
        }
        if !actor.is_empty() {
            let audit_detail = serde_json::json!({
                "user_id": id,
                "name": name,
                "tombstoned": true,
                "desired_revision": rev
            })
            .to_string();
            tx.execute(
                "INSERT INTO audit_logs (ts, actor, action, object_type, object_id, result, request_id, config_version, detail_json)
                 VALUES (?1, ?2, 'delete_user', 'user', ?3, 'committed', ?4, ?5, ?6)",
                params![now, actor, id.to_string(), req_id, rev, audit_detail],
            )
            .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(Some((name, rev)))
    }

    // --- User-Inbound Authorization Grants (USR-02) & Independent Client Model (B13) ---

    pub fn get_user_inbound_ids(&self, user_id: i64) -> Result<Vec<i64>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT DISTINCT ci.inbound_id
                 FROM client_inbounds ci
                 INNER JOIN clients c ON c.id = ci.client_id
                 WHERE c.user_id = ?1 AND c.deleted_at = 0
                 ORDER BY ci.inbound_id ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![user_id], |r| r.get::<_, i64>(0))
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    pub fn list_all_grants(&self) -> Result<HashMap<i64, Vec<i64>>, String> {
        let conn = self.conn.lock().unwrap();
        let mut map: HashMap<i64, Vec<i64>> = HashMap::new();
        {
            let mut ustmt = conn.prepare("SELECT id FROM users").map_err(|e| e.to_string())?;
            let urows = ustmt.query_map([], |r| r.get::<_, i64>(0)).map_err(|e| e.to_string())?;
            for r in urows {
                map.insert(r.map_err(|e| e.to_string())?, Vec::new());
            }
        }
        let mut stmt = conn
            .prepare(
                "SELECT DISTINCT c.user_id, ci.inbound_id
                 FROM client_inbounds ci
                 INNER JOIN clients c ON c.id = ci.client_id
                 WHERE c.deleted_at = 0
                 ORDER BY c.user_id ASC, ci.inbound_id ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))
            .map_err(|e| e.to_string())?;
        for item in rows {
            let (uid, iid) = item.map_err(|e| e.to_string())?;
            map.entry(uid).or_default().push(iid);
        }
        Ok(map)
    }

    /// Strict validated user-level grant setter (B01 / B13.11 compatibility layer):
    /// Validates every inbound ID exists and is non-negative & deduplicated; maps cleanly to
    /// default per-protocol clients, returning 409 Conflict if multiple active clients exist for
    /// the same protocol (prevents ambiguous overwrites per B13.11).
    pub fn set_user_inbounds_checked(&self, user_id: i64, inbound_ids: &[i64]) -> Result<(), DbError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| DbError::Internal(e.to_string()))?;
        let user_exists: bool = tx
            .query_row("SELECT 1 FROM users WHERE id = ?1", params![user_id], |_| Ok(true))
            .optional()
            .map_err(|e| DbError::Internal(e.to_string()))?
            .unwrap_or(false);
        if !user_exists {
            return Err(DbError::NotFound("用户不存在".into()));
        }

        let mut seen = std::collections::HashSet::new();
        let mut vless_ids = Vec::new();
        let mut hy2_ids = Vec::new();
        for &iid in inbound_ids {
            if iid <= 0 {
                return Err(DbError::BadRequest {
                    code: "INVALID_INBOUND_ID".into(),
                    field: "inbound_ids".into(),
                    message: format!("入站 ID {} 无效", iid),
                });
            }
            if !seen.insert(iid) {
                return Err(DbError::BadRequest {
                    code: "DUPLICATE_INBOUND_ID".into(),
                    field: "inbound_ids".into(),
                    message: format!("入站 ID {} 重复", iid),
                });
            }
            let proto: Option<String> = tx
                .query_row("SELECT protocol FROM inbounds WHERE id = ?1", params![iid], |r| r.get(0))
                .optional()
                .map_err(|e| DbError::Internal(e.to_string()))?;
            match proto.as_deref() {
                Some("vless-reality") => vless_ids.push(iid),
                Some("hysteria2") => hy2_ids.push(iid),
                Some(other) => {
                    return Err(DbError::BadRequest {
                        code: "UNSUPPORTED_PROTOCOL".into(),
                        field: "inbound_ids".into(),
                        message: format!("不支持的入站协议: {}", other),
                    });
                }
                None => {
                    return Err(DbError::NotFound(format!("入站 ID {} 不存在", iid)));
                }
            }
        }

        // Load active clients of this user grouped by protocol
        let mut vless_clients: Vec<(i64, String)> = Vec::new();
        let mut hy2_clients: Vec<(i64, String)> = Vec::new();
        {
            let mut stmt = tx
                .prepare("SELECT id, protocol, core_identity FROM clients WHERE user_id = ?1 AND deleted_at = 0 ORDER BY is_default DESC, id ASC")
                .map_err(|e| DbError::Internal(e.to_string()))?;
            let rows = stmt
                .query_map(params![user_id], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })
                .map_err(|e| DbError::Internal(e.to_string()))?;
            for r in rows {
                let (cid, proto, core_id) = r.map_err(|e| DbError::Internal(e.to_string()))?;
                if proto == "vless-reality" {
                    vless_clients.push((cid, core_id));
                } else if proto == "hysteria2" {
                    hy2_clients.push((cid, core_id));
                }
            }
        }

        // B13.11: Reject ambiguous legacy user-level writes when multiple clients of the same protocol exist
        if vless_clients.len() > 1 || hy2_clients.len() > 1 {
            return Err(DbError::Conflict {
                code: "AMBIGUOUS_MULTI_CLIENT_USER".into(),
                field: "inbound_ids".into(),
                message: "该用户下存在多个同协议独立客户端，请改用 /api/clients/{client_id}/inbounds 精确授权".into(),
            });
        }

        let now = Utc::now().timestamp();
        if let Some((cid, core_id)) = vless_clients.first() {
            tx.execute("DELETE FROM client_inbounds WHERE client_id = ?1", params![cid])
                .map_err(|e| DbError::Internal(e.to_string()))?;
            for &iid in &vless_ids {
                tx.execute(
                    "INSERT OR IGNORE INTO client_inbounds (client_id, inbound_id, created_at) VALUES (?1, ?2, ?3)",
                    params![cid, iid, now],
                )
                .map_err(|e| DbError::Internal(e.to_string()))?;
                tx.execute(
                    "INSERT OR IGNORE INTO core_identity_aliases
                        (protocol, alias, client_id, user_id, inbound_id, is_legacy, conflict_flagged, created_at)
                     VALUES ('vless-reality', ?1, ?2, ?3, ?4, 0, 0, ?5)",
                    params![format!("{}@ib{}", core_id, iid), cid, user_id, iid, now],
                )
                .map_err(|e| DbError::Internal(e.to_string()))?;
            }
        }
        if let Some((cid, core_id)) = hy2_clients.first() {
            tx.execute("DELETE FROM client_inbounds WHERE client_id = ?1", params![cid])
                .map_err(|e| DbError::Internal(e.to_string()))?;
            for &iid in &hy2_ids {
                tx.execute(
                    "INSERT OR IGNORE INTO client_inbounds (client_id, inbound_id, created_at) VALUES (?1, ?2, ?3)",
                    params![cid, iid, now],
                )
                .map_err(|e| DbError::Internal(e.to_string()))?;
            }
            let single_hy2 = if hy2_ids.len() == 1 { hy2_ids[0] } else { 0 };
            tx.execute(
                "INSERT INTO core_identity_aliases
                    (protocol, alias, client_id, user_id, inbound_id, is_legacy, conflict_flagged, created_at)
                 VALUES ('hysteria2', ?1, ?2, ?3, ?4, 0, 0, ?5)
                 ON CONFLICT(protocol, alias) DO UPDATE SET inbound_id = excluded.inbound_id",
                params![core_id, cid, user_id, single_hy2, now],
            )
            .map_err(|e| DbError::Internal(e.to_string()))?;
        }

        tx.execute("DELETE FROM user_inbounds WHERE user_id = ?1", params![user_id])
            .map_err(|e| DbError::Internal(e.to_string()))?;
        for &iid in inbound_ids {
            tx.execute(
                "INSERT OR IGNORE INTO user_inbounds (user_id, inbound_id, created_at) VALUES (?1, ?2, ?3)",
                params![user_id, iid, now],
            )
            .map_err(|e| DbError::Internal(e.to_string()))?;
        }
        Self::bump_desired_revision_in_tx(&tx).map_err(DbError::Internal)?;
        tx.commit().map_err(|e| DbError::Internal(e.to_string()))?;
        Ok(())
    }

    pub fn set_user_inbounds(&self, user_id: i64, inbound_ids: &[i64]) -> Result<(), String> {
        self.set_user_inbounds_checked(user_id, inbound_ids)
            .map_err(|e| e.to_string())
    }

    // --- Independent Client Entity CRUD (B13) ---

    const CLIENT_SELECT_COLS: &'static str =
        "id, user_id, name, protocol, core_identity, sub_token, vless_uuid, vless_flow,
         hy2_password, cred_version, enabled, expire_at, up_bytes, down_bytes,
         total_up_lifetime, total_down_lifetime, last_active_at, last_sub_at,
         note, is_default, version, created_at, deleted_at";

    fn map_client_row(r: &rusqlite::Row) -> rusqlite::Result<Client> {
        Ok(Client {
            id: r.get(0)?,
            user_id: r.get(1)?,
            name: r.get(2)?,
            protocol: r.get(3)?,
            core_identity: r.get(4)?,
            sub_token: r.get(5)?,
            vless_uuid: r.get(6)?,
            vless_flow: r.get(7)?,
            hy2_password: r.get(8)?,
            cred_version: r.get(9)?,
            enabled: r.get::<_, i64>(10)? != 0,
            expire_at: r.get(11)?,
            up_bytes: r.get(12)?,
            down_bytes: r.get(13)?,
            total_up_lifetime: r.get(14)?,
            total_down_lifetime: r.get(15)?,
            last_active_at: r.get(16)?,
            last_sub_at: r.get(17)?,
            note: r.get(18)?,
            is_default: r.get::<_, i64>(19)? != 0,
            version: r.get(20)?,
            created_at: r.get(21)?,
            deleted_at: r.get(22)?,
        })
    }

    pub fn list_clients(&self, include_deleted: bool) -> Result<Vec<Client>, String> {
        let conn = self.conn.lock().unwrap();
        let sql = if include_deleted {
            format!("SELECT {} FROM clients ORDER BY id ASC", Self::CLIENT_SELECT_COLS)
        } else {
            format!(
                "SELECT {} FROM clients WHERE deleted_at = 0 ORDER BY id ASC",
                Self::CLIENT_SELECT_COLS
            )
        };
        let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], Self::map_client_row)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    pub fn list_clients_for_user(
        &self,
        user_id: i64,
        include_deleted: bool,
    ) -> Result<Vec<Client>, String> {
        let conn = self.conn.lock().unwrap();
        let sql = if include_deleted {
            format!(
                "SELECT {} FROM clients WHERE user_id = ?1 ORDER BY id ASC",
                Self::CLIENT_SELECT_COLS
            )
        } else {
            format!(
                "SELECT {} FROM clients WHERE user_id = ?1 AND deleted_at = 0 ORDER BY id ASC",
                Self::CLIENT_SELECT_COLS
            )
        };
        let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![user_id], Self::map_client_row)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    pub fn find_client_by_id(&self, client_id: i64) -> Result<Option<Client>, String> {
        let conn = self.conn.lock().unwrap();
        let sql = format!(
            "SELECT {} FROM clients WHERE id = ?1",
            Self::CLIENT_SELECT_COLS
        );
        conn.query_row(&sql, params![client_id], Self::map_client_row)
            .optional()
            .map_err(|e| e.to_string())
    }

    pub fn find_client_by_token(&self, token: &str) -> Result<Option<Client>, String> {
        let conn = self.conn.lock().unwrap();
        let sql = format!(
            "SELECT {} FROM clients WHERE sub_token = ?1 AND deleted_at = 0",
            Self::CLIENT_SELECT_COLS
        );
        conn.query_row(&sql, params![token], Self::map_client_row)
            .optional()
            .map_err(|e| e.to_string())
    }

    pub fn touch_client_sub_access(&self, client_id: i64, now_ts: i64) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE clients SET last_sub_at = ?1 WHERE id = ?2",
            params![now_ts, client_id],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn get_client_inbound_ids(&self, client_id: i64) -> Result<Vec<i64>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT inbound_id FROM client_inbounds WHERE client_id = ?1 ORDER BY inbound_id ASC")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![client_id], |r| r.get::<_, i64>(0))
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    pub fn list_all_client_grants(&self) -> Result<HashMap<i64, Vec<i64>>, String> {
        let conn = self.conn.lock().unwrap();
        let mut map: HashMap<i64, Vec<i64>> = HashMap::new();
        {
            let mut cstmt = conn
                .prepare("SELECT id FROM clients WHERE deleted_at = 0")
                .map_err(|e| e.to_string())?;
            let crows = cstmt
                .query_map([], |r| r.get::<_, i64>(0))
                .map_err(|e| e.to_string())?;
            for r in crows {
                map.insert(r.map_err(|e| e.to_string())?, Vec::new());
            }
        }
        let mut stmt = conn
            .prepare("SELECT client_id, inbound_id FROM client_inbounds ORDER BY client_id ASC, inbound_id ASC")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))
            .map_err(|e| e.to_string())?;
        for item in rows {
            let (cid, iid) = item.map_err(|e| e.to_string())?;
            if let Some(entry) = map.get_mut(&cid) {
                entry.push(iid);
            }
        }
        Ok(map)
    }

    /// Atomically create an independent client and validate all inbound grants match its protocol (B01, B13).
    #[allow(clippy::too_many_arguments)]
    pub fn create_client_with_inbounds(
        &self,
        user_id: i64,
        name: &str,
        protocol: &str,
        vless_uuid: Option<&str>,
        vless_flow: Option<&str>,
        hy2_password: Option<&str>,
        sub_token: Option<&str>,
        enabled: bool,
        expire_at: i64,
        note: &str,
        inbound_ids: &[i64],
    ) -> Result<Client, DbError> {
        self.create_client_with_inbounds_atomic_idem(
            user_id,
            name,
            protocol,
            vless_uuid,
            vless_flow,
            hy2_password,
            sub_token,
            enabled,
            expire_at,
            note,
            inbound_ids,
            None,
            "",
            "",
        )
        .map(|(c, _)| c)
    }

    /// Single-transaction client creation + validated grants + desired_revision +
    /// idempotency `pending_apply` + `committed` audit log (B01 / B06 / B13 / Supervisor Check 004).
    /// Any error (including idempotency slot transition failure) rolls back the entire transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn create_client_with_inbounds_atomic_idem(
        &self,
        user_id: i64,
        name: &str,
        protocol: &str,
        vless_uuid: Option<&str>,
        vless_flow: Option<&str>,
        hy2_password: Option<&str>,
        sub_token: Option<&str>,
        enabled: bool,
        expire_at: i64,
        note: &str,
        inbound_ids: &[i64],
        idem: Option<IdemTxMeta<'_>>,
        actor: &str,
        req_id: &str,
    ) -> Result<(Client, i64), DbError> {
        if !matches!(protocol, "vless-reality" | "hysteria2") {
            return Err(DbError::BadRequest {
                code: "UNSUPPORTED_PROTOCOL".into(),
                field: "protocol".into(),
                message: "客户端协议仅支持 vless-reality 或 hysteria2".into(),
            });
        }
        let name_t = name.trim();
        if name_t.is_empty() || name_t.chars().count() > 64 || name_t.chars().any(|c| c.is_control()) {
            return Err(DbError::BadRequest {
                code: "INVALID_CLIENT_NAME".into(),
                field: "name".into(),
                message: "客户端名称需为 1-64 个有效字符".into(),
            });
        }
        if expire_at < 0 {
            return Err(DbError::BadRequest {
                code: "INVALID_EXPIRE_AT".into(),
                field: "expire_at".into(),
                message: "客户端到期时间不能为负数".into(),
            });
        }

        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| DbError::Internal(e.to_string()))?;

        let user_exists: bool = tx
            .query_row("SELECT 1 FROM users WHERE id = ?1", params![user_id], |_| Ok(true))
            .optional()
            .map_err(|e| DbError::Internal(e.to_string()))?
            .unwrap_or(false);
        if !user_exists {
            return Err(DbError::NotFound("所属用户不存在".into()));
        }

        // Validate inbound_ids strictly: positive, unique, existing, protocol-compatible
        let mut seen = std::collections::HashSet::new();
        for &iid in inbound_ids {
            if iid <= 0 {
                return Err(DbError::BadRequest {
                    code: "INVALID_INBOUND_ID".into(),
                    field: "inbound_ids".into(),
                    message: format!("入站 ID {} 无效", iid),
                });
            }
            if !seen.insert(iid) {
                return Err(DbError::BadRequest {
                    code: "DUPLICATE_INBOUND_ID".into(),
                    field: "inbound_ids".into(),
                    message: format!("入站 ID {} 重复", iid),
                });
            }
            let ib_proto: Option<String> = tx
                .query_row("SELECT protocol FROM inbounds WHERE id = ?1", params![iid], |r| r.get(0))
                .optional()
                .map_err(|e| DbError::Internal(e.to_string()))?;
            match ib_proto.as_deref() {
                None => return Err(DbError::NotFound(format!("入站 ID {} 不存在", iid))),
                Some(p) if p != protocol => {
                    return Err(DbError::BadRequest {
                        code: "PROTOCOL_INBOUND_MISMATCH".into(),
                        field: "inbound_ids".into(),
                        message: format!(
                            "入站 ID {} 协议 ({}) 与客户端协议 ({}) 不兼容",
                            iid, p, protocol
                        ),
                    });
                }
                Some(_) => {}
            }
        }

        let (final_uuid, final_flow, final_hy2_pw) = if protocol == "vless-reality" {
            let u = vless_uuid
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
            if uuid::Uuid::parse_str(&u).is_err() {
                return Err(DbError::BadRequest {
                    code: "INVALID_VLESS_UUID".into(),
                    field: "vless_uuid".into(),
                    message: "VLESS UUID 格式无效".into(),
                });
            }
            // Enforce unique active VLESS UUID across active clients
            let dup_uuid: bool = tx
                .query_row(
                    "SELECT 1 FROM clients WHERE protocol = 'vless-reality' AND vless_uuid = ?1 AND deleted_at = 0",
                    params![u],
                    |_| Ok(true),
                )
                .optional()
                .map_err(|e| DbError::Internal(e.to_string()))?
                .unwrap_or(false);
            if dup_uuid {
                return Err(DbError::Conflict {
                    code: "VLESS_UUID_EXISTS".into(),
                    field: "vless_uuid".into(),
                    message: "该 VLESS UUID 已被其他客户端使用".into(),
                });
            }
            let flow = vless_flow
                .map(str::trim)
                .unwrap_or("xtls-rprx-vision")
                .to_string();
            if !matches!(flow.as_str(), "" | "xtls-rprx-vision" | "xtls-rprx-vision-udp443") {
                return Err(DbError::BadRequest {
                    code: "INVALID_VLESS_FLOW".into(),
                    field: "vless_flow".into(),
                    message: "VLESS Flow 不受支持".into(),
                });
            }
            (u, flow, String::new())
        } else {
            let pw = hy2_password
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .unwrap_or_else(|| crate::auth::random_token(24));
            if pw.len() > 128 || pw.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err(DbError::BadRequest {
                    code: "INVALID_HY2_PASSWORD".into(),
                    field: "hy2_password".into(),
                    message: "Hysteria2 密码格式无效".into(),
                });
            }
            (String::new(), String::new(), pw)
        };

        let final_sub_token = sub_token
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(crate::auth::generate_sub_token);
        if !crate::validate::is_valid_sub_token(&final_sub_token) {
            return Err(DbError::BadRequest {
                code: "INVALID_SUB_TOKEN".into(),
                field: "sub_token".into(),
                message: "客户端订阅 Token 格式无效".into(),
            });
        }
        // Ensure client token never collides with user tokens or other client tokens
        Self::ensure_global_sub_token_available_in_tx(&tx, &final_sub_token, None, None)?;

        let prefix = if protocol == "vless-reality" { "cli_v" } else { "cli_h" };
        let core_identity = Self::allocate_unique_core_identity(&tx, prefix)
            .map_err(DbError::Internal)?;
        let now = Utc::now().timestamp();

        tx.execute(
            "INSERT INTO clients
                (user_id, name, protocol, core_identity, sub_token, vless_uuid, vless_flow,
                 hy2_password, cred_version, enabled, expire_at, note, is_default, version, created_at, deleted_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9, ?10, ?11, 0, 1, ?12, 0)",
            params![
                user_id,
                name_t,
                protocol,
                core_identity,
                final_sub_token,
                final_uuid,
                final_flow,
                final_hy2_pw,
                if enabled { 1 } else { 0 },
                expire_at,
                note.trim(),
                now
            ],
        )
        .map_err(|e| DbError::Internal(e.to_string()))?;
        let cid = tx.last_insert_rowid();

        let single_hy2 = if protocol == "hysteria2" && inbound_ids.len() == 1 {
            inbound_ids[0]
        } else {
            0
        };
        tx.execute(
            "INSERT OR IGNORE INTO core_identity_aliases
                (protocol, alias, client_id, user_id, inbound_id, is_legacy, conflict_flagged, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, 0, ?6)",
            params![protocol, core_identity, cid, user_id, single_hy2, now],
        )
        .map_err(|e| DbError::Internal(e.to_string()))?;

        for &iid in inbound_ids {
            tx.execute(
                "INSERT OR IGNORE INTO client_inbounds (client_id, inbound_id, created_at) VALUES (?1, ?2, ?3)",
                params![cid, iid, now],
            )
            .map_err(|e| DbError::Internal(e.to_string()))?;
            if protocol == "vless-reality" {
                tx.execute(
                    "INSERT OR IGNORE INTO core_identity_aliases
                        (protocol, alias, client_id, user_id, inbound_id, is_legacy, conflict_flagged, created_at)
                     VALUES ('vless-reality', ?1, ?2, ?3, ?4, 0, 0, ?5)",
                    params![format!("{}@ib{}", core_identity, iid), cid, user_id, iid, now],
                )
                .map_err(|e| DbError::Internal(e.to_string()))?;
            }
        }

        let sql = format!("SELECT {} FROM clients WHERE id = ?1", Self::CLIENT_SELECT_COLS);
        let created = tx
            .query_row(&sql, params![cid], Self::map_client_row)
            .map_err(|e| DbError::Internal(e.to_string()))?;
        let rev = Self::bump_desired_revision_in_tx(&tx).map_err(DbError::Internal)?;
        if let Some(meta) = idem {
            let committed_extra = serde_json::json!({
                "id": created.id,
                "client_id": created.id,
                "user_id": user_id,
                "name": created.name,
                "protocol": created.protocol,
                "version": created.version,
                "inbound_ids": inbound_ids,
                "desired_revision": rev
            })
            .to_string();
            Self::mark_idempotency_pending_apply_in_tx(&tx, meta, &committed_extra)
                .map_err(DbError::Internal)?;
        }
        if !actor.is_empty() {
            let audit_detail = serde_json::json!({
                "client_id": created.id,
                "user_id": user_id,
                "name": created.name,
                "protocol": created.protocol,
                "core_identity": created.core_identity,
                "cred_version": created.cred_version,
                "added_inbound_ids": inbound_ids,
                "desired_revision": rev
            })
            .to_string();
            tx.execute(
                "INSERT INTO audit_logs (ts, actor, action, object_type, object_id, result, request_id, config_version, detail_json)
                 VALUES (?1, ?2, 'create_client', 'client', ?3, 'committed', ?4, ?5, ?6)",
                params![now, actor, created.id.to_string(), req_id, rev, audit_detail],
            )
            .map_err(|e| DbError::Internal(e.to_string()))?;
        }
        tx.commit().map_err(|e| DbError::Internal(e.to_string()))?;
        Ok((created, rev))
    }

    pub fn update_client(
        &self,
        client_id: i64,
        expected_version: Option<i64>,
        patch: &ClientPatch,
    ) -> Result<Client, DbError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| DbError::Internal(e.to_string()))?;
        let sql = format!(
            "SELECT {} FROM clients WHERE id = ?1 AND deleted_at = 0",
            Self::CLIENT_SELECT_COLS
        );
        let old = tx
            .query_row(&sql, params![client_id], Self::map_client_row)
            .optional()
            .map_err(|e| DbError::Internal(e.to_string()))?
            .ok_or_else(|| DbError::NotFound("客户端不存在或已删除".into()))?;

        if let Some(ev) = expected_version {
            if old.version != ev {
                return Err(DbError::Conflict {
                    code: "VERSION_CONFLICT".into(),
                    field: "version".into(),
                    message: "客户端已被其他会话修改，请刷新后重试".into(),
                });
            }
        }

        let new_name = match &patch.name {
            Some(n) => {
                let t = n.trim();
                if t.is_empty() || t.chars().count() > 64 || t.chars().any(|c| c.is_control()) {
                    return Err(DbError::BadRequest {
                        code: "INVALID_CLIENT_NAME".into(),
                        field: "name".into(),
                        message: "客户端名称无效".into(),
                    });
                }
                t.to_string()
            }
            None => old.name.clone(),
        };
        let new_enabled = patch.enabled.unwrap_or(old.enabled);
        let new_expire_at = patch.expire_at.unwrap_or(old.expire_at);
        if new_expire_at < 0 {
            return Err(DbError::BadRequest {
                code: "INVALID_EXPIRE_AT".into(),
                field: "expire_at".into(),
                message: "客户端到期时间不能为负数".into(),
            });
        }
        let new_flow = match &patch.vless_flow {
            Some(f) if old.protocol == "vless-reality" => {
                let t = f.trim();
                if !matches!(t, "" | "xtls-rprx-vision" | "xtls-rprx-vision-udp443") {
                    return Err(DbError::BadRequest {
                        code: "INVALID_VLESS_FLOW".into(),
                        field: "vless_flow".into(),
                        message: "VLESS Flow 不受支持".into(),
                    });
                }
                t.to_string()
            }
            _ => old.vless_flow.clone(),
        };
        let new_note = patch
            .note
            .as_ref()
            .map(|s| s.trim().to_string())
            .unwrap_or(old.note.clone());

        let changed = tx
            .execute(
                "UPDATE clients
                 SET name = ?1, enabled = ?2, expire_at = ?3, vless_flow = ?4, note = ?5, version = version + 1
                 WHERE id = ?6 AND version = ?7 AND deleted_at = 0",
                params![
                    new_name,
                    if new_enabled { 1 } else { 0 },
                    new_expire_at,
                    new_flow,
                    new_note,
                    client_id,
                    old.version
                ],
            )
            .map_err(|e| DbError::Internal(e.to_string()))?;
        if changed == 0 {
            return Err(DbError::Conflict {
                code: "VERSION_CONFLICT".into(),
                field: "version".into(),
                message: "客户端版本冲突".into(),
            });
        }

        let updated = tx
            .query_row(&sql, params![client_id], Self::map_client_row)
            .map_err(|e| DbError::Internal(e.to_string()))?;
        Self::bump_desired_revision_in_tx(&tx).map_err(DbError::Internal)?;
        tx.commit().map_err(|e| DbError::Internal(e.to_string()))?;
        Ok(updated)
    }

    pub fn set_client_inbounds(
        &self,
        client_id: i64,
        expected_version: Option<i64>,
        inbound_ids: &[i64],
    ) -> Result<(Client, Vec<i64>, Vec<i64>), DbError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| DbError::Internal(e.to_string()))?;
        let sql = format!(
            "SELECT {} FROM clients WHERE id = ?1 AND deleted_at = 0",
            Self::CLIENT_SELECT_COLS
        );
        let old = tx
            .query_row(&sql, params![client_id], Self::map_client_row)
            .optional()
            .map_err(|e| DbError::Internal(e.to_string()))?
            .ok_or_else(|| DbError::NotFound("客户端不存在或已删除".into()))?;
        if let Some(ev) = expected_version {
            if old.version != ev {
                return Err(DbError::Conflict {
                    code: "VERSION_CONFLICT".into(),
                    field: "version".into(),
                    message: "客户端版本冲突".into(),
                });
            }
        }

        let mut seen = std::collections::HashSet::new();
        for &iid in inbound_ids {
            if iid <= 0 {
                return Err(DbError::BadRequest {
                    code: "INVALID_INBOUND_ID".into(),
                    field: "inbound_ids".into(),
                    message: format!("入站 ID {} 无效", iid),
                });
            }
            if !seen.insert(iid) {
                return Err(DbError::BadRequest {
                    code: "DUPLICATE_INBOUND_ID".into(),
                    field: "inbound_ids".into(),
                    message: format!("入站 ID {} 重复", iid),
                });
            }
            let ib_proto: Option<String> = tx
                .query_row("SELECT protocol FROM inbounds WHERE id = ?1", params![iid], |r| r.get(0))
                .optional()
                .map_err(|e| DbError::Internal(e.to_string()))?;
            match ib_proto.as_deref() {
                None => return Err(DbError::NotFound(format!("入站 ID {} 不存在", iid))),
                Some(p) if p != old.protocol => {
                    return Err(DbError::BadRequest {
                        code: "PROTOCOL_INBOUND_MISMATCH".into(),
                        field: "inbound_ids".into(),
                        message: format!(
                            "入站 ID {} 协议 ({}) 与客户端协议 ({}) 不兼容",
                            iid, p, old.protocol
                        ),
                    });
                }
                Some(_) => {}
            }
        }

        let mut prev_ids = Vec::new();
        {
            let mut stmt = tx
                .prepare("SELECT inbound_id FROM client_inbounds WHERE client_id = ?1 ORDER BY inbound_id ASC")
                .map_err(|e| DbError::Internal(e.to_string()))?;
            let rows = stmt
                .query_map(params![client_id], |r| r.get::<_, i64>(0))
                .map_err(|e| DbError::Internal(e.to_string()))?;
            for r in rows {
                prev_ids.push(r.map_err(|e| DbError::Internal(e.to_string()))?);
            }
        }

        let now = Utc::now().timestamp();
        tx.execute("DELETE FROM client_inbounds WHERE client_id = ?1", params![client_id])
            .map_err(|e| DbError::Internal(e.to_string()))?;
        for &iid in inbound_ids {
            tx.execute(
                "INSERT OR IGNORE INTO client_inbounds (client_id, inbound_id, created_at) VALUES (?1, ?2, ?3)",
                params![client_id, iid, now],
            )
            .map_err(|e| DbError::Internal(e.to_string()))?;
            if old.protocol == "vless-reality" {
                tx.execute(
                    "INSERT OR IGNORE INTO core_identity_aliases
                        (protocol, alias, client_id, user_id, inbound_id, is_legacy, conflict_flagged, created_at)
                     VALUES ('vless-reality', ?1, ?2, ?3, ?4, 0, 0, ?5)",
                    params![format!("{}@ib{}", old.core_identity, iid), client_id, old.user_id, iid, now],
                )
                .map_err(|e| DbError::Internal(e.to_string()))?;
            }
        }
        if old.protocol == "hysteria2" {
            let single_hy2 = if inbound_ids.len() == 1 { inbound_ids[0] } else { 0 };
            tx.execute(
                "INSERT INTO core_identity_aliases
                    (protocol, alias, client_id, user_id, inbound_id, is_legacy, conflict_flagged, created_at)
                 VALUES ('hysteria2', ?1, ?2, ?3, ?4, 0, 0, ?5)
                 ON CONFLICT(protocol, alias) DO UPDATE SET inbound_id = excluded.inbound_id",
                params![old.core_identity, client_id, old.user_id, single_hy2, now],
            )
            .map_err(|e| DbError::Internal(e.to_string()))?;
        }

        tx.execute(
            "UPDATE clients SET version = version + 1 WHERE id = ?1 AND version = ?2",
            params![client_id, old.version],
        )
        .map_err(|e| DbError::Internal(e.to_string()))?;

        // Sync user_inbounds projection for this user
        tx.execute("DELETE FROM user_inbounds WHERE user_id = ?1", params![old.user_id])
            .map_err(|e| DbError::Internal(e.to_string()))?;
        tx.execute(
            "INSERT OR IGNORE INTO user_inbounds (user_id, inbound_id, created_at)
             SELECT c.user_id, ci.inbound_id, ?2
             FROM client_inbounds ci INNER JOIN clients c ON c.id = ci.client_id
             WHERE c.user_id = ?1 AND c.deleted_at = 0",
            params![old.user_id, now],
        )
        .map_err(|e| DbError::Internal(e.to_string()))?;

        let updated = tx
            .query_row(&sql, params![client_id], Self::map_client_row)
            .map_err(|e| DbError::Internal(e.to_string()))?;
        Self::bump_desired_revision_in_tx(&tx).map_err(DbError::Internal)?;
        tx.commit().map_err(|e| DbError::Internal(e.to_string()))?;

        let mut next_sorted = inbound_ids.to_vec();
        next_sorted.sort_unstable();
        Ok((updated, prev_ids, next_sorted))
    }

    pub fn rotate_client_credentials(
        &self,
        client_id: i64,
        expected_version: Option<i64>,
    ) -> Result<Client, DbError> {
        self.rotate_client_credentials_atomic_idem(client_id, expected_version, None, "", "")
            .map(|(c, _)| c)
    }

    /// Single-transaction client credential rotation + desired_revision + idempotency `pending_apply`
    /// + `committed` audit log (B06 / B13 / Supervisor Check 004).
    pub fn rotate_client_credentials_atomic_idem(
        &self,
        client_id: i64,
        expected_version: Option<i64>,
        idem: Option<IdemTxMeta<'_>>,
        actor: &str,
        req_id: &str,
    ) -> Result<(Client, i64), DbError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| DbError::Internal(e.to_string()))?;
        let sql = format!(
            "SELECT {} FROM clients WHERE id = ?1 AND deleted_at = 0",
            Self::CLIENT_SELECT_COLS
        );
        let old = tx
            .query_row(&sql, params![client_id], Self::map_client_row)
            .optional()
            .map_err(|e| DbError::Internal(e.to_string()))?
            .ok_or_else(|| DbError::NotFound("客户端不存在或已删除".into()))?;
        if let Some(ev) = expected_version {
            if old.version != ev {
                return Err(DbError::Conflict {
                    code: "VERSION_CONFLICT".into(),
                    field: "version".into(),
                    message: "客户端版本冲突".into(),
                });
            }
        }
        if old.protocol == "vless-reality" {
            let new_uuid = uuid::Uuid::new_v4().to_string();
            tx.execute(
                "UPDATE clients SET vless_uuid = ?1, cred_version = cred_version + 1, version = version + 1 WHERE id = ?2",
                params![new_uuid, client_id],
            )
            .map_err(|e| DbError::Internal(e.to_string()))?;
        } else {
            let new_pw = crate::auth::random_token(24);
            tx.execute(
                "UPDATE clients SET hy2_password = ?1, cred_version = cred_version + 1, version = version + 1 WHERE id = ?2",
                params![new_pw, client_id],
            )
            .map_err(|e| DbError::Internal(e.to_string()))?;
        }
        let updated = tx
            .query_row(&sql, params![client_id], Self::map_client_row)
            .map_err(|e| DbError::Internal(e.to_string()))?;
        let rev = Self::bump_desired_revision_in_tx(&tx).map_err(DbError::Internal)?;
        let committed_extra = serde_json::json!({
            "id": client_id,
            "user_id": updated.user_id,
            "protocol": updated.protocol,
            "cred_version": updated.cred_version,
            "credentials_rotated": true,
            "secrets_redacted": true,
            "version": updated.version,
            "desired_revision": rev
        })
        .to_string();
        if let Some(meta) = idem {
            Self::mark_idempotency_pending_apply_in_tx(&tx, meta, &committed_extra)
                .map_err(DbError::Internal)?;
        }
        if !actor.is_empty() {
            let now = Utc::now().timestamp();
            let audit_detail = serde_json::json!({
                "client_id": client_id,
                "user_id": updated.user_id,
                "protocol": updated.protocol,
                "core_identity": updated.core_identity,
                "cred_version": updated.cred_version,
                "credentials_rotated": true,
                "version": updated.version,
                "desired_revision": rev
            })
            .to_string();
            tx.execute(
                "INSERT INTO audit_logs (ts, actor, action, object_type, object_id, result, request_id, config_version, detail_json)
                 VALUES (?1, ?2, 'rotate_client_credentials', 'client', ?3, 'committed', ?4, ?5, ?6)",
                params![now, actor, client_id.to_string(), req_id, rev, audit_detail],
            )
            .map_err(|e| DbError::Internal(e.to_string()))?;
        }
        tx.commit().map_err(|e| DbError::Internal(e.to_string()))?;
        Ok((updated, rev))
    }

    pub fn rotate_client_sub_token(
        &self,
        client_id: i64,
        expected_version: Option<i64>,
    ) -> Result<Client, DbError> {
        self.rotate_client_sub_token_atomic_idem(client_id, expected_version, None, "", "")
            .map(|(c, _)| c)
    }

    /// Single-transaction client sub_token rotation + desired_revision + idempotency `pending_apply`
    /// + `committed` audit log (B06 / B13 / Supervisor Check 004).
    pub fn rotate_client_sub_token_atomic_idem(
        &self,
        client_id: i64,
        expected_version: Option<i64>,
        idem: Option<IdemTxMeta<'_>>,
        actor: &str,
        req_id: &str,
    ) -> Result<(Client, i64), DbError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| DbError::Internal(e.to_string()))?;
        let sql = format!(
            "SELECT {} FROM clients WHERE id = ?1 AND deleted_at = 0",
            Self::CLIENT_SELECT_COLS
        );
        let old = tx
            .query_row(&sql, params![client_id], Self::map_client_row)
            .optional()
            .map_err(|e| DbError::Internal(e.to_string()))?
            .ok_or_else(|| DbError::NotFound("客户端不存在或已删除".into()))?;
        if let Some(ev) = expected_version {
            if old.version != ev {
                return Err(DbError::Conflict {
                    code: "VERSION_CONFLICT".into(),
                    field: "version".into(),
                    message: "客户端版本冲突".into(),
                });
            }
        }
        let new_tok = Self::allocate_unique_sub_token_in_tx(&tx)?;
        tx.execute(
            "UPDATE clients SET sub_token = ?1, version = version + 1 WHERE id = ?2",
            params![new_tok, client_id],
        )
        .map_err(|e| DbError::Internal(e.to_string()))?;
        let updated = tx
            .query_row(&sql, params![client_id], Self::map_client_row)
            .map_err(|e| DbError::Internal(e.to_string()))?;
        let rev = Self::bump_desired_revision_in_tx(&tx).map_err(DbError::Internal)?;
        let preview = {
            let chars: Vec<char> = updated.sub_token.chars().collect();
            if chars.len() <= 8 {
                "****".to_string()
            } else {
                format!(
                    "{}...{}",
                    chars[..4].iter().collect::<String>(),
                    chars[chars.len() - 4..].iter().collect::<String>()
                )
            }
        };
        let committed_extra = serde_json::json!({
            "id": client_id,
            "user_id": updated.user_id,
            "token_rotated": true,
            "sub_token_preview": preview,
            "secrets_redacted": true,
            "version": updated.version,
            "desired_revision": rev
        })
        .to_string();
        if let Some(meta) = idem {
            Self::mark_idempotency_pending_apply_in_tx(&tx, meta, &committed_extra)
                .map_err(DbError::Internal)?;
        }
        if !actor.is_empty() {
            let now = Utc::now().timestamp();
            let audit_detail = serde_json::json!({
                "client_id": client_id,
                "user_id": updated.user_id,
                "token_rotated": true,
                "version": updated.version,
                "desired_revision": rev
            })
            .to_string();
            tx.execute(
                "INSERT INTO audit_logs (ts, actor, action, object_type, object_id, result, request_id, config_version, detail_json)
                 VALUES (?1, ?2, 'rotate_client_token', 'client', ?3, 'committed', ?4, ?5, ?6)",
                params![now, actor, client_id.to_string(), req_id, rev, audit_detail],
            )
            .map_err(|e| DbError::Internal(e.to_string()))?;
        }
        tx.commit().map_err(|e| DbError::Internal(e.to_string()))?;
        Ok((updated, rev))
    }

    /// Delete client: preserves secret-free tombstone so ID/core_identity are never reused and history remains queryable (B01, B13.12).
    pub fn delete_client(&self, client_id: i64) -> Result<Option<Client>, String> {
        self.delete_client_atomic_idem(client_id, None, "", "")
            .map(|opt| opt.map(|(c, _)| c))
    }

    /// Single-transaction client soft-delete + tombstone + desired_revision + idempotency `pending_apply`
    /// + `committed` audit log (B06 / B13 / Supervisor Check 004).
    pub fn delete_client_atomic_idem(
        &self,
        client_id: i64,
        idem: Option<IdemTxMeta<'_>>,
        actor: &str,
        req_id: &str,
    ) -> Result<Option<(Client, i64)>, String> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        let sql = format!(
            "SELECT {} FROM clients WHERE id = ?1 AND deleted_at = 0",
            Self::CLIENT_SELECT_COLS
        );
        let Some(old) = tx
            .query_row(&sql, params![client_id], Self::map_client_row)
            .optional()
            .map_err(|e| e.to_string())?
        else {
            return Ok(None);
        };
        let now = Utc::now().timestamp();
        tx.execute(
            "INSERT OR REPLACE INTO identity_tombstones
                (entity_type, entity_id, label, core_identity, user_id, protocol, deleted_at)
             VALUES ('client', ?1, ?2, ?3, ?4, ?5, ?6)",
            params![old.id, old.name, old.core_identity, old.user_id, old.protocol, now],
        )
        .map_err(|e| e.to_string())?;
        tx.execute("DELETE FROM client_inbounds WHERE client_id = ?1", params![client_id])
            .map_err(|e| e.to_string())?;
        let tombstone_tok = format!(
            "deleted-client-{}-{}",
            client_id,
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        );
        tx.execute(
            "UPDATE clients
             SET enabled = 0, deleted_at = ?1, vless_uuid = '', hy2_password = '', sub_token = ?2, version = version + 1
             WHERE id = ?3",
            params![now, tombstone_tok, client_id],
        )
        .map_err(|e| e.to_string())?;

        // Refresh user_inbounds projection
        tx.execute("DELETE FROM user_inbounds WHERE user_id = ?1", params![old.user_id])
            .map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT OR IGNORE INTO user_inbounds (user_id, inbound_id, created_at)
             SELECT c.user_id, ci.inbound_id, ?2
             FROM client_inbounds ci INNER JOIN clients c ON c.id = ci.client_id
             WHERE c.user_id = ?1 AND c.deleted_at = 0",
            params![old.user_id, now],
        )
        .map_err(|e| e.to_string())?;
        let rev = Self::bump_desired_revision_in_tx(&tx)?;
        let committed_extra = serde_json::json!({
            "id": client_id,
            "user_id": old.user_id,
            "tombstoned": true,
            "desired_revision": rev
        })
        .to_string();
        if let Some(meta) = idem {
            Self::mark_idempotency_pending_apply_in_tx(&tx, meta, &committed_extra)?;
        }
        if !actor.is_empty() {
            let audit_detail = serde_json::json!({
                "client_id": client_id,
                "user_id": old.user_id,
                "name": old.name,
                "protocol": old.protocol,
                "core_identity": old.core_identity,
                "tombstoned": true,
                "desired_revision": rev
            })
            .to_string();
            tx.execute(
                "INSERT INTO audit_logs (ts, actor, action, object_type, object_id, result, request_id, config_version, detail_json)
                 VALUES (?1, ?2, 'delete_client', 'client', ?3, 'committed', ?4, ?5, ?6)",
                params![now, actor, client_id.to_string(), req_id, rev, audit_detail],
            )
            .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(Some((old, rev)))
    }

    pub fn get_legacy_traffic_baseline(&self, user_id: i64) -> Result<Option<LegacyTrafficBaseline>, String> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT user_id, legacy_up_cycle, legacy_down_cycle, legacy_up_lifetime, legacy_down_lifetime, migrated_at
             FROM legacy_traffic_baseline WHERE user_id = ?1",
            params![user_id],
            |r| {
                Ok(LegacyTrafficBaseline {
                    user_id: r.get(0)?,
                    legacy_up_cycle: r.get(1)?,
                    legacy_down_cycle: r.get(2)?,
                    legacy_up_lifetime: r.get(3)?,
                    legacy_down_lifetime: r.get(4)?,
                    migrated_at: r.get(5)?,
                })
            },
        )
        .optional()
        .map_err(|e| e.to_string())
    }

    pub fn list_identity_tombstones(&self, entity_type: Option<&str>) -> Result<Vec<IdentityTombstone>, String> {
        let conn = self.conn.lock().unwrap();
        let mut out = Vec::new();
        if let Some(et) = entity_type {
            let mut stmt = conn
                .prepare(
                    "SELECT entity_type, entity_id, label, core_identity, user_id, protocol, deleted_at
                     FROM identity_tombstones WHERE entity_type = ?1 ORDER BY deleted_at DESC",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(params![et], |r| {
                    Ok(IdentityTombstone {
                        entity_type: r.get(0)?,
                        entity_id: r.get(1)?,
                        label: r.get(2)?,
                        core_identity: r.get(3)?,
                        user_id: r.get(4)?,
                        protocol: r.get(5)?,
                        deleted_at: r.get(6)?,
                    })
                })
                .map_err(|e| e.to_string())?;
            for r in rows {
                out.push(r.map_err(|e| e.to_string())?);
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT entity_type, entity_id, label, core_identity, user_id, protocol, deleted_at
                     FROM identity_tombstones ORDER BY deleted_at DESC",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(IdentityTombstone {
                        entity_type: r.get(0)?,
                        entity_id: r.get(1)?,
                        label: r.get(2)?,
                        core_identity: r.get(3)?,
                        user_id: r.get(4)?,
                        protocol: r.get(5)?,
                        deleted_at: r.get(6)?,
                    })
                })
                .map_err(|e| e.to_string())?;
            for r in rows {
                out.push(r.map_err(|e| e.to_string())?);
            }
        }
        Ok(out)
    }

    fn sync_default_clients_in_tx(
        tx: &rusqlite::Transaction<'_>,
        user_id: i64,
        vless_uuid: Option<&str>,
        vless_flow: Option<&str>,
        hy2_password: Option<&str>,
    ) -> Result<(), DbError> {
        if vless_uuid.is_some() || vless_flow.is_some() {
            let mut cids = Vec::new();
            {
                let mut stmt = tx
                    .prepare("SELECT id FROM clients WHERE user_id = ?1 AND protocol = 'vless-reality' AND deleted_at = 0 ORDER BY is_default DESC, id ASC")
                    .map_err(|e| DbError::Internal(e.to_string()))?;
                let rows = stmt
                    .query_map(params![user_id], |r| r.get::<_, i64>(0))
                    .map_err(|e| DbError::Internal(e.to_string()))?;
                for r in rows {
                    cids.push(r.map_err(|e| DbError::Internal(e.to_string()))?);
                }
            }
            if cids.len() > 1 {
                return Err(DbError::Conflict {
                    code: "AMBIGUOUS_MULTI_CLIENT_USER".into(),
                    field: "vless_uuid".into(),
                    message: "该用户存在多个 VLESS 客户端，请使用 /api/clients/{id} 接口修改特定客户端凭证".into(),
                });
            }
            if let Some(&cid) = cids.first() {
                if let Some(u) = vless_uuid {
                    tx.execute(
                        "UPDATE clients SET vless_uuid = ?1, cred_version = cred_version + 1, version = version + 1 WHERE id = ?2",
                        params![u, cid],
                    )
                    .map_err(|e| DbError::Internal(e.to_string()))?;
                }
                if let Some(f) = vless_flow {
                    tx.execute(
                        "UPDATE clients SET vless_flow = ?1, version = version + 1 WHERE id = ?2",
                        params![f, cid],
                    )
                    .map_err(|e| DbError::Internal(e.to_string()))?;
                }
            }
        }
        if let Some(pw) = hy2_password {
            let mut cids = Vec::new();
            {
                let mut stmt = tx
                    .prepare("SELECT id FROM clients WHERE user_id = ?1 AND protocol = 'hysteria2' AND deleted_at = 0 ORDER BY is_default DESC, id ASC")
                    .map_err(|e| DbError::Internal(e.to_string()))?;
                let rows = stmt
                    .query_map(params![user_id], |r| r.get::<_, i64>(0))
                    .map_err(|e| DbError::Internal(e.to_string()))?;
                for r in rows {
                    cids.push(r.map_err(|e| DbError::Internal(e.to_string()))?);
                }
            }
            if cids.len() > 1 {
                return Err(DbError::Conflict {
                    code: "AMBIGUOUS_MULTI_CLIENT_USER".into(),
                    field: "hy2_password".into(),
                    message: "该用户存在多个 Hysteria2 客户端，请使用 /api/clients/{id} 接口修改特定客户端凭证".into(),
                });
            }
            if let Some(&cid) = cids.first() {
                tx.execute(
                    "UPDATE clients SET hy2_password = ?1, cred_version = cred_version + 1, version = version + 1 WHERE id = ?2",
                    params![pw, cid],
                )
                .map_err(|e| DbError::Internal(e.to_string()))?;
            }
        }
        Ok(())
    }

    /// Sync legacy default client credentials when old user-level edit/rotate API is invoked (B13.11).
    /// Returns Conflict if multiple active clients exist for a protocol being modified.
    pub fn sync_default_clients_from_user_patch(
        &self,
        user_id: i64,
        vless_uuid: Option<&str>,
        vless_flow: Option<&str>,
        hy2_password: Option<&str>,
    ) -> Result<(), DbError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| DbError::Internal(e.to_string()))?;
        Self::sync_default_clients_in_tx(&tx, user_id, vless_uuid, vless_flow, hy2_password)?;
        tx.commit().map_err(|e| DbError::Internal(e.to_string()))?;
        Ok(())
    }

    // --- Periodic Auto-Reset (USR-03) ---

    pub fn execute_periodic_reset(
        &self,
        user_id: i64,
        period_key: &str,
        missed_periods: i64,
        now_ts: i64,
    ) -> Result<Option<(i64, i64)>, String> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        let already: bool = tx
            .query_row(
                "SELECT 1 FROM traffic_reset_history WHERE user_id = ?1 AND period_key = ?2",
                params![user_id, period_key],
                |_| Ok(true),
            )
            .optional()
            .map_err(|e| e.to_string())?
            .unwrap_or(false);
        if already {
            return Ok(None);
        }
        let prev: Option<(i64, i64)> = tx
            .query_row(
                "SELECT up_bytes, down_bytes FROM users WHERE id = ?1",
                params![user_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let Some((pu, pd)) = prev else {
            return Ok(None);
        };
        tx.execute(
            "INSERT INTO traffic_reset_history (user_id, period_key, trigger_type, prev_up, prev_down, missed_periods, executed_at)
             VALUES (?1, ?2, 'auto', ?3, ?4, ?5, ?6)",
            params![user_id, period_key, pu, pd, missed_periods, now_ts],
        )
        .map_err(|e| e.to_string())?;
        tx.execute(
            "UPDATE users SET up_bytes = 0, down_bytes = 0, last_reset_period = ?1, last_reset_at = ?2, version = version + 1 WHERE id = ?3",
            params![period_key, now_ts, user_id],
        )
        .map_err(|e| e.to_string())?;
        tx.execute(
            "UPDATE clients SET up_bytes = 0, down_bytes = 0 WHERE user_id = ?1 AND deleted_at = 0",
            params![user_id],
        )
        .map_err(|e| e.to_string())?;
        tx.execute(
            "UPDATE legacy_traffic_baseline SET legacy_up_cycle = 0, legacy_down_cycle = 0 WHERE user_id = ?1",
            params![user_id],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(Some((pu, pd)))
    }

    pub fn list_reset_history(&self, user_id: i64, limit: usize) -> Result<Vec<ResetHistoryRecord>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT id, user_id, period_key, trigger_type, prev_up, prev_down, missed_periods, executed_at
                 FROM traffic_reset_history WHERE user_id = ?1 ORDER BY id DESC LIMIT ?2",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![user_id, limit as i64], |r| {
                Ok(ResetHistoryRecord {
                    id: r.get(0)?,
                    user_id: r.get(1)?,
                    period_key: r.get(2)?,
                    trigger_type: r.get(3)?,
                    prev_up: r.get(4)?,
                    prev_down: r.get(5)?,
                    missed_periods: r.get(6)?,
                    executed_at: r.get(7)?,
                })
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    // --- Versioned Routing & DNS Templates (SUB-02) ---

    pub fn get_active_rule_template(&self) -> Result<Option<RuleTemplateRecord>, String> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT version, name, status, config_json, checksum, note, created_by, created_at
             FROM rule_templates WHERE status = 'active' ORDER BY version DESC LIMIT 1",
            [],
            |r| {
                Ok(RuleTemplateRecord {
                    version: r.get(0)?,
                    name: r.get(1)?,
                    status: r.get(2)?,
                    config_json: r.get(3)?,
                    checksum: r.get(4)?,
                    note: r.get(5)?,
                    created_by: r.get(6)?,
                    created_at: r.get(7)?,
                })
            },
        )
        .optional()
        .map_err(|e| e.to_string())
    }

    pub fn save_rule_template(
        &self,
        name: &str,
        config_json: &str,
        checksum: &str,
        note: &str,
        created_by: &str,
    ) -> Result<i64, String> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        tx.execute(
            "UPDATE rule_templates SET status = 'archived' WHERE status = 'active'",
            [],
        )
        .map_err(|e| e.to_string())?;
        let now = Utc::now().timestamp();
        tx.execute(
            "INSERT INTO rule_templates (name, status, config_json, checksum, note, created_by, created_at)
             VALUES (?1, 'active', ?2, ?3, ?4, ?5, ?6)",
            params![name, config_json, checksum, note, created_by, now],
        )
        .map_err(|e| e.to_string())?;
        let ver = tx.last_insert_rowid();
        tx.commit().map_err(|e| e.to_string())?;
        Ok(ver)
    }

    pub fn rollback_rule_template(&self, version: i64) -> Result<Option<RuleTemplateRecord>, String> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        let exists: bool = tx
            .query_row(
                "SELECT 1 FROM rule_templates WHERE version = ?1",
                params![version],
                |_| Ok(true),
            )
            .optional()
            .map_err(|e| e.to_string())?
            .unwrap_or(false);
        if !exists {
            return Ok(None);
        }
        tx.execute(
            "UPDATE rule_templates SET status = 'archived' WHERE status = 'active'",
            [],
        )
        .map_err(|e| e.to_string())?;
        tx.execute(
            "UPDATE rule_templates SET status = 'active' WHERE version = ?1",
            params![version],
        )
        .map_err(|e| e.to_string())?;
        let rec = tx
            .query_row(
                "SELECT version, name, status, config_json, checksum, note, created_by, created_at
                 FROM rule_templates WHERE version = ?1",
                params![version],
                |r| {
                    Ok(RuleTemplateRecord {
                        version: r.get(0)?,
                        name: r.get(1)?,
                        status: r.get(2)?,
                        config_json: r.get(3)?,
                        checksum: r.get(4)?,
                        note: r.get(5)?,
                        created_by: r.get(6)?,
                        created_at: r.get(7)?,
                    })
                },
            )
            .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(Some(rec))
    }

    pub fn list_rule_templates(&self, limit: usize) -> Result<Vec<RuleTemplateRecord>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT version, name, status, config_json, checksum, note, created_by, created_at
                 FROM rule_templates ORDER BY version DESC LIMIT ?1",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![limit as i64], |r| {
                Ok(RuleTemplateRecord {
                    version: r.get(0)?,
                    name: r.get(1)?,
                    status: r.get(2)?,
                    config_json: r.get(3)?,
                    checksum: r.get(4)?,
                    note: r.get(5)?,
                    created_by: r.get(6)?,
                    created_at: r.get(7)?,
                })
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    pub fn add_user_traffic(&self, core_id_or_name: &str, up: i64, down: i64) -> Result<(), String> {
        if up == 0 && down == 0 {
            return Ok(());
        }
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().timestamp();
        conn.execute(
            "UPDATE users
             SET up_bytes = up_bytes + ?1,
                 down_bytes = down_bytes + ?2,
                 total_up_lifetime = total_up_lifetime + ?1,
                 total_down_lifetime = total_down_lifetime + ?2,
                 last_active_at = ?3
             WHERE core_id = ?4 OR name = ?4",
            params![up, down, now, core_id_or_name],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    #[allow(dead_code)]
    pub fn reset_user_traffic(&self, id: i64) -> Result<Option<(i64, i64)>, String> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        let prev: Option<(i64, i64)> = tx
            .query_row(
                "SELECT up_bytes, down_bytes FROM users WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let Some((pu, pd)) = prev else {
            return Ok(None);
        };
        tx.execute(
            "UPDATE users SET up_bytes = 0, down_bytes = 0, version = version + 1 WHERE id = ?1",
            params![id],
        )
        .map_err(|e| e.to_string())?;
        tx.execute(
            "UPDATE clients SET up_bytes = 0, down_bytes = 0 WHERE user_id = ?1 AND deleted_at = 0",
            params![id],
        )
        .map_err(|e| e.to_string())?;
        tx.execute(
            "UPDATE legacy_traffic_baseline SET legacy_up_cycle = 0, legacy_down_cycle = 0 WHERE user_id = ?1",
            params![id],
        )
        .map_err(|e| e.to_string())?;
        Self::bump_desired_revision_in_tx(&tx)?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(Some((pu, pd)))
    }

    pub fn get_data_epoch(&self) -> Result<i64, String> {
        Ok(self
            .get_setting("data_epoch")?
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(1))
    }

    pub fn bump_data_epoch(&self) -> Result<i64, String> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        let cur: i64 = tx
            .query_row(
                "SELECT value FROM kv_settings WHERE key = 'data_epoch'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| e.to_string())?
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(1);
        let next = cur + 1;
        tx.execute(
            "INSERT INTO kv_settings (key, value) VALUES ('data_epoch', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![next.to_string()],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(next)
    }

    pub fn get_desired_revision(&self) -> Result<i64, String> {
        Ok(self
            .get_setting("desired_revision")?
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0))
    }

    fn bump_desired_revision_in_tx(tx: &rusqlite::Transaction<'_>) -> Result<i64, String> {
        let cur: i64 = tx
            .query_row(
                "SELECT value FROM kv_settings WHERE key = 'desired_revision'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| e.to_string())?
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0);
        let next = cur + 1;
        tx.execute(
            "INSERT INTO kv_settings (key, value) VALUES ('desired_revision', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![next.to_string()],
        )
        .map_err(|e| e.to_string())?;
        Ok(next)
    }

    /// Read ALL configuration inputs + `desired_revision` + `latest_applied` inside ONE connection lock
    /// and ONE SQLite read transaction (B05.3 / Supervisor Check 002).
    /// Guarantees render, validation, operation record, and published snapshot never observe mixed revisions.
    pub fn read_apply_snapshot(&self) -> Result<ApplySnapshotInput, String> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Deferred)
            .map_err(|e| format!("begin read_apply_snapshot tx failed: {}", e))?;

        let desired_revision: i64 = tx
            .query_row(
                "SELECT value FROM kv_settings WHERE key = 'desired_revision'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| e.to_string())?
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0);

        let latest_applied: Option<ConfigVersionRecord> = tx
            .query_row(
                "SELECT version, snapshot_json, xray_hash, hy2_hash, status, error_message, trigger_source, request_id, created_at, applied_at
                 FROM config_versions WHERE status = 'applied' ORDER BY version DESC LIMIT 1",
                [],
                |r| {
                    Ok(ConfigVersionRecord {
                        version: r.get(0)?,
                        snapshot_json: r.get(1)?,
                        xray_hash: r.get(2)?,
                        hy2_hash: r.get(3)?,
                        status: r.get(4)?,
                        error_message: r.get(5)?,
                        trigger_source: r.get(6)?,
                        request_id: r.get(7)?,
                        created_at: r.get(8)?,
                        applied_at: r.get(9)?,
                    })
                },
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let prev_applied_version = latest_applied.as_ref().map(|r| r.version).unwrap_or(0);

        let mut inbounds = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT id, tag, remark, protocol, listen, port, enabled, settings_json, total_up, total_down, version
                     FROM inbounds ORDER BY id ASC",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(Inbound {
                        id: r.get(0)?,
                        tag: r.get(1)?,
                        remark: r.get(2)?,
                        protocol: r.get(3)?,
                        listen: r.get(4)?,
                        port: r.get::<_, i64>(5)? as u16,
                        enabled: r.get::<_, i64>(6)? != 0,
                        settings_json: r.get(7)?,
                        total_up: r.get(8)?,
                        total_down: r.get(9)?,
                        version: r.get(10)?,
                    })
                })
                .map_err(|e| e.to_string())?;
            for item in rows {
                inbounds.push(item.map_err(|e| e.to_string())?);
            }
        }

        let mut users = Vec::new();
        {
            let sql = format!("SELECT {} FROM users ORDER BY id ASC", Self::USER_SELECT_COLS);
            let mut stmt = tx.prepare(&sql).map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], Self::map_user_row)
                .map_err(|e| e.to_string())?;
            for item in rows {
                users.push(item.map_err(|e| e.to_string())?);
            }
        }

        let mut clients = Vec::new();
        {
            let sql = format!(
                "SELECT {} FROM clients WHERE deleted_at = 0 ORDER BY id ASC",
                Self::CLIENT_SELECT_COLS
            );
            let mut stmt = tx.prepare(&sql).map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], Self::map_client_row)
                .map_err(|e| e.to_string())?;
            for item in rows {
                clients.push(item.map_err(|e| e.to_string())?);
            }
        }

        let mut client_grants: HashMap<i64, Vec<i64>> = HashMap::new();
        for c in &clients {
            client_grants.insert(c.id, Vec::new());
        }
        {
            let mut stmt = tx
                .prepare("SELECT client_id, inbound_id FROM client_inbounds ORDER BY client_id ASC, inbound_id ASC")
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))
                .map_err(|e| e.to_string())?;
            for item in rows {
                let (cid, iid) = item.map_err(|e| e.to_string())?;
                if let Some(entry) = client_grants.get_mut(&cid) {
                    entry.push(iid);
                }
            }
        }

        let mut grants: HashMap<i64, Vec<i64>> = HashMap::new();
        for u in &users {
            grants.insert(u.id, Vec::new());
        }
        for c in &clients {
            if let Some(c_iids) = client_grants.get(&c.id) {
                let entry = grants.entry(c.user_id).or_default();
                for &iid in c_iids {
                    if !entry.contains(&iid) {
                        entry.push(iid);
                    }
                }
            }
        }
        for v in grants.values_mut() {
            v.sort_unstable();
        }

        let acl_exceptions: Vec<crate::cores::AclException> = tx
            .query_row(
                "SELECT value FROM kv_settings WHERE key = 'acl_exceptions'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| e.to_string())?
            .and_then(|s| serde_json::from_str::<Vec<crate::cores::AclException>>(&s).ok())
            .unwrap_or_default();

        Ok(ApplySnapshotInput {
            desired_revision,
            prev_applied_version,
            latest_applied,
            inbounds,
            users,
            clients,
            client_grants,
            grants,
            acl_exceptions,
        })
    }

    pub fn bump_desired_revision(&self) -> Result<i64, String> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        let next = Self::bump_desired_revision_in_tx(&tx)?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(next)
    }

    /// Atomic, idempotent traffic batch commit with structured generation checkpointing,
    /// per-client + exact-inbound attribution, and permanent daily/monthly aggregation (B02, B13).
    pub fn commit_traffic_batch(&self, batch: &TrafficBatchInput) -> Result<TrafficBatchResult, String> {
        self.commit_traffic_batch_for_epoch(batch, None)
    }

    /// Commit traffic batch verifying optional expected `data_epoch` so stale readings from before
    /// a backup restore can NEVER enter the post-restore epoch (B08.8).
    pub fn commit_traffic_batch_for_epoch(
        &self,
        batch: &TrafficBatchInput,
        expected_epoch: Option<i64>,
    ) -> Result<TrafficBatchResult, String> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| format!("begin tx failed: {}", e))?;

        let current_epoch: i64 = tx
            .query_row(
                "SELECT value FROM kv_settings WHERE key = 'data_epoch'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| e.to_string())?
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(1);

        if let Some(exp) = expected_epoch {
            if exp != current_epoch {
                return Err(format!(
                    "stale traffic batch rejected: batch epoch {} != current data_epoch {}",
                    exp, current_epoch
                ));
            }
        }

        let exists: bool = tx
            .query_row(
                "SELECT 1 FROM collector_batches WHERE batch_id = ?1",
                params![batch.batch_id],
                |_| Ok(true),
            )
            .optional()
            .map_err(|e| e.to_string())?
            .unwrap_or(false);
        if exists {
            return Ok(TrafficBatchResult {
                already_committed: true,
                ..Default::default()
            });
        }

        let day_key = business_day_key(batch.now_ts, batch.tz_offset_secs);
        let month_key = business_month_key(batch.now_ts, batch.tz_offset_secs);
        let mut res = TrafficBatchResult::default();

        // Build inbound id -> tag and tag -> id lookup maps
        let mut inbound_id_to_tag: HashMap<i64, String> = HashMap::new();
        let mut inbound_tag_to_id: HashMap<String, i64> = HashMap::new();
        {
            let mut stmt = tx
                .prepare("SELECT id, tag FROM inbounds")
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
                .map_err(|e| e.to_string())?;
            for r in rows {
                let (iid, tag) = r.map_err(|e| e.to_string())?;
                inbound_id_to_tag.insert(iid, tag.clone());
                inbound_tag_to_id.insert(tag, iid);
            }
        }

        // Build user id -> name map
        let mut user_names: HashMap<i64, String> = HashMap::new();
        let mut user_lookup_legacy: HashMap<String, (i64, String)> = HashMap::new();
        {
            let mut stmt = tx
                .prepare("SELECT id, name, core_id FROM users")
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })
                .map_err(|e| e.to_string())?;
            for row in rows {
                let (uid, name, core_id) = row.map_err(|e| e.to_string())?;
                user_names.insert(uid, name.clone());
                if !core_id.is_empty() {
                    user_lookup_legacy.insert(core_id, (uid, name.clone()));
                }
                user_lookup_legacy.entry(name.clone()).or_insert((uid, name));
            }
        }

        // Build alias lookup: alias -> (client_id, user_id, inbound_id, conflict_flagged)
        let mut alias_lookup: HashMap<String, (i64, i64, i64, bool)> = HashMap::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT alias, client_id, user_id, inbound_id, conflict_flagged
                     FROM core_identity_aliases WHERE protocol = ?1",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(params![batch.protocol], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, i64>(4)? != 0,
                    ))
                })
                .map_err(|e| e.to_string())?;
            for r in rows {
                let (alias, cid, uid, iid, conflict) = r.map_err(|e| e.to_string())?;
                alias_lookup.insert(alias, (cid, uid, iid, conflict));
            }
        }
        // Also index active/tombstoned clients by core_identity directly
        let mut client_core_lookup: HashMap<String, (i64, i64)> = HashMap::new();
        {
            let mut stmt = tx
                .prepare("SELECT id, user_id, core_identity FROM clients WHERE protocol = ?1")
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(params![batch.protocol], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })
                .map_err(|e| e.to_string())?;
            for r in rows {
                let (cid, uid, core_id) = r.map_err(|e| e.to_string())?;
                client_core_lookup.insert(core_id, (cid, uid));
            }
        }

        let parsed_gen = CoreGeneration::parse(&batch.core_generation);
        // Supervisor Check 003 / B02.2: Isolate unknown/unparseable generation across ALL callers
        // (collector, flush_before_restart, restore, CLI) with zero bypass and record a durable gap.
        let effective_generation: String = if batch.cumulative {
            match parsed_gen {
                None => {
                    tx.execute(
                        "INSERT INTO collector_gaps (source, started_at, ended_at, reason, last_checkpoint_at)
                         VALUES (?1, ?2, 0, 'unknown_core_generation_isolated', ?2)",
                        params![batch.source, batch.now_ts],
                    )
                    .map_err(|e| e.to_string())?;
                    tx.commit().map_err(|e| format!("commit unknown-gen gap failed: {}", e))?;
                    return Err(format!(
                        "isolated cumulative traffic batch for source '{}': unknown core generation '{}'",
                        batch.source, batch.core_generation
                    ));
                }
                Some(mut g) => {
                    // Supervisor Check 003 / B02.1: Persist monotonic per-boot sequence in DB so cross-boot
                    // late readings with seq=0 are deterministically recognized as stale older boots.
                    if !g.boot_id.is_empty() && g.seq == 0 {
                        let boot_key = format!("boot_seq:{}", g.boot_id);
                        let existing_seq: Option<u64> = tx
                            .query_row(
                                "SELECT value FROM kv_settings WHERE key = ?1",
                                params![boot_key],
                                |r| r.get::<_, String>(0),
                            )
                            .optional()
                            .map_err(|e| e.to_string())?
                            .and_then(|s| s.parse::<u64>().ok());
                        let assigned_seq = if let Some(s) = existing_seq {
                            s
                        } else {
                            let latest: u64 = tx
                                .query_row(
                                    "SELECT value FROM kv_settings WHERE key = 'latest_boot_seq'",
                                    [],
                                    |r| r.get::<_, String>(0),
                                )
                                .optional()
                                .map_err(|e| e.to_string())?
                                .and_then(|s| s.parse::<u64>().ok())
                                .unwrap_or(0);
                            let next = latest + 1;
                            tx.execute(
                                "INSERT INTO kv_settings (key, value) VALUES ('latest_boot_seq', ?1)
                                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                                params![next.to_string()],
                            )
                            .map_err(|e| e.to_string())?;
                            tx.execute(
                                "INSERT INTO kv_settings (key, value) VALUES (?1, ?2)
                                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                                params![boot_key, next.to_string()],
                            )
                            .map_err(|e| e.to_string())?;
                            next
                        };
                        g.seq = assigned_seq;
                        g.format_canonical()
                    } else {
                        batch.core_generation.clone()
                    }
                }
            }
        } else {
            batch.core_generation.clone()
        };

        let user_ckpt_src = format!("{}_user", batch.source);
        for (metric_key, &(raw_up, raw_down)) in &batch.user_readings {
            // Skip synthetic upgrade probe identities (B09.5: probe traffic NEVER billed to users)
            if metric_key.starts_with("__np_probe_") {
                continue;
            }
            let (du, dd) = if batch.cumulative {
                let prev: Option<(String, i64, i64, i64)> = tx
                    .query_row(
                        "SELECT core_generation, last_up, last_down, data_epoch
                         FROM collector_checkpoints WHERE source=?1 AND metric_key=?2",
                        params![user_ckpt_src, metric_key],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                    )
                    .optional()
                    .map_err(|e| e.to_string())?;
                let prev_ref = prev
                    .as_ref()
                    .filter(|(_, _, _, ep)| *ep == current_epoch)
                    .map(|(g, pu, pd, _)| (g.as_str(), *pu, *pd));
                let (du, dd, next_gen, next_up, next_down, was_reset) =
                    compute_cumulative_delta(prev_ref, &effective_generation, raw_up, raw_down);
                if was_reset {
                    res.counter_resets += 1;
                }
                let ng = CoreGeneration::parse(&next_gen);
                tx.execute(
                    "INSERT INTO collector_checkpoints
                        (source, metric_key, core_generation, last_up, last_down, updated_at,
                         data_epoch, boot_id, start_monotonic_us, pid, gen_seq)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                     ON CONFLICT(source, metric_key) DO UPDATE SET
                       core_generation=excluded.core_generation, last_up=excluded.last_up,
                       last_down=excluded.last_down, updated_at=excluded.updated_at,
                       data_epoch=excluded.data_epoch, boot_id=excluded.boot_id,
                       start_monotonic_us=excluded.start_monotonic_us, pid=excluded.pid, gen_seq=excluded.gen_seq",
                    params![
                        user_ckpt_src,
                        metric_key,
                        next_gen,
                        next_up,
                        next_down,
                        batch.now_ts,
                        current_epoch,
                        ng.as_ref().map(|g| g.boot_id.as_str()).unwrap_or(""),
                        ng.as_ref().map(|g| g.start_monotonic_us as i64).unwrap_or(0),
                        ng.as_ref().map(|g| g.pid as i64).unwrap_or(0),
                        ng.as_ref().map(|g| g.seq as i64).unwrap_or(0),
                    ],
                )
                .map_err(|e| e.to_string())?;
                (du, dd)
            } else {
                (raw_up.max(0), raw_down.max(0))
            };

            if du == 0 && dd == 0 {
                continue;
            }
            res.total_user_up = res.total_user_up.saturating_add(du);
            res.total_user_down = res.total_user_down.saturating_add(dd);

            // Resolve metric_key -> (client_id, user_id, inbound_id, attribution)
            let (cid, uid, mut resolved_ib_id, mut attribution): (i64, i64, i64, &str) =
                if let Some(&(c, u, iid, conflict)) = alias_lookup.get(metric_key) {
                    if conflict {
                        (0, 0, iid, "conflict_unknown")
                    } else {
                        (c, u, iid, if iid > 0 { "exact" } else { "client_only" })
                    }
                } else if let Some((base_core, ib_part)) = metric_key.rsplit_once("@ib") {
                    let parsed_iid = ib_part.parse::<i64>().unwrap_or(0);
                    if let Some(&(c, u)) = client_core_lookup.get(base_core) {
                        (c, u, parsed_iid, if parsed_iid > 0 { "exact" } else { "client_only" })
                    } else {
                        (0, 0, parsed_iid, "unknown")
                    }
                } else if let Some(&(c, u)) = client_core_lookup.get(metric_key) {
                    (c, u, 0, "client_only")
                } else if let Some(&(u, _)) = user_lookup_legacy.get(metric_key) {
                    (0, u, 0, "legacy_user")
                } else {
                    (0, 0, 0, "unknown")
                };

            // Determine exact inbound_tag & inbound_id (never replace with protocol name if real inbound known!)
            let agg_tag: String = if resolved_ib_id > 0 {
                if let Some(tag) = inbound_id_to_tag.get(&resolved_ib_id) {
                    tag.clone()
                } else {
                    format!("inbound-{}", resolved_ib_id)
                }
            } else if let Some(ref def_tag) = batch.default_inbound_tag {
                if let Some(&iid) = inbound_tag_to_id.get(def_tag) {
                    resolved_ib_id = iid;
                    if uid > 0 && attribution != "conflict_unknown" {
                        attribution = "exact";
                    }
                }
                def_tag.clone()
            } else {
                attribution = "unknown";
                batch.protocol.clone()
            };

            let ulabel = if uid > 0 {
                user_names
                    .get(&uid)
                    .cloned()
                    .unwrap_or_else(|| metric_key.clone())
            } else {
                metric_key.clone()
            };

            // Update client stats (if client resolved) AND parent user stats ONCE (B02.3 & B13.5)
            if cid > 0 {
                tx.execute(
                    "UPDATE clients
                     SET up_bytes = up_bytes + ?1,
                         down_bytes = down_bytes + ?2,
                         total_up_lifetime = total_up_lifetime + ?1,
                         total_down_lifetime = total_down_lifetime + ?2,
                         last_active_at = ?3
                     WHERE id = ?4",
                    params![du, dd, batch.now_ts, cid],
                )
                .map_err(|e| e.to_string())?;
            }
            if uid > 0 {
                tx.execute(
                    "UPDATE users
                     SET up_bytes = up_bytes + ?1,
                         down_bytes = down_bytes + ?2,
                         total_up_lifetime = total_up_lifetime + ?1,
                         total_down_lifetime = total_down_lifetime + ?2,
                         last_active_at = ?3
                     WHERE id = ?4",
                    params![du, dd, batch.now_ts, uid],
                )
                .map_err(|e| e.to_string())?;
            }

            // Update per-client permanent aggregates (B02.4 & B13)
            if cid > 0 {
                tx.execute(
                    "INSERT INTO traffic_agg_client_daily
                        (day_key, client_id, user_id, inbound_id, inbound_tag, protocol, attribution, up_bytes, down_bytes)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                     ON CONFLICT(day_key, client_id, inbound_id, protocol) DO UPDATE SET
                       inbound_tag = excluded.inbound_tag,
                       attribution = excluded.attribution,
                       up_bytes = traffic_agg_client_daily.up_bytes + excluded.up_bytes,
                       down_bytes = traffic_agg_client_daily.down_bytes + excluded.down_bytes",
                    params![day_key, cid, uid, resolved_ib_id, agg_tag, batch.protocol, attribution, du, dd],
                )
                .map_err(|e| e.to_string())?;
                tx.execute(
                    "INSERT INTO traffic_agg_client_monthly
                        (month_key, client_id, user_id, inbound_id, inbound_tag, protocol, attribution, up_bytes, down_bytes)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                     ON CONFLICT(month_key, client_id, inbound_id, protocol) DO UPDATE SET
                       inbound_tag = excluded.inbound_tag,
                       attribution = excluded.attribution,
                       up_bytes = traffic_agg_client_monthly.up_bytes + excluded.up_bytes,
                       down_bytes = traffic_agg_client_monthly.down_bytes + excluded.down_bytes",
                    params![month_key, cid, uid, resolved_ib_id, agg_tag, batch.protocol, attribution, du, dd],
                )
                .map_err(|e| e.to_string())?;
            }

            // Update user × inbound permanent aggregates with real inbound_tag & inbound_id (fixes R08!)
            tx.execute(
                "INSERT INTO traffic_agg_daily
                    (day_key, user_id, user_label, protocol, inbound_tag, up_bytes, down_bytes, client_id, inbound_id, attribution)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(day_key, user_id, protocol, inbound_tag) DO UPDATE SET
                   user_label = excluded.user_label,
                   inbound_id = CASE WHEN excluded.inbound_id > 0 THEN excluded.inbound_id ELSE traffic_agg_daily.inbound_id END,
                   attribution = CASE WHEN excluded.attribution = 'exact' THEN 'exact' ELSE traffic_agg_daily.attribution END,
                   up_bytes = traffic_agg_daily.up_bytes + excluded.up_bytes,
                   down_bytes = traffic_agg_daily.down_bytes + excluded.down_bytes",
                params![day_key, uid, ulabel, batch.protocol, agg_tag, du, dd, cid, resolved_ib_id, attribution],
            )
            .map_err(|e| e.to_string())?;
            tx.execute(
                "INSERT INTO traffic_agg_monthly
                    (month_key, user_id, user_label, protocol, inbound_tag, up_bytes, down_bytes, client_id, inbound_id, attribution)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(month_key, user_id, protocol, inbound_tag) DO UPDATE SET
                   user_label = excluded.user_label,
                   inbound_id = CASE WHEN excluded.inbound_id > 0 THEN excluded.inbound_id ELSE traffic_agg_monthly.inbound_id END,
                   attribution = CASE WHEN excluded.attribution = 'exact' THEN 'exact' ELSE traffic_agg_monthly.attribution END,
                   up_bytes = traffic_agg_monthly.up_bytes + excluded.up_bytes,
                   down_bytes = traffic_agg_monthly.down_bytes + excluded.down_bytes",
                params![month_key, uid, ulabel, batch.protocol, agg_tag, du, dd, cid, resolved_ib_id, attribution],
            )
            .map_err(|e| e.to_string())?;
        }

        // Per-inbound attribution strictly by inbound tag (fixes F08)
        let ib_ckpt_src = format!("{}_inbound", batch.source);
        if !batch.inbound_readings.is_empty() {
            for (tag, &(raw_up, raw_down)) in &batch.inbound_readings {
                let (du, dd) = if batch.cumulative {
                    let prev: Option<(String, i64, i64, i64)> = tx
                        .query_row(
                            "SELECT core_generation, last_up, last_down, data_epoch
                             FROM collector_checkpoints WHERE source=?1 AND metric_key=?2",
                            params![ib_ckpt_src, tag],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                        )
                        .optional()
                        .map_err(|e| e.to_string())?;
                    let prev_ref = prev
                        .as_ref()
                        .filter(|(_, _, _, ep)| *ep == current_epoch)
                        .map(|(g, pu, pd, _)| (g.as_str(), *pu, *pd));
                    let (du, dd, next_gen, next_up, next_down, was_reset) =
                        compute_cumulative_delta(prev_ref, &effective_generation, raw_up, raw_down);
                    if was_reset {
                        res.counter_resets += 1;
                    }
                    let ng = CoreGeneration::parse(&next_gen);
                    tx.execute(
                        "INSERT INTO collector_checkpoints
                            (source, metric_key, core_generation, last_up, last_down, updated_at,
                             data_epoch, boot_id, start_monotonic_us, pid, gen_seq)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                         ON CONFLICT(source, metric_key) DO UPDATE SET
                           core_generation=excluded.core_generation, last_up=excluded.last_up,
                           last_down=excluded.last_down, updated_at=excluded.updated_at,
                           data_epoch=excluded.data_epoch, boot_id=excluded.boot_id,
                           start_monotonic_us=excluded.start_monotonic_us, pid=excluded.pid, gen_seq=excluded.gen_seq",
                        params![
                            ib_ckpt_src,
                            tag,
                            next_gen,
                            next_up,
                            next_down,
                            batch.now_ts,
                            current_epoch,
                            ng.as_ref().map(|g| g.boot_id.as_str()).unwrap_or(""),
                            ng.as_ref().map(|g| g.start_monotonic_us as i64).unwrap_or(0),
                            ng.as_ref().map(|g| g.pid as i64).unwrap_or(0),
                            ng.as_ref().map(|g| g.seq as i64).unwrap_or(0),
                        ],
                    )
                    .map_err(|e| e.to_string())?;
                    (du, dd)
                } else {
                    (raw_up.max(0), raw_down.max(0))
                };

                if du == 0 && dd == 0 {
                    continue;
                }
                res.total_inbound_up = res.total_inbound_up.saturating_add(du);
                res.total_inbound_down = res.total_inbound_down.saturating_add(dd);
                tx.execute(
                    "UPDATE inbounds SET total_up = total_up + ?1, total_down = total_down + ?2 WHERE tag = ?3",
                    params![du, dd, tag],
                )
                .map_err(|e| e.to_string())?;
            }
        } else if let Some(ref tag) = batch.default_inbound_tag {
            if res.total_user_up > 0 || res.total_user_down > 0 {
                res.total_inbound_up = res.total_user_up;
                res.total_inbound_down = res.total_user_down;
                tx.execute(
                    "UPDATE inbounds SET total_up = total_up + ?1, total_down = total_down + ?2 WHERE tag = ?3",
                    params![res.total_user_up, res.total_user_down, tag],
                )
                .map_err(|e| e.to_string())?;
            }
        }

        tx.execute(
            "INSERT INTO collector_batches (batch_id, source, core_generation, total_up, total_down, committed_at, data_epoch)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                batch.batch_id,
                batch.source,
                effective_generation,
                res.total_user_up,
                res.total_user_down,
                batch.now_ts,
                current_epoch
            ],
        )
        .map_err(|e| e.to_string())?;

        tx.execute(
            "DELETE FROM collector_batches WHERE committed_at < ?1",
            params![batch.now_ts - 7 * 86400],
        )
        .map_err(|e| e.to_string())?;

        tx.commit().map_err(|e| format!("commit tx failed: {}", e))?;
        Ok(res)
    }

    /// Accumulate into 5-minute bucket without overwriting prior values on restart (fixes F15).
    pub fn record_traffic_sample(&self, point: &TrafficPoint) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO traffic_samples (ts, up_bps, down_bps, up_delta, down_delta, proxy_up_bps, proxy_down_bps, gap)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(ts) DO UPDATE SET
               up_bps = excluded.up_bps,
               down_bps = excluded.down_bps,
               up_delta = traffic_samples.up_delta + excluded.up_delta,
               down_delta = traffic_samples.down_delta + excluded.down_delta,
               proxy_up_bps = excluded.proxy_up_bps,
               proxy_down_bps = excluded.proxy_down_bps,
               gap = CASE WHEN excluded.gap = 1 THEN 1 ELSE traffic_samples.gap END",
            params![
                point.ts,
                point.up_bps,
                point.down_bps,
                point.up_delta,
                point.down_delta,
                point.proxy_up_bps,
                point.proxy_down_bps,
                if point.gap { 1 } else { 0 }
            ],
        )
        .map_err(|e| e.to_string())?;
        // Retain 48h of 5-minute raw chart points (NEVER deletes permanent traffic_agg_daily / traffic_agg_monthly!)
        let cutoff = point.ts - 48 * 3600;
        conn.execute("DELETE FROM traffic_samples WHERE ts < ?1", params![cutoff])
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn list_traffic_samples(&self, since_ts: i64) -> Result<Vec<TrafficPoint>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT ts, up_bps, down_bps, up_delta, down_delta, proxy_up_bps, proxy_down_bps, gap
                 FROM traffic_samples WHERE ts >= ?1 ORDER BY ts ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![since_ts], |r| {
                Ok(TrafficPoint {
                    ts: r.get(0)?,
                    up_bps: r.get(1)?,
                    down_bps: r.get(2)?,
                    up_delta: r.get(3)?,
                    down_delta: r.get(4)?,
                    proxy_up_bps: r.get(5)?,
                    proxy_down_bps: r.get(6)?,
                    gap: r.get::<_, i64>(7)? != 0,
                })
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for p in rows {
            out.push(p.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    // --- Config Versions (CFG-01) ---

    pub fn create_config_version(
        &self,
        snapshot_json: &str,
        xray_hash: &str,
        hy2_hash: &str,
        status: &str,
        trigger_source: &str,
        request_id: &str,
    ) -> Result<i64, String> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().timestamp();
        conn.execute(
            "INSERT INTO config_versions (snapshot_json, xray_hash, hy2_hash, status, error_message, trigger_source, request_id, created_at, applied_at)
             VALUES (?1, ?2, ?3, ?4, '', ?5, ?6, ?7, 0)",
            params![snapshot_json, xray_hash, hy2_hash, status, trigger_source, request_id, now],
        )
        .map_err(|e| e.to_string())?;
        Ok(conn.last_insert_rowid())
    }

    pub fn update_config_version_status(
        &self,
        version: i64,
        status: &str,
        error_message: &str,
        applied: bool,
    ) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        let applied_at = if applied { Utc::now().timestamp() } else { 0 };
        conn.execute(
            "UPDATE config_versions SET status = ?1, error_message = ?2, applied_at = CASE WHEN ?3 > 0 THEN ?3 ELSE applied_at END WHERE version = ?4",
            params![status, error_message, applied_at, version],
        )
        .map_err(|e| e.to_string())?;
        if applied {
            conn.execute(
                "INSERT INTO kv_settings (key, value) VALUES ('applied_config_version', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![version.to_string()],
            )
            .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    pub fn get_latest_config_version(&self) -> Result<Option<ConfigVersionRecord>, String> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT version, snapshot_json, xray_hash, hy2_hash, status, error_message, trigger_source, request_id, created_at, applied_at
             FROM config_versions ORDER BY version DESC LIMIT 1",
            [],
            |r| {
                Ok(ConfigVersionRecord {
                    version: r.get(0)?,
                    snapshot_json: r.get(1)?,
                    xray_hash: r.get(2)?,
                    hy2_hash: r.get(3)?,
                    status: r.get(4)?,
                    error_message: r.get(5)?,
                    trigger_source: r.get(6)?,
                    request_id: r.get(7)?,
                    created_at: r.get(8)?,
                    applied_at: r.get(9)?,
                })
            },
        )
        .optional()
        .map_err(|e| e.to_string())
    }

    pub fn get_applied_config_version(&self) -> Result<Option<ConfigVersionRecord>, String> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT version, snapshot_json, xray_hash, hy2_hash, status, error_message, trigger_source, request_id, created_at, applied_at
             FROM config_versions WHERE status = 'applied' ORDER BY version DESC LIMIT 1",
            [],
            |r| {
                Ok(ConfigVersionRecord {
                    version: r.get(0)?,
                    snapshot_json: r.get(1)?,
                    xray_hash: r.get(2)?,
                    hy2_hash: r.get(3)?,
                    status: r.get(4)?,
                    error_message: r.get(5)?,
                    trigger_source: r.get(6)?,
                    request_id: r.get(7)?,
                    created_at: r.get(8)?,
                    applied_at: r.get(9)?,
                })
            },
        )
        .optional()
        .map_err(|e| e.to_string())
    }

    pub fn list_config_versions(&self, limit: usize) -> Result<Vec<ConfigVersionRecord>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT version, snapshot_json, xray_hash, hy2_hash, status, error_message, trigger_source, request_id, created_at, applied_at
                 FROM config_versions ORDER BY version DESC LIMIT ?1",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![limit as i64], |r| {
                Ok(ConfigVersionRecord {
                    version: r.get(0)?,
                    snapshot_json: r.get(1)?,
                    xray_hash: r.get(2)?,
                    hy2_hash: r.get(3)?,
                    status: r.get(4)?,
                    error_message: r.get(5)?,
                    trigger_source: r.get(6)?,
                    request_id: r.get(7)?,
                    created_at: r.get(8)?,
                    applied_at: r.get(9)?,
                })
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    // --- Sessions & Reauthentication Grants (B14) ---

    #[allow(dead_code)]
    pub fn create_session(&self, token_hash: &str, username: &str, expires_at: i64) -> Result<(), String> {
        let id = &token_hash[..token_hash.len().min(16)];
        let now = Utc::now().timestamp();
        self.create_session_v2_at(token_hash, id, username, now, expires_at, "", "")
    }

    #[allow(dead_code)]
    pub fn create_session_with_meta(
        &self,
        token_hash: &str,
        session_id: &str,
        username: &str,
        expires_at: i64,
        client_ip: &str,
        user_agent: &str,
    ) -> Result<(), String> {
        let now = Utc::now().timestamp();
        self.create_session_v2_at(token_hash, session_id, username, now, expires_at, client_ip, user_agent)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_session_v2_at(
        &self,
        token_hash: &str,
        session_id: &str,
        username: &str,
        issued_at: i64,
        absolute_expires_at: i64,
        client_ip: &str,
        user_agent: &str,
    ) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM sessions WHERE (absolute_expires_at > 0 AND absolute_expires_at < ?1) OR (absolute_expires_at = 0 AND expires_at < ?1) OR revoked_at > 0",
            params![issued_at - 3600],
        )
        .map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT OR REPLACE INTO sessions
                (token_hash, id, username, expires_at, created_at, last_seen_at, client_ip, user_agent, revoked_at,
                 issued_at, absolute_expires_at, last_user_activity_at, policy_version)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5, ?6, ?7, 0, ?5, ?4, ?5, ?8)",
            params![
                token_hash,
                session_id,
                username,
                absolute_expires_at,
                issued_at,
                client_ip,
                user_agent,
                crate::auth::SESSION_POLICY_VERSION
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    #[allow(dead_code)]
    pub fn validate_session(&self, token_hash: &str) -> Result<Option<String>, String> {
        match self.validate_session_detailed_at(token_hash, Utc::now().timestamp(), true) {
            Ok(s) => Ok(Some(s.username)),
            Err(crate::auth::SessionAuthError::DbError(e)) => Err(e),
            Err(_) => Ok(None),
        }
    }

    /// Strict server-side B14 session validation with injectable clock:
    /// - Checks revocation, policy version, clock anomalies, idle timeout (900s), and absolute expiry (28800s).
    /// - `now >= deadline` is immediately expired.
    /// - Optionally updates `last_seen_at` ONLY (NEVER advances `last_user_activity_at`).
    pub fn validate_session_detailed_at(
        &self,
        token_hash: &str,
        now_ts: i64,
        update_last_seen: bool,
    ) -> Result<crate::auth::ValidatedSession, crate::auth::SessionAuthError> {
        use crate::auth::{
            SessionAuthError, ValidatedSession, SESSION_IDLE_TIMEOUT_SECS, SESSION_POLICY_VERSION,
        };
        let conn = self.conn.lock().unwrap();
        let row: Option<(String, String, i64, i64, i64, i64, i64, i64)> = conn
            .query_row(
                "SELECT id, username, created_at, expires_at, revoked_at,
                        issued_at, absolute_expires_at, last_user_activity_at, policy_version
                 FROM sessions WHERE token_hash = ?1",
                params![token_hash],
                |r| {
                    let id: String = r.get(0)?;
                    let username: String = r.get(1)?;
                    let created_at: i64 = r.get(2)?;
                    let expires_at: i64 = r.get(3)?;
                    let revoked_at: i64 = r.get(4)?;
                    let issued_at: i64 = r.get(5)?;
                    let abs_exp: i64 = r.get(6)?;
                    let last_act: i64 = r.get(7)?;
                    let pver: i64 = r.get(8)?;
                    Ok((
                        id,
                        username,
                        if issued_at > 0 { issued_at } else { created_at },
                        if abs_exp > 0 { abs_exp } else { expires_at },
                        if last_act > 0 { last_act } else { created_at },
                        revoked_at,
                        pver,
                        expires_at,
                    ))
                },
            )
            .optional()
            .map_err(|e| SessionAuthError::DbError(e.to_string()))?;

        let Some((sid, username, issued_at, abs_exp, last_act, revoked_at, pver, _legacy_exp)) = row
        else {
            return Err(SessionAuthError::Missing);
        };
        if revoked_at > 0 || pver < SESSION_POLICY_VERSION {
            return Err(SessionAuthError::Revoked);
        }
        // Clock jump backwards protection (B14.1.5): never grant extra lifetime on backward clock anomaly
        if issued_at > 0 && now_ts + 300 < issued_at {
            return Err(SessionAuthError::ClockAnomaly);
        }
        if last_act > 0 && now_ts + 300 < last_act {
            return Err(SessionAuthError::ClockAnomaly);
        }
        if now_ts >= abs_exp {
            return Err(SessionAuthError::AbsoluteExpired);
        }
        let idle_exp = last_act.saturating_add(SESSION_IDLE_TIMEOUT_SECS);
        if now_ts >= idle_exp {
            return Err(SessionAuthError::IdleExpired);
        }
        let eff_exp = abs_exp.min(idle_exp);

        if update_last_seen {
            let _ = conn.execute(
                "UPDATE sessions SET last_seen_at = ?1 WHERE token_hash = ?2 AND revoked_at = 0",
                params![now_ts, token_hash],
            );
        }

        Ok(ValidatedSession {
            session_id: sid,
            token_hash: token_hash.to_string(),
            username,
            issued_at,
            absolute_expires_at: abs_exp,
            last_user_activity_at: last_act,
            idle_expires_at: idle_exp,
            effective_expires_at: eff_exp,
            policy_version: pver,
        })
    }

    /// Atomic B14.1.5 / B14.2 activity heartbeat:
    /// Checks revocation, idle deadline, and absolute deadline inside a single transaction BEFORE
    /// advancing `last_user_activity_at = now_ts`. NEVER extends `absolute_expires_at` and NEVER
    /// revives an expired or revoked session.
    pub fn touch_user_activity_at(
        &self,
        token_hash: &str,
        now_ts: i64,
    ) -> Result<crate::auth::ValidatedSession, crate::auth::SessionAuthError> {
        use crate::auth::{
            SessionAuthError, ValidatedSession, SESSION_IDLE_TIMEOUT_SECS, SESSION_POLICY_VERSION,
        };
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction()
            .map_err(|e| SessionAuthError::DbError(e.to_string()))?;

        let row: Option<(String, String, i64, i64, i64, i64, i64)> = tx
            .query_row(
                "SELECT id, username, issued_at, absolute_expires_at, last_user_activity_at, revoked_at, policy_version
                 FROM sessions WHERE token_hash = ?1",
                params![token_hash],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| SessionAuthError::DbError(e.to_string()))?;

        let Some((sid, username, issued_at, abs_exp, last_act, revoked_at, pver)) = row else {
            return Err(SessionAuthError::Missing);
        };
        if revoked_at > 0 || pver < SESSION_POLICY_VERSION {
            return Err(SessionAuthError::Revoked);
        }
        if now_ts + 300 < issued_at || now_ts + 300 < last_act {
            return Err(SessionAuthError::ClockAnomaly);
        }
        if now_ts >= abs_exp {
            return Err(SessionAuthError::AbsoluteExpired);
        }
        let prev_idle_exp = last_act.saturating_add(SESSION_IDLE_TIMEOUT_SECS);
        if now_ts >= prev_idle_exp {
            return Err(SessionAuthError::IdleExpired);
        }

        let new_last_act = last_act.max(now_ts);
        let updated = tx
            .execute(
                "UPDATE sessions
                 SET last_user_activity_at = ?1, last_seen_at = ?2
                 WHERE token_hash = ?3 AND revoked_at = 0 AND absolute_expires_at > ?2
                   AND (last_user_activity_at + ?4) > ?2",
                params![new_last_act, now_ts, token_hash, SESSION_IDLE_TIMEOUT_SECS],
            )
            .map_err(|e| SessionAuthError::DbError(e.to_string()))?;
        if updated == 0 {
            return Err(SessionAuthError::IdleExpired);
        }
        tx.commit()
            .map_err(|e| SessionAuthError::DbError(e.to_string()))?;

        let idle_exp = new_last_act.saturating_add(SESSION_IDLE_TIMEOUT_SECS);
        Ok(ValidatedSession {
            session_id: sid,
            token_hash: token_hash.to_string(),
            username,
            issued_at,
            absolute_expires_at: abs_exp,
            last_user_activity_at: new_last_act,
            idle_expires_at: idle_exp,
            effective_expires_at: abs_exp.min(idle_exp),
            policy_version: pver,
        })
    }

    pub fn delete_session(&self, token_hash: &str) -> Result<(), String> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        let now = Utc::now().timestamp();
        tx.execute(
            "UPDATE sessions SET revoked_at = ?1 WHERE token_hash = ?2",
            params![now, token_hash],
        )
        .map_err(|e| e.to_string())?;
        // B14.3.5: Revoking session invalidates all unconsumed reauth grants for that session
        tx.execute(
            "UPDATE reauth_grants SET revoked_at = ?1 WHERE session_hash = ?2 AND consumed_at = 0 AND revoked_at = 0",
            params![now, token_hash],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn revoke_all_sessions(&self) -> Result<usize, String> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        let now = Utc::now().timestamp();
        let n = tx
            .execute(
                "UPDATE sessions SET revoked_at = ?1 WHERE revoked_at = 0",
                params![now],
            )
            .map_err(|e| e.to_string())?;
        tx.execute(
            "UPDATE reauth_grants SET revoked_at = ?1 WHERE consumed_at = 0 AND revoked_at = 0",
            params![now],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(n)
    }

    pub fn revoke_other_sessions(&self, keep_token_hash: &str) -> Result<usize, String> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        let now = Utc::now().timestamp();
        let n = tx
            .execute(
                "UPDATE sessions SET revoked_at = ?1 WHERE token_hash != ?2 AND revoked_at = 0",
                params![now, keep_token_hash],
            )
            .map_err(|e| e.to_string())?;
        tx.execute(
            "UPDATE reauth_grants SET revoked_at = ?1 WHERE session_hash != ?2 AND consumed_at = 0 AND revoked_at = 0",
            params![now, keep_token_hash],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(n)
    }

    pub fn revoke_session_by_id(&self, session_id: &str) -> Result<bool, String> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        let now = Utc::now().timestamp();
        let tok_hash: Option<String> = tx
            .query_row(
                "SELECT token_hash FROM sessions WHERE id = ?1 AND revoked_at = 0",
                params![session_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let n = tx
            .execute(
                "UPDATE sessions SET revoked_at = ?1 WHERE id = ?2 AND revoked_at = 0",
                params![now, session_id],
            )
            .map_err(|e| e.to_string())?;
        if let Some(th) = tok_hash {
            tx.execute(
                "UPDATE reauth_grants SET revoked_at = ?1 WHERE session_hash = ?2 AND consumed_at = 0 AND revoked_at = 0",
                params![now, th],
            )
            .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    pub fn list_active_sessions(&self, current_hash: Option<&str>) -> Result<Vec<SessionInfo>, String> {
        self.list_active_sessions_at(current_hash, Utc::now().timestamp())
    }

    pub fn list_active_sessions_at(
        &self,
        current_hash: Option<&str>,
        now: i64,
    ) -> Result<Vec<SessionInfo>, String> {
        let conn = self.conn.lock().unwrap();
        let idle = crate::auth::SESSION_IDLE_TIMEOUT_SECS;
        let mut stmt = conn
            .prepare(
                "SELECT token_hash, id, username, created_at, last_seen_at, expires_at, client_ip, user_agent,
                        absolute_expires_at, last_user_activity_at, policy_version
                 FROM sessions
                 WHERE revoked_at = 0
                   AND policy_version >= ?2
                   AND absolute_expires_at > ?1
                   AND (last_user_activity_at + ?3) > ?1
                 ORDER BY last_seen_at DESC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(
                params![now, crate::auth::SESSION_POLICY_VERSION, idle],
                |r| {
                    let th: String = r.get(0)?;
                    let abs_exp: i64 = r.get(8)?;
                    let last_act: i64 = r.get(9)?;
                    Ok(SessionInfo {
                        id: r.get(1)?,
                        username: r.get(2)?,
                        created_at: r.get(3)?,
                        last_seen_at: r.get(4)?,
                        expires_at: r.get(5)?,
                        client_ip: r.get(6)?,
                        user_agent: r.get(7)?,
                        absolute_expires_at: abs_exp,
                        last_user_activity_at: last_act,
                        idle_expires_at: last_act.saturating_add(idle),
                        policy_version: r.get(10)?,
                        is_current: current_hash.map(|h| h == th).unwrap_or(false),
                    })
                },
            )
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    /// Issue a single-use, scoped reauthentication grant bound to session, action, object,
    /// canonical request digest (mandatory, non-empty), and exact idempotency key (B14.3).
    /// Atomically verifies the parent admin session is still active inside the same transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn create_reauth_grant_at(
        &self,
        session_hash: &str,
        actor: &str,
        action: &str,
        object_id: &str,
        request_hash: &str,
        idempotency_key: &str,
        session_effective_expires_at: i64,
        now_ts: i64,
    ) -> Result<(String, i64), String> {
        let act = action.trim();
        let req_hash = request_hash.trim();
        let idem = idempotency_key.trim();
        if act.is_empty() {
            return Err("再认证授权必须指定明确的 action".to_string());
        }
        if req_hash.len() != 64 || !req_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("再认证授权必须绑定 64 位 SHA-256 规范化请求摘要（空请求体须传空对象摘要）".to_string());
        }
        // Mutating/task sensitive actions must bind a non-empty idempotency_key (read-only reveal/download may bind exact "")
        let requires_idem = matches!(
            act,
            "restore_backup" | "xray_deploy" | "xray_rollback" | "purge_permanent_aggregates"
        );
        if requires_idem && idem.is_empty() {
            return Err(format!("敏感写操作 '{}' 的再认证授权必须绑定非空 Idempotency-Key", act));
        }

        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| e.to_string())?;

        // Verify live parent session inside the same transaction so expired/revoked sessions can NEVER mint grants (B14.3.2)
        let sess_row: Option<(i64, i64, i64, i64, i64)> = tx
            .query_row(
                "SELECT issued_at, absolute_expires_at, last_user_activity_at, revoked_at, policy_version
                 FROM sessions WHERE token_hash = ?1",
                params![session_hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let Some((issued_at, abs_exp, last_act, revoked_at, pver)) = sess_row else {
            return Err("主会话不存在，无法签发再认证授权".to_string());
        };
        if revoked_at > 0 || pver < crate::auth::SESSION_POLICY_VERSION {
            return Err("主会话已撤销，无法签发再认证授权".to_string());
        }
        if now_ts + 300 < issued_at || now_ts + 300 < last_act {
            return Err("时钟异常，请重新登录".to_string());
        }
        let idle_exp = last_act.saturating_add(crate::auth::SESSION_IDLE_TIMEOUT_SECS);
        let live_eff_exp = abs_exp.min(idle_exp);
        if now_ts >= live_eff_exp {
            return Err("主会话已到期，请重新登录".to_string());
        }

        let raw_token = crate::auth::random_token(40);
        let token_hash = crate::auth::sha256_hex(&raw_token);
        let cap_exp = live_eff_exp.min(session_effective_expires_at);
        let expires_at = (now_ts + crate::auth::REAUTH_GRANT_TTL_SECS).min(cap_exp);
        if expires_at <= now_ts {
            return Err("主会话已到期，无法签发再认证授权".to_string());
        }
        let _ = tx.execute(
            "DELETE FROM reauth_grants WHERE expires_at < ?1",
            params![now_ts - 3600],
        );
        tx.execute(
            "INSERT INTO reauth_grants
                (token_hash, session_hash, actor, action, object_id, request_hash, idempotency_key,
                 issued_at, expires_at, consumed_at, revoked_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0, 0)",
            params![
                token_hash,
                session_hash,
                actor,
                act,
                object_id,
                req_hash,
                idem,
                now_ts,
                expires_at
            ],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok((raw_token, expires_at))
    }

    fn consume_reauth_grant_in_tx(
        tx: &rusqlite::Transaction<'_>,
        raw_token: &str,
        session_hash: &str,
        action: &str,
        object_id: &str,
        request_hash: &str,
        idempotency_key: &str,
        now_ts: i64,
    ) -> Result<(), String> {
        let trimmed = raw_token.trim();
        let req_hash = request_hash.trim();
        let idem = idempotency_key.trim();
        if trimmed.len() < 16 {
            return Err("缺少或无效的再认证授权令牌".to_string());
        }
        if req_hash.len() != 64 || !req_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("缺少规范化请求摘要，拒绝消费再认证授权".to_string());
        }

        // 1. Re-verify parent session is still valid & unrevoked inside the SAME transaction (B14.3.2 & Supervisor Check 001)
        let sess_row: Option<(i64, i64, i64, i64, i64)> = tx
            .query_row(
                "SELECT issued_at, absolute_expires_at, last_user_activity_at, revoked_at, policy_version
                 FROM sessions WHERE token_hash = ?1",
                params![session_hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let Some((issued_at, abs_exp, last_act, revoked_at, pver)) = sess_row else {
            return Err("主会话不存在或已失效，请重新登录".to_string());
        };
        if revoked_at > 0 || pver < crate::auth::SESSION_POLICY_VERSION {
            return Err("主会话已撤销，请重新登录".to_string());
        }
        if now_ts + 300 < issued_at || now_ts + 300 < last_act {
            return Err("时钟异常，请重新登录".to_string());
        }
        let eff_exp = abs_exp.min(last_act.saturating_add(crate::auth::SESSION_IDLE_TIMEOUT_SECS));
        if now_ts >= eff_exp {
            return Err("主会话已到期，请重新登录".to_string());
        }

        // 2. STRICT exact match on session_hash, action, object_id, request_hash, AND idempotency_key (NO empty-string wildcards!)
        let token_hash = crate::auth::sha256_hex(trimmed);
        let changed = tx
            .execute(
                "UPDATE reauth_grants
                 SET consumed_at = ?1
                 WHERE token_hash = ?2
                   AND session_hash = ?3
                   AND action = ?4
                   AND object_id = ?5
                   AND request_hash = ?6
                   AND idempotency_key = ?7
                   AND consumed_at = 0
                   AND revoked_at = 0
                   AND expires_at > ?1",
                params![
                    now_ts,
                    token_hash,
                    session_hash,
                    action.trim(),
                    object_id,
                    req_hash,
                    idem
                ],
            )
            .map_err(|e| e.to_string())?;
        if changed == 1 {
            Ok(())
        } else {
            Err("敏感操作再认证授权无效、已过期、已使用或与当前请求不匹配，请重新验证密码".to_string())
        }
    }

    /// Atomically validate parent session + consume single-use exact-matched reauth grant (B14.3.3/4).
    #[allow(clippy::too_many_arguments)]
    pub fn consume_reauth_grant_at(
        &self,
        raw_token: &str,
        session_hash: &str,
        action: &str,
        object_id: &str,
        request_hash: &str,
        idempotency_key: &str,
        now_ts: i64,
    ) -> Result<(), String> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        Self::consume_reauth_grant_in_tx(
            &tx,
            raw_token,
            session_hash,
            action,
            object_id,
            request_hash,
            idempotency_key,
            now_ts,
        )?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Atomic transaction boundary combining:
    /// 1) Parent session validation
    /// 2) Single-use exact-matched reauth grant consumption
    /// 3) Optional durable `operations` acceptance record creation
    /// Guarantees a sensitive task can NEVER be accepted without consuming its exact grant,
    /// and a grant is NEVER consumed if task acceptance fails (B14.3.4 / Supervisor Check 001).
    #[allow(clippy::too_many_arguments)]
    pub fn consume_reauth_and_accept_operation_at(
        &self,
        raw_token: &str,
        session_hash: &str,
        action: &str,
        object_id: &str,
        request_hash: &str,
        idempotency_key: &str,
        now_ts: i64,
        op: &OperationRecord,
    ) -> Result<(), String> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        Self::consume_reauth_grant_in_tx(
            &tx,
            raw_token,
            session_hash,
            action,
            object_id,
            request_hash,
            idempotency_key,
            now_ts,
        )?;
        tx.execute(
            "INSERT INTO operations
                (id, kind, status, phase, actor, request_id, idempotency_key,
                 desired_revision, applied_revision, target_summary, journal_path,
                 payload_json, result_json, error_code, error_message,
                 created_at, updated_at, finished_at, version)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
            params![
                op.id,
                op.kind,
                op.status,
                op.phase,
                op.actor,
                op.request_id,
                op.idempotency_key,
                op.desired_revision,
                op.applied_revision,
                op.target_summary,
                op.journal_path,
                op.payload_json,
                op.result_json,
                op.error_code,
                op.error_message,
                op.created_at,
                op.updated_at,
                op.finished_at,
                op.version
            ],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    // --- Alerts, Outbox (B10), Operations (B05), Idempotency (B06) & Audit Logs ---

    /// Atomically raise/update an alert and enqueue a persistent webhook outbox event in the same transaction (B10.4).
    pub fn raise_alert(&self, dedup_key: &str, severity: &str, category: &str, message: &str) -> Result<(), String> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        let now = Utc::now().timestamp();

        let prev: Option<(i64, i64, String)> = tx
            .query_row(
                "SELECT active, state_version, severity FROM alerts WHERE dedup_key = ?1",
                params![dedup_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;

        let (should_enqueue, next_state_ver) = match prev {
            None => (true, 1),
            Some((0, sv, _)) => (true, sv + 1), // Re-firing after resolved
            Some((1, sv, ref prev_sev)) if prev_sev != severity => (true, sv + 1), // Severity escalated/changed
            Some((1, sv, _)) => (false, sv),    // Same active alert: deduplicate!
            Some((_, sv, _)) => (true, sv + 1),
        };

        tx.execute(
            "INSERT INTO alerts (dedup_key, severity, category, message, active, first_seen_at, last_seen_at, resolved_at, occurrences, state_version)
             VALUES (?1, ?2, ?3, ?4, 1, ?5, ?5, 0, 1, ?6)
             ON CONFLICT(dedup_key) DO UPDATE SET
               severity=excluded.severity,
               category=excluded.category,
               message=excluded.message,
               active=1,
               last_seen_at=excluded.last_seen_at,
               resolved_at=0,
               occurrences=alerts.occurrences + 1,
               state_version=excluded.state_version",
            params![dedup_key, severity, category, message, now, next_state_ver],
        )
        .map_err(|e| e.to_string())?;

        if should_enqueue {
            Self::enqueue_alert_outbox_in_tx(
                &tx,
                dedup_key,
                next_state_ver,
                "firing",
                severity,
                category,
                message,
                now,
            )?;
        }

        tx.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Atomically resolve an active alert and enqueue a persistent recovery webhook event in the same transaction (B10.4).
    pub fn resolve_alert(&self, dedup_key: &str) -> Result<bool, String> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        let now = Utc::now().timestamp();
        let active_row: Option<(i64, String, String)> = tx
            .query_row(
                "SELECT state_version, category, message FROM alerts WHERE dedup_key = ?1 AND active = 1",
                params![dedup_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let Some((sv, category, prev_msg)) = active_row else {
            return Ok(false);
        };
        let next_sv = sv + 1;
        let n = tx
            .execute(
                "UPDATE alerts SET active = 0, resolved_at = ?1, state_version = ?2 WHERE dedup_key = ?3 AND active = 1",
                params![now, next_sv, dedup_key],
            )
            .map_err(|e| e.to_string())?;
        if n > 0 {
            let msg = format!("告警已恢复 ({}): {}", dedup_key, prev_msg);
            Self::enqueue_alert_outbox_in_tx(
                &tx,
                dedup_key,
                next_sv,
                "resolved",
                "info",
                &category,
                &msg,
                now,
            )?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue_alert_outbox_in_tx(
        tx: &rusqlite::Transaction<'_>,
        dedup_key: &str,
        state_version: i64,
        event_type: &str,
        severity: &str,
        category: &str,
        message: &str,
        now: i64,
    ) -> Result<(), String> {
        // Check whether an enabled webhook channel exists (if not, panel alerts stay complete without growing outbox)
        let has_enabled_webhook: Option<i64> = tx
            .query_row(
                "SELECT max_retries FROM webhook_configs WHERE enabled = 1 ORDER BY id ASC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let Some(cfg_retries) = has_enabled_webhook else {
            return Ok(());
        };
        let max_retries = cfg_retries.clamp(1, 10);
        let event_id = format!("evt:{}:v{}:{}", dedup_key, state_version, event_type);
        tx.execute(
            "INSERT OR IGNORE INTO alert_outbox
                (event_id, alert_dedup_key, alert_state_version, event_type, severity, category, message,
                 status, attempts, max_retries, next_retry_at, last_http_status, last_error, created_at, updated_at, delivered_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', 0, ?8, ?9, 0, '', ?9, ?9, 0)",
            params![
                event_id,
                dedup_key,
                state_version,
                event_type,
                severity,
                category,
                message,
                max_retries,
                now
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn list_due_alert_outbox(&self, now_ts: i64, limit: usize) -> Result<Vec<AlertOutboxRecord>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT id, event_id, alert_dedup_key, alert_state_version, event_type, severity, category, message,
                        status, attempts, max_retries, next_retry_at, last_http_status, last_error,
                        created_at, updated_at, delivered_at
                 FROM alert_outbox
                 WHERE status IN ('pending', 'retrying') AND next_retry_at <= ?1
                 ORDER BY id ASC LIMIT ?2",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![now_ts, limit as i64], Self::map_outbox_row)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    pub fn list_alert_outbox(
        &self,
        status_filter: Option<&str>,
        cursor_id: Option<i64>,
        limit: usize,
    ) -> Result<Vec<AlertOutboxRecord>, String> {
        let conn = self.conn.lock().unwrap();
        let lim = limit.clamp(1, 200) as i64;
        let mut out = Vec::new();
        match (status_filter, cursor_id) {
            (Some(st), Some(cid)) => {
                let mut stmt = conn
                    .prepare(
                        "SELECT id, event_id, alert_dedup_key, alert_state_version, event_type, severity, category, message,
                                status, attempts, max_retries, next_retry_at, last_http_status, last_error,
                                created_at, updated_at, delivered_at
                         FROM alert_outbox WHERE status = ?1 AND id < ?2 ORDER BY id DESC LIMIT ?3",
                    )
                    .map_err(|e| e.to_string())?;
                for r in stmt.query_map(params![st, cid, lim], Self::map_outbox_row).map_err(|e| e.to_string())? {
                    out.push(r.map_err(|e| e.to_string())?);
                }
            }
            (Some(st), None) => {
                let mut stmt = conn
                    .prepare(
                        "SELECT id, event_id, alert_dedup_key, alert_state_version, event_type, severity, category, message,
                                status, attempts, max_retries, next_retry_at, last_http_status, last_error,
                                created_at, updated_at, delivered_at
                         FROM alert_outbox WHERE status = ?1 ORDER BY id DESC LIMIT ?2",
                    )
                    .map_err(|e| e.to_string())?;
                for r in stmt.query_map(params![st, lim], Self::map_outbox_row).map_err(|e| e.to_string())? {
                    out.push(r.map_err(|e| e.to_string())?);
                }
            }
            (None, Some(cid)) => {
                let mut stmt = conn
                    .prepare(
                        "SELECT id, event_id, alert_dedup_key, alert_state_version, event_type, severity, category, message,
                                status, attempts, max_retries, next_retry_at, last_http_status, last_error,
                                created_at, updated_at, delivered_at
                         FROM alert_outbox WHERE id < ?1 ORDER BY id DESC LIMIT ?2",
                    )
                    .map_err(|e| e.to_string())?;
                for r in stmt.query_map(params![cid, lim], Self::map_outbox_row).map_err(|e| e.to_string())? {
                    out.push(r.map_err(|e| e.to_string())?);
                }
            }
            (None, None) => {
                let mut stmt = conn
                    .prepare(
                        "SELECT id, event_id, alert_dedup_key, alert_state_version, event_type, severity, category, message,
                                status, attempts, max_retries, next_retry_at, last_http_status, last_error,
                                created_at, updated_at, delivered_at
                         FROM alert_outbox ORDER BY id DESC LIMIT ?1",
                    )
                    .map_err(|e| e.to_string())?;
                for r in stmt.query_map(params![lim], Self::map_outbox_row).map_err(|e| e.to_string())? {
                    out.push(r.map_err(|e| e.to_string())?);
                }
            }
        }
        Ok(out)
    }

    fn map_outbox_row(r: &rusqlite::Row) -> rusqlite::Result<AlertOutboxRecord> {
        Ok(AlertOutboxRecord {
            id: r.get(0)?,
            event_id: r.get(1)?,
            alert_dedup_key: r.get(2)?,
            alert_state_version: r.get(3)?,
            event_type: r.get(4)?,
            severity: r.get(5)?,
            category: r.get(6)?,
            message: r.get(7)?,
            status: r.get(8)?,
            attempts: r.get::<_, i64>(9)? as u32,
            max_retries: r.get::<_, i64>(10)? as u32,
            next_retry_at: r.get(11)?,
            last_http_status: r.get::<_, i64>(12)? as u16,
            last_error: r.get(13)?,
            created_at: r.get(14)?,
            updated_at: r.get(15)?,
            delivered_at: r.get(16)?,
        })
    }

    pub fn update_alert_outbox_attempt(
        &self,
        id: i64,
        status: &str,
        attempts: u32,
        next_retry_at: i64,
        http_status: u16,
        error: &str,
        delivered_at: i64,
    ) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().timestamp();
        conn.execute(
            "UPDATE alert_outbox
             SET status = ?1, attempts = ?2, next_retry_at = ?3, last_http_status = ?4,
                 last_error = ?5, updated_at = ?6, delivered_at = CASE WHEN ?7 > 0 THEN ?7 ELSE delivered_at END
             WHERE id = ?8",
            params![status, attempts as i64, next_retry_at, http_status as i64, error, now, delivered_at, id],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn requeue_alert_outbox(&self, id: i64) -> Result<bool, String> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().timestamp();
        let n = conn
            .execute(
                "UPDATE alert_outbox
                 SET status = 'pending', next_retry_at = ?1, updated_at = ?1, last_error = ''
                 WHERE id = ?2 AND status IN ('failed', 'retrying', 'pending')",
                params![now, id],
            )
            .map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    // --- Unified Persistent Operations (B05, B08, B09, B12) ---

    pub fn create_operation(&self, op: &OperationRecord) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO operations
                (id, kind, status, phase, actor, request_id, idempotency_key,
                 desired_revision, applied_revision, target_summary, journal_path,
                 payload_json, result_json, error_code, error_message,
                 created_at, updated_at, finished_at, version)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
            params![
                op.id,
                op.kind,
                op.status,
                op.phase,
                op.actor,
                op.request_id,
                op.idempotency_key,
                op.desired_revision,
                op.applied_revision,
                op.target_summary,
                op.journal_path,
                op.payload_json,
                op.result_json,
                op.error_code,
                op.error_message,
                op.created_at,
                op.updated_at,
                op.finished_at,
                op.version
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_operation_state(
        &self,
        op_id: &str,
        status: &str,
        phase: &str,
        applied_revision: Option<i64>,
        result_json: Option<&str>,
        error_code: Option<&str>,
        error_message: Option<&str>,
        finished: bool,
    ) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().timestamp();
        let fin = if finished { now } else { 0 };
        conn.execute(
            "UPDATE operations
             SET status = ?1,
                 phase = ?2,
                 applied_revision = COALESCE(?3, applied_revision),
                 result_json = COALESCE(?4, result_json),
                 error_code = COALESCE(?5, error_code),
                 error_message = COALESCE(?6, error_message),
                 updated_at = ?7,
                 finished_at = CASE WHEN ?8 > 0 THEN ?8 ELSE finished_at END,
                 version = version + 1
             WHERE id = ?9",
            params![
                status,
                phase,
                applied_revision,
                result_json,
                error_code,
                error_message,
                now,
                fin,
                op_id
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    fn map_op_row(r: &rusqlite::Row) -> rusqlite::Result<OperationRecord> {
        Ok(OperationRecord {
            id: r.get(0)?,
            kind: r.get(1)?,
            status: r.get(2)?,
            phase: r.get(3)?,
            actor: r.get(4)?,
            request_id: r.get(5)?,
            idempotency_key: r.get(6)?,
            desired_revision: r.get(7)?,
            applied_revision: r.get(8)?,
            target_summary: r.get(9)?,
            journal_path: r.get(10)?,
            payload_json: r.get(11)?,
            result_json: r.get(12)?,
            error_code: r.get(13)?,
            error_message: r.get(14)?,
            created_at: r.get(15)?,
            updated_at: r.get(16)?,
            finished_at: r.get(17)?,
            version: r.get(18)?,
        })
    }

    pub fn get_operation(&self, op_id: &str) -> Result<Option<OperationRecord>, String> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, kind, status, phase, actor, request_id, idempotency_key,
                    desired_revision, applied_revision, target_summary, journal_path,
                    payload_json, result_json, error_code, error_message,
                    created_at, updated_at, finished_at, version
             FROM operations WHERE id = ?1",
            params![op_id],
            Self::map_op_row,
        )
        .optional()
        .map_err(|e| e.to_string())
    }

    pub fn list_operations(
        &self,
        kind: Option<&str>,
        status: Option<&str>,
        limit: usize,
    ) -> Result<Vec<OperationRecord>, String> {
        let conn = self.conn.lock().unwrap();
        let lim = limit.clamp(1, 200) as i64;
        let mut sql = String::from(
            "SELECT id, kind, status, phase, actor, request_id, idempotency_key,
                    desired_revision, applied_revision, target_summary, journal_path,
                    payload_json, result_json, error_code, error_message,
                    created_at, updated_at, finished_at, version
             FROM operations WHERE 1=1",
        );
        let mut vals: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(k) = kind.filter(|s| !s.is_empty()) {
            sql.push_str(" AND kind = ?");
            vals.push(rusqlite::types::Value::Text(k.to_string()));
        }
        if let Some(st) = status.filter(|s| !s.is_empty()) {
            sql.push_str(" AND status = ?");
            vals.push(rusqlite::types::Value::Text(st.to_string()));
        }
        sql.push_str(" ORDER BY created_at DESC LIMIT ?");
        vals.push(rusqlite::types::Value::Integer(lim));
        let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(vals), Self::map_op_row)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    pub fn list_pending_operations(&self) -> Result<Vec<OperationRecord>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT id, kind, status, phase, actor, request_id, idempotency_key,
                        desired_revision, applied_revision, target_summary, journal_path,
                        payload_json, result_json, error_code, error_message,
                        created_at, updated_at, finished_at, version
                 FROM operations
                 WHERE status NOT IN ('succeeded', 'failed', 'rolled_back', 'degraded', 'cancelled')
                 ORDER BY created_at ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt.query_map([], Self::map_op_row).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    /// Return any unresolved `degraded` operations whose kind (`backup_restore`, `config_apply`,
    /// `xray_deploy`, `xray_rollback`, etc.) has NOT subsequently reached a clean `succeeded` or
    /// `rolled_back` state (B05 / B08 / B12 / Supervisor Check 005).
    pub fn list_degraded_recovery_operations(&self) -> Result<Vec<OperationRecord>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT o.id, o.kind, o.status, o.phase, o.actor, o.request_id, o.idempotency_key,
                        o.desired_revision, o.applied_revision, o.target_summary, o.journal_path,
                        o.payload_json, o.result_json, o.error_code, o.error_message,
                        o.created_at, o.updated_at, o.finished_at, o.version
                 FROM operations o
                 WHERE o.status = 'degraded'
                   AND NOT EXISTS (
                       SELECT 1 FROM operations newer
                       WHERE newer.kind = o.kind
                         AND newer.rowid > o.rowid
                         AND newer.status IN ('succeeded', 'rolled_back')
                   )
                 ORDER BY o.rowid DESC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], Self::map_op_row)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    // --- Scoped Atomic Idempotency (B06) ---

    /// Atomically claim an idempotency slot scoped by `(actor, action, object_id, idem_key)` (B06.1-5).
    /// - Returns `Claimed` if newly acquired by this caller.
    /// - Returns `ReplayCompleted` if already completed with the exact same `request_hash` and within TTL.
    /// - Returns `InProgress` if currently being executed concurrently by another request.
    /// - Returns `PayloadMismatch` (409) if same key was used with a different `request_hash`.
    /// - Returns `Expired` (409) if key exists but exceeded retention TTL (never silently re-runs old side effect).
    #[allow(clippy::too_many_arguments)]
    pub fn claim_idempotency(
        &self,
        actor: &str,
        action: &str,
        object_id: &str,
        idem_key: &str,
        request_hash: &str,
        operation_id: &str,
        now_ts: i64,
        ttl_secs: i64,
    ) -> Result<IdempotencyClaim, String> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| e.to_string())?;

        let existing: Option<(String, String, String, i64, String, i64)> = tx
            .query_row(
                "SELECT request_hash, state, operation_id, status_code, response_json, expires_at
                 FROM idempotency_records
                 WHERE actor = ?1 AND action = ?2 AND object_id = ?3 AND idem_key = ?4",
                params![actor, action, object_id, idem_key],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| e.to_string())?;

        if let Some((prev_hash, state, prev_op_id, status_code, resp_json, expires_at)) = existing {
            if prev_hash != request_hash {
                return Ok(IdempotencyClaim::PayloadMismatch);
            }
            if now_ts >= expires_at {
                return Ok(IdempotencyClaim::Expired);
            }
            if state == "in_progress" {
                return Ok(IdempotencyClaim::InProgress {
                    operation_id: prev_op_id,
                });
            }
            if state == "pending_apply" {
                return Ok(IdempotencyClaim::PendingApply {
                    status_code: status_code as u16,
                    response_json: resp_json,
                    operation_id: prev_op_id,
                });
            }
            return Ok(IdempotencyClaim::ReplayCompleted {
                status_code: status_code as u16,
                response_json: resp_json,
                operation_id: prev_op_id,
            });
        }

        let expires_at = now_ts + ttl_secs.max(60);
        tx.execute(
            "INSERT INTO idempotency_records
                (actor, action, object_id, idem_key, request_hash, state, operation_id,
                 status_code, response_json, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 'in_progress', ?6, 0, '{}', ?7, ?8)",
            params![
                actor,
                action,
                object_id,
                idem_key,
                request_hash,
                operation_id,
                now_ts,
                expires_at
            ],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(IdempotencyClaim::Claimed)
    }

    #[allow(clippy::too_many_arguments)]
    fn mark_idempotency_pending_apply_in_tx(
        tx: &rusqlite::Transaction<'_>,
        meta: IdemTxMeta<'_>,
        committed_extra_json: &str,
    ) -> Result<(), String> {
        let updated = tx
            .execute(
                "UPDATE idempotency_records
                 SET state = 'pending_apply', operation_id = ?1, status_code = ?2, response_json = ?3
                 WHERE actor = ?4 AND action = ?5 AND object_id = ?6 AND idem_key = ?7
                   AND state IN ('in_progress', 'pending_apply')",
                params![
                    meta.operation_id,
                    meta.success_status as i64,
                    committed_extra_json,
                    meta.actor,
                    meta.action,
                    meta.object_id,
                    meta.idem_key
                ],
            )
            .map_err(|e| e.to_string())?;
        if updated != 1 {
            return Err(format!(
                "idempotency slot missing or invalid during commit (action={}, object_id={}, key={})",
                meta.action, meta.object_id, meta.idem_key
            ));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn mark_idempotency_pending_apply(
        &self,
        actor: &str,
        action: &str,
        object_id: &str,
        idem_key: &str,
        operation_id: &str,
        success_status: u16,
        committed_extra_json: &str,
    ) -> Result<(), String> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        Self::mark_idempotency_pending_apply_in_tx(
            &tx,
            IdemTxMeta {
                actor,
                action,
                object_id,
                idem_key,
                operation_id,
                success_status,
            },
            committed_extra_json,
        )?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Atomically commit traffic reset + desired_revision bump + idempotency transition to `pending_apply`
    /// + audit log in ONE SQLite transaction (B06 / Supervisor Check 004).
    /// Even if core apply fails or the process crashes immediately after DB commit, retries NEVER re-zero traffic.
    pub fn reset_user_traffic_atomic(
        &self,
        id: i64,
        idem: Option<IdemTxMeta<'_>>,
        actor: &str,
        req_id: &str,
    ) -> Result<Option<(i64, i64, i64)>, String> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        let prev: Option<(i64, i64)> = tx
            .query_row(
                "SELECT up_bytes, down_bytes FROM users WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let Some((pu, pd)) = prev else {
            return Ok(None);
        };
        tx.execute(
            "UPDATE users SET up_bytes = 0, down_bytes = 0, version = version + 1 WHERE id = ?1",
            params![id],
        )
        .map_err(|e| e.to_string())?;
        tx.execute(
            "UPDATE clients SET up_bytes = 0, down_bytes = 0 WHERE user_id = ?1 AND deleted_at = 0",
            params![id],
        )
        .map_err(|e| e.to_string())?;
        tx.execute(
            "UPDATE legacy_traffic_baseline SET legacy_up_cycle = 0, legacy_down_cycle = 0 WHERE user_id = ?1",
            params![id],
        )
        .map_err(|e| e.to_string())?;
        let rev = Self::bump_desired_revision_in_tx(&tx)?;
        let committed_extra = serde_json::json!({
            "id": id,
            "prev_up_bytes": pu,
            "prev_down_bytes": pd,
            "desired_revision": rev
        })
        .to_string();
        if let Some(meta) = idem {
            Self::mark_idempotency_pending_apply_in_tx(&tx, meta, &committed_extra)?;
        }
        let now = Utc::now().timestamp();
        tx.execute(
            "INSERT INTO audit_logs (ts, actor, action, object_type, object_id, result, request_id, config_version, detail_json)
             VALUES (?1, ?2, 'reset_traffic', 'user', ?3, 'committed', ?4, ?5, ?6)",
            params![now, actor, id.to_string(), req_id, rev, committed_extra],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(Some((pu, pd, rev)))
    }

    /// Atomically commit user profile mutation (renew / adjust-quota / rotate-token / rotate-credentials)
    /// + optional default client sync + desired_revision bump + idempotency `pending_apply` + audit log
    /// in ONE SQLite transaction (B06 / Supervisor Check 004).
    #[allow(clippy::too_many_arguments)]
    pub fn update_user_profile_atomic(
        &self,
        id: i64,
        expected_version: Option<i64>,
        patch: &UserProfileUpdate,
        sync_default_clients: Option<(Option<&str>, Option<&str>, Option<&str>)>,
        idem: Option<(IdemTxMeta<'_>, serde_json::Value)>,
        audit_action: &str,
        actor: &str,
        req_id: &str,
        audit_detail: &serde_json::Value,
    ) -> Result<(User, i64), DbError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| DbError::Internal(e.to_string()))?;
        Self::ensure_global_sub_token_available_in_tx(&tx, &patch.sub_token, Some(id), None)?;
        let res = if let Some(ver) = expected_version {
            tx.execute(
                "UPDATE users SET name=?1, sub_token=?2, vless_uuid=?3, vless_flow=?4, hy2_password=?5,
                                  enabled=?6, quota_bytes=?7, expire_at=?8, note=?9,
                                  auto_reset_enabled=?10, reset_day=?11, version=version+1
                 WHERE id=?12 AND version=?13",
                params![
                    patch.name,
                    patch.sub_token,
                    patch.vless_uuid,
                    patch.vless_flow,
                    patch.hy2_password,
                    if patch.enabled { 1 } else { 0 },
                    patch.quota_bytes,
                    patch.expire_at,
                    patch.note,
                    if patch.auto_reset_enabled { 1 } else { 0 },
                    patch.reset_day.clamp(1, 31),
                    id,
                    ver
                ],
            )
        } else {
            tx.execute(
                "UPDATE users SET name=?1, sub_token=?2, vless_uuid=?3, vless_flow=?4, hy2_password=?5,
                                  enabled=?6, quota_bytes=?7, expire_at=?8, note=?9,
                                  auto_reset_enabled=?10, reset_day=?11, version=version+1
                 WHERE id=?12",
                params![
                    patch.name,
                    patch.sub_token,
                    patch.vless_uuid,
                    patch.vless_flow,
                    patch.hy2_password,
                    if patch.enabled { 1 } else { 0 },
                    patch.quota_bytes,
                    patch.expire_at,
                    patch.note,
                    if patch.auto_reset_enabled { 1 } else { 0 },
                    patch.reset_day.clamp(1, 31),
                    id
                ],
            )
        };
        match res {
            Ok(0) => {
                let exists: bool = tx
                    .query_row("SELECT 1 FROM users WHERE id=?1", params![id], |_| Ok(true))
                    .optional()
                    .unwrap_or(None)
                    .unwrap_or(false);
                if exists {
                    return Err(DbError::Conflict {
                        code: "VERSION_CONFLICT".into(),
                        field: "version".into(),
                        message: "该用户已被其他会话修改，请刷新页面后重试".into(),
                    });
                } else {
                    return Err(DbError::NotFound("用户不存在".into()));
                }
            }
            Ok(_) => {}
            Err(e) => {
                let s = e.to_string();
                if s.contains("UNIQUE constraint failed: users.name") {
                    return Err(DbError::Conflict {
                        code: "USER_NAME_EXISTS".into(),
                        field: "name".into(),
                        message: format!("用户名 '{}' 已被占用", patch.name),
                    });
                } else if s.contains("UNIQUE constraint failed: users.sub_token") {
                    return Err(DbError::Conflict {
                        code: "SUB_TOKEN_EXISTS".into(),
                        field: "sub_token".into(),
                        message: "订阅 Token 已被其他用户使用".into(),
                    });
                } else {
                    return Err(DbError::Internal(s));
                }
            }
        }

        if let Some((vless_u, vless_f, hy2_p)) = sync_default_clients {
            Self::sync_default_clients_in_tx(&tx, id, vless_u, vless_f, hy2_p)?;
        }

        let rev = Self::bump_desired_revision_in_tx(&tx).map_err(DbError::Internal)?;
        let sql = format!("SELECT {} FROM users WHERE id = ?1", Self::USER_SELECT_COLS);
        let updated = tx
            .query_row(&sql, params![id], Self::map_user_row)
            .map_err(|e| DbError::Internal(e.to_string()))?;

        if let Some((meta, mut extra)) = idem {
            if let Some(obj) = extra.as_object_mut() {
                obj.insert("version".into(), serde_json::json!(updated.version));
                obj.insert("desired_revision".into(), serde_json::json!(rev));
            }
            Self::mark_idempotency_pending_apply_in_tx(&tx, meta, &extra.to_string())
                .map_err(DbError::Internal)?;
        }
        let now = Utc::now().timestamp();
        tx.execute(
            "INSERT INTO audit_logs (ts, actor, action, object_type, object_id, result, request_id, config_version, detail_json)
             VALUES (?1, ?2, ?3, 'user', ?4, 'committed', ?5, ?6, ?7)",
            params![
                now,
                actor,
                audit_action,
                id.to_string(),
                req_id,
                rev,
                audit_detail.to_string()
            ],
        )
        .map_err(|e| DbError::Internal(e.to_string()))?;
        tx.commit().map_err(|e| DbError::Internal(e.to_string()))?;
        Ok((updated, rev))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn complete_idempotency(
        &self,
        actor: &str,
        action: &str,
        object_id: &str,
        idem_key: &str,
        operation_id: &str,
        status_code: u16,
        response_json: &str,
    ) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE idempotency_records
             SET state = 'completed', operation_id = ?1, status_code = ?2, response_json = ?3
             WHERE actor = ?4 AND action = ?5 AND object_id = ?6 AND idem_key = ?7",
            params![
                operation_id,
                status_code as i64,
                response_json,
                actor,
                action,
                object_id,
                idem_key
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn release_failed_idempotency(
        &self,
        actor: &str,
        action: &str,
        object_id: &str,
        idem_key: &str,
    ) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM idempotency_records
             WHERE actor = ?1 AND action = ?2 AND object_id = ?3 AND idem_key = ?4 AND state = 'in_progress'",
            params![actor, action, object_id, idem_key],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Startup recovery helper (B06 / Supervisor Check 004):
    /// Removes stale `in_progress` idempotency slots left over from a previous process that crashed
    /// BEFORE committing its business transaction. Committed `pending_apply` and `completed` records
    /// are NEVER deleted so post-commit retries only retry the apply phase or replay the result.
    pub fn cleanup_stale_in_progress_idempotency(&self) -> Result<usize, String> {
        let conn = self.conn.lock().unwrap();
        let n = conn
            .execute("DELETE FROM idempotency_records WHERE state = 'in_progress'", [])
            .map_err(|e| e.to_string())?;
        Ok(n)
    }

    pub fn list_alerts(&self, active_only: bool) -> Result<Vec<AlertRecord>, String> {
        let conn = self.conn.lock().unwrap();
        let sql = if active_only {
            "SELECT id, dedup_key, severity, category, message, active, first_seen_at, last_seen_at, resolved_at, occurrences
             FROM alerts WHERE active = 1 ORDER BY last_seen_at DESC"
        } else {
            "SELECT id, dedup_key, severity, category, message, active, first_seen_at, last_seen_at, resolved_at, occurrences
             FROM alerts ORDER BY active DESC, last_seen_at DESC LIMIT 100"
        };
        let mut stmt = conn.prepare(sql).map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok(AlertRecord {
                    id: r.get(0)?,
                    dedup_key: r.get(1)?,
                    severity: r.get(2)?,
                    category: r.get(3)?,
                    message: r.get(4)?,
                    active: r.get::<_, i64>(5)? != 0,
                    first_seen_at: r.get(6)?,
                    last_seen_at: r.get(7)?,
                    resolved_at: r.get(8)?,
                    occurrences: r.get(9)?,
                })
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    pub fn append_audit_log(
        &self,
        actor: &str,
        action: &str,
        object_type: &str,
        object_id: &str,
        result: &str,
        request_id: &str,
        config_version: i64,
        detail_json: &str,
    ) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().timestamp();
        conn.execute(
            "INSERT INTO audit_logs (ts, actor, action, object_type, object_id, result, request_id, config_version, detail_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![now, actor, action, object_type, object_id, result, request_id, config_version, detail_json],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn record_collector_gap(
        &self,
        source: &str,
        started_at: i64,
        reason: &str,
        last_checkpoint_at: i64,
    ) -> Result<i64, String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO collector_gaps (source, started_at, ended_at, reason, last_checkpoint_at)
             VALUES (?1, ?2, 0, ?3, ?4)",
            params![source, started_at, reason, last_checkpoint_at],
        )
        .map_err(|e| e.to_string())?;
        Ok(conn.last_insert_rowid())
    }

    pub fn close_collector_gaps(&self, source: &str, ended_at: i64) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE collector_gaps SET ended_at = ?1 WHERE source = ?2 AND ended_at = 0",
            params![ended_at, source],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn list_collector_gaps(&self, limit: usize) -> Result<Vec<CollectorGapRecord>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT id, source, started_at, ended_at, reason, last_checkpoint_at
                 FROM collector_gaps ORDER BY id DESC LIMIT ?1",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![limit as i64], |r| {
                Ok(CollectorGapRecord {
                    id: r.get(0)?,
                    source: r.get(1)?,
                    started_at: r.get(2)?,
                    ended_at: r.get(3)?,
                    reason: r.get(4)?,
                    last_checkpoint_at: r.get(5)?,
                })
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    #[allow(dead_code)]
    pub fn get_idempotency(&self, key: &str, endpoint: &str) -> Result<Option<(u16, String)>, String> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT status_code, response_json FROM idempotency_keys WHERE key = ?1 AND endpoint = ?2",
            params![key, endpoint],
            |r| Ok((r.get::<_, i64>(0)? as u16, r.get::<_, String>(1)?)),
        )
        .optional()
        .map_err(|e| e.to_string())
    }

    #[allow(dead_code)]
    pub fn save_idempotency(&self, key: &str, endpoint: &str, status_code: u16, response_json: &str) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().timestamp();
        conn.execute(
            "INSERT OR REPLACE INTO idempotency_keys (key, endpoint, status_code, response_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![key, endpoint, status_code as i64, response_json, now],
        )
        .map_err(|e| e.to_string())?;
        let _ = conn.execute(
            "DELETE FROM idempotency_keys WHERE created_at < ?1",
            params![now - 86400],
        );
        Ok(())
    }
}

/// Compare two structured process generations (fixes R02 / B02.1-2):
/// - Same boot_id: compare `start_monotonic_us` (NOT PID!). A newer start timestamp with a smaller
///   recycled PID is strictly newer and billed normally.
/// - Different boot_id: monotonic timestamps from different boots are NOT comparable; use `seq` when
///   both are positive (`incoming.seq < current.seq` => older), otherwise treat a new boot_id as new generation.
fn is_older_generation(incoming: &str, current: &str) -> bool {
    let (Some(inc), Some(cur)) = (CoreGeneration::parse(incoming), CoreGeneration::parse(current)) else {
        return false;
    };
    if !inc.boot_id.is_empty() && !cur.boot_id.is_empty() && inc.boot_id != cur.boot_id {
        if inc.seq > 0 && cur.seq > 0 {
            return inc.seq < cur.seq;
        }
        return false;
    }
    if inc.start_monotonic_us != cur.start_monotonic_us {
        return inc.start_monotonic_us < cur.start_monotonic_us;
    }
    if inc.seq > 0 && cur.seq > 0 && inc.seq != cur.seq {
        return inc.seq < cur.seq;
    }
    false
}

/// Compute non-negative monotonic delta and next checkpoint state for cumulative core counters (B02).
///
/// Guarantees:
/// - Unknown / unparseable incoming generation: ALWAYS isolated (0 delta, never advances or resets checkpoint)
///   across every caller path (collector, flush, restore, CLI; Supervisor Check 003 / B02.2).
/// - Same generation: high-watermark deduplication per direction (150 -> 100 -> 150 bills 150).
/// - Strictly older late generation reading (same boot older mono OR older boot_seq): discarded without
///   mutating current checkpoint.
/// - Genuine newer generation (including lower recycled PID or new boot_id): resets baseline and bills from 0.
pub(crate) fn compute_cumulative_delta(
    prev: Option<(&str, i64, i64)>,
    incoming_gen: &str,
    raw_up: i64,
    raw_down: i64,
) -> (i64, i64, String, i64, i64, bool) {
    let up = raw_up.max(0);
    let down = raw_down.max(0);
    let inc_gen = incoming_gen.trim();
    let inc_is_unknown = inc_gen.is_empty()
        || inc_gen.eq_ignore_ascii_case("unknown")
        || CoreGeneration::parse(inc_gen).is_none();

    if inc_is_unknown {
        return match prev {
            Some((prev_gen, pu, pd)) => (0, 0, prev_gen.to_string(), pu.max(0), pd.max(0), false),
            None => (0, 0, "unknown".to_string(), 0, 0, false),
        };
    }

    match prev {
        None => (up, down, inc_gen.to_string(), up, down, false),
        Some((prev_gen, pu, pd)) => {
            let pu = pu.max(0);
            let pd = pd.max(0);
            let prev_is_known = !prev_gen.is_empty() && !prev_gen.eq_ignore_ascii_case("unknown");

            let same_gen = inc_gen == prev_gen
                || match (CoreGeneration::parse(inc_gen), CoreGeneration::parse(prev_gen)) {
                    (Some(a), Some(b)) => {
                        a.boot_id == b.boot_id
                            && a.start_monotonic_us == b.start_monotonic_us
                            && a.pid == b.pid
                    }
                    _ => false,
                };

            if same_gen {
                let du = (up - pu).max(0);
                let dd = (down - pd).max(0);
                let next_up = pu.max(up);
                let next_down = pd.max(down);
                let keep_gen = if prev_is_known { prev_gen } else { inc_gen };
                (du, dd, keep_gen.to_string(), next_up, next_down, false)
            } else if prev_is_known && is_older_generation(inc_gen, prev_gen) {
                // Late reading from an older generation (same boot or older boot_seq): discard cleanly.
                (0, 0, prev_gen.to_string(), pu, pd, false)
            } else {
                // Genuine new core generation (even if PID < old PID or across host reboot).
                (up, down, inc_gen.to_string(), up, down, true)
            }
        }
    }
}
