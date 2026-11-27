//! NodePulse v0.2 — M3-B: Manual Backup & Restore (BAK-01), Core Diagnostics &
//! Sanitized Bundle (OPS-01), and Certificate Lifecycle Inspection (OPS-02).
//!
//! # Hard Constraints (SPEC v0.2)
//! - **Pure Manual Backup (`BAK-01`)**: Business backup packages are ONLY created
//!   by an explicit `POST /api/backups/manual` request. No background timer,
//!   startup hook, config save, core upgrade, or restore path may EVER create an
//!   automatic business backup package.
//! - **Permanent Aggregates (`OBS-01`)**: `include_stats = false` only strips
//!   optional historical tables inside the temporary snapshot copy; live
//!   `traffic_agg_daily` / `traffic_agg_monthly` are NEVER deleted.
//! - **Zero Komari Touch**: Dependency manifests and cert renewal hook checks only
//!   reference NodePulse / Xray / Hysteria2 / `10-nodepulse-reload.sh`.
//! - **Secret-Free Diagnostics (`OPS-01`)**: Diagnostic bundles NEVER contain
//!   private keys, passwords, UUIDs, subscription tokens, session hashes, or
//!   `stats_secret`.

use axum::{
    async_trait,
    body::Bytes,
    extract::{DefaultBodyLimit, Path as AxumPath, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Router,
};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use chrono::{DateTime, NaiveDateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

use crate::admin_api::{
    json_err, json_err_with_op, json_ok, new_request_id, no_store_headers, require_auth,
    require_auth_session, require_auth_write, require_auth_write_session, require_reauth,
    require_reauth_and_accept_operation, AdminState,
};
use crate::auth::canonical_json_hash;
use crate::build_info::build_info;
use crate::collector::LiveTelemetry;
use crate::config::AppConfig;
use crate::cores::{
    get_core_statuses, load_acl_exceptions, read_cert_info, read_sanitized_logs,
    render_hysteria_config_for_clients, render_xray_config_for_clients, sanitize_log_line,
    sha256_bytes, validate_hy2_candidate, validate_xray_candidate, write_private_file_atomic,
    write_private_temp, ApplyCoordinator, CoreStatus,
};
use crate::db::{
    AuditLogRecord, Client, Database, IdempotencyClaim, Inbound, OperationRecord, User,
};
use crate::validate::{protocol_transport, verify_tls_cert_and_key};

/// Current backup envelope format version (v4 includes full B13 clients/grants/aliases/tombstones).
pub const BACKUP_FORMAT_VERSION: u32 = 4;
/// Minimum backup format version supported for import/verify/restore (v3 auto-migrated in staging).
pub const MIN_SUPPORTED_BACKUP_VERSION: u32 = 3;
/// Maximum backup format version supported for import/verify/restore.
pub const MAX_SUPPORTED_BACKUP_VERSION: u32 = 4;
/// Maximum accepted import payload size (64 MiB).
pub const MAX_BACKUP_IMPORT_BYTES: usize = 64 * 1024 * 1024;
/// Restore preview binding TTL (30 minutes).
pub const RESTORE_PREVIEW_TTL_SECS: i64 = 1800;
/// Manual backup & restore idempotency retention TTL (7 days, B06.5).
pub const BACKUP_IDEMPOTENCY_TTL_SECS: i64 = 7 * 86400;
/// Default Let's Encrypt deploy hook for Hysteria2 and Nginx certificate reload.
pub const DEFAULT_RENEWAL_HOOK_PATH: &str =
    "/etc/letsencrypt/renewal-hooks/deploy/10-nodepulse-reload.sh";
/// Certificate expiration warning threshold in days (SPEC OPS-02 / B11).
pub const CERT_WARN_DAYS: i64 = 14;
/// Certificate expiration critical threshold in days (SPEC B11).
pub const CERT_CRITICAL_DAYS: i64 = 7;
/// Default background certificate check interval (6 hours, B11.1).
pub const DEFAULT_CERT_CHECK_INTERVAL_SECS: u64 = 6 * 3600;
/// Minimum configurable background certificate check interval (5 minutes).
pub const MIN_CERT_CHECK_INTERVAL_SECS: u64 = 300;
/// Retention size threshold (64 MiB) for alerting on retained failed/degraded restore journals.
pub const RESTORE_JOURNAL_WARN_BYTES: u64 = 64 * 1024 * 1024;

/// Alert dedup keys for B08 backup/restore & B11 certificate lifecycle monitoring.
pub const ALERT_KEY_MANUAL_BACKUP_FAILED: &str = "manual_backup_failed";
pub const ALERT_KEY_BACKUP_RESTORE_FAILED: &str = "backup_restore_failed";
pub const ALERT_KEY_RESTORE_JOURNAL_STORAGE: &str = "restore_journal_retention";
pub const ALERT_KEY_CERT_EXPIRY: &str = "cert_lifecycle_expiry";
pub const ALERT_KEY_CERT_CHECK: &str = "cert_lifecycle_check";
pub const ALERT_KEY_CERT_STALE_LOADED: &str = "cert_stale_loaded";
pub const ALERT_KEY_CERT_RENEWAL_FAILED: &str = "cert_renewal_failed";

/// V4 migration SQL for M3-B (`backup_records` & `cert_checks`).
/// Safe to concatenate into V4 migration in `src/migrations.rs`.
pub const V4_BACKUP_OPS_SQL: &str = "
    CREATE TABLE IF NOT EXISTS backup_records (
        id TEXT PRIMARY KEY,
        filename TEXT NOT NULL,
        format_version INTEGER NOT NULL,
        app_version TEXT NOT NULL DEFAULT '',
        git_sha TEXT NOT NULL DEFAULT '',
        schema_version INTEGER NOT NULL DEFAULT 0,
        include_stats INTEGER NOT NULL DEFAULT 0,
        sha256 TEXT NOT NULL,
        size_bytes INTEGER NOT NULL DEFAULT 0,
        manifest_json TEXT NOT NULL DEFAULT '{}',
        note TEXT NOT NULL DEFAULT '',
        created_by TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL,
        source TEXT NOT NULL DEFAULT 'manual'
    );
    CREATE INDEX IF NOT EXISTS idx_backup_records_created_at
        ON backup_records(created_at DESC);

    CREATE TABLE IF NOT EXISTS cert_checks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        checked_at INTEGER NOT NULL,
        cert_path TEXT NOT NULL,
        key_path TEXT NOT NULL DEFAULT '',
        subject TEXT NOT NULL DEFAULT '',
        san_json TEXT NOT NULL DEFAULT '[]',
        not_after TEXT NOT NULL DEFAULT '',
        domain_expected TEXT NOT NULL DEFAULT '',
        domain_matched INTEGER NOT NULL DEFAULT 0,
        permissions_ok INTEGER NOT NULL DEFAULT 0,
        permission_detail TEXT NOT NULL DEFAULT '',
        days_remaining INTEGER NOT NULL DEFAULT -1,
        tls_handshake_ok INTEGER NOT NULL DEFAULT 0,
        tls_handshake_detail TEXT NOT NULL DEFAULT '',
        hook_path TEXT NOT NULL DEFAULT '',
        hook_ok INTEGER NOT NULL DEFAULT 0,
        hook_detail TEXT NOT NULL DEFAULT '',
        overall_ok INTEGER NOT NULL DEFAULT 0,
        error_message TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX IF NOT EXISTS idx_cert_checks_checked_at
        ON cert_checks(checked_at DESC);
";

/// Ensure V4 M3-B tables exist (idempotent helper useful for tests and standalone usage).
pub fn ensure_v4_backup_ops_tables(db: &Database) -> Result<(), String> {
    db.with_conn(|conn| {
        conn.execute_batch(V4_BACKUP_OPS_SQL)
            .map_err(|e| format!("init V4 backup_ops tables failed: {}", e))
    })
}

/// Sub-router mounted under `/api` in `admin_api::build_admin_router`.
pub fn router() -> Router<AdminState> {
    let standard = Router::new()
        .route("/backups/manual", post(create_manual_backup_handler))
        .route("/backups", get(list_backups_handler))
        .route("/backups/:id/download", get(download_backup_handler))
        .route("/backups/:id/verify", post(verify_backup_handler))
        .route(
            "/backups/:id/preview-restore",
            post(preview_restore_handler),
        )
        .route("/backups/:id/restore", post(restore_backup_handler))
        .route("/backups/:id", delete(delete_backup_handler))
        .route("/ops/diagnostics", get(get_diagnostics_handler))
        .route(
            "/ops/diagnostics/bundle",
            get(download_diagnostics_bundle_handler),
        )
        .route("/ops/cert/status", get(get_cert_status_handler))
        .route("/ops/cert/check", post(run_cert_check_handler))
        .route(
            "/ops/cert/renewal-result",
            post(record_cert_renewal_result_handler),
        )
        .layer(tower_http::limit::RequestBodyLimitLayer::new(512 * 1024));

    let import_route = Router::new()
        .route(
            "/backups/import",
            post(import_backup_handler).layer(DefaultBodyLimit::max(MAX_BACKUP_IMPORT_BYTES)),
        )
        .layer(tower_http::limit::RequestBodyLimitLayer::new(
            MAX_BACKUP_IMPORT_BYTES,
        ));

    standard.merge(import_route)
}

// ============================================================================
// Data Structures — BAK-01
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DependencyFileRef {
    pub name: String,
    pub path: String,
    pub exists: bool,
    pub executable: bool,
    pub mode_octal: Option<String>,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DependencyManifest {
    pub cert_fullchain_path: String,
    pub cert_privkey_path: String,
    pub cert_present: bool,
    pub cert_not_after: Option<String>,
    pub cert_days_remaining: Option<i64>,
    pub xray_bin: String,
    pub xray_version: String,
    pub xray_config_path: String,
    pub hysteria_bin: String,
    pub hysteria_version: String,
    pub hysteria_config_path: String,
    pub systemd_units: Vec<DependencyFileRef>,
    pub nginx_configs: Vec<DependencyFileRef>,
    pub renewal_hooks: Vec<DependencyFileRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupManifest {
    pub format_version: u32,
    pub generated_at: String,
    pub generated_at_ts: i64,
    pub app_version: String,
    pub git_sha: String,
    pub git_dirty: bool,
    pub build_time: String,
    pub schema_version: i64,
    pub include_stats: bool,
    pub note: String,
    pub created_by: String,
    pub public_host: String,
    pub table_counts: BTreeMap<String, i64>,
    pub dependencies: DependencyManifest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupPackage {
    pub format_version: u32,
    pub backup_id: String,
    pub manifest: BackupManifest,
    pub sqlite_sha256: String,
    pub sqlite_size_bytes: u64,
    pub sqlite_snapshot_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupRecord {
    pub id: String,
    pub filename: String,
    pub format_version: u32,
    pub app_version: String,
    pub git_sha: String,
    pub schema_version: i64,
    pub include_stats: bool,
    pub sha256: String,
    pub size_bytes: i64,
    pub manifest_json: String,
    pub note: String,
    pub created_by: String,
    pub created_at: i64,
    /// "manual" | "imported"
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupVerifyReport {
    pub backup_id: String,
    pub valid: bool,
    pub file_exists: bool,
    pub file_sha256_ok: bool,
    pub actual_file_sha256: String,
    pub expected_file_sha256: String,
    pub format_version: u32,
    pub format_version_ok: bool,
    pub sqlite_sha256_ok: bool,
    pub integrity_check: String,
    pub schema_version: i64,
    pub schema_compatible: bool,
    pub include_stats: bool,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreScope {
    Full,
    ConfigOnly,
}

impl RestoreScope {
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None | Some("full") => Ok(Self::Full),
            Some("config_only") => Ok(Self::ConfigOnly),
            Some(other) => Err(format!(
                "无效的恢复范围 '{}'，仅支持 'full' 或 'config_only'",
                other
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::ConfigOnly => "config_only",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserDiffSummary {
    pub name: String,
    pub changes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientDiffSummary {
    pub client_id: i64,
    pub user_id: i64,
    pub name: String,
    pub protocol: String,
    pub changes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestorePreviewReport {
    pub preview_id: String,
    pub backup_id: String,
    pub backup_sha256: String,
    pub scope: String,
    pub base_revision: i64,
    pub expires_at: i64,
    pub valid: bool,
    pub format_version: u32,
    pub schema_version: i64,
    pub migrated_from_schema: i64,
    pub include_stats: bool,
    pub current_counts: BTreeMap<String, i64>,
    pub backup_counts: BTreeMap<String, i64>,
    pub current_total_quota_bytes: i64,
    pub backup_total_quota_bytes: i64,
    pub current_total_used_bytes: i64,
    pub backup_total_used_bytes: i64,
    pub users_added: Vec<String>,
    pub users_removed: Vec<String>,
    pub users_modified: Vec<UserDiffSummary>,
    pub clients_added: Vec<String>,
    pub clients_removed: Vec<String>,
    pub clients_modified: Vec<ClientDiffSummary>,
    pub grants_changed_clients: Vec<String>,
    pub tombstones_in_backup: usize,
    pub admin_auth_changed: bool,
    pub inbounds_added: Vec<String>,
    pub inbounds_removed: Vec<String>,
    pub inbounds_modified: Vec<String>,
    pub current_active_rule_template: String,
    pub backup_active_rule_template: String,
    pub target_paths: BTreeMap<String, String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestorePreviewRecord {
    pub preview_id: String,
    pub backup_id: String,
    pub backup_sha256: String,
    pub scope: String,
    pub base_revision: i64,
    pub summary_json: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub consumed_at: i64,
}

/// Persistent recovery journal stored in restricted private directory `{data_dir}/restore-journal/{op_id}/`.
/// NEVER written to `{data_dir}/backups/` and NEVER inserted into `backup_records` (B08.5).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreJournal {
    pub operation_id: String,
    pub backup_id: String,
    pub backup_sha256: String,
    pub preview_id: String,
    pub scope: String,
    pub base_revision: i64,
    pub include_stats: bool,
    pub actor: String,
    pub request_id: String,
    /// "preparing" | "db_committed" | "applying_cores" | "verifying" | "succeeded" | "rolling_back" | "rolled_back" | "degraded" | "failed"
    pub phase: String,
    pub pre_restore_db_path: String,
    pub pre_restore_db_sha256: String,
    pub prev_xray_path: Option<String>,
    pub prev_xray_existed: bool,
    pub prev_hy2_path: Option<String>,
    pub prev_hy2_existed: bool,
    pub restored_tables: Vec<String>,
    pub prev_data_epoch: i64,
    pub new_data_epoch: i64,
    pub started_at: i64,
    pub updated_at: i64,
    pub last_error: Option<String>,
}

/// Fault/crash injection hooks for deterministic B08-C and B08-D tests (production always uses `None`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreFaultInjection {
    None,
    /// Simulates process death right AFTER SQLite restore tx commits, BEFORE `journal.json`
    /// is updated from `committing` to `db_committed` (Supervisor Check 005).
    CrashAfterDbCommitBeforeJournalUpdate,
    /// Simulates journal write failure right after DB commit (must trigger rollback, never ignore).
    FailPostCommitJournalWrite,
    CrashAfterDbCommit,
    CrashDuringCoreApply,
    CrashDuringRollback,
    InjectDbTxFailure,
    InjectRollbackFailure,
}

// ============================================================================
// Data Structures — OPS-01
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagCheckItem {
    pub name: String,
    /// "pass" | "warn" | "fail" | "skipped"
    pub status: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreDiagItem {
    pub name: String,
    pub service: String,
    pub binary_path: String,
    pub binary_exists: bool,
    pub binary_executable: bool,
    pub version: String,
    pub active: bool,
    pub state_text: String,
    pub pid: u32,
    pub config_path: String,
    pub config_exists: bool,
    pub config_mode_ok: bool,
    pub config_mode_octal: Option<String>,
    pub api_addr: String,
    pub api_reachable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticsReport {
    pub generated_at: String,
    /// "healthy" | "degraded" | "unhealthy"
    pub overall_status: String,
    pub dry_run: bool,
    pub schema_version: i64,
    pub cores: Vec<CoreDiagItem>,
    pub checks: Vec<DiagCheckItem>,
    pub config_sync: Value,
    pub collector: Value,
    pub database: Value,
}

// ============================================================================
// Data Structures — OPS-02 / B11 Certificate Lifecycle & Dual-Protocol Probing
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointProbeResult {
    pub ok: bool,
    pub loaded_fingerprint: Option<String>,
    pub detail: String,
    #[serde(default)]
    pub skipped: bool,
}

#[async_trait]
pub trait CertEndpointProber: Send + Sync {
    async fn probe_nginx_tls(
        &self,
        cfg: &AppConfig,
        connect_addr: &str,
        sni: &str,
    ) -> EndpointProbeResult;

    async fn probe_hy2_quic(
        &self,
        cfg: &AppConfig,
        db: &Database,
        connect_addr: Option<&str>,
        sni: &str,
    ) -> EndpointProbeResult;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertRenewalRunRecord {
    pub id: i64,
    pub hook_path: String,
    pub source: String,
    pub executed_at: i64,
    pub exit_code: i64,
    pub ok: bool,
    pub cert_fingerprint: String,
    pub nginx_fingerprint: String,
    pub hy2_fingerprint: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertCheckRecord {
    pub id: i64,
    pub checked_at: i64,
    pub cert_path: String,
    pub key_path: String,
    pub subject: String,
    pub san: Vec<String>,
    pub not_after: String,
    pub domain_expected: String,
    pub domain_matched: bool,
    pub permissions_ok: bool,
    pub permission_detail: String,
    pub days_remaining: i64,
    pub tls_handshake_ok: bool,
    pub tls_handshake_detail: String,
    pub hook_path: String,
    pub hook_ok: bool,
    pub hook_detail: String,
    pub overall_ok: bool,
    pub error_message: String,
    #[serde(default)]
    pub disk_fingerprint: String,
    #[serde(default)]
    pub public_key_matched: bool,
    #[serde(default)]
    pub nginx_tls_ok: bool,
    #[serde(default)]
    pub nginx_loaded_fingerprint: String,
    #[serde(default)]
    pub hy2_quic_ok: bool,
    #[serde(default)]
    pub hy2_loaded_fingerprint: String,
    #[serde(default)]
    pub hy2_quic_detail: String,
    #[serde(default)]
    pub stale_loaded_cert: bool,
    #[serde(default)]
    pub hook_exists: bool,
    #[serde(default)]
    pub hook_executable: bool,
    #[serde(default)]
    pub last_renewal_at: i64,
    #[serde(default)]
    pub last_renewal_exit_code: Option<i64>,
    #[serde(default)]
    pub last_renewal_ok: Option<bool>,
}

#[derive(Debug, Clone, Default)]
pub struct CertCheckOverride {
    pub cert_path: Option<String>,
    pub key_path: Option<String>,
    pub expected_domain: Option<String>,
    pub hook_path: Option<String>,
    pub tls_connect_addr: Option<String>,
    pub hy2_connect_addr: Option<String>,
    pub skip_tls_probe: bool,
    pub skip_hy2_probe: bool,
    pub mock_tls_result: Option<(bool, String)>,
    pub mock_nginx_result: Option<EndpointProbeResult>,
    pub mock_hy2_result: Option<EndpointProbeResult>,
}

// ============================================================================
// Internal RAII Staging Directory Helper (NEVER inside {data_dir}/backups/)
// ============================================================================

struct StagingDir {
    path: PathBuf,
}

impl StagingDir {
    fn create(prefix: &str) -> Result<Self, String> {
        let dir = std::env::temp_dir().join(format!(
            "nodepulse-{}-{}-{}",
            prefix,
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir)
            .map_err(|e| format!("create staging dir {} failed: {}", dir.display(), e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }
        Ok(Self { path: dir })
    }

    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

// ============================================================================
// Shared Filesystem / Permission / Validation Helpers
// ============================================================================

pub fn backups_dir(cfg: &AppConfig) -> PathBuf {
    Path::new(&cfg.data_dir).join("backups")
}

/// Restricted private directory for internal restore transaction journals & rollback materials (B08.5).
/// NEVER inside `{data_dir}/backups/` and NEVER listed in `backup_records`.
pub fn restore_journal_root(cfg: &AppConfig) -> PathBuf {
    Path::new(&cfg.data_dir).join("restore-journal")
}

pub fn restore_journal_dir(cfg: &AppConfig, op_id: &str) -> PathBuf {
    restore_journal_root(cfg).join(op_id)
}

fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir)
        .map_err(|e| format!("create private dir {} failed: {}", dir.display(), e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod 0700 {} failed: {}", dir.display(), e))?;
    }
    Ok(())
}

fn dir_size_bytes(dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let p = entry.path();
        if let Ok(meta) = fs::metadata(&p) {
            if meta.is_dir() {
                total = total.saturating_add(dir_size_bytes(&p));
            } else {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

fn write_restore_journal(journal_dir: &Path, journal: &RestoreJournal) -> Result<(), String> {
    ensure_private_dir(journal_dir)?;
    let path = journal_dir.join("journal.json");
    let bytes = serde_json::to_vec_pretty(journal)
        .map_err(|e| format!("serialize restore journal failed: {}", e))?;
    write_private_file_atomic(&path, &bytes)
}

fn read_restore_journal(path: &Path) -> Result<RestoreJournal, String> {
    let bytes = fs::read(path)
        .map_err(|e| format!("read restore journal {} failed: {}", path.display(), e))?;
    serde_json::from_slice(&bytes)
        .map_err(|e| format!("parse restore journal {} failed: {}", path.display(), e))
}

fn ensure_backups_dir(cfg: &AppConfig) -> Result<PathBuf, String> {
    let dir = backups_dir(cfg);
    ensure_private_dir(&dir)?;
    Ok(dir)
}

fn is_safe_backup_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_safe_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 160
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn file_mode_info(path: &Path) -> (bool, bool, Option<String>) {
    let Ok(meta) = fs::metadata(path) else {
        return (false, false, None);
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o7777;
        let exec = meta.is_file() && (mode & 0o111 != 0);
        (true, exec, Some(format!("{:04o}", mode)))
    }
    #[cfg(not(unix))]
    {
        let exec = meta.is_file();
        (true, exec, None)
    }
}

fn check_private_mode(path: &Path, expected_dir: bool) -> (bool, String, Option<String>) {
    let Ok(meta) = fs::metadata(path) else {
        return (false, format!("路径不存在: {}", path.display()), None);
    };
    if expected_dir && !meta.is_dir() {
        return (false, format!("不是目录: {}", path.display()), None);
    }
    if !expected_dir && !meta.is_file() {
        return (false, format!("不是常规文件: {}", path.display()), None);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        let octal = format!("{:04o}", mode);
        if mode & 0o077 != 0 {
            return (
                false,
                format!(
                    "权限过宽 ({}), 期望 {}",
                    octal,
                    if expected_dir { "0700" } else { "0600" }
                ),
                Some(octal),
            );
        }
        (true, format!("权限合规 ({})", octal), Some(octal))
    }
    #[cfg(not(unix))]
    {
        (true, "非 Unix 平台跳过 POSIX 权限位检查".to_string(), None)
    }
}

fn inspect_dependency_file(name: &str, path: &str, compute_hash: bool) -> DependencyFileRef {
    let p = Path::new(path);
    let (exists, executable, mode_octal) = file_mode_info(p);
    let sha256 = if exists && compute_hash && p.is_file() {
        fs::read(p).ok().map(|b| sha256_bytes(&b))
    } else {
        None
    };
    DependencyFileRef {
        name: name.to_string(),
        path: path.to_string(),
        exists,
        executable,
        mode_octal,
        sha256,
    }
}

fn collect_dependency_manifest(cfg: &AppConfig, hook_path: &str) -> DependencyManifest {
    let cert_info = read_cert_info(&cfg.cert_fullchain_path);
    let cores = get_core_statuses(cfg);
    let xray_ver = cores
        .iter()
        .find(|c| c.service == "xray")
        .map(|c| c.version.clone())
        .unwrap_or_else(|| "unknown".to_string());
    let hy2_ver = cores
        .iter()
        .find(|c| c.service == "hysteria-server")
        .map(|c| c.version.clone())
        .unwrap_or_else(|| "unknown".to_string());

    // Strictly NodePulse/Xray/Hysteria2 files ONLY (zero komari files)
    let systemd_units = vec![
        inspect_dependency_file("nodepulse.service", "/etc/systemd/system/nodepulse.service", true),
        inspect_dependency_file("xray.service", "/etc/systemd/system/xray.service", true),
        inspect_dependency_file(
            "hysteria-server.service",
            "/etc/systemd/system/hysteria-server.service",
            true,
        ),
    ];
    let nginx_configs = vec![
        inspect_dependency_file(
            "nodepulse-sub.conf",
            "/etc/nginx/sites-enabled/nodepulse.conf",
            true,
        ),
        inspect_dependency_file(
            "nodepulse-confd.conf",
            "/etc/nginx/conf.d/nodepulse.conf",
            true,
        ),
    ];
    let renewal_hooks = vec![inspect_dependency_file(
        "hysteria-reload-hook",
        hook_path,
        true,
    )];

    DependencyManifest {
        cert_fullchain_path: cfg.cert_fullchain_path.clone(),
        cert_privkey_path: cfg.cert_privkey_path.clone(),
        cert_present: Path::new(&cfg.cert_fullchain_path).exists()
            && Path::new(&cfg.cert_privkey_path).exists(),
        cert_not_after: cert_info.as_ref().map(|c| c.not_after.clone()),
        cert_days_remaining: cert_info.as_ref().map(|c| c.days_remaining),
        xray_bin: cfg.xray_bin.clone(),
        xray_version: xray_ver,
        xray_config_path: cfg.xray_config_path.clone(),
        hysteria_bin: cfg.hysteria_bin.clone(),
        hysteria_version: hy2_ver,
        hysteria_config_path: cfg.hysteria_config_path.clone(),
        systemd_units,
        nginx_configs,
        renewal_hooks,
    }
}

fn list_user_tables(conn: &Connection, schema: &str) -> Result<Vec<String>, String> {
    let sql = format!(
        "SELECT name FROM \"{}\".sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name ASC",
        schema
    );
    let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(|e| e.to_string())?);
    }
    Ok(out)
}

fn list_table_columns(conn: &Connection, schema: &str, table: &str) -> Result<Vec<String>, String> {
    let sql = format!("PRAGMA \"{}\".table_info(\"{}\")", schema, table);
    let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(|e| e.to_string())?;
    let mut cols = Vec::new();
    for item in rows {
        cols.push(item.map_err(|e| e.to_string())?);
    }
    Ok(cols)
}

fn collect_table_counts(conn: &Connection) -> Result<BTreeMap<String, i64>, String> {
    let tables = list_user_tables(conn, "main")?;
    let mut map = BTreeMap::new();
    for tbl in tables {
        let q = format!("SELECT count(*) FROM \"{}\"", tbl);
        let cnt: i64 = conn.query_row(&q, [], |r| r.get(0)).unwrap_or(0);
        map.insert(tbl, cnt);
    }
    Ok(map)
}

fn read_schema_version(conn: &Connection) -> i64 {
    conn.query_row(
        "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
        [],
        |r| r.get::<_, i64>(0),
    )
    .unwrap_or(0)
}

fn check_sqlite_integrity(conn: &Connection) -> Result<String, String> {
    let mut stmt = conn
        .prepare("PRAGMA integrity_check")
        .map_err(|e| format!("prepare integrity_check failed: {}", e))?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(|e| format!("query integrity_check failed: {}", e))?;
    let mut msgs = Vec::new();
    for r in rows {
        msgs.push(r.map_err(|e| e.to_string())?);
    }
    if msgs.is_empty() {
        Ok("unknown".to_string())
    } else {
        Ok(msgs.join("; "))
    }
}

fn effective_hook_path(db: &Database) -> String {
    db.get_setting("cert_renewal_hook_path")
        .ok()
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_RENEWAL_HOOK_PATH.to_string())
}

// ============================================================================
// BAK-01 — Core Logic (Pure Manual Backup, Import, Verify, Preview, Restore)
// ============================================================================

/// Optional historical/ephemeral tables cleared ONLY inside the staged snapshot
/// copy when `include_stats == false`. Live DB is NEVER modified.
const OPTIONAL_STATS_TABLES: &[&str] = &[
    "traffic_samples",
    "access_details",
    "traffic_agg_daily",
    "traffic_agg_monthly",
    "traffic_agg_client_daily",
    "traffic_agg_client_monthly",
    "collector_batches",
    "collector_gaps",
    "audit_logs",
    "cert_checks",
    "cert_renewal_runs",
];

/// Ephemeral/local-inventory tables always cleared inside backup snapshots so
/// backups do not leak active sessions, pending operations, old checkpoints, or recursive inventories.
const SNAPSHOT_ALWAYS_EXCLUDED_TABLES: &[&str] = &[
    "sessions",
    "reauth_grants",
    "idempotency_keys",
    "idempotency_records",
    "backup_records",
    "operations",
    "restore_previews",
    "collector_checkpoints",
    "alert_outbox",
];

/// Core business tables required to exist in any valid NodePulse backup (v3 & v4 compatible).
const REQUIRED_BACKUP_TABLES: &[&str] = &[
    "kv_settings",
    "inbounds",
    "users",
    "user_inbounds",
    "rule_templates",
    "schema_migrations",
];

/// Configuration tables restored in both `config_only` and `full` restore scopes (B08.3 + B13.12).
/// Note: in `config_only`, live usage counters on existing users/clients/inbounds are strictly preserved.
const CONFIG_RESTORE_TABLES: &[&str] = &[
    "kv_settings",
    "inbounds",
    "users",
    "clients",
    "client_inbounds",
    "user_inbounds",
    "core_identity_aliases",
    "identity_tombstones",
    "rule_templates",
    "webhook_configs",
];

/// Additional business ledger tables restored in `full` scope (always restored even if include_stats=false).
const FULL_EXTRA_RESTORE_TABLES: &[&str] = &[
    "legacy_traffic_baseline",
    "traffic_reset_history",
];

/// Optional statistics/aggregate tables restored in `full` scope ONLY when the backup contains stats (`include_stats=true`).
/// NEVER includes `audit_logs` or `backup_records` (B08.7) or `collector_checkpoints`/`operations` (B08.8).
const FULL_STATS_RESTORE_TABLES: &[&str] = &[
    "traffic_agg_daily",
    "traffic_agg_monthly",
    "traffic_agg_client_daily",
    "traffic_agg_client_monthly",
    "traffic_samples",
    "access_details",
];

/// `kv_settings` keys that must always preserve monotonic/local invariants across restore.
const PRESERVED_KV_SETTINGS_KEYS: &[&str] = &[
    "data_epoch",
    "desired_revision",
    "session_policy_version",
    "applied_config_version",
];

/// Explicit manual backup creation (`BAK-01`).
/// This is the ONLY code path that generates a new business backup package.
pub fn create_manual_backup(
    cfg: &AppConfig,
    db: &Database,
    include_stats: bool,
    note: &str,
    actor: &str,
) -> Result<BackupRecord, String> {
    ensure_v4_backup_ops_tables(db)?;
    let dir = ensure_backups_dir(cfg)?;
    let staging = StagingDir::create("backup")?;
    let snap_path = staging.join("snapshot.db");
    let snap_path_str = snap_path.to_string_lossy().to_string();

    // Step 1: Online consistent SQLite snapshot via VACUUM INTO (works even in WAL mode)
    db.with_conn(|conn| {
        conn.execute("VACUUM INTO ?1", params![snap_path_str])
            .map_err(|e| format!("sqlite VACUUM INTO failed: {}", e))?;
        Ok(())
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&snap_path, fs::Permissions::from_mode(0o600));
    }

    // Step 2: Scrub ephemeral tables (and optional stats if include_stats == false) on the STAGED COPY ONLY
    let (schema_version, table_counts) = {
        let staged = Connection::open(&snap_path)
            .map_err(|e| format!("open staged snapshot failed: {}", e))?;
        let existing_tables: HashSet<String> = list_user_tables(&staged, "main")?
            .into_iter()
            .collect();

        for tbl in SNAPSHOT_ALWAYS_EXCLUDED_TABLES {
            if existing_tables.contains(*tbl) {
                staged
                    .execute(&format!("DELETE FROM \"{}\"", tbl), [])
                    .map_err(|e| format!("clear staged {} failed: {}", tbl, e))?;
            }
        }
        if !include_stats {
            for tbl in OPTIONAL_STATS_TABLES {
                if existing_tables.contains(*tbl) {
                    staged
                        .execute(&format!("DELETE FROM \"{}\"", tbl), [])
                        .map_err(|e| format!("clear staged optional {} failed: {}", tbl, e))?;
                }
            }
        }
        staged
            .execute_batch("VACUUM;")
            .map_err(|e| format!("compact staged snapshot failed: {}", e))?;

        let integrity = check_sqlite_integrity(&staged)?;
        if integrity != "ok" {
            return Err(format!("staged snapshot integrity_check failed: {}", integrity));
        }

        let schema_ver = read_schema_version(&staged);
        let counts = collect_table_counts(&staged)?;
        (schema_ver, counts)
    };

    // Step 3: Read snapshot bytes, compute SHA-256, construct BackupPackage
    let sqlite_bytes =
        fs::read(&snap_path).map_err(|e| format!("read staged snapshot failed: {}", e))?;
    let sqlite_sha256 = sha256_bytes(&sqlite_bytes);
    let sqlite_size_bytes = sqlite_bytes.len() as u64;
    let sqlite_snapshot_b64 = BASE64_STANDARD.encode(&sqlite_bytes);

    let now = Utc::now();
    let now_ts = now.timestamp();
    let short_id = Uuid::new_v4().simple().to_string();
    let backup_id = format!("bk-{}-{}", now.format("%Y%m%d%H%M%S"), &short_id[..8]);
    let filename = format!("nodepulse-backup-{}.npbak.json", backup_id);

    let binfo = build_info();
    let hook_path = effective_hook_path(db);
    let deps = collect_dependency_manifest(cfg, &hook_path);

    let manifest = BackupManifest {
        format_version: BACKUP_FORMAT_VERSION,
        generated_at: now.to_rfc3339(),
        generated_at_ts: now_ts,
        app_version: binfo.version.clone(),
        git_sha: binfo.git_sha.clone(),
        git_dirty: binfo.git_dirty,
        build_time: binfo.build_time.clone(),
        schema_version,
        include_stats,
        note: note.trim().chars().take(256).collect(),
        created_by: actor.to_string(),
        public_host: cfg.public_host.clone(),
        table_counts,
        dependencies: deps,
    };

    let package = BackupPackage {
        format_version: BACKUP_FORMAT_VERSION,
        backup_id: backup_id.clone(),
        manifest: manifest.clone(),
        sqlite_sha256,
        sqlite_size_bytes,
        sqlite_snapshot_b64,
    };

    let pkg_bytes = serde_json::to_vec_pretty(&package)
        .map_err(|e| format!("serialize backup package failed: {}", e))?;
    let file_sha256 = sha256_bytes(&pkg_bytes);
    let size_bytes = pkg_bytes.len() as i64;
    let manifest_json = serde_json::to_string(&manifest).unwrap_or_else(|_| "{}".to_string());

    // Step 4: Atomically write backup file with 0600 permissions inside 0700 backups dir
    let dest_path = dir.join(&filename);
    write_private_file_atomic(&dest_path, &pkg_bytes)?;

    let rec = BackupRecord {
        id: backup_id,
        filename,
        format_version: BACKUP_FORMAT_VERSION,
        app_version: binfo.version.clone(),
        git_sha: binfo.git_sha.clone(),
        schema_version,
        include_stats,
        sha256: file_sha256,
        size_bytes,
        manifest_json,
        note: manifest.note.clone(),
        created_by: actor.to_string(),
        created_at: now_ts,
        source: "manual".to_string(),
    };

    if let Err(e) = insert_backup_record(db, &rec) {
        let _ = fs::remove_file(&dest_path);
        return Err(e);
    }

    Ok(rec)
}

fn insert_backup_record(db: &Database, rec: &BackupRecord) -> Result<(), String> {
    db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO backup_records
                (id, filename, format_version, app_version, git_sha, schema_version,
                 include_stats, sha256, size_bytes, manifest_json, note, created_by, created_at, source)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                rec.id,
                rec.filename,
                rec.format_version as i64,
                rec.app_version,
                rec.git_sha,
                rec.schema_version,
                if rec.include_stats { 1 } else { 0 },
                rec.sha256,
                rec.size_bytes,
                rec.manifest_json,
                rec.note,
                rec.created_by,
                rec.created_at,
                rec.source
            ],
        )
        .map_err(|e| format!("insert backup_record failed: {}", e))?;
        Ok(())
    })
}

pub fn list_backup_records(db: &Database) -> Result<Vec<BackupRecord>, String> {
    ensure_v4_backup_ops_tables(db)?;
    db.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT id, filename, format_version, app_version, git_sha, schema_version,
                        include_stats, sha256, size_bytes, manifest_json, note, created_by, created_at, source
                 FROM backup_records ORDER BY created_at DESC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], map_backup_record)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| e.to_string())?);
        }
        Ok(out)
    })
}

pub fn find_backup_record(db: &Database, id: &str) -> Result<Option<BackupRecord>, String> {
    ensure_v4_backup_ops_tables(db)?;
    db.with_conn(|conn| {
        conn.query_row(
            "SELECT id, filename, format_version, app_version, git_sha, schema_version,
                    include_stats, sha256, size_bytes, manifest_json, note, created_by, created_at, source
             FROM backup_records WHERE id = ?1",
            params![id],
            map_backup_record,
        )
        .optional()
        .map_err(|e| e.to_string())
    })
}

fn map_backup_record(r: &rusqlite::Row) -> rusqlite::Result<BackupRecord> {
    Ok(BackupRecord {
        id: r.get(0)?,
        filename: r.get(1)?,
        format_version: r.get::<_, i64>(2)? as u32,
        app_version: r.get(3)?,
        git_sha: r.get(4)?,
        schema_version: r.get(5)?,
        include_stats: r.get::<_, i64>(6)? != 0,
        sha256: r.get(7)?,
        size_bytes: r.get(8)?,
        manifest_json: r.get(9)?,
        note: r.get(10)?,
        created_by: r.get(11)?,
        created_at: r.get(12)?,
        source: r.get(13)?,
    })
}

/// Parse, validate format version, decode SQLite bytes, verify SHA-256, and stage to a private temp file.
struct VerifiedStage {
    _staging: StagingDir,
    sqlite_path: PathBuf,
    package: BackupPackage,
    schema_version: i64,
    integrity_check: String,
}

fn validate_and_stage_package_bytes(
    pkg_bytes: &[u8],
    current_schema_version: i64,
) -> Result<VerifiedStage, (String, Vec<String>)> {
    let mut errors = Vec::new();
    let package: BackupPackage = serde_json::from_slice(pkg_bytes).map_err(|e| {
        (
            "INVALID_BACKUP_FORMAT".to_string(),
            vec![format!("备份包 JSON 解析失败: {}", e)],
        )
    })?;

    if package.format_version < MIN_SUPPORTED_BACKUP_VERSION
        || package.format_version > MAX_SUPPORTED_BACKUP_VERSION
    {
        return Err((
            "UNSUPPORTED_BACKUP_VERSION".to_string(),
            vec![format!(
                "不支持的备份格式版本 v{}（当前支持 v{}..=v{}）",
                package.format_version, MIN_SUPPORTED_BACKUP_VERSION, MAX_SUPPORTED_BACKUP_VERSION
            )],
        ));
    }
    if package.manifest.format_version != package.format_version {
        errors.push(format!(
            "清单版本 (v{}) 与包头版本 (v{}) 不一致",
            package.manifest.format_version, package.format_version
        ));
    }

    let raw_sqlite = BASE64_STANDARD
        .decode(package.sqlite_snapshot_b64.trim())
        .map_err(|e| {
            (
                "CORRUPT_BACKUP_PAYLOAD".to_string(),
                vec![format!("SQLite 快照 Base64 解码失败: {}", e)],
            )
        })?;

    if raw_sqlite.len() as u64 != package.sqlite_size_bytes {
        errors.push(format!(
            "SQLite 快照大小不匹配: 实际 {} 字节，清单声明 {} 字节",
            raw_sqlite.len(),
            package.sqlite_size_bytes
        ));
    }
    let actual_sqlite_sha = sha256_bytes(&raw_sqlite);
    if actual_sqlite_sha != package.sqlite_sha256 {
        errors.push(format!(
            "SQLite 快照 SHA-256 校验失败: 实际 {}, 期望 {}",
            actual_sqlite_sha, package.sqlite_sha256
        ));
    }

    if !errors.is_empty() {
        return Err(("BACKUP_CHECKSUM_MISMATCH".to_string(), errors));
    }

    // Write staged SQLite file with 0600 inside private 0700 temp dir
    let staging = StagingDir::create("verify").map_err(|e| ("STAGING_FAILED".to_string(), vec![e]))?;
    let sqlite_path = staging.join("staged.db");
    write_private_file_atomic(&sqlite_path, &raw_sqlite)
        .map_err(|e| ("STAGING_FAILED".to_string(), vec![e]))?;

    let staged_conn = Connection::open(&sqlite_path).map_err(|e| {
        (
            "CORRUPT_SQLITE_SNAPSHOT".to_string(),
            vec![format!("无法打开 SQLite 快照: {}", e)],
        )
    })?;

    let integrity = check_sqlite_integrity(&staged_conn).map_err(|e| {
        (
            "CORRUPT_SQLITE_SNAPSHOT".to_string(),
            vec![format!("SQLite integrity_check 执行失败: {}", e)],
        )
    })?;
    if integrity != "ok" {
        return Err((
            "CORRUPT_SQLITE_SNAPSHOT".to_string(),
            vec![format!("SQLite 完整性校验未通过: {}", integrity)],
        ));
    }

    let tables: HashSet<String> = list_user_tables(&staged_conn, "main")
        .map_err(|e| ("CORRUPT_SQLITE_SNAPSHOT".to_string(), vec![e]))?
        .into_iter()
        .collect();
    for req in REQUIRED_BACKUP_TABLES {
        if !tables.contains(*req) {
            errors.push(format!("备份快照缺少必需数据表: {}", req));
        }
    }
    if !errors.is_empty() {
        return Err(("INCOMPLETE_BACKUP_SCHEMA".to_string(), errors));
    }

    let snap_schema = read_schema_version(&staged_conn);
    if snap_schema <= 0 {
        return Err((
            "INCOMPLETE_BACKUP_SCHEMA".to_string(),
            vec!["备份快照缺少有效的 schema_migrations 版本记录".to_string()],
        ));
    }
    if current_schema_version > 0 && snap_schema > current_schema_version {
        return Err((
            "UNSUPPORTED_SCHEMA_VERSION".to_string(),
            vec![format!(
                "备份数据库结构版本 V{} 高于当前程序支持版本 V{}，请先升级 NodePulse",
                snap_schema, current_schema_version
            )],
        ));
    }

    Ok(VerifiedStage {
        _staging: staging,
        sqlite_path,
        package,
        schema_version: snap_schema,
        integrity_check: integrity,
    })
}

/// Import an external backup package into `{cfg.data_dir}/backups/` after strict validation.
pub fn import_backup_package(
    cfg: &AppConfig,
    db: &Database,
    raw_bytes: &[u8],
    note_override: Option<&str>,
    actor: &str,
) -> Result<BackupRecord, (StatusCode, String, String)> {
    ensure_v4_backup_ops_tables(db).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "DB_ERROR".into(), e))?;
    if raw_bytes.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "EMPTY_BACKUP".into(),
            "导入内容不能为空".into(),
        ));
    }
    if raw_bytes.len() > MAX_BACKUP_IMPORT_BYTES {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            "BACKUP_TOO_LARGE".into(),
            format!("备份包超过最大限制 {} MiB", MAX_BACKUP_IMPORT_BYTES / (1024 * 1024)),
        ));
    }

    let current_schema = db.schema_version().unwrap_or(0);
    let stage = validate_and_stage_package_bytes(raw_bytes, current_schema).map_err(|(code, errs)| {
        let status = match code.as_str() {
            "UNSUPPORTED_BACKUP_VERSION" | "UNSUPPORTED_SCHEMA_VERSION" => StatusCode::UNPROCESSABLE_ENTITY,
            "BACKUP_CHECKSUM_MISMATCH" | "CORRUPT_BACKUP_PAYLOAD" | "CORRUPT_SQLITE_SNAPSHOT" => {
                StatusCode::UNPROCESSABLE_ENTITY
            }
            _ => StatusCode::BAD_REQUEST,
        };
        (status, code, errs.join("; "))
    })?;

    let dir = ensure_backups_dir(cfg)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "BACKUP_DIR_ERROR".into(), e))?;

    let now = Utc::now();
    let now_ts = now.timestamp();
    let short_id = Uuid::new_v4().simple().to_string();
    let backup_id = format!("imp-{}-{}", now.format("%Y%m%d%H%M%S"), &short_id[..8]);
    let filename = format!("nodepulse-import-{}.npbak.json", backup_id);

    let file_sha256 = sha256_bytes(raw_bytes);
    let size_bytes = raw_bytes.len() as i64;
    let dest_path = dir.join(&filename);
    write_private_file_atomic(&dest_path, raw_bytes)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "BACKUP_WRITE_ERROR".into(), e))?;

    let mut manifest = stage.package.manifest.clone();
    if let Some(n) = note_override.map(str::trim).filter(|s| !s.is_empty()) {
        manifest.note = n.chars().take(256).collect();
    }
    let manifest_json = serde_json::to_string(&manifest).unwrap_or_else(|_| "{}".to_string());

    let rec = BackupRecord {
        id: backup_id,
        filename,
        format_version: stage.package.format_version,
        app_version: manifest.app_version.clone(),
        git_sha: manifest.git_sha.clone(),
        schema_version: stage.schema_version,
        include_stats: manifest.include_stats,
        sha256: file_sha256,
        size_bytes,
        manifest_json,
        note: manifest.note,
        created_by: actor.to_string(),
        created_at: now_ts,
        source: "imported".to_string(),
    };

    if let Err(e) = insert_backup_record(db, &rec) {
        let _ = fs::remove_file(&dest_path);
        return Err((StatusCode::INTERNAL_SERVER_ERROR, "DB_ERROR".into(), e));
    }

    Ok(rec)
}

/// Verify an existing backup file on disk (SHA-256 + format version + SQLite integrity_check).
pub fn verify_backup_by_id(
    cfg: &AppConfig,
    db: &Database,
    id: &str,
) -> Result<Option<BackupVerifyReport>, String> {
    let Some(rec) = find_backup_record(db, id)? else {
        return Ok(None);
    };
    if !is_safe_filename(&rec.filename) {
        return Err("备份文件名不合法".to_string());
    }
    let file_path = backups_dir(cfg).join(&rec.filename);
    if !file_path.exists() {
        return Ok(Some(BackupVerifyReport {
            backup_id: rec.id,
            valid: false,
            file_exists: false,
            file_sha256_ok: false,
            actual_file_sha256: String::new(),
            expected_file_sha256: rec.sha256,
            format_version: rec.format_version,
            format_version_ok: false,
            sqlite_sha256_ok: false,
            integrity_check: "missing_file".to_string(),
            schema_version: rec.schema_version,
            schema_compatible: false,
            include_stats: rec.include_stats,
            errors: vec![format!("磁盘备份文件不存在: {}", file_path.display())],
        }));
    }

    let bytes = fs::read(&file_path).map_err(|e| format!("读取备份文件失败: {}", e))?;
    let actual_file_sha = sha256_bytes(&bytes);
    let file_sha_ok = actual_file_sha == rec.sha256;
    let current_schema = db.schema_version().unwrap_or(0);

    let mut errors = Vec::new();
    if !file_sha_ok {
        errors.push(format!(
            "备份文件 SHA-256 不匹配: 磁盘实际 {}, 记录期望 {}",
            actual_file_sha, rec.sha256
        ));
    }

    match validate_and_stage_package_bytes(&bytes, current_schema) {
        Ok(stage) => {
            let valid = file_sha_ok && errors.is_empty();
            Ok(Some(BackupVerifyReport {
                backup_id: rec.id,
                valid,
                file_exists: true,
                file_sha256_ok: file_sha_ok,
                actual_file_sha256: actual_file_sha,
                expected_file_sha256: rec.sha256,
                format_version: stage.package.format_version,
                format_version_ok: true,
                sqlite_sha256_ok: true,
                integrity_check: stage.integrity_check,
                schema_version: stage.schema_version,
                schema_compatible: true,
                include_stats: stage.package.manifest.include_stats,
                errors,
            }))
        }
        Err((code, mut stage_errs)) => {
            errors.append(&mut stage_errs);
            let format_ok = code != "UNSUPPORTED_BACKUP_VERSION";
            let sqlite_sha_ok =
                code != "BACKUP_CHECKSUM_MISMATCH" && code != "CORRUPT_BACKUP_PAYLOAD";
            let schema_ok = code != "UNSUPPORTED_SCHEMA_VERSION" && code != "INCOMPLETE_BACKUP_SCHEMA";
            Ok(Some(BackupVerifyReport {
                backup_id: rec.id,
                valid: false,
                file_exists: true,
                file_sha256_ok: file_sha_ok,
                actual_file_sha256: actual_file_sha,
                expected_file_sha256: rec.sha256,
                format_version: rec.format_version,
                format_version_ok: format_ok,
                sqlite_sha256_ok: sqlite_sha_ok,
                integrity_check: code,
                schema_version: rec.schema_version,
                schema_compatible: schema_ok,
                include_stats: rec.include_stats,
                errors,
            }))
        }
    }
}

fn load_users_from_conn(conn: &Connection) -> Result<Vec<User>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT id, name, core_id, sub_token, vless_uuid, vless_flow, hy2_password, enabled,
                    up_bytes, down_bytes, quota_bytes, expire_at, note, created_at, version,
                    total_up_lifetime, total_down_lifetime, last_active_at, last_sub_at,
                    auto_reset_enabled, reset_day, last_reset_period, last_reset_at
             FROM users ORDER BY id ASC",
        )
        .map_err(|e| format!("query users from snapshot failed: {}", e))?;
    let rows = stmt
        .query_map([], |r| {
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
        })
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(|e| e.to_string())?);
    }
    Ok(out)
}

fn load_inbounds_from_conn(conn: &Connection) -> Result<Vec<Inbound>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT id, tag, remark, protocol, listen, port, enabled, settings_json, total_up, total_down, version
             FROM inbounds ORDER BY id ASC",
        )
        .map_err(|e| format!("query inbounds from snapshot failed: {}", e))?;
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

fn load_clients_from_conn(conn: &Connection) -> Result<Vec<Client>, String> {
    let has_clients: bool = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='clients'",
            [],
            |_| Ok(true),
        )
        .optional()
        .unwrap_or(None)
        .unwrap_or(false);
    if !has_clients {
        return Ok(Vec::new());
    }
    let mut stmt = conn
        .prepare(
            "SELECT id, user_id, name, protocol, core_identity, sub_token, vless_uuid, vless_flow,
                    hy2_password, cred_version, enabled, expire_at, up_bytes, down_bytes,
                    total_up_lifetime, total_down_lifetime, last_active_at, last_sub_at,
                    note, is_default, version, created_at, deleted_at
             FROM clients ORDER BY id ASC",
        )
        .map_err(|e| format!("query clients from snapshot failed: {}", e))?;
    let rows = stmt
        .query_map([], |r| {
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
        })
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(|e| e.to_string())?);
    }
    Ok(out)
}

fn load_client_grants_from_conn(conn: &Connection) -> Result<HashMap<i64, Vec<i64>>, String> {
    let mut map: HashMap<i64, Vec<i64>> = HashMap::new();
    let has_tbl: bool = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='client_inbounds'",
            [],
            |_| Ok(true),
        )
        .optional()
        .unwrap_or(None)
        .unwrap_or(false);
    if !has_tbl {
        return Ok(map);
    }
    if let Ok(mut cstmt) = conn.prepare("SELECT id FROM clients WHERE deleted_at = 0") {
        if let Ok(crows) = cstmt.query_map([], |r| r.get::<_, i64>(0)) {
            for r in crows.flatten() {
                map.insert(r, Vec::new());
            }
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
        map.entry(cid).or_default().push(iid);
    }
    Ok(map)
}

fn count_tombstones_from_conn(conn: &Connection) -> usize {
    conn.query_row("SELECT count(*) FROM identity_tombstones", [], |r| {
        r.get::<_, i64>(0)
    })
    .unwrap_or(0)
    .max(0) as usize
}

fn load_setting_from_conn(conn: &Connection, key: &str) -> Option<String> {
    conn.query_row(
        "SELECT value FROM kv_settings WHERE key = ?1",
        params![key],
        |r| r.get::<_, String>(0),
    )
    .optional()
    .ok()
    .flatten()
}

fn load_grants_from_conn(conn: &Connection) -> Result<HashMap<i64, Vec<i64>>, String> {
    let mut map: HashMap<i64, Vec<i64>> = HashMap::new();
    {
        let mut ustmt = conn.prepare("SELECT id FROM users").map_err(|e| e.to_string())?;
        let urows = ustmt
            .query_map([], |r| r.get::<_, i64>(0))
            .map_err(|e| e.to_string())?;
        for r in urows {
            map.insert(r.map_err(|e| e.to_string())?, Vec::new());
        }
    }
    let mut stmt = conn
        .prepare("SELECT user_id, inbound_id FROM user_inbounds ORDER BY user_id ASC, inbound_id ASC")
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

fn active_rule_template_label(conn: &Connection) -> String {
    conn.query_row(
        "SELECT version, name FROM rule_templates WHERE status = 'active' ORDER BY version DESC LIMIT 1",
        [],
        |r| Ok(format!("v{}:{}", r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
    )
    .optional()
    .unwrap_or(None)
    .unwrap_or_else(|| "builtin-default".to_string())
}

fn insert_restore_preview(db: &Database, rec: &RestorePreviewRecord) -> Result<(), String> {
    db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO restore_previews
                (preview_id, backup_id, backup_sha256, scope, base_revision, summary_json, created_at, expires_at, consumed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                rec.preview_id,
                rec.backup_id,
                rec.backup_sha256,
                rec.scope,
                rec.base_revision,
                rec.summary_json,
                rec.created_at,
                rec.expires_at,
                rec.consumed_at
            ],
        )
        .map_err(|e| format!("insert restore_previews failed: {}", e))?;
        Ok(())
    })
}

pub fn find_restore_preview(
    db: &Database,
    preview_id: &str,
) -> Result<Option<RestorePreviewRecord>, String> {
    db.with_conn(|conn| {
        conn.query_row(
            "SELECT preview_id, backup_id, backup_sha256, scope, base_revision, summary_json, created_at, expires_at, consumed_at
             FROM restore_previews WHERE preview_id = ?1",
            params![preview_id],
            |r| {
                Ok(RestorePreviewRecord {
                    preview_id: r.get(0)?,
                    backup_id: r.get(1)?,
                    backup_sha256: r.get(2)?,
                    scope: r.get(3)?,
                    base_revision: r.get(4)?,
                    summary_json: r.get(5)?,
                    created_at: r.get(6)?,
                    expires_at: r.get(7)?,
                    consumed_at: r.get(8)?,
                })
            },
        )
        .optional()
        .map_err(|e| e.to_string())
    })
}

fn mark_restore_preview_consumed(db: &Database, preview_id: &str, now_ts: i64) -> Result<(), String> {
    db.with_conn(|conn| {
        conn.execute(
            "UPDATE restore_previews SET consumed_at = ?1 WHERE preview_id = ?2 AND consumed_at = 0",
            params![now_ts, preview_id],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    })
}

/// Strictly verify `preview_id` binding against current backup checksum, scope, expiry, and `desired_revision`.
/// Any drift or replacement MUST return `409 Conflict (PREVIEW_STALE)` (B08.2 / B08-B).
fn validate_restore_preview_binding(
    cfg: &AppConfig,
    db: &Database,
    backup_id: &str,
    preview_id: &str,
    requested_scope: Option<RestoreScope>,
) -> Result<(RestorePreviewRecord, BackupRecord), (StatusCode, String, String)> {
    let pid = preview_id.trim();
    if pid.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "PREVIEW_REQUIRED".into(),
            "执行恢复前必须先获取有效的恢复差异预览 (preview_id)".into(),
        ));
    }
    let preview = find_restore_preview(db, pid)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "DB_ERROR".into(), e))?
        .ok_or_else(|| {
            (
                StatusCode::CONFLICT,
                "PREVIEW_STALE".into(),
                "恢复预览不存在或已失效，请重新执行差异预览".into(),
            )
        })?;

    let now = Utc::now().timestamp();
    if preview.consumed_at > 0 {
        return Err((
            StatusCode::CONFLICT,
            "PREVIEW_STALE".into(),
            "该恢复预览已被消费，请重新执行差异预览".into(),
        ));
    }
    if now >= preview.expires_at {
        return Err((
            StatusCode::CONFLICT,
            "PREVIEW_STALE".into(),
            "该恢复预览已过期，请重新执行差异预览".into(),
        ));
    }
    if preview.backup_id != backup_id {
        return Err((
            StatusCode::CONFLICT,
            "PREVIEW_STALE".into(),
            "恢复预览绑定的备份 ID 与当前请求不一致，请重新预览".into(),
        ));
    }
    if let Some(req_sc) = requested_scope {
        if req_sc.as_str() != preview.scope {
            return Err((
                StatusCode::CONFLICT,
                "PREVIEW_STALE".into(),
                format!(
                    "恢复范围 ({}) 与预览绑定范围 ({}) 不一致，请重新预览",
                    req_sc.as_str(),
                    preview.scope
                ),
            ));
        }
    }

    let current_rev = db
        .get_desired_revision()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "DB_ERROR".into(), e))?;
    if current_rev != preview.base_revision {
        return Err((
            StatusCode::CONFLICT,
            "PREVIEW_STALE".into(),
            format!(
                "预览后系统业务配置已变更 (base_revision={}, current_revision={})，请重新执行差异预览",
                preview.base_revision, current_rev
            ),
        ));
    }

    let rec = find_backup_record(db, backup_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "DB_ERROR".into(), e))?
        .ok_or_else(|| {
            (
                StatusCode::CONFLICT,
                "PREVIEW_STALE".into(),
                "目标备份记录已不存在，请重新确认".into(),
            )
        })?;
    if rec.sha256 != preview.backup_sha256 {
        return Err((
            StatusCode::CONFLICT,
            "PREVIEW_STALE".into(),
            "目标备份摘要在预览后发生变化，请重新执行差异预览".into(),
        ));
    }
    if !is_safe_filename(&rec.filename) {
        return Err((
            StatusCode::BAD_REQUEST,
            "INVALID_BACKUP_FILENAME".into(),
            "备份文件名不安全".into(),
        ));
    }
    let file_path = backups_dir(cfg).join(&rec.filename);
    let disk_bytes = fs::read(&file_path).map_err(|_| {
        (
            StatusCode::CONFLICT,
            "PREVIEW_STALE".into(),
            "磁盘上的备份文件已缺失或不可读，请重新校验并预览".into(),
        )
    })?;
    let disk_sha = sha256_bytes(&disk_bytes);
    if disk_sha != preview.backup_sha256 {
        return Err((
            StatusCode::CONFLICT,
            "PREVIEW_STALE".into(),
            "磁盘备份文件内容在预览后被替换或修改，已拒绝恢复，请重新预览".into(),
        ));
    }

    Ok((preview, rec))
}

fn stage_verified_record(
    cfg: &AppConfig,
    db: &Database,
    id: &str,
) -> Result<(BackupRecord, VerifiedStage), (StatusCode, String, String)> {
    let rec = find_backup_record(db, id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "DB_ERROR".into(), e))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "BACKUP_NOT_FOUND".into(), "备份记录不存在".into()))?;

    if !is_safe_filename(&rec.filename) {
        return Err((
            StatusCode::BAD_REQUEST,
            "INVALID_BACKUP_FILENAME".into(),
            "备份文件名不安全".into(),
        ));
    }

    let file_path = backups_dir(cfg).join(&rec.filename);
    let bytes = fs::read(&file_path).map_err(|e| {
        (
            StatusCode::NOT_FOUND,
            "BACKUP_FILE_MISSING".into(),
            format!("无法读取备份文件 {}: {}", file_path.display(), e),
        )
    })?;

    let actual_file_sha = sha256_bytes(&bytes);
    if actual_file_sha != rec.sha256 {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "BACKUP_CHECKSUM_MISMATCH".into(),
            format!(
                "磁盘备份文件 SHA-256 校验失败（实际 {}, 期望 {}），已拒绝操作",
                actual_file_sha, rec.sha256
            ),
        ));
    }

    let current_schema = db.schema_version().unwrap_or(0);
    let stage = validate_and_stage_package_bytes(&bytes, current_schema).map_err(|(code, errs)| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            code,
            errs.join("; "),
        )
    })?;

    Ok((rec, stage))
}

/// Preview restore diff without modifying any live database or disk configuration (`BAK-01` / `B08.2`).
/// Persists a bound `preview_id` in `restore_previews` (default scope: `full`).
#[allow(dead_code)]
pub fn preview_restore(
    cfg: &AppConfig,
    db: &Database,
    id: &str,
) -> Result<RestorePreviewReport, (StatusCode, String, String)> {
    preview_restore_with_scope(cfg, db, id, RestoreScope::Full)
}

/// Scope-aware restore preview (`full` | `config_only`) with staging V5 migration for legacy v3 backups,
/// B13 client/grant diffing, admin credential change detection, and persistent `restore_previews` binding.
pub fn preview_restore_with_scope(
    cfg: &AppConfig,
    db: &Database,
    id: &str,
    scope: RestoreScope,
) -> Result<RestorePreviewReport, (StatusCode, String, String)> {
    let (rec, stage) = stage_verified_record(cfg, db, id)?;
    let migrated_from_schema = stage.schema_version;
    let mut staged_conn = Connection::open(&stage.sqlite_path).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "STAGING_OPEN_ERROR".into(),
            e.to_string(),
        )
    })?;
    // Upgrade older snapshot schema (e.g. v3 backup / DB V4) inside staging copy ONLY (B08 + B13.12)
    crate::migrations::run_migrations(&mut staged_conn).map_err(|e| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            "SNAPSHOT_MIGRATION_FAILED".into(),
            format!("旧版备份在暂存区迁移至 V5 失败: {}", e),
        )
    })?;

    let staged_schema_after = read_schema_version(&staged_conn);
    let backup_users = load_users_from_conn(&staged_conn)
        .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, "SNAPSHOT_READ_ERROR".into(), e))?;
    let backup_inbounds = load_inbounds_from_conn(&staged_conn)
        .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, "SNAPSHOT_READ_ERROR".into(), e))?;
    let backup_clients = load_clients_from_conn(&staged_conn)
        .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, "SNAPSHOT_READ_ERROR".into(), e))?;
    let backup_client_grants = load_client_grants_from_conn(&staged_conn)
        .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, "SNAPSHOT_READ_ERROR".into(), e))?;
    let backup_tombstones = count_tombstones_from_conn(&staged_conn);
    let backup_counts = collect_table_counts(&staged_conn)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "SNAPSHOT_READ_ERROR".into(), e))?;
    let backup_rule_tpl = active_rule_template_label(&staged_conn);
    let backup_admin_user = load_setting_from_conn(&staged_conn, "admin_username");
    let backup_admin_hash = load_setting_from_conn(&staged_conn, "admin_password_hash");

    let base_revision = db
        .get_desired_revision()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "DB_ERROR".into(), e))?;
    let current_users = db
        .list_users()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "DB_ERROR".into(), e))?;
    let current_inbounds = db
        .list_inbounds()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "DB_ERROR".into(), e))?;
    let current_clients = db
        .list_clients(true)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "DB_ERROR".into(), e))?;
    let current_client_grants = db
        .list_all_client_grants()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "DB_ERROR".into(), e))?;
    let (current_counts, current_rule_tpl, cur_admin_user, cur_admin_hash) = db
        .with_conn(|conn| {
            Ok((
                collect_table_counts(conn)?,
                active_rule_template_label(conn),
                load_setting_from_conn(conn, "admin_username"),
                load_setting_from_conn(conn, "admin_password_hash"),
            ))
        })
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "DB_ERROR".into(), e))?;

    let admin_auth_changed =
        backup_admin_user != cur_admin_user || backup_admin_hash != cur_admin_hash;

    // Diff users
    let cur_u_map: HashMap<&str, &User> =
        current_users.iter().map(|u| (u.name.as_str(), u)).collect();
    let bak_u_map: HashMap<&str, &User> =
        backup_users.iter().map(|u| (u.name.as_str(), u)).collect();

    let mut users_added = Vec::new();
    let mut users_removed = Vec::new();
    let mut users_modified = Vec::new();

    for (name, bu) in &bak_u_map {
        match cur_u_map.get(name) {
            None => users_added.push((*name).to_string()),
            Some(cu) => {
                let mut changes = Vec::new();
                if cu.quota_bytes != bu.quota_bytes {
                    changes.push(format!("quota: {} -> {}", cu.quota_bytes, bu.quota_bytes));
                }
                if scope == RestoreScope::Full && cu.used_bytes() != bu.used_bytes() {
                    changes.push(format!("used: {} -> {}", cu.used_bytes(), bu.used_bytes()));
                }
                if cu.expire_at != bu.expire_at {
                    changes.push(format!("expire_at: {} -> {}", cu.expire_at, bu.expire_at));
                }
                if cu.enabled != bu.enabled {
                    changes.push(format!("enabled: {} -> {}", cu.enabled, bu.enabled));
                }
                if cu.auto_reset_enabled != bu.auto_reset_enabled || cu.reset_day != bu.reset_day {
                    changes.push(format!(
                        "reset_policy: {}/{} -> {}/{}",
                        cu.auto_reset_enabled, cu.reset_day, bu.auto_reset_enabled, bu.reset_day
                    ));
                }
                if cu.sub_token != bu.sub_token {
                    changes.push("sub_token changed".to_string());
                }
                if cu.vless_uuid != bu.vless_uuid {
                    changes.push("vless_uuid changed".to_string());
                }
                if cu.hy2_password != bu.hy2_password {
                    changes.push("hy2_password changed".to_string());
                }
                if !changes.is_empty() {
                    users_modified.push(UserDiffSummary {
                        name: (*name).to_string(),
                        changes,
                    });
                }
            }
        }
    }
    for name in cur_u_map.keys() {
        if !bak_u_map.contains_key(name) {
            users_removed.push((*name).to_string());
        }
    }
    users_added.sort();
    users_removed.sort();
    users_modified.sort_by(|a, b| a.name.cmp(&b.name));

    // Diff B13 independent clients & client_inbounds grants
    let cur_c_map: HashMap<&str, &Client> = current_clients
        .iter()
        .filter(|c| !c.is_deleted())
        .map(|c| (c.core_identity.as_str(), c))
        .collect();
    let bak_c_map: HashMap<&str, &Client> = backup_clients
        .iter()
        .filter(|c| !c.is_deleted())
        .map(|c| (c.core_identity.as_str(), c))
        .collect();

    let mut clients_added = Vec::new();
    let mut clients_removed = Vec::new();
    let mut clients_modified = Vec::new();
    let mut grants_changed_clients = Vec::new();

    for (core_id, bc) in &bak_c_map {
        let label = format!("{} ({} / #{})", bc.name, bc.protocol, bc.id);
        match cur_c_map.get(core_id) {
            None => clients_added.push(label),
            Some(cc) => {
                let mut changes = Vec::new();
                if cc.name != bc.name {
                    changes.push(format!("name: {} -> {}", cc.name, bc.name));
                }
                if cc.enabled != bc.enabled {
                    changes.push(format!("enabled: {} -> {}", cc.enabled, bc.enabled));
                }
                if cc.expire_at != bc.expire_at {
                    changes.push(format!("expire_at: {} -> {}", cc.expire_at, bc.expire_at));
                }
                if cc.cred_version != bc.cred_version
                    || cc.vless_uuid != bc.vless_uuid
                    || cc.hy2_password != bc.hy2_password
                {
                    changes.push(format!(
                        "credentials changed (v{} -> v{})",
                        cc.cred_version, bc.cred_version
                    ));
                }
                if cc.sub_token != bc.sub_token {
                    changes.push("client sub_token changed".to_string());
                }
                if scope == RestoreScope::Full && cc.used_bytes() != bc.used_bytes() {
                    changes.push(format!("used: {} -> {}", cc.used_bytes(), bc.used_bytes()));
                }
                let cur_g = current_client_grants.get(&cc.id).cloned().unwrap_or_default();
                let bak_g = backup_client_grants.get(&bc.id).cloned().unwrap_or_default();
                if cur_g != bak_g {
                    changes.push(format!("inbounds: {:?} -> {:?}", cur_g, bak_g));
                    grants_changed_clients.push(label.clone());
                }
                if !changes.is_empty() {
                    clients_modified.push(ClientDiffSummary {
                        client_id: bc.id,
                        user_id: bc.user_id,
                        name: bc.name.clone(),
                        protocol: bc.protocol.clone(),
                        changes,
                    });
                }
            }
        }
    }
    for (core_id, cc) in &cur_c_map {
        if !bak_c_map.contains_key(core_id) {
            clients_removed.push(format!("{} ({} / #{})", cc.name, cc.protocol, cc.id));
        }
    }
    clients_added.sort();
    clients_removed.sort();
    clients_modified.sort_by_key(|c| c.client_id);
    grants_changed_clients.sort();

    // Diff inbounds
    let cur_ib_map: HashMap<&str, &Inbound> = current_inbounds
        .iter()
        .map(|i| (i.tag.as_str(), i))
        .collect();
    let bak_ib_map: HashMap<&str, &Inbound> = backup_inbounds
        .iter()
        .map(|i| (i.tag.as_str(), i))
        .collect();

    let mut inbounds_added = Vec::new();
    let mut inbounds_removed = Vec::new();
    let mut inbounds_modified = Vec::new();

    for (tag, bi) in &bak_ib_map {
        match cur_ib_map.get(tag) {
            None => inbounds_added.push((*tag).to_string()),
            Some(ci) => {
                if ci.port != bi.port
                    || ci.protocol != bi.protocol
                    || ci.enabled != bi.enabled
                    || ci.remark != bi.remark
                    || ci.settings_json != bi.settings_json
                {
                    inbounds_modified.push((*tag).to_string());
                }
            }
        }
    }
    for tag in cur_ib_map.keys() {
        if !bak_ib_map.contains_key(tag) {
            inbounds_removed.push((*tag).to_string());
        }
    }
    inbounds_added.sort();
    inbounds_removed.sort();
    inbounds_modified.sort();

    let mut target_paths = BTreeMap::new();
    target_paths.insert("db_path".to_string(), cfg.db_path.clone());
    target_paths.insert("xray_config_path".to_string(), cfg.xray_config_path.clone());
    target_paths.insert(
        "hysteria_config_path".to_string(),
        cfg.hysteria_config_path.clone(),
    );

    let mut warnings = vec![
        "恢复完成后将强制吊销全部现有管理员会话，需使用恢复后的管理员密码重新登录。".to_string(),
        "恢复流程不会自动创建额外业务备份包；如需保留当前状态，请先显式执行手动备份。".to_string(),
    ];
    if admin_auth_changed {
        warnings.push(
            "警告：备份中的管理员用户名或密码哈希与当前不一致，恢复成功后需使用备份中的管理员凭据重新登录！"
                .to_string(),
        );
    }
    if migrated_from_schema < staged_schema_after {
        warnings.push(format!(
            "该备份为旧版结构 (fmt v{} / DB V{})，已在暂存区自动无损迁移至 V{} 并生成独立客户端模型。",
            stage.package.format_version, migrated_from_schema, staged_schema_after
        ));
    }
    match scope {
        RestoreScope::ConfigOnly => {
            warnings.push(
                "恢复范围=config_only：仅恢复用户/客户端/入站/授权/规则/系统配置；现有用户的周期与累计流量及全部永久聚合表将被完整保留，并重置采集检查点 epoch。"
                    .to_string(),
            );
        }
        RestoreScope::Full => {
            if !stage.package.manifest.include_stats {
                warnings.push(
                    "恢复范围=full（备份未含统计明细 include_stats=false）：将恢复用户与客户端周期/累计用量及业务配置，同时保留现有长期聚合表，不恢复历史采集代次。"
                        .to_string(),
                );
            } else {
                warnings.push(
                    "恢复范围=full（含统计）：将回退用户/客户端用量、重置历史及日/月聚合至备份时点，并推进 data_epoch 重建运行检查点（审计日志与业务备份目录保留）。"
                        .to_string(),
                );
            }
        }
    }

    let now = Utc::now().timestamp();
    let expires_at = now + RESTORE_PREVIEW_TTL_SECS;
    let preview_id = format!("prev_{}", &Uuid::new_v4().simple().to_string()[..16]);

    let report = RestorePreviewReport {
        preview_id: preview_id.clone(),
        backup_id: rec.id.clone(),
        backup_sha256: rec.sha256.clone(),
        scope: scope.as_str().to_string(),
        base_revision,
        expires_at,
        valid: true,
        format_version: stage.package.format_version,
        schema_version: staged_schema_after,
        migrated_from_schema,
        include_stats: stage.package.manifest.include_stats,
        current_counts,
        backup_counts,
        current_total_quota_bytes: current_users.iter().map(|u| u.quota_bytes).sum(),
        backup_total_quota_bytes: backup_users.iter().map(|u| u.quota_bytes).sum(),
        current_total_used_bytes: current_users.iter().map(|u| u.used_bytes()).sum(),
        backup_total_used_bytes: if scope == RestoreScope::ConfigOnly {
            current_users.iter().map(|u| u.used_bytes()).sum()
        } else {
            backup_users.iter().map(|u| u.used_bytes()).sum()
        },
        users_added,
        users_removed,
        users_modified,
        clients_added,
        clients_removed,
        clients_modified,
        grants_changed_clients,
        tombstones_in_backup: backup_tombstones,
        admin_auth_changed,
        inbounds_added,
        inbounds_removed,
        inbounds_modified,
        current_active_rule_template: current_rule_tpl,
        backup_active_rule_template: backup_rule_tpl,
        target_paths,
        warnings,
    };

    let summary_json = serde_json::to_string(&json!({
        "users_added": report.users_added.len(),
        "users_removed": report.users_removed.len(),
        "users_modified": report.users_modified.len(),
        "clients_added": report.clients_added.len(),
        "clients_removed": report.clients_removed.len(),
        "clients_modified": report.clients_modified.len(),
        "inbounds_added": report.inbounds_added.len(),
        "inbounds_removed": report.inbounds_removed.len(),
        "admin_auth_changed": report.admin_auth_changed
    }))
    .unwrap_or_else(|_| "{}".to_string());

    insert_restore_preview(
        db,
        &RestorePreviewRecord {
            preview_id,
            backup_id: rec.id,
            backup_sha256: rec.sha256,
            scope: scope.as_str().to_string(),
            base_revision,
            summary_json,
            created_at: now,
            expires_at,
            consumed_at: 0,
        },
    )
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "DB_ERROR".into(), e))?;

    Ok(report)
}

#[allow(dead_code)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreExecutionSummary {
    pub backup_id: String,
    pub scope: String,
    pub restored_tables: Vec<String>,
    pub revoked_sessions: usize,
    pub include_stats: bool,
    pub prev_data_epoch: i64,
    pub new_data_epoch: i64,
}

fn candidate_restore_tables(scope: RestoreScope, include_stats: bool) -> Vec<String> {
    let mut tables: Vec<String> = CONFIG_RESTORE_TABLES.iter().map(|s| (*s).to_string()).collect();
    if scope == RestoreScope::Full {
        tables.extend(FULL_EXTRA_RESTORE_TABLES.iter().map(|s| (*s).to_string()));
        if include_stats {
            tables.extend(FULL_STATS_RESTORE_TABLES.iter().map(|s| (*s).to_string()));
        }
    }
    tables
}

/// Pre-validate a staged & V5-migrated snapshot against Xray/HY2 renderers before mutating live DB.
fn prepare_and_validate_staged_snapshot(
    cfg: &AppConfig,
    db: &Database,
    stage: &VerifiedStage,
) -> Result<(), (StatusCode, String, String)> {
    let mut staged_conn = Connection::open(&stage.sqlite_path).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "STAGING_OPEN_ERROR".into(),
            e.to_string(),
        )
    })?;
    crate::migrations::run_migrations(&mut staged_conn).map_err(|e| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            "SNAPSHOT_MIGRATION_FAILED".into(),
            format!("备份快照迁移验证失败: {}", e),
        )
    })?;

    let staged_inbounds = load_inbounds_from_conn(&staged_conn).map_err(|e| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            "SNAPSHOT_READ_ERROR".into(),
            e,
        )
    })?;
    let staged_users = load_users_from_conn(&staged_conn).map_err(|e| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            "SNAPSHOT_READ_ERROR".into(),
            e,
        )
    })?;
    let staged_clients = load_clients_from_conn(&staged_conn).map_err(|e| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            "SNAPSHOT_READ_ERROR".into(),
            e,
        )
    })?;
    let staged_grants = load_grants_from_conn(&staged_conn).map_err(|e| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            "SNAPSHOT_READ_ERROR".into(),
            e,
        )
    })?;
    let staged_client_grants = load_client_grants_from_conn(&staged_conn).map_err(|e| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            "SNAPSHOT_READ_ERROR".into(),
            e,
        )
    })?;

    // Supervisor Check 006: Reject backups containing cross-table users.sub_token == clients.sub_token collisions
    let token_collision: Option<String> = staged_conn
        .query_row(
            "SELECT u.name FROM users u INNER JOIN clients c ON c.sub_token = u.sub_token LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| {
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                "SNAPSHOT_READ_ERROR".into(),
                e.to_string(),
            )
        })?;
    if let Some(uname) = token_collision {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "SNAPSHOT_SUB_TOKEN_CONFLICT".into(),
            format!(
                "备份快照存在跨表订阅 Token 冲突（用户 '{}' 与客户端共享相同 sub_token），拒绝恢复",
                uname
            ),
        ));
    }

    let exceptions = load_acl_exceptions(db);
    let xray_val = render_xray_config_for_clients(
        cfg,
        &staged_inbounds,
        &staged_users,
        &staged_clients,
        Some(&staged_grants),
        Some(&staged_client_grants),
        &exceptions,
    );
    let xray_json = serde_json::to_string_pretty(&xray_val).map_err(|e| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            "CANDIDATE_CONFIG_INVALID".into(),
            format!("备份内 Xray 配置渲染失败: {}", e),
        )
    })?;
    if !cfg.dry_run {
        let tmp_xray = write_private_temp(&stage._staging.join("xray.json"), xray_json.as_bytes())
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "STAGING_FAILED".into(), e))?;
        let xr = validate_xray_candidate(cfg, &tmp_xray);
        let _ = fs::remove_file(&tmp_xray);
        if let Err(e) = xr {
            return Err((
                StatusCode::UNPROCESSABLE_ENTITY,
                "CANDIDATE_CONFIG_INVALID".into(),
                format!("备份内 Xray 配置预检未通过（未修改当前数据库）: {}", e),
            ));
        }
    }
    if let Some(hy2_yaml) = render_hysteria_config_for_clients(
        cfg,
        &staged_inbounds,
        &staged_users,
        &staged_clients,
        Some(&staged_grants),
        Some(&staged_client_grants),
        &exceptions,
    ).map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, "CANDIDATE_CONFIG_INVALID".into(), e))? {
        if let Err(e) = validate_hy2_candidate(cfg, &hy2_yaml, !cfg.dry_run) {
            return Err((
                StatusCode::UNPROCESSABLE_ENTITY,
                "CANDIDATE_CONFIG_INVALID".into(),
                format!("备份内 Hysteria2 配置预检未通过（未修改当前数据库）: {}", e),
            ));
        }
    }
    Ok(())
}

/// Execute atomic transactional DB restore from a verified backup without ever
/// creating any extra backup file (`BAK-01` / `B08`). Default scope is `Full`.
#[allow(dead_code)]
pub fn execute_db_restore_atomic(
    cfg: &AppConfig,
    db: &Database,
    id: &str,
    inject_tx_failure: bool,
) -> Result<RestoreExecutionSummary, (StatusCode, String, String)> {
    execute_db_restore_atomic_scoped(cfg, db, id, RestoreScope::Full, true, inject_tx_failure)
}

/// Scope-aware atomic transactional DB restore (`config_only` | `full`).
#[allow(dead_code)]
pub fn execute_db_restore_atomic_scoped(
    cfg: &AppConfig,
    db: &Database,
    id: &str,
    scope: RestoreScope,
    revoke_sessions_now: bool,
    inject_tx_failure: bool,
) -> Result<RestoreExecutionSummary, (StatusCode, String, String)> {
    ensure_v4_backup_ops_tables(db)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "DB_ERROR".into(), e))?;
    let (rec, stage) = stage_verified_record(cfg, db, id)?;
    prepare_and_validate_staged_snapshot(cfg, db, &stage)?;

    let include_stats = stage.package.manifest.include_stats;
    let candidate_tables = candidate_restore_tables(scope, include_stats);
    let prev_data_epoch = db.get_data_epoch().unwrap_or(1);

    let (restored_tables, revoked_in_tx, new_data_epoch) = restore_tables_from_snapshot_scoped(
        db,
        &stage.sqlite_path,
        &candidate_tables,
        scope,
        true,
        true,
        true,
        revoke_sessions_now,
        inject_tx_failure,
        None,
    )
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "RESTORE_FAILED".into(), e))?;

    let extra_revoked = if revoke_sessions_now {
        db.revoke_all_sessions().unwrap_or(0)
    } else {
        0
    };

    Ok(RestoreExecutionSummary {
        backup_id: rec.id,
        scope: scope.as_str().to_string(),
        restored_tables,
        revoked_sessions: revoked_in_tx.saturating_add(extra_revoked),
        include_stats,
        prev_data_epoch,
        new_data_epoch,
    })
}

/// Atomically replace the specified tables in `db` from `snapshot_path` inside a single SQLite
/// `IMMEDIATE` transaction.
///
/// Hard B08 guarantees:
/// - `audit_logs`, `backup_records`, `operations`, `restore_previews`, `idempotency_records`,
///   `alerts`, `alert_outbox` are NEVER deleted or overwritten.
/// - In `RestoreScope::ConfigOnly`, existing users'/clients'/inbounds' live traffic counters and
///   all permanent aggregate tables remain intact.
/// - `collector_checkpoints` are cleared and `data_epoch` is bumped monotonically so stale-epoch
///   readings can never pollute the restored ledger (B08.8).
#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_arguments)]
fn restore_tables_from_snapshot_scoped(
    db: &Database,
    snapshot_path: &Path,
    candidate_tables: &[String],
    scope: RestoreScope,
    preserve_monotonic_kv: bool,
    clear_checkpoints: bool,
    bump_epoch_and_rev: bool,
    revoke_sessions: bool,
    inject_tx_failure: bool,
    commit_marker_op_id: Option<&str>,
) -> Result<(Vec<String>, usize, i64), String> {
    const NEVER_OVERWRITE_TABLES: &[&str] = &[
        "audit_logs",
        "backup_records",
        "operations",
        "restore_previews",
        "idempotency_records",
        "alerts",
        "alert_outbox",
        "sessions",
        "reauth_grants",
        "collector_checkpoints",
    ];
    let never_set: HashSet<&str> = NEVER_OVERWRITE_TABLES.iter().copied().collect();

    let snap_path_str = snapshot_path.to_string_lossy().to_string();
    db.with_conn(|conn| {
        conn.execute("ATTACH DATABASE ?1 AS restore_src", params![snap_path_str])
            .map_err(|e| format!("ATTACH restore snapshot failed: {}", e))?;

        let tx_res = (|| -> Result<(Vec<String>, usize, i64), String> {
            let main_tables: HashSet<String> =
                list_user_tables(conn, "main")?.into_iter().collect();
            let src_tables: HashSet<String> =
                list_user_tables(conn, "restore_src")?.into_iter().collect();

            let mut tables_to_restore: Vec<String> = Vec::new();
            let mut seen: HashSet<String> = HashSet::new();
            for tbl in candidate_tables {
                if never_set.contains(tbl.as_str()) {
                    continue;
                }
                if seen.insert(tbl.clone()) && main_tables.contains(tbl) && src_tables.contains(tbl) {
                    tables_to_restore.push(tbl.clone());
                }
            }

            // Pre-compute common columns per table before starting write tx
            let mut table_cols: Vec<(String, Vec<String>)> = Vec::new();
            for tbl in &tables_to_restore {
                let main_c = list_table_columns(conn, "main", tbl)?;
                let src_c: HashSet<String> = list_table_columns(conn, "restore_src", tbl)?
                    .into_iter()
                    .collect();
                let common: Vec<String> = main_c
                    .into_iter()
                    .filter(|c| src_c.contains(c))
                    .collect();
                if !common.is_empty() {
                    table_cols.push((tbl.clone(), common));
                }
            }

            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| format!("begin restore transaction failed: {}", e))?;

            // Capture preserved kv_settings keys before replacing kv_settings
            let mut live_kv: HashMap<String, String> = HashMap::new();
            if preserve_monotonic_kv && main_tables.contains("kv_settings") {
                for key in PRESERVED_KV_SETTINGS_KEYS {
                    if let Ok(Some(val)) = tx
                        .query_row(
                            "SELECT value FROM main.kv_settings WHERE key = ?1",
                            params![key],
                            |r| r.get::<_, String>(0),
                        )
                        .optional()
                    {
                        live_kv.insert((*key).to_string(), val);
                    }
                }
            }

            // For config_only scope, capture live usage counters BEFORE swapping users/clients/inbounds
            type UserUsageTuple = (i64, i64, i64, i64, i64, i64, String, i64);
            type ClientUsageTuple = (i64, i64, i64, i64, i64, i64);
            let mut live_user_usage_by_id: HashMap<i64, UserUsageTuple> = HashMap::new();
            let mut live_user_usage_by_core: HashMap<String, UserUsageTuple> = HashMap::new();
            let mut live_client_usage_by_id: HashMap<i64, ClientUsageTuple> = HashMap::new();
            let mut live_client_usage_by_core: HashMap<String, ClientUsageTuple> = HashMap::new();
            let mut live_inbound_usage_by_id: HashMap<i64, (i64, i64)> = HashMap::new();
            let mut live_inbound_usage_by_tag: HashMap<String, (i64, i64)> = HashMap::new();

            if scope == RestoreScope::ConfigOnly {
                if main_tables.contains("users") {
                    let mut stmt = tx
                        .prepare(
                            "SELECT id, core_id, up_bytes, down_bytes, total_up_lifetime, total_down_lifetime,
                                    last_active_at, last_sub_at, last_reset_period, last_reset_at
                             FROM main.users",
                        )
                        .map_err(|e| format!("snapshot live users usage failed: {}", e))?;
                    let rows = stmt
                        .query_map([], |r| {
                            Ok((
                                r.get::<_, i64>(0)?,
                                r.get::<_, String>(1)?,
                                (
                                    r.get::<_, i64>(2)?,
                                    r.get::<_, i64>(3)?,
                                    r.get::<_, i64>(4)?,
                                    r.get::<_, i64>(5)?,
                                    r.get::<_, i64>(6)?,
                                    r.get::<_, i64>(7)?,
                                    r.get::<_, String>(8)?,
                                    r.get::<_, i64>(9)?,
                                ),
                            ))
                        })
                        .map_err(|e| e.to_string())?;
                    for row in rows {
                        let (uid, core_id, tuple) = row.map_err(|e| e.to_string())?;
                        live_user_usage_by_id.insert(uid, tuple.clone());
                        if !core_id.is_empty() {
                            live_user_usage_by_core.insert(core_id, tuple);
                        }
                    }
                }
                if main_tables.contains("clients") {
                    let mut stmt = tx
                        .prepare(
                            "SELECT id, core_identity, up_bytes, down_bytes, total_up_lifetime, total_down_lifetime,
                                    last_active_at, last_sub_at
                             FROM main.clients",
                        )
                        .map_err(|e| format!("snapshot live clients usage failed: {}", e))?;
                    let rows = stmt
                        .query_map([], |r| {
                            Ok((
                                r.get::<_, i64>(0)?,
                                r.get::<_, String>(1)?,
                                (
                                    r.get::<_, i64>(2)?,
                                    r.get::<_, i64>(3)?,
                                    r.get::<_, i64>(4)?,
                                    r.get::<_, i64>(5)?,
                                    r.get::<_, i64>(6)?,
                                    r.get::<_, i64>(7)?,
                                ),
                            ))
                        })
                        .map_err(|e| e.to_string())?;
                    for row in rows {
                        let (cid, core_id, tuple) = row.map_err(|e| e.to_string())?;
                        live_client_usage_by_id.insert(cid, tuple);
                        if !core_id.is_empty() {
                            live_client_usage_by_core.insert(core_id, tuple);
                        }
                    }
                }
                if main_tables.contains("inbounds") {
                    let mut stmt = tx
                        .prepare("SELECT id, tag, total_up, total_down FROM main.inbounds")
                        .map_err(|e| format!("snapshot live inbounds usage failed: {}", e))?;
                    let rows = stmt
                        .query_map([], |r| {
                            Ok((
                                r.get::<_, i64>(0)?,
                                r.get::<_, String>(1)?,
                                (r.get::<_, i64>(2)?, r.get::<_, i64>(3)?),
                            ))
                        })
                        .map_err(|e| e.to_string())?;
                    for row in rows {
                        let (iid, tag, tuple) = row.map_err(|e| e.to_string())?;
                        live_inbound_usage_by_id.insert(iid, tuple);
                        live_inbound_usage_by_tag.insert(tag, tuple);
                    }
                }
            }

            let mut restored_names = Vec::new();
            for (tbl, cols) in &table_cols {
                tx.execute(&format!("DELETE FROM main.\"{}\"", tbl), [])
                    .map_err(|e| format!("clear table {} failed: {}", tbl, e))?;
                let col_list = cols
                    .iter()
                    .map(|c| format!("\"{}\"", c))
                    .collect::<Vec<_>>()
                    .join(", ");
                let copy_sql = format!(
                    "INSERT INTO main.\"{0}\" ({1}) SELECT {1} FROM restore_src.\"{0}\"",
                    tbl, col_list
                );
                tx.execute(&copy_sql, [])
                    .map_err(|e| format!("restore table {} failed: {}", tbl, e))?;
                restored_names.push(tbl.clone());
            }

            // Re-apply preserved live traffic counters for `config_only` (B08.3)
            if scope == RestoreScope::ConfigOnly {
                if restored_names.iter().any(|t| t == "users") {
                    let mut restored_users = Vec::new();
                    {
                        let mut stmt = tx
                            .prepare("SELECT id, core_id FROM main.users")
                            .map_err(|e| e.to_string())?;
                        let rows = stmt
                            .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
                            .map_err(|e| e.to_string())?;
                        for r in rows {
                            restored_users.push(r.map_err(|e| e.to_string())?);
                        }
                    }
                    for (uid, core_id) in restored_users {
                        let preserved = live_user_usage_by_id
                            .get(&uid)
                            .or_else(|| live_user_usage_by_core.get(&core_id));
                        if let Some((up, down, lt_up, lt_down, last_act, last_sub, lrp, lra)) =
                            preserved
                        {
                            tx.execute(
                                "UPDATE main.users
                                 SET up_bytes=?1, down_bytes=?2, total_up_lifetime=?3, total_down_lifetime=?4,
                                     last_active_at=?5, last_sub_at=?6, last_reset_period=?7, last_reset_at=?8
                                 WHERE id=?9",
                                params![up, down, lt_up, lt_down, last_act, last_sub, lrp, lra, uid],
                            )
                            .map_err(|e| format!("preserve live user usage failed: {}", e))?;
                        } else {
                            // Brand-new user restored from config_only snapshot starts with zero live cycle usage
                            tx.execute(
                                "UPDATE main.users
                                 SET up_bytes=0, down_bytes=0, total_up_lifetime=0, total_down_lifetime=0
                                 WHERE id=?1",
                                params![uid],
                            )
                            .map_err(|e| format!("zero new config_only user usage failed: {}", e))?;
                        }
                    }
                }
                if restored_names.iter().any(|t| t == "clients") {
                    let mut restored_clients = Vec::new();
                    {
                        let mut stmt = tx
                            .prepare("SELECT id, core_identity FROM main.clients")
                            .map_err(|e| e.to_string())?;
                        let rows = stmt
                            .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
                            .map_err(|e| e.to_string())?;
                        for r in rows {
                            restored_clients.push(r.map_err(|e| e.to_string())?);
                        }
                    }
                    for (cid, core_id) in restored_clients {
                        let preserved = live_client_usage_by_id
                            .get(&cid)
                            .or_else(|| live_client_usage_by_core.get(&core_id));
                        if let Some((up, down, lt_up, lt_down, last_act, last_sub)) = preserved {
                            tx.execute(
                                "UPDATE main.clients
                                 SET up_bytes=?1, down_bytes=?2, total_up_lifetime=?3, total_down_lifetime=?4,
                                     last_active_at=?5, last_sub_at=?6
                                 WHERE id=?7",
                                params![up, down, lt_up, lt_down, last_act, last_sub, cid],
                            )
                            .map_err(|e| format!("preserve live client usage failed: {}", e))?;
                        } else {
                            tx.execute(
                                "UPDATE main.clients
                                 SET up_bytes=0, down_bytes=0, total_up_lifetime=0, total_down_lifetime=0
                                 WHERE id=?1",
                                params![cid],
                            )
                            .map_err(|e| format!("zero new config_only client usage failed: {}", e))?;
                        }
                    }
                }
                if restored_names.iter().any(|t| t == "inbounds") {
                    let mut restored_ibs = Vec::new();
                    {
                        let mut stmt = tx
                            .prepare("SELECT id, tag FROM main.inbounds")
                            .map_err(|e| e.to_string())?;
                        let rows = stmt
                            .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
                            .map_err(|e| e.to_string())?;
                        for r in rows {
                            restored_ibs.push(r.map_err(|e| e.to_string())?);
                        }
                    }
                    for (iid, tag) in restored_ibs {
                        let (up, down) = live_inbound_usage_by_id
                            .get(&iid)
                            .or_else(|| live_inbound_usage_by_tag.get(&tag))
                            .copied()
                            .unwrap_or((0, 0));
                        tx.execute(
                            "UPDATE main.inbounds SET total_up=?1, total_down=?2 WHERE id=?3",
                            params![up, down, iid],
                        )
                        .map_err(|e| format!("preserve live inbound usage failed: {}", e))?;
                    }
                }
            }

            // Sync sqlite_sequence for restored tables if present in both schemas
            let has_main_seq: bool = tx
                .query_row(
                    "SELECT 1 FROM main.sqlite_master WHERE type='table' AND name='sqlite_sequence'",
                    [],
                    |_| Ok(true),
                )
                .optional()
                .unwrap_or(None)
                .unwrap_or(false);
            let has_src_seq: bool = tx
                .query_row(
                    "SELECT 1 FROM restore_src.sqlite_master WHERE type='table' AND name='sqlite_sequence'",
                    [],
                    |_| Ok(true),
                )
                .optional()
                .unwrap_or(None)
                .unwrap_or(false);
            if has_main_seq && has_src_seq {
                for tbl in &restored_names {
                    let _ = tx.execute(
                        "DELETE FROM main.sqlite_sequence WHERE name = ?1",
                        params![tbl],
                    );
                    let _ = tx.execute(
                        "INSERT INTO main.sqlite_sequence (name, seq)
                         SELECT name, seq FROM restore_src.sqlite_sequence WHERE name = ?1",
                        params![tbl],
                    );
                }
            }

            // Enforce monotonic kv_settings invariants (`data_epoch`, `desired_revision`, `session_policy_version`)
            let mut final_data_epoch: i64 = live_kv
                .get("data_epoch")
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(1);

            if preserve_monotonic_kv && main_tables.contains("kv_settings") {
                let restored_epoch: i64 = tx
                    .query_row(
                        "SELECT value FROM main.kv_settings WHERE key = 'data_epoch'",
                        [],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()
                    .unwrap_or(None)
                    .and_then(|s| s.parse::<i64>().ok())
                    .unwrap_or(1);
                let base_epoch = final_data_epoch.max(restored_epoch);
                final_data_epoch = if bump_epoch_and_rev {
                    base_epoch + 1
                } else {
                    base_epoch
                };
                tx.execute(
                    "INSERT INTO main.kv_settings (key, value) VALUES ('data_epoch', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![final_data_epoch.to_string()],
                )
                .map_err(|e| format!("update data_epoch failed: {}", e))?;

                let live_rev: i64 = live_kv
                    .get("desired_revision")
                    .and_then(|s| s.parse::<i64>().ok())
                    .unwrap_or(0);
                let restored_rev: i64 = tx
                    .query_row(
                        "SELECT value FROM main.kv_settings WHERE key = 'desired_revision'",
                        [],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()
                    .unwrap_or(None)
                    .and_then(|s| s.parse::<i64>().ok())
                    .unwrap_or(0);
                let next_rev = if bump_epoch_and_rev {
                    live_rev.max(restored_rev) + 1
                } else {
                    live_rev.max(restored_rev)
                };
                tx.execute(
                    "INSERT INTO main.kv_settings (key, value) VALUES ('desired_revision', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![next_rev.to_string()],
                )
                .map_err(|e| format!("update desired_revision failed: {}", e))?;

                let live_spv: i64 = live_kv
                    .get("session_policy_version")
                    .and_then(|s| s.parse::<i64>().ok())
                    .unwrap_or(crate::auth::SESSION_POLICY_VERSION);
                let restored_spv: i64 = tx
                    .query_row(
                        "SELECT value FROM main.kv_settings WHERE key = 'session_policy_version'",
                        [],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()
                    .unwrap_or(None)
                    .and_then(|s| s.parse::<i64>().ok())
                    .unwrap_or(crate::auth::SESSION_POLICY_VERSION);
                let keep_spv = live_spv
                    .max(restored_spv)
                    .max(crate::auth::SESSION_POLICY_VERSION);
                tx.execute(
                    "INSERT INTO main.kv_settings (key, value) VALUES ('session_policy_version', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![keep_spv.to_string()],
                )
                .map_err(|e| format!("preserve session_policy_version failed: {}", e))?;

                if let Some(av) = live_kv.get("applied_config_version") {
                    let _ = tx.execute(
                        "INSERT INTO main.kv_settings (key, value) VALUES ('applied_config_version', ?1)
                         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        params![av],
                    );
                }
            }

            // B08.8: Clear collector_checkpoints so historical generations are never restored as active
            if clear_checkpoints && main_tables.contains("collector_checkpoints") {
                tx.execute("DELETE FROM main.collector_checkpoints", [])
                    .map_err(|e| format!("clear collector_checkpoints failed: {}", e))?;
            }

            if inject_tx_failure {
                return Err("injected restore transaction failure (rollback test)".to_string());
            }

            let revoked = if revoke_sessions {
                let now_ts = Utc::now().timestamp();
                let n = tx
                    .execute(
                        "UPDATE main.sessions SET revoked_at = ?1 WHERE revoked_at = 0",
                        params![now_ts],
                    )
                    .map_err(|e| format!("revoke sessions in restore tx failed: {}", e))?;
                if main_tables.contains("reauth_grants") {
                    let _ = tx.execute(
                        "UPDATE main.reauth_grants SET revoked_at = ?1 WHERE consumed_at = 0 AND revoked_at = 0",
                        params![now_ts],
                    );
                }
                n
            } else {
                0
            };

            if main_tables.contains("idempotency_keys") {
                let _ = tx.execute("DELETE FROM main.idempotency_keys", []);
            }

            // Supervisor Check 005: Persist an atomic in-DB commit marker + operation phase transition
            // INSIDE the exact same SQLite restore transaction so startup recovery can NEVER misclassify
            // a committed restore as "uncommitted preparing" even if the process dies before journal.json updates!
            if let Some(op_marker) = commit_marker_op_id {
                let now_marker = Utc::now().timestamp();
                if main_tables.contains("kv_settings") {
                    tx.execute(
                        "INSERT INTO main.kv_settings (key, value) VALUES ('last_restore_committed_op_id', ?1)
                         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        params![op_marker],
                    )
                    .map_err(|e| format!("write restore commit marker failed: {}", e))?;
                }
                if main_tables.contains("operations") {
                    tx.execute(
                        "UPDATE main.operations
                         SET status = 'applying', phase = 'db_committed', updated_at = ?1, version = version + 1
                         WHERE id = ?2",
                        params![now_marker, op_marker],
                    )
                    .map_err(|e| format!("update operation db_committed in restore tx failed: {}", e))?;
                }
            }

            tx.commit()
                .map_err(|e| format!("commit restore transaction failed: {}", e))?;
            Ok((restored_names, revoked, final_data_epoch))
        })();

        let _ = conn.execute("DETACH DATABASE restore_src", []);
        tx_res
    })
}

fn snapshot_live_db_to_staging(db: &Database, dest_path: &Path) -> Result<(), String> {
    let dest_str = dest_path.to_string_lossy().to_string();
    db.with_conn(|conn| {
        conn.execute("VACUUM INTO ?1", params![dest_str])
            .map_err(|e| format!("capture pre-restore rollback snapshot failed: {}", e))?;
        Ok(())
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dest_path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn check_restore_journal_retention_alerts(cfg: &AppConfig, db: &Database) {
    let root = restore_journal_root(cfg);
    if !root.exists() {
        let _ = db.resolve_alert(ALERT_KEY_RESTORE_JOURNAL_STORAGE);
        return;
    }
    let total_bytes = dir_size_bytes(&root);
    let mut degraded_count = 0usize;
    if let Ok(entries) = fs::read_dir(&root) {
        for e in entries.flatten() {
            let jf = e.path().join("journal.json");
            if let Ok(j) = read_restore_journal(&jf) {
                if j.phase == "degraded" {
                    degraded_count += 1;
                }
            }
        }
    }
    if degraded_count > 0 || total_bytes >= RESTORE_JOURNAL_WARN_BYTES {
        let _ = db.raise_alert(
            ALERT_KEY_RESTORE_JOURNAL_STORAGE,
            "warn",
            "backup",
            &format!(
                "私有恢复回退目录 {} 保留了 {} 个降级恢复材料（占用 {} 字节），请排查后手动清理",
                root.display(),
                degraded_count,
                total_bytes
            ),
        );
    } else {
        let _ = db.resolve_alert(ALERT_KEY_RESTORE_JOURNAL_STORAGE);
    }
}

/// Complete rollback from a persistent `RestoreJournal` (B08.5 & B08.6):
/// Must restore DB + previous xray/hy2 config files + verify BOTH cores via `apply_from_db_unlocked`.
/// Only marks `rolled_back` when ALL three succeed; any partial failure MUST be marked `degraded`.
async fn rollback_restore_from_journal(
    cfg: &AppConfig,
    db: &Database,
    coordinator: &ApplyCoordinator,
    journal: &mut RestoreJournal,
    journal_dir: &Path,
    trigger_error: &str,
    fault: RestoreFaultInjection,
) -> (String, Value) {
    let now = Utc::now().timestamp();
    journal.phase = "rolling_back".to_string();
    journal.updated_at = now;
    journal.last_error = Some(trigger_error.to_string());
    let _ = write_restore_journal(journal_dir, journal);
    let _ = db.update_operation_state(
        &journal.operation_id,
        "rolling_back",
        "rolling_back",
        None,
        None,
        Some("RESTORE_APPLY_FAILED"),
        Some(trigger_error),
        false,
    );

    if fault == RestoreFaultInjection::CrashDuringRollback {
        return (
            "rolling_back".to_string(),
            json!({"crashed_during_rollback": true}),
        );
    }

    // Step A: Verify & roll back live DB from pre-restore snapshot
    let pre_db_path = PathBuf::from(&journal.pre_restore_db_path);
    let mut rollback_errors: Vec<String> = Vec::new();
    let db_ok = if fault == RestoreFaultInjection::InjectRollbackFailure {
        rollback_errors.push("injected rollback failure".to_string());
        false
    } else if !pre_db_path.exists() {
        rollback_errors.push(format!(
            "恢复前数据库快照缺失: {}",
            pre_db_path.display()
        ));
        false
    } else {
        match fs::read(&pre_db_path) {
            Ok(bytes) => {
                let actual_sha = sha256_bytes(&bytes);
                if !journal.pre_restore_db_sha256.is_empty()
                    && actual_sha != journal.pre_restore_db_sha256
                {
                    rollback_errors.push(format!(
                        "恢复前数据库快照校验失败 (actual={}, expected={})",
                        actual_sha, journal.pre_restore_db_sha256
                    ));
                    false
                } else {
                    let mut rb_tables = journal.restored_tables.clone();
                    for t in CONFIG_RESTORE_TABLES
                        .iter()
                        .chain(FULL_EXTRA_RESTORE_TABLES.iter())
                        .chain(FULL_STATS_RESTORE_TABLES.iter())
                    {
                        if !rb_tables.iter().any(|x| x == *t) {
                            rb_tables.push((*t).to_string());
                        }
                    }
                    let db_c = db.clone();
                    let p_c = pre_db_path.clone();
                    match tokio::task::spawn_blocking(move || {
                        restore_tables_from_snapshot_scoped(
                            &db_c,
                            &p_c,
                            &rb_tables,
                            RestoreScope::Full,
                            true,
                            true,
                            true,
                            false,
                            false,
                            None,
                        )
                    })
                    .await
                    {
                        Ok(Ok(_)) => true,
                        Ok(Err(e)) => {
                            rollback_errors.push(format!("数据库回退失败: {}", e));
                            false
                        }
                        Err(e) => {
                            rollback_errors.push(format!("数据库回退任务异常: {}", e));
                            false
                        }
                    }
                }
            }
            Err(e) => {
                rollback_errors.push(format!("读取恢复前数据库快照失败: {}", e));
                false
            }
        }
    };

    // Step B: Restore previous xray & hysteria2 config files on disk
    let mut files_ok = fault != RestoreFaultInjection::InjectRollbackFailure;
    if files_ok {
        let xray_target = Path::new(&cfg.xray_config_path);
        if journal.prev_xray_existed {
            if let Some(ref src) = journal.prev_xray_path {
                match fs::read(src) {
                    Ok(bytes) => {
                        if let Err(e) = write_private_file_atomic(xray_target, &bytes) {
                            files_ok = false;
                            rollback_errors.push(format!("回退 xray 配置失败: {}", e));
                        }
                    }
                    Err(e) => {
                        files_ok = false;
                        rollback_errors.push(format!("读取先前 xray 备份配置失败: {}", e));
                    }
                }
            } else {
                files_ok = false;
                rollback_errors.push("缺少先前 xray 配置文件路径".to_string());
            }
        } else if xray_target.exists() {
            let _ = fs::remove_file(xray_target);
        }

        let hy2_target = Path::new(&cfg.hysteria_config_path);
        if journal.prev_hy2_existed {
            if let Some(ref src) = journal.prev_hy2_path {
                match fs::read(src) {
                    Ok(bytes) => {
                        if let Err(e) = write_private_file_atomic(hy2_target, &bytes) {
                            files_ok = false;
                            rollback_errors.push(format!("回退 hysteria2 配置失败: {}", e));
                        }
                    }
                    Err(e) => {
                        files_ok = false;
                        rollback_errors.push(format!("读取先前 hysteria2 备份配置失败: {}", e));
                    }
                }
            } else {
                files_ok = false;
                rollback_errors.push("缺少先前 hysteria2 配置文件路径".to_string());
            }
        } else if hy2_target.exists() {
            let _ = fs::remove_file(hy2_target);
        }
    }

    // Step C: Re-apply & verify BOTH cores against the rolled-back database
    let rb_apply = if db_ok && files_ok {
        Some(
            coordinator
                .apply_from_db_unlocked(
                    cfg,
                    db,
                    "api:backup_restore_rollback",
                    &journal.request_id,
                    true,
                    true,
                )
                .await,
        )
    } else {
        None
    };

    let cores_ok = rb_apply.as_ref().map(|o| o.ok).unwrap_or(false);
    if db_ok && files_ok && !cores_ok {
        if let Some(ref o) = rb_apply {
            rollback_errors.push(format!(
                "回退后双核心验证失败: {}",
                o.error.as_deref().unwrap_or(&o.message)
            ));
        }
    }

    // B08.6: ONLY mark `rolled_back` if DB + files + BOTH cores succeeded; otherwise `degraded`!
    let fully_rolled_back = db_ok && files_ok && cores_ok;
    let final_status = if fully_rolled_back {
        "rolled_back"
    } else {
        "degraded"
    };
    let final_error = if rollback_errors.is_empty() {
        trigger_error.to_string()
    } else {
        format!("{} | 回退异常: {}", trigger_error, rollback_errors.join("; "))
    };

    journal.phase = final_status.to_string();
    journal.updated_at = Utc::now().timestamp();
    journal.last_error = Some(final_error.clone());
    let _ = write_restore_journal(journal_dir, journal);

    let result_val = json!({
        "ok": false,
        "backup_id": journal.backup_id,
        "scope": journal.scope,
        "status": final_status,
        "rolled_back": fully_rolled_back,
        "db_rolled_back": db_ok,
        "files_rolled_back": files_ok,
        "cores_verified": cores_ok,
        "sessions_invalidated": false,
        "trigger_error": trigger_error,
        "rollback_errors": rollback_errors,
        "rollback_apply": rb_apply,
        "journal_retained": !fully_rolled_back
    });

    let _ = db.update_operation_state(
        &journal.operation_id,
        final_status,
        final_status,
        rb_apply.as_ref().map(|o| o.applied_revision),
        Some(&result_val.to_string()),
        Some(if fully_rolled_back {
            "RESTORE_ROLLED_BACK"
        } else {
            "RESTORE_DEGRADED"
        }),
        Some(&final_error),
        true,
    );

    let _ = db.raise_alert(
        ALERT_KEY_BACKUP_RESTORE_FAILED,
        if fully_rolled_back { "warn" } else { "critical" },
        "backup",
        &format!(
            "备份 {} 恢复失败 ({}): {}",
            journal.backup_id, final_status, final_error
        ),
    );

    let _ = db.append_audit_log(
        &journal.actor,
        "restore_backup",
        "backup",
        &journal.backup_id,
        final_status,
        &journal.request_id,
        0,
        &json!({
            "operation_id": journal.operation_id,
            "scope": journal.scope,
            "db_rolled_back": db_ok,
            "files_rolled_back": files_ok,
            "cores_verified": cores_ok,
            "error": final_error
        })
        .to_string(),
    );

    if fully_rolled_back {
        // Clean up rollback staging materials once fully verified rolled back
        let _ = fs::remove_dir_all(journal_dir);
    } else {
        // Keep rollback materials for degraded state and emit retention alert
        check_restore_journal_retention_alerts(cfg, db);
    }

    (final_status.to_string(), result_val)
}

/// Execute a durably-accepted `backup_restore` operation under the exclusive maintenance barrier (`B08.4-8`).
/// Acquires `coordinator.acquire().await` (strict lock order, NEVER `enter_mutation`), flushes final
/// traffic stats, persists private journal + rollback artifacts under `{data_dir}/restore-journal/{op_id}/`,
/// commits DB atomically, applies & verifies cores, and rolls back DB + files + cores on failure.
pub async fn execute_restore_operation(
    cfg: Arc<AppConfig>,
    db: Database,
    coordinator: ApplyCoordinator,
    op_id: String,
    fault: RestoreFaultInjection,
) -> OperationRecord {
    let _barrier = coordinator.acquire().await;

    let Some(op) = db.get_operation(&op_id).ok().flatten() else {
        return OperationRecord {
            id: op_id,
            kind: "backup_restore".into(),
            status: "failed".into(),
            phase: "failed".into(),
            actor: "system".into(),
            request_id: String::new(),
            idempotency_key: String::new(),
            desired_revision: 0,
            applied_revision: 0,
            target_summary: String::new(),
            journal_path: String::new(),
            payload_json: "{}".into(),
            result_json: "{}".into(),
            error_code: "OPERATION_NOT_FOUND".into(),
            error_message: "恢复操作记录不存在".into(),
            created_at: Utc::now().timestamp(),
            updated_at: Utc::now().timestamp(),
            finished_at: Utc::now().timestamp(),
            version: 1,
        };
    };

    let payload: Value = serde_json::from_str(&op.payload_json).unwrap_or_else(|_| json!({}));
    let backup_id = payload["backup_id"].as_str().unwrap_or("").to_string();
    let preview_id = payload["preview_id"].as_str().unwrap_or("").to_string();
    let scope_str = payload["scope"].as_str().unwrap_or("full").to_string();
    let scope = RestoreScope::parse(Some(&scope_str)).unwrap_or(RestoreScope::Full);
    let journal_dir = restore_journal_dir(&cfg, &op_id);

    let fail_before_commit = |code: &str, msg: &str| {
        let res_json = json!({
            "ok": false,
            "backup_id": backup_id,
            "scope": scope.as_str(),
            "status": "failed",
            "db_committed": false,
            "sessions_invalidated": false,
            "error": msg
        })
        .to_string();
        let _ = db.update_operation_state(
            &op_id,
            "failed",
            "failed",
            None,
            Some(&res_json),
            Some(code),
            Some(msg),
            true,
        );
        let _ = db.raise_alert(
            ALERT_KEY_BACKUP_RESTORE_FAILED,
            "critical",
            "backup",
            &format!("备份 {} 恢复准备阶段失败 ({}): {}", backup_id, code, msg),
        );
        let _ = db.append_audit_log(
            &op.actor,
            "restore_backup",
            "backup",
            &backup_id,
            "failed",
            &op.request_id,
            0,
            &json!({"operation_id": op_id, "code": code, "error": msg, "db_committed": false})
                .to_string(),
        );
        let _ = fs::remove_dir_all(&journal_dir);
    };

    let _ = db.update_operation_state(&op_id, "validating", "preparing", None, None, None, None, false);

    // Re-validate preview binding INSIDE exclusive maintenance barrier to eliminate TOCTOU races
    let (preview_rec, backup_rec) =
        match validate_restore_preview_binding(&cfg, &db, &backup_id, &preview_id, Some(scope)) {
            Ok(v) => v,
            Err((_, code, msg)) => {
                fail_before_commit(&code, &msg);
                return db.get_operation(&op_id).ok().flatten().unwrap_or(op);
            }
        };

    // Stage & pre-validate backup package (including V5 staging migration & core candidate checks)
    let cfg_s = cfg.clone();
    let db_s = db.clone();
    let bid_s = backup_id.clone();
    let stage_res = tokio::task::spawn_blocking(move || {
        let (_, stage) = stage_verified_record(&cfg_s, &db_s, &bid_s)?;
        prepare_and_validate_staged_snapshot(&cfg_s, &db_s, &stage)?;
        Ok::<VerifiedStage, (StatusCode, String, String)>(stage)
    })
    .await;

    let stage = match stage_res {
        Ok(Ok(s)) => s,
        Ok(Err((_, code, msg))) => {
            fail_before_commit(&code, &msg);
            return db.get_operation(&op_id).ok().flatten().unwrap_or(op);
        }
        Err(e) => {
            fail_before_commit("RESTORE_STAGING_FAILED", &format!("暂存校验任务异常: {}", e));
            return db.get_operation(&op_id).ok().flatten().unwrap_or(op);
        }
    };

    // B08.4: Flush final collectible traffic stats inside the maintenance barrier before DB swap
    crate::collector::flush_before_restart(&cfg, &db, &coordinator).await;

    // Prepare restricted private journal directory & capture pre-restore DB + config rollback materials
    if let Err(e) = ensure_private_dir(&journal_dir) {
        fail_before_commit("RESTORE_JOURNAL_ERROR", &e);
        return db.get_operation(&op_id).ok().flatten().unwrap_or(op);
    }
    let pre_db_path = journal_dir.join("pre-restore.db");
    let db_snap = db.clone();
    let pre_db_clone = pre_db_path.clone();
    let snap_res = tokio::task::spawn_blocking(move || {
        snapshot_live_db_to_staging(&db_snap, &pre_db_clone)
    })
    .await;
    match snap_res {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            fail_before_commit("RESTORE_SNAPSHOT_FAILED", &e);
            return db.get_operation(&op_id).ok().flatten().unwrap_or(op);
        }
        Err(e) => {
            fail_before_commit(
                "RESTORE_SNAPSHOT_FAILED",
                &format!("捕获回退快照异常: {}", e),
            );
            return db.get_operation(&op_id).ok().flatten().unwrap_or(op);
        }
    }
    let pre_db_sha = match fs::read(&pre_db_path) {
        Ok(b) => sha256_bytes(&b),
        Err(e) => {
            fail_before_commit("RESTORE_SNAPSHOT_FAILED", &e.to_string());
            return db.get_operation(&op_id).ok().flatten().unwrap_or(op);
        }
    };

    let xray_live = Path::new(&cfg.xray_config_path);
    let prev_xray_existed = xray_live.exists();
    let prev_xray_path = if prev_xray_existed {
        let p = journal_dir.join("prev-xray.json");
        match fs::read(xray_live).and_then(|b| {
            write_private_file_atomic(&p, &b).map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))
        }) {
            Ok(()) => Some(p.to_string_lossy().to_string()),
            Err(e) => {
                fail_before_commit("RESTORE_SNAPSHOT_FAILED", &format!("保存先前 xray 配置失败: {}", e));
                return db.get_operation(&op_id).ok().flatten().unwrap_or(op);
            }
        }
    } else {
        None
    };

    let hy2_live = Path::new(&cfg.hysteria_config_path);
    let prev_hy2_existed = hy2_live.exists();
    let prev_hy2_path = if prev_hy2_existed {
        let p = journal_dir.join("prev-hy2.yaml");
        match fs::read(hy2_live).and_then(|b| {
            write_private_file_atomic(&p, &b).map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))
        }) {
            Ok(()) => Some(p.to_string_lossy().to_string()),
            Err(e) => {
                fail_before_commit("RESTORE_SNAPSHOT_FAILED", &format!("保存先前 hysteria2 配置失败: {}", e));
                return db.get_operation(&op_id).ok().flatten().unwrap_or(op);
            }
        }
    } else {
        None
    };

    let now = Utc::now().timestamp();
    let prev_data_epoch = db.get_data_epoch().unwrap_or(1);
    let include_stats = stage.package.manifest.include_stats;
    let candidate_tables = candidate_restore_tables(scope, include_stats);

    let mut journal = RestoreJournal {
        operation_id: op_id.clone(),
        backup_id: backup_rec.id.clone(),
        backup_sha256: backup_rec.sha256.clone(),
        preview_id: preview_rec.preview_id.clone(),
        scope: scope.as_str().to_string(),
        base_revision: preview_rec.base_revision,
        include_stats,
        actor: op.actor.clone(),
        request_id: op.request_id.clone(),
        phase: "committing".to_string(),
        pre_restore_db_path: pre_db_path.to_string_lossy().to_string(),
        pre_restore_db_sha256: pre_db_sha,
        prev_xray_path,
        prev_xray_existed,
        prev_hy2_path,
        prev_hy2_existed,
        restored_tables: candidate_tables.clone(),
        prev_data_epoch,
        new_data_epoch: prev_data_epoch,
        started_at: now,
        updated_at: now,
        last_error: None,
    };
    if let Err(e) = write_restore_journal(&journal_dir, &journal) {
        fail_before_commit("RESTORE_JOURNAL_ERROR", &e);
        return db.get_operation(&op_id).ok().flatten().unwrap_or(op);
    }

    // Step 1: Atomic DB restore transaction (commits data + `last_restore_committed_op_id` +
    // `operations.phase='db_committed'` in ONE SQLite tx; sessions are revoked only AFTER core verification succeeds!)
    let db_r = db.clone();
    let snap_p = stage.sqlite_path.clone();
    let cand_c = candidate_tables.clone();
    let op_id_marker = op_id.clone();
    let inject_tx = fault == RestoreFaultInjection::InjectDbTxFailure;
    let db_tx_res = tokio::task::spawn_blocking(move || {
        restore_tables_from_snapshot_scoped(
            &db_r,
            &snap_p,
            &cand_c,
            scope,
            true,
            true,
            true,
            false,
            inject_tx,
            Some(&op_id_marker),
        )
    })
    .await;

    let (restored_tables, new_data_epoch) = match db_tx_res {
        Ok(Ok((tables, _, new_epoch))) => (tables, new_epoch),
        Ok(Err(e)) => {
            fail_before_commit("RESTORE_DB_FAILED", &e);
            return db.get_operation(&op_id).ok().flatten().unwrap_or(op);
        }
        Err(e) => {
            fail_before_commit("RESTORE_DB_FAILED", &format!("数据库恢复任务异常: {}", e));
            return db.get_operation(&op_id).ok().flatten().unwrap_or(op);
        }
    };

    // Supervisor Check 005 crash window: process dies AFTER DB commit, BEFORE journal.json updates!
    if fault == RestoreFaultInjection::CrashAfterDbCommitBeforeJournalUpdate {
        return db.get_operation(&op_id).ok().flatten().unwrap_or(op);
    }

    journal.phase = "db_committed".to_string();
    journal.restored_tables = restored_tables.clone();
    journal.new_data_epoch = new_data_epoch;
    journal.updated_at = Utc::now().timestamp();
    let post_commit_journal_res = if fault == RestoreFaultInjection::FailPostCommitJournalWrite {
        Err("injected post-commit restore journal write failure".to_string())
    } else {
        write_restore_journal(&journal_dir, &journal)
    };
    if let Err(e) = post_commit_journal_res {
        let _ = rollback_restore_from_journal(
            &cfg,
            &db,
            &coordinator,
            &mut journal,
            &journal_dir,
            &format!("DB 提交后更新恢复 journal 失败: {}", e),
            RestoreFaultInjection::None,
        )
        .await;
        return db.get_operation(&op_id).ok().flatten().unwrap_or(op);
    }
    if let Err(e) = db.update_operation_state(
        &op_id,
        "applying",
        "db_committed",
        None,
        None,
        None,
        None,
        false,
    ) {
        let _ = rollback_restore_from_journal(
            &cfg,
            &db,
            &coordinator,
            &mut journal,
            &journal_dir,
            &format!("DB 提交后更新恢复任务状态失败: {}", e),
            RestoreFaultInjection::None,
        )
        .await;
        return db.get_operation(&op_id).ok().flatten().unwrap_or(op);
    }

    if fault == RestoreFaultInjection::CrashAfterDbCommit {
        return db.get_operation(&op_id).ok().flatten().unwrap_or(op);
    }

    // Step 2: Apply core configs while holding the exclusive maintenance barrier
    journal.phase = "applying_cores".to_string();
    journal.updated_at = Utc::now().timestamp();
    if let Err(e) = write_restore_journal(&journal_dir, &journal) {
        let _ = rollback_restore_from_journal(
            &cfg,
            &db,
            &coordinator,
            &mut journal,
            &journal_dir,
            &format!("进入核心应用阶段写 journal 失败: {}", e),
            RestoreFaultInjection::None,
        )
        .await;
        return db.get_operation(&op_id).ok().flatten().unwrap_or(op);
    }
    if let Err(e) = db.update_operation_state(
        &op_id,
        "applying",
        "applying_cores",
        None,
        None,
        None,
        None,
        false,
    ) {
        let _ = rollback_restore_from_journal(
            &cfg,
            &db,
            &coordinator,
            &mut journal,
            &journal_dir,
            &format!("进入核心应用阶段更新任务状态失败: {}", e),
            RestoreFaultInjection::None,
        )
        .await;
        return db.get_operation(&op_id).ok().flatten().unwrap_or(op);
    }

    if fault == RestoreFaultInjection::CrashDuringCoreApply {
        return db.get_operation(&op_id).ok().flatten().unwrap_or(op);
    }

    let outcome = coordinator
        .apply_from_db_unlocked(
            &cfg,
            &db,
            "api:backup_restore",
            &op.request_id,
            true,
            true,
        )
        .await;

    if !outcome.ok {
        let err_msg = outcome
            .error
            .clone()
            .unwrap_or_else(|| outcome.message.clone());
        let _ = rollback_restore_from_journal(
            &cfg,
            &db,
            &coordinator,
            &mut journal,
            &journal_dir,
            &err_msg,
            fault,
        )
        .await;
        return db.get_operation(&op_id).ok().flatten().unwrap_or(op);
    }

    // Step 3: Verification passed -> finalize, revoke all old admin sessions, consume preview, cleanup journal
    journal.phase = "verifying".to_string();
    journal.updated_at = Utc::now().timestamp();
    let _ = write_restore_journal(&journal_dir, &journal);
    let _ = db.update_operation_state(
        &op_id,
        "verifying",
        "verifying",
        Some(outcome.applied_revision),
        None,
        None,
        None,
        false,
    );

    let revoked_sessions = db.revoke_all_sessions().unwrap_or(0);
    let _ = mark_restore_preview_consumed(&db, &preview_rec.preview_id, Utc::now().timestamp());
    let _ = db.resolve_alert(ALERT_KEY_BACKUP_RESTORE_FAILED);

    let restored_counts = db
        .with_conn(|conn| collect_table_counts(conn))
        .unwrap_or_default();

    let result_val = json!({
        "ok": true,
        "backup_id": backup_rec.id,
        "scope": scope.as_str(),
        "status": "succeeded",
        "restored_tables": restored_tables,
        "restored_counts": restored_counts,
        "revoked_sessions": revoked_sessions,
        "sessions_invalidated": true,
        "include_stats": include_stats,
        "prev_data_epoch": prev_data_epoch,
        "new_data_epoch": new_data_epoch,
        "apply": outcome
    });

    journal.phase = "succeeded".to_string();
    journal.updated_at = Utc::now().timestamp();
    let _ = write_restore_journal(&journal_dir, &journal);
    // Cleanup private rollback materials after verified success (Sec 7)
    let _ = fs::remove_dir_all(&journal_dir);
    check_restore_journal_retention_alerts(&cfg, &db);

    let _ = db.append_audit_log(
        &op.actor,
        "restore_backup",
        "backup",
        &backup_rec.id,
        "ok",
        &op.request_id,
        outcome.target_version,
        &json!({
            "operation_id": op_id,
            "scope": scope.as_str(),
            "restored_tables": restored_tables,
            "revoked_sessions": revoked_sessions,
            "include_stats": include_stats,
            "prev_data_epoch": prev_data_epoch,
            "new_data_epoch": new_data_epoch,
            "apply_ok": true,
            "apply_status": outcome.status
        })
        .to_string(),
    );

    let _ = db.update_operation_state(
        &op_id,
        "succeeded",
        "succeeded",
        Some(outcome.applied_revision),
        Some(&result_val.to_string()),
        None,
        None,
        true,
    );

    db.get_operation(&op_id).ok().flatten().unwrap_or(op)
}

/// Startup interrupted-restore reconciler (B08.5 & B08-D).
/// Must run during server boot BEFORE serving normal write traffic.
/// Recovers any pending `backup_restore` operations or persisted journals under `{data_dir}/restore-journal/`
/// to a single explainable terminal state (`failed` / `rolled_back` / `degraded` / `succeeded`)
/// without EVER creating any business backup package.
#[allow(dead_code)]
pub async fn recover_pending_restore_operations(
    cfg: Arc<AppConfig>,
    db: Database,
    coordinator: ApplyCoordinator,
) -> Vec<String> {
    let (recovered, _) = recover_pending_restore_operations_report(cfg, db, coordinator).await;
    recovered
}

/// Detailed startup interrupted-restore reconciler (B08.5 & Supervisor Check 005).
/// Returns `(recovered_or_processed_ids, degraded_ids)`.
/// NEVER unconditionally marks `coordinator.set_recovery_completed(true)` — the caller
/// (`main::run_startup_recovery`) combines all recoverers and enforces restricted mode
/// whenever any degraded operation remains unresolved.
pub async fn recover_pending_restore_operations_report(
    cfg: Arc<AppConfig>,
    db: Database,
    coordinator: ApplyCoordinator,
) -> (Vec<String>, Vec<String>) {
    let _barrier = coordinator.acquire().await;
    let mut recovered_ids: Vec<String> = Vec::new();
    let mut degraded_ids: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    // 1. Collect pending `backup_restore` operations from DB
    let mut pending_ops: Vec<(String, Option<OperationRecord>, Option<(PathBuf, RestoreJournal)>)> =
        Vec::new();
    if let Ok(ops) = db.list_pending_operations() {
        for op in ops {
            if op.kind == "backup_restore" {
                let jdir = restore_journal_dir(&cfg, &op.id);
                let jfile = jdir.join("journal.json");
                let journal = read_restore_journal(&jfile).ok().map(|j| (jdir, j));
                seen.insert(op.id.clone());
                pending_ops.push((op.id.clone(), Some(op), journal));
            }
        }
    }

    // 2. Also scan `{data_dir}/restore-journal/*/journal.json` in case DB/journal diverged across crash
    let root = restore_journal_root(&cfg);
    if let Ok(entries) = fs::read_dir(&root) {
        for entry in entries.flatten() {
            let jdir = entry.path();
            if !jdir.is_dir() {
                continue;
            }
            let jfile = jdir.join("journal.json");
            let Ok(journal) = read_restore_journal(&jfile) else {
                continue;
            };
            let is_terminal = matches!(
                journal.phase.as_str(),
                "succeeded" | "rolled_back" | "degraded" | "failed"
            );
            if !is_terminal && seen.insert(journal.operation_id.clone()) {
                let db_op = db.get_operation(&journal.operation_id).ok().flatten();
                pending_ops.push((journal.operation_id.clone(), db_op, Some((jdir, journal))));
            }
        }
    }

    // 3. Deterministically drive each interrupted restore operation to a single explainable terminal state
    for (op_id, db_op, journal_opt) in pending_ops {
        match journal_opt {
            Some((jdir, mut journal)) => {
                // Ensure an `operations` row exists so recovery outcome is queryable
                if db_op.is_none() {
                    let now = Utc::now().timestamp();
                    let _ = db.create_operation(&OperationRecord {
                        id: op_id.clone(),
                        kind: "backup_restore".into(),
                        status: "rolling_back".into(),
                        phase: journal.phase.clone(),
                        actor: journal.actor.clone(),
                        request_id: journal.request_id.clone(),
                        idempotency_key: String::new(),
                        desired_revision: journal.base_revision,
                        applied_revision: 0,
                        target_summary: format!("backup={} scope={}", journal.backup_id, journal.scope),
                        journal_path: jdir.join("journal.json").to_string_lossy().to_string(),
                        payload_json: json!({
                            "backup_id": journal.backup_id,
                            "preview_id": journal.preview_id,
                            "scope": journal.scope
                        })
                        .to_string(),
                        result_json: "{}".into(),
                        error_code: String::new(),
                        error_message: String::new(),
                        created_at: journal.started_at,
                        updated_at: now,
                        finished_at: 0,
                        version: 1,
                    });
                }

                // Supervisor Check 005: NEVER decide "DB untouched" from stale journal phase alone!
                // Always verify actual in-DB commit marker, data_epoch advancement, and operation phase.
                let db_committed = db
                    .get_setting("last_restore_committed_op_id")
                    .ok()
                    .flatten()
                    .as_deref()
                    == Some(op_id.as_str())
                    || db.get_data_epoch().unwrap_or(0) > journal.prev_data_epoch
                    || db_op
                        .as_ref()
                        .map(|o| {
                            matches!(
                                o.phase.as_str(),
                                "db_committed" | "applying_cores" | "rolling_back" | "verifying"
                            )
                        })
                        .unwrap_or(false);

                match journal.phase.as_str() {
                    "preparing" | "committing" if !db_committed => {
                        let msg = "恢复任务在提交数据库前因进程中断终止（已核对 DB 未提交业务数据）";
                        let _ = db.update_operation_state(
                            &op_id,
                            "failed",
                            "failed",
                            None,
                            Some(&json!({"ok": false, "interrupted_phase": journal.phase, "db_committed": false}).to_string()),
                            Some("INTERRUPTED_BEFORE_COMMIT"),
                            Some(msg),
                            true,
                        );
                        let _ = fs::remove_dir_all(&jdir);
                    }
                    "preparing" | "committing" | "db_committed" | "applying_cores" | "rolling_back" => {
                        let reason = format!(
                            "启动恢复检测到恢复任务在 {} 阶段中断（DB 已提交={}），执行确定性全量回退",
                            journal.phase, db_committed
                        );
                        let (final_status, _) = rollback_restore_from_journal(
                            &cfg,
                            &db,
                            &coordinator,
                            &mut journal,
                            &jdir,
                            &reason,
                            RestoreFaultInjection::None,
                        )
                        .await;
                        if final_status == "degraded" {
                            degraded_ids.push(op_id.clone());
                        }
                    }
                    "verifying" => {
                        let revoked = db.revoke_all_sessions().unwrap_or(0);
                        let _ = mark_restore_preview_consumed(
                            &db,
                            &journal.preview_id,
                            Utc::now().timestamp(),
                        );
                        let _ = db.resolve_alert(ALERT_KEY_BACKUP_RESTORE_FAILED);
                        let _ = fs::remove_dir_all(&jdir);
                        let _ = db.update_operation_state(
                            &op_id,
                            "succeeded",
                            "succeeded",
                            None,
                            Some(&json!({
                                "ok": true,
                                "recovered_from_phase": "verifying",
                                "revoked_sessions": revoked,
                                "sessions_invalidated": true
                            }).to_string()),
                            None,
                            None,
                            true,
                        );
                    }
                    _ => {}
                }
                recovered_ids.push(op_id);
            }
            None => {
                if let Some(op) = db_op {
                    let db_committed_marker = db
                        .get_setting("last_restore_committed_op_id")
                        .ok()
                        .flatten()
                        .as_deref()
                        == Some(op_id.as_str());
                    if !db_committed_marker
                        && (op.phase == "preparing" || op.status == "queued" || op.status == "validating")
                    {
                        let _ = db.update_operation_state(
                            &op_id,
                            "failed",
                            "failed",
                            None,
                            Some(&json!({"ok": false, "interrupted_phase": op.phase, "db_committed": false}).to_string()),
                            Some("INTERRUPTED_BEFORE_COMMIT"),
                            Some("恢复任务在启动提交前中断，请重新发起"),
                            true,
                        );
                    } else {
                        let msg = format!(
                            "恢复任务 {} 在阶段 {} 中断（db_committed={}）且缺少或损坏私有 journal 回退材料",
                            op_id, op.phase, db_committed_marker
                        );
                        let _ = db.update_operation_state(
                            &op_id,
                            "degraded",
                            "degraded",
                            None,
                            Some(&json!({"ok": false, "missing_journal": true, "db_committed": db_committed_marker}).to_string()),
                            Some("RESTORE_JOURNAL_MISSING"),
                            Some(&msg),
                            true,
                        );
                        let _ = db.raise_alert(
                            ALERT_KEY_BACKUP_RESTORE_FAILED,
                            "critical",
                            "backup",
                            &msg,
                        );
                        degraded_ids.push(op_id.clone());
                    }
                    recovered_ids.push(op_id);
                }
            }
        }
    }

    check_restore_journal_retention_alerts(&cfg, &db);
    (recovered_ids, degraded_ids)
}

pub fn delete_backup_by_id(cfg: &AppConfig, db: &Database, id: &str) -> Result<bool, String> {
    let Some(rec) = find_backup_record(db, id)? else {
        return Ok(false);
    };
    if is_safe_filename(&rec.filename) {
        let p = backups_dir(cfg).join(&rec.filename);
        if p.exists() {
            fs::remove_file(&p).map_err(|e| format!("删除备份文件 {} 失败: {}", p.display(), e))?;
        }
    }
    db.with_conn(|conn| {
        let n = conn
            .execute("DELETE FROM backup_records WHERE id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        Ok(n > 0)
    })
}

// ============================================================================
// OPS-01 — Core Runtime Diagnostics & Sanitized Diagnostics Bundle
// ============================================================================

fn config_sync_summary_local(db: &Database) -> Value {
    let latest = db.get_latest_config_version().ok().flatten();
    let applied = db.get_applied_config_version().ok().flatten();
    let target_version = latest.as_ref().map(|r| r.version).unwrap_or(0);
    let applied_version = applied.as_ref().map(|r| r.version).unwrap_or(0);
    let status = latest
        .as_ref()
        .map(|l| l.status.clone())
        .unwrap_or_else(|| "synced".to_string());
    let last_error = latest
        .as_ref()
        .filter(|l| l.status != "applied")
        .map(|l| l.error_message.clone())
        .unwrap_or_default();
    let last_applied_at = applied.as_ref().map(|a| a.applied_at).unwrap_or(0);
    json!({
        "target_version": target_version,
        "applied_version": applied_version,
        "pending": target_version > applied_version,
        "status": status,
        "last_error": last_error,
        "last_applied_at": last_applied_at
    })
}

/// Comprehensive health & dependency diagnostics (can also be called during startup).
pub fn run_diagnostics(
    cfg: &AppConfig,
    db: &Database,
    telemetry: &LiveTelemetry,
) -> DiagnosticsReport {
    let cores_raw: Vec<CoreStatus> = get_core_statuses(cfg);
    let mut cores = Vec::new();
    let mut checks = Vec::new();

    for c in &cores_raw {
        let (bin_path, api_addr) = if c.service == "xray" {
            (&cfg.xray_bin, &cfg.xray_api_addr)
        } else {
            (&cfg.hysteria_bin, &cfg.hysteria_stats_addr)
        };
        let (bin_exists, bin_exec, _) = file_mode_info(Path::new(bin_path));
        let cfg_path = Path::new(&c.config_path);
        let cfg_exists = cfg_path.exists();
        let (cfg_mode_ok, cfg_mode_msg, cfg_mode_octal) = if cfg_exists {
            check_private_mode(cfg_path, false)
        } else {
            (false, format!("配置文件不存在: {}", c.config_path), None)
        };

        cores.push(CoreDiagItem {
            name: c.name.clone(),
            service: c.service.clone(),
            binary_path: bin_path.clone(),
            binary_exists: bin_exists,
            binary_executable: bin_exec,
            version: c.version.clone(),
            active: c.active,
            state_text: c.state_text.clone(),
            pid: c.pid,
            config_path: c.config_path.clone(),
            config_exists: cfg_exists,
            config_mode_ok: cfg_mode_ok,
            config_mode_octal: cfg_mode_octal.clone(),
            api_addr: api_addr.clone(),
            api_reachable: c.api_reachable,
        });

        // Binary check
        let bin_status = if cfg.dry_run {
            "skipped"
        } else if bin_exists && bin_exec {
            "pass"
        } else {
            "fail"
        };
        checks.push(DiagCheckItem {
            name: format!("{}_binary", c.service),
            status: bin_status.to_string(),
            message: if cfg.dry_run {
                format!("dry-run 模式跳过二进制检查 ({})", bin_path)
            } else if bin_exists && bin_exec {
                format!("{} 存在且可执行 ({})", bin_path, c.version)
            } else {
                format!("{} 缺失或不可执行", bin_path)
            },
            detail: Some(json!({ "path": bin_path, "exists": bin_exists, "executable": bin_exec })),
        });

        // Config file 0600 check
        let cfg_status = if cfg.dry_run && !cfg_exists {
            "skipped"
        } else if cfg_exists && cfg_mode_ok {
            "pass"
        } else if cfg_exists {
            "warn"
        } else {
            "fail"
        };
        checks.push(DiagCheckItem {
            name: format!("{}_config_permissions", c.service),
            status: cfg_status.to_string(),
            message: cfg_mode_msg,
            detail: Some(json!({
                "path": c.config_path,
                "exists": cfg_exists,
                "mode": cfg_mode_octal
            })),
        });

        // API/Stats endpoint check (uses strict PID-owned + protocol-aware reachability from probe_core)
        let ep_ok = if cfg.dry_run {
            true
        } else {
            c.api_reachable
        };
        checks.push(DiagCheckItem {
            name: format!("{}_stats_endpoint", c.service),
            status: if cfg.dry_run {
                "skipped"
            } else if ep_ok {
                "pass"
            } else {
                "fail"
            }
            .to_string(),
            message: if cfg.dry_run {
                format!("dry-run 模式跳过统计端点连通检查 ({})", api_addr)
            } else if ep_ok {
                format!("统计/控制端点 {} 可达", api_addr)
            } else {
                format!("统计/控制端点 {} 不可达", api_addr)
            },
            detail: Some(json!({ "addr": api_addr, "reachable": ep_ok })),
        });
    }

    // Data dir & DB file permissions
    let (data_ok, data_msg, data_mode) = check_private_mode(Path::new(&cfg.data_dir), true);
    checks.push(DiagCheckItem {
        name: "data_dir_permissions".to_string(),
        status: if cfg.dry_run && !Path::new(&cfg.data_dir).exists() {
            "skipped"
        } else if data_ok {
            "pass"
        } else {
            "warn"
        }
        .to_string(),
        message: data_msg,
        detail: Some(json!({ "path": cfg.data_dir, "mode": data_mode })),
    });

    if cfg.db_path != ":memory:" {
        let (db_perm_ok, db_perm_msg, db_mode) = check_private_mode(Path::new(&cfg.db_path), false);
        checks.push(DiagCheckItem {
            name: "db_file_permissions".to_string(),
            status: if db_perm_ok { "pass" } else { "warn" }.to_string(),
            message: db_perm_msg,
            detail: Some(json!({ "path": cfg.db_path, "mode": db_mode })),
        });
    }

    // TLS cert readability & keypair match
    let cert_check_item = if cfg.dry_run
        && !Path::new(&cfg.cert_fullchain_path).exists()
        && !Path::new(&cfg.cert_privkey_path).exists()
    {
        DiagCheckItem {
            name: "tls_certificate".to_string(),
            status: "skipped".to_string(),
            message: "dry-run 模式跳过 TLS 证书文件检查".to_string(),
            detail: Some(json!({
                "cert_path": cfg.cert_fullchain_path,
                "key_path": cfg.cert_privkey_path
            })),
        }
    } else {
        match verify_tls_cert_and_key(&cfg.cert_fullchain_path, &cfg.cert_privkey_path) {
            Ok(()) => {
                let info = read_cert_info(&cfg.cert_fullchain_path);
                let days = info.as_ref().map(|i| i.days_remaining).unwrap_or(-1);
                let status = if days >= 0 && days <= CERT_CRITICAL_DAYS {
                    "fail"
                } else if days >= 0 && days <= CERT_WARN_DAYS {
                    "warn"
                } else {
                    "pass"
                };
                DiagCheckItem {
                    name: "tls_certificate".to_string(),
                    status: status.to_string(),
                    message: if days >= 0 {
                        format!("TLS 证书与私钥匹配，剩余有效期 {} 天", days)
                    } else {
                        "TLS 证书与私钥匹配".to_string()
                    },
                    detail: Some(json!({
                        "cert_path": cfg.cert_fullchain_path,
                        "days_remaining": days,
                        "not_after": info.map(|i| i.not_after)
                    })),
                }
            }
            Err(ve) => DiagCheckItem {
                name: "tls_certificate".to_string(),
                status: "fail".to_string(),
                message: ve.message,
                detail: Some(json!({
                    "code": ve.code,
                    "cert_path": cfg.cert_fullchain_path,
                    "key_path": cfg.cert_privkey_path
                })),
            },
        }
    };
    checks.push(cert_check_item);

    // SQLite PRAGMA integrity_check & table summary
    let (integrity_ok, integrity_detail, table_counts) = db
        .with_conn(|conn| {
            let ic = check_sqlite_integrity(conn)?;
            let counts = collect_table_counts(conn)?;
            Ok((ic == "ok", ic, counts))
        })
        .unwrap_or_else(|e| (false, e, BTreeMap::new()));
    checks.push(DiagCheckItem {
        name: "sqlite_integrity".to_string(),
        status: if integrity_ok { "pass" } else { "fail" }.to_string(),
        message: if integrity_ok {
            "SQLite PRAGMA integrity_check 通过 (ok)".to_string()
        } else {
            format!("SQLite 完整性异常: {}", integrity_detail)
        },
        detail: Some(json!({ "integrity_check": integrity_detail })),
    });

    // Listen port conflict check among enabled inbounds
    let inbounds = db.list_inbounds().unwrap_or_default();
    let mut seen_ports: HashMap<(String, u16), String> = HashMap::new();
    let mut port_conflicts = Vec::new();
    let protected: HashSet<u16> = cfg.all_protected_ports().into_iter().collect();
    for ib in &inbounds {
        if !ib.enabled {
            continue;
        }
        let transport = protocol_transport(&ib.protocol).unwrap_or("tcp").to_string();
        if let Some(prev_tag) = seen_ports.insert((transport.clone(), ib.port), ib.tag.clone()) {
            port_conflicts.push(format!(
                "端口冲突: {}/{} 被入站 {} 与 {} 重复占用",
                transport, ib.port, prev_tag, ib.tag
            ));
        }
        if protected.contains(&ib.port) {
            port_conflicts.push(format!(
                "端口冲突: 入站 {} 端口 {} 与受保护管理/统计端口冲突",
                ib.tag, ib.port
            ));
        }
    }
    checks.push(DiagCheckItem {
        name: "listen_conflicts".to_string(),
        status: if port_conflicts.is_empty() {
            "pass"
        } else {
            "fail"
        }
        .to_string(),
        message: if port_conflicts.is_empty() {
            format!("已启用入站无端口冲突（共 {} 个入站）", inbounds.len())
        } else {
            port_conflicts.join("; ")
        },
        detail: Some(json!({ "conflicts": port_conflicts })),
    });

    // Config sync check
    let sync = config_sync_summary_local(db);
    let sync_status_str = sync["status"].as_str().unwrap_or("synced");
    let sync_pending = sync["pending"].as_bool().unwrap_or(false);
    checks.push(DiagCheckItem {
        name: "config_sync".to_string(),
        status: if sync_status_str == "failed" || sync_status_str == "rolled_back" {
            "fail"
        } else if sync_pending {
            "warn"
        } else {
            "pass"
        }
        .to_string(),
        message: format!(
            "配置同步状态: {} (target=v{}, applied=v{})",
            sync_status_str,
            sync["target_version"].as_i64().unwrap_or(0),
            sync["applied_version"].as_i64().unwrap_or(0)
        ),
        detail: Some(sync.clone()),
    });

    // Collector health check
    let snap = telemetry.snapshot();
    let recent_gaps = db.list_collector_gaps(10).unwrap_or_default();
    let open_gaps = recent_gaps.iter().filter(|g| g.ended_at == 0).count();
    checks.push(DiagCheckItem {
        name: "collector_health".to_string(),
        status: if snap.collector_degraded || open_gaps > 0 {
            "warn"
        } else {
            "pass"
        }
        .to_string(),
        message: if snap.collector_degraded {
            format!("采集器处于降级状态（未关闭缺口 {} 个）", open_gaps)
        } else {
            format!(
                "采集器健康（固定周期 {} 秒）",
                if snap.poll_interval_secs > 0 {
                    snap.poll_interval_secs
                } else {
                    crate::collector::COLLECTION_INTERVAL_SECS
                }
            )
        },
        detail: Some(json!({
            "poll_interval_secs": snap.poll_interval_secs,
            "degraded": snap.collector_degraded,
            "open_gaps": open_gaps
        })),
    });

    let has_fail = checks.iter().any(|c| c.status == "fail");
    let has_warn = checks.iter().any(|c| c.status == "warn");
    let overall_status = if has_fail {
        "unhealthy"
    } else if has_warn {
        "degraded"
    } else {
        "healthy"
    }
    .to_string();

    let schema_version = db.schema_version().unwrap_or(0);
    DiagnosticsReport {
        generated_at: Utc::now().to_rfc3339(),
        overall_status,
        dry_run: cfg.dry_run,
        schema_version,
        cores,
        checks,
        config_sync: sync,
        collector: json!({
            "interval_secs": if snap.poll_interval_secs > 0 {
                snap.poll_interval_secs
            } else {
                crate::collector::COLLECTION_INTERVAL_SECS
            },
            "degraded": snap.collector_degraded,
            "sources": snap.sources,
            "recent_gaps": recent_gaps
        }),
        database: json!({
            "path": cfg.db_path,
            "integrity_ok": integrity_ok,
            "integrity_detail": integrity_detail,
            "schema_version": schema_version,
            "table_counts": table_counts
        }),
    }
}

fn collect_known_secrets(cfg: &AppConfig, db: &Database) -> Vec<String> {
    let mut secrets: Vec<String> = Vec::new();
    let mut push_secret = |s: &str| {
        let t = s.trim();
        if t.len() >= 4 {
            secrets.push(t.to_string());
        }
    };

    if let Ok(Some(hash)) = db.get_setting("admin_password_hash") {
        push_secret(&hash);
    }
    if let Ok(Some(ws)) = db.get_setting("webhook_secret") {
        push_secret(&ws);
    }
    if !cfg.admin_base_path.trim().is_empty() {
        push_secret(&cfg.admin_base_path);
    }
    if cfg.raw_prefix.trim().len() > 6 && cfg.raw_prefix != "/sub/" {
        push_secret(&cfg.raw_prefix);
    }
    if cfg.clash_prefix.trim().len() > 8 && cfg.clash_prefix != "/clash/" {
        push_secret(&cfg.clash_prefix);
    }

    if let Ok(users) = db.list_users() {
        for u in users {
            push_secret(&u.sub_token);
            push_secret(&u.vless_uuid);
            push_secret(&u.hy2_password);
        }
    }
    if let Ok(clients) = db.list_clients(true) {
        for c in clients {
            push_secret(&c.sub_token);
            push_secret(&c.vless_uuid);
            push_secret(&c.hy2_password);
        }
    }
    if let Ok(inbounds) = db.list_inbounds() {
        for ib in inbounds {
            if let Ok(v) = serde_json::from_str::<Value>(&ib.settings_json) {
                for key in ["private_key", "privateKey", "stats_secret", "secret", "password"] {
                    if let Some(s) = v.get(key).and_then(|x| x.as_str()) {
                        push_secret(s);
                    }
                }
            }
        }
    }
    // Also grab raw session hashes so they can never appear
    let _ = db.with_conn(|conn| {
        if let Ok(mut stmt) = conn.prepare("SELECT token_hash FROM sessions") {
            if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
                for r in rows.flatten() {
                    if r.len() >= 8 {
                        secrets.push(r);
                    }
                }
            }
        }
        Ok(())
    });

    // Sort longest-first to avoid partial replacement artifacts
    secrets.sort_by(|a, b| b.len().cmp(&a.len()));
    secrets.dedup();
    secrets
}

fn is_sensitive_key(key: &str) -> bool {
    let low = key.to_ascii_lowercase();
    low.contains("private_key")
        || low.contains("privatekey")
        || low.contains("privkey")
        || low.contains("password")
        || low.contains("passphrase")
        || low.contains("secret")
        || low.contains("token")
        || low.contains("session")
        || low.contains("cookie")
        || low.contains("authorization")
        || low.contains("uuid")
        || low.contains("api_key")
        || low.contains("hmac")
}

fn scrub_string(input: &str, secrets: &[String]) -> String {
    let mut out = sanitize_log_line(input);
    for sec in secrets {
        if !sec.is_empty() && out.contains(sec.as_str()) {
            out = out.replace(sec.as_str(), "[redacted]");
        }
    }
    out
}

fn sanitize_json_value(val: &mut Value, secrets: &[String]) {
    match val {
        Value::String(s) => {
            *s = scrub_string(s, secrets);
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                sanitize_json_value(item, secrets);
            }
        }
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if is_sensitive_key(k) {
                    *v = Value::String("[redacted]".to_string());
                } else {
                    sanitize_json_value(v, secrets);
                }
            }
        }
        _ => {}
    }
}

fn list_recent_audit_logs(db: &Database, limit: usize) -> Vec<AuditLogRecord> {
    db.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT id, ts, actor, action, object_type, object_id, result, request_id, config_version, detail_json
                 FROM audit_logs ORDER BY id DESC LIMIT ?1",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![limit as i64], |r| {
                Ok(AuditLogRecord {
                    id: r.get(0)?,
                    ts: r.get(1)?,
                    actor: r.get(2)?,
                    action: r.get(3)?,
                    object_type: r.get(4)?,
                    object_id: r.get(5)?,
                    result: r.get(6)?,
                    request_id: r.get(7)?,
                    config_version: r.get(8)?,
                    detail_json: r.get(9)?,
                })
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| e.to_string())?);
        }
        Ok(out)
    })
    .unwrap_or_default()
}

/// Build a strictly sanitized diagnostics bundle JSON (`OPS-01`).
/// Guaranteed NEVER to include private keys, passwords, UUIDs, tokens, sessions, or stats_secret.
pub fn build_sanitized_diagnostics_bundle(
    cfg: &AppConfig,
    db: &Database,
    telemetry: &LiveTelemetry,
) -> Value {
    let secrets = collect_known_secrets(cfg, db);
    let diag = run_diagnostics(cfg, db, telemetry);
    let now = Utc::now().timestamp();

    // Sanitized inbound structural summary (never includes private_key / stats_secret)
    let inbounds = db.list_inbounds().unwrap_or_default();
    let sanitized_inbounds: Vec<Value> = inbounds
        .iter()
        .map(|ib| {
            let mut settings_val: Value =
                serde_json::from_str(&ib.settings_json).unwrap_or_else(|_| json!({}));
            sanitize_json_value(&mut settings_val, &secrets);
            json!({
                "id": ib.id,
                "tag": ib.tag,
                "remark": ib.remark,
                "protocol": ib.protocol,
                "listen": ib.listen,
                "port": ib.port,
                "enabled": ib.enabled,
                "version": ib.version,
                "total_up": ib.total_up,
                "total_down": ib.total_down,
                "settings_sanitized": settings_val
            })
        })
        .collect();

    // Sanitized user aggregate + structural rows (ZERO credentials/tokens/UUIDs/passwords)
    let users = db.list_users().unwrap_or_default();
    let grants = db.list_all_grants().unwrap_or_default();
    let active_users = users.iter().filter(|u| u.is_active(now)).count();
    let expired_users = users.iter().filter(|u| u.is_expired(now)).count();
    let over_quota_users = users.iter().filter(|u| u.is_over_quota()).count();
    let disabled_users = users.iter().filter(|u| !u.enabled).count();
    let user_rows: Vec<Value> = users
        .iter()
        .map(|u| {
            json!({
                "id": u.id,
                "enabled": u.enabled,
                "active": u.is_active(now),
                "quota_bytes": u.quota_bytes,
                "used_bytes": u.used_bytes(),
                "expire_at": u.expire_at,
                "auto_reset_enabled": u.auto_reset_enabled,
                "reset_day": u.reset_day,
                "granted_inbound_count": grants.get(&u.id).map(|v| v.len()).unwrap_or(0)
            })
        })
        .collect();

    // Recent config versions metadata ONLY (never includes snapshot_json!)
    let config_versions: Vec<Value> = db
        .list_config_versions(20)
        .unwrap_or_default()
        .into_iter()
        .map(|v| {
            json!({
                "version": v.version,
                "status": v.status,
                "error_message": scrub_string(&v.error_message, &secrets),
                "trigger_source": v.trigger_source,
                "request_id": v.request_id,
                "created_at": v.created_at,
                "applied_at": v.applied_at,
                "xray_hash_prefix": &v.xray_hash[..v.xray_hash.len().min(12)],
                "hy2_hash_prefix": &v.hy2_hash[..v.hy2_hash.len().min(12)]
            })
        })
        .collect();

    // Alerts
    let alerts = db.list_alerts(false).unwrap_or_default();

    // Audit summary (recent 50, scrubbed)
    let recent_audits = list_recent_audit_logs(db, 50);
    let mut action_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut audit_items = Vec::new();
    for a in recent_audits {
        *action_counts.entry(a.action.clone()).or_insert(0) += 1;
        let detail_val = serde_json::from_str::<Value>(&a.detail_json)
            .map(|mut v| {
                sanitize_json_value(&mut v, &secrets);
                v
            })
            .unwrap_or_else(|_| Value::String(scrub_string(&a.detail_json, &secrets)));
        audit_items.push(json!({
            "id": a.id,
            "ts": a.ts,
            "actor": a.actor,
            "action": a.action,
            "object_type": a.object_type,
            "object_id": scrub_string(&a.object_id, &secrets),
            "result": a.result,
            "request_id": a.request_id,
            "config_version": a.config_version,
            "detail": detail_val
        }));
    }

    // Sanitized logs (30 lines per service)
    let mut service_logs = serde_json::Map::new();
    for svc in ["nodepulse", "xray", "hysteria-server"] {
        let lines = read_sanitized_logs(cfg, svc, 30)
            .unwrap_or_default()
            .into_iter()
            .map(|l| scrub_string(&l, &secrets))
            .collect::<Vec<_>>();
        service_logs.insert(svc.to_string(), json!(lines));
    }

    let active_rule_tpl = db.get_active_rule_template().ok().flatten().map(|r| {
        json!({
            "version": r.version,
            "name": r.name,
            "status": r.status,
            "checksum_prefix": &r.checksum[..r.checksum.len().min(12)],
            "created_at": r.created_at
        })
    });

    let latest_cert = list_recent_cert_checks(db, 1).ok().and_then(|v| v.into_iter().next());

    let mut bundle = json!({
        "bundle_version": 1,
        "sanitized": true,
        "generated_at": Utc::now().to_rfc3339(),
        "build": build_info(),
        "diagnostics": diag,
        "config_structure": {
            "app_config": {
                "public_host": cfg.public_host,
                "public_sub_port": cfg.public_sub_port,
                "region_label": cfg.region_label,
                "sub_listen": cfg.sub_listen,
                "admin_listen": cfg.admin_listen,
                "admin_base_path": "[redacted]",
                "raw_prefix": "[redacted]",
                "clash_prefix": "[redacted]",
                "xray_bin": cfg.xray_bin,
                "xray_config_path": cfg.xray_config_path,
                "xray_api_addr": cfg.xray_api_addr,
                "hysteria_bin": cfg.hysteria_bin,
                "hysteria_config_path": cfg.hysteria_config_path,
                "hysteria_stats_addr": cfg.hysteria_stats_addr,
                "cert_fullchain_path": cfg.cert_fullchain_path,
                "business_tz_offset_secs": cfg.business_tz_offset_secs,
                "protected_ports": cfg.all_protected_ports(),
                "trusted_proxies": cfg.trusted_proxies,
                "dry_run": cfg.dry_run
            },
            "inbounds": sanitized_inbounds,
            "users_summary": {
                "total": users.len(),
                "active": active_users,
                "disabled": disabled_users,
                "expired": expired_users,
                "over_quota": over_quota_users,
                "items": user_rows
            },
            "active_rule_template": active_rule_tpl
        },
        "recent_errors": {
            "alerts": alerts,
            "config_versions": config_versions,
            "service_logs": service_logs
        },
        "audit_summary": {
            "action_counts": action_counts,
            "recent_entries": audit_items
        },
        "latest_cert_check": latest_cert
    });

    // Final defense-in-depth pass across the entire JSON tree
    sanitize_json_value(&mut bundle, &secrets);
    bundle
}

// ============================================================================
// OPS-02 — Certificate Lifecycle Inspection & Real TLS Handshake Validation
// ============================================================================

/// Parse OpenSSL `notAfter` format (e.g. `"Nov  5 12:00:00 2026 GMT"` or `"Nov 25 12:00:00 2026 GMT"`)
/// into Unix timestamp seconds without shelling out to `date`.
pub fn parse_openssl_not_after_ts(not_after: &str) -> Option<i64> {
    let normalized = not_after
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    for fmt in ["%b %d %H:%M:%S %Y GMT", "%b %d %H:%M:%S %Y UTC"] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(&normalized, fmt) {
            return Some(DateTime::<Utc>::from_naive_utc_and_offset(ndt, Utc).timestamp());
        }
    }
    None
}

/// RFC 6125 style hostname matching against certificate CN and DNS SANs (supports single-label wildcard `*.example.com`).
pub fn domain_matches_cert(expected_host: &str, subject: &str, sans: &[String]) -> bool {
    let target = expected_host.trim().trim_end_matches('.').to_ascii_lowercase();
    if target.is_empty() {
        return false;
    }

    let mut candidates: Vec<String> = sans
        .iter()
        .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    // Only fall back to CN when SAN list is empty (modern X.509 prefers SAN, but allow CN if SAN absent)
    if candidates.is_empty() {
        if let Some(cn) = extract_cn_from_subject(subject) {
            candidates.push(cn.trim_end_matches('.').to_ascii_lowercase());
        }
    }

    for pattern in candidates {
        if pattern == target {
            return true;
        }
        if let Some(suffix) = pattern.strip_prefix("*.") {
            // Wildcard matches exactly one leftmost label: *.example.com matches a.example.com,
            // NOT example.com and NOT a.b.example.com
            if let Some(rest) = target.strip_suffix(suffix) {
                if let Some(label) = rest.strip_suffix('.') {
                    if !label.is_empty() && !label.contains('.') {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn extract_cn_from_subject(subject: &str) -> Option<String> {
    for part in subject.split([',', '/']) {
        let p = part.trim();
        if let Some(rest) = p
            .strip_prefix("CN=")
            .or_else(|| p.strip_prefix("CN ="))
            .or_else(|| p.strip_prefix("cn="))
        {
            let v = rest.trim();
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn parse_san_dns_entries(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        if !line.contains("DNS:") {
            continue;
        }
        for token in line.split(',') {
            let trimmed = token.trim();
            if let Some(dns) = trimmed.strip_prefix("DNS:") {
                let host = dns.trim().to_string();
                if !host.is_empty() && !out.contains(&host) {
                    out.push(host);
                }
            }
        }
    }
    out
}

#[derive(Debug, Clone)]
struct ParsedCertDetails {
    subject: String,
    san: Vec<String>,
    not_after: String,
    days_remaining: i64,
    sha256_fingerprint: String,
}

/// Normalize any X.509 SHA-256 fingerprint string (with or without `SHA256 Fingerprint=` prefix / colons)
/// to a lowercase 64-char hex string.
pub fn normalize_cert_fingerprint(raw: &str) -> String {
    let stripped = raw
        .trim()
        .strip_prefix("SHA256 Fingerprint=")
        .or_else(|| raw.trim().strip_prefix("sha256 Fingerprint="))
        .unwrap_or(raw.trim());
    stripped
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Compute the true X.509 SHA-256 fingerprint of the first (leaf) certificate in a PEM bundle
/// by Base64-decoding its DER bytes and hashing with SHA-256 (100% equivalent to `openssl x509 -fingerprint -sha256`).
pub fn extract_pem_leaf_sha256_fingerprint(pem_text: &str) -> Option<String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let start = pem_text.find(BEGIN)? + BEGIN.len();
    let end_rel = pem_text[start..].find(END)?;
    let b64: String = pem_text[start..start + end_rel]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if b64.is_empty() {
        return None;
    }
    let der = BASE64_STANDARD.decode(&b64).ok()?;
    Some(sha256_bytes(&der))
}

pub fn read_disk_cert_fingerprint(cert_path: &str) -> Option<String> {
    let pem = fs::read_to_string(cert_path).ok()?;
    extract_pem_leaf_sha256_fingerprint(&pem)
}

pub fn effective_cert_warn_days(db: &Database) -> i64 {
    db.get_setting("cert_warn_days")
        .ok()
        .flatten()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .map(|v| v.clamp(1, 90))
        .unwrap_or(CERT_WARN_DAYS)
}

pub fn effective_cert_critical_days(db: &Database) -> i64 {
    let warn = effective_cert_warn_days(db);
    db.get_setting("cert_critical_days")
        .ok()
        .flatten()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .map(|v| v.clamp(1, warn))
        .unwrap_or(CERT_CRITICAL_DAYS.min(warn))
}

pub fn effective_cert_check_interval_secs(db: &Database) -> u64 {
    db.get_setting("cert_check_interval_secs")
        .ok()
        .flatten()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|v| v.max(MIN_CERT_CHECK_INTERVAL_SECS))
        .unwrap_or(DEFAULT_CERT_CHECK_INTERVAL_SECS)
}

fn inspect_cert_file_x509(cert_path: &str, now_ts: i64) -> Result<ParsedCertDetails, String> {
    if !Path::new(cert_path).exists() {
        return Err(format!("证书文件不存在: {}", cert_path));
    }
    let disk_fp = read_disk_cert_fingerprint(cert_path).unwrap_or_default();

    let out = Command::new("openssl")
        .args([
            "x509",
            "-in",
            cert_path,
            "-noout",
            "-subject",
            "-enddate",
            "-serial",
            "-fingerprint",
            "-sha256",
            "-ext",
            "subjectAltName",
        ])
        .output()
        .map_err(|e| format!("执行 openssl x509 失败: {}", e))?;

    // Fallback for OpenSSL versions without `-ext`
    let stdout_text = if out.status.success() {
        String::from_utf8_lossy(&out.stdout).to_string()
    } else {
        let fb = Command::new("openssl")
            .args([
                "x509",
                "-in",
                cert_path,
                "-noout",
                "-subject",
                "-enddate",
                "-serial",
                "-fingerprint",
                "-sha256",
                "-text",
            ])
            .output()
            .map_err(|e| format!("执行 openssl x509 fallback 失败: {}", e))?;
        if !fb.status.success() {
            return Err(format!(
                "openssl 解析证书失败: {}",
                String::from_utf8_lossy(&fb.stderr).trim()
            ));
        }
        String::from_utf8_lossy(&fb.stdout).to_string()
    };

    let mut subject = String::new();
    let mut not_after = String::new();
    let mut openssl_fp = String::new();
    for line in stdout_text.lines() {
        let trimmed = line.trim();
        if let Some(v) = trimmed.strip_prefix("subject=") {
            subject = v.trim().to_string();
        } else if let Some(v) = trimmed.strip_prefix("notAfter=") {
            not_after = v.trim().to_string();
        } else if trimmed.starts_with("SHA256 Fingerprint=") || trimmed.starts_with("sha256 Fingerprint=") {
            openssl_fp = normalize_cert_fingerprint(trimmed);
        }
    }
    let san = parse_san_dns_entries(&stdout_text);
    let days_remaining = parse_openssl_not_after_ts(&not_after)
        .map(|exp| (exp - now_ts) / 86400)
        .unwrap_or(-1);

    let sha256_fingerprint = if !disk_fp.is_empty() {
        disk_fp
    } else {
        openssl_fp
    };

    Ok(ParsedCertDetails {
        subject,
        san,
        not_after,
        days_remaining,
        sha256_fingerprint,
    })
}

fn check_cert_and_key_permissions(cert_path: &str, key_path: &str) -> (bool, String) {
    let cp = Path::new(cert_path);
    let kp = Path::new(key_path);
    if !cp.exists() {
        return (false, format!("证书文件不存在: {}", cert_path));
    }
    if !kp.exists() {
        return (false, format!("私钥文件不存在: {}", key_path));
    }
    if let Err(e) = fs::File::open(cp) {
        return (false, format!("证书不可读 ({}): {}", cert_path, e));
    }
    if let Err(e) = fs::File::open(kp) {
        return (false, format!("私钥不可读 ({}): {}", key_path, e));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(kp) {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o004 != 0 {
                return (
                    false,
                    format!("私钥权限不安全 ({:04o})，禁止全局可读 (o+r)", mode),
                );
            }
            return (
                true,
                format!("证书与私钥均可读，私钥权限 {:04o} 合规", mode),
            );
        }
    }

    (true, "证书与私钥均可正常读取".to_string())
}

/// Inspect renewal deploy hook existence & executable bit ONLY.
/// B11.3: An executable hook file NEVER proves that certificate renewal succeeded!
fn check_renewal_hook_detailed(hook_path: &str) -> (bool, bool, bool, String) {
    let p = Path::new(hook_path);
    let (exists, executable, mode_octal) = file_mode_info(p);
    if !exists {
        return (false, false, false, format!("续期 hook 不存在: {}", hook_path));
    }
    if !p.is_file() {
        return (
            true,
            false,
            false,
            format!("续期 hook 不是常规文件: {}", hook_path),
        );
    }
    if !executable {
        return (
            true,
            false,
            false,
            format!(
                "续期 hook 缺少可执行权限 ({}): {}",
                mode_octal.as_deref().unwrap_or("unknown"),
                hook_path
            ),
        );
    }
    (
        true,
        true,
        true,
        format!(
            "续期 hook 文件存在且可执行 ({})（仅表示脚本就绪，不代表最近续期成功）",
            mode_octal.as_deref().unwrap_or("ok")
        ),
    )
}

pub(crate) fn resolve_hy2_probe_target(cfg: &AppConfig, db: &Database) -> Result<Option<String>, String> {
    // Use the same transactional snapshot and effective-client rules as config apply.
    // A leftover file is never authority to resurrect an intentionally stopped listener.
    let snap = db.read_apply_snapshot()?;
    if render_hysteria_config_for_clients(
        cfg, &snap.inbounds, &snap.users, &snap.clients,
        Some(&snap.grants), Some(&snap.client_grants), &snap.acl_exceptions,
    )?.is_none() {
        return Ok(None);
    }
    Ok(snap.inbounds.iter().find(|i| i.enabled && i.protocol == "hysteria2")
        .map(|i| {
            let host = match i.listen.as_str() {
                "" | "0.0.0.0" => "127.0.0.1".to_string(),
                "::" | "[::]" => "[::1]".to_string(),
                host if host.contains(':') && !host.starts_with('[') => format!("[{}]", host),
                host => host.to_string(),
            };
            format!("{}:{}", host, i.port)
        }))
}

/// Default production dual-protocol endpoint prober (`B11.4`):
/// Independently probes Nginx TLS (TCP/TLS) and Hysteria2 QUIC (UDP/QUIC) and extracts leaf X.509 SHA-256 fingerprints.
#[derive(Clone, Default)]
pub struct ProductionCertProber;

#[async_trait]
impl CertEndpointProber for ProductionCertProber {
    async fn probe_nginx_tls(
        &self,
        _cfg: &AppConfig,
        connect_addr: &str,
        sni: &str,
    ) -> EndpointProbeResult {
        let mut cmd = tokio::process::Command::new("openssl");
        cmd.kill_on_drop(true)
            .args([
                "s_client",
                "-connect",
                connect_addr,
                "-servername",
                sni,
                "-showcerts",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let output = match tokio::time::timeout(Duration::from_secs(5), cmd.output()).await {
            Ok(Ok(out)) => out,
            Ok(Err(e)) => {
                return EndpointProbeResult {
                    ok: false,
                    loaded_fingerprint: None,
                    detail: format!("Nginx TLS 执行 openssl s_client 失败 ({}): {}", connect_addr, e),
                    skipped: false,
                };
            }
            Err(_) => {
                return EndpointProbeResult {
                    ok: false,
                    loaded_fingerprint: None,
                    detail: format!("Nginx TLS 握手探测超时 (5s): {} (SNI={})", connect_addr, sni),
                    skipped: false,
                };
            }
        };

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let combined = format!("{}\n{}", stdout, stderr);
        let loaded_fp = extract_pem_leaf_sha256_fingerprint(&stdout);

        let verify_line = combined
            .lines()
            .find(|l| l.contains("Verify return code:"))
            .map(str::trim)
            .unwrap_or("");
        let verify_ok = verify_line.contains("Verify return code: 0 (ok)");

        if loaded_fp.is_none() {
            return EndpointProbeResult {
                ok: false,
                loaded_fingerprint: None,
                detail: format!(
                    "Nginx TLS 握手未返回有效服务端证书 ({}, SNI={}): {}",
                    connect_addr,
                    sni,
                    stderr.lines().next().unwrap_or("connection failed").trim()
                ),
                skipped: false,
            };
        }

        if verify_ok {
            EndpointProbeResult {
                ok: true,
                loaded_fingerprint: loaded_fp,
                detail: format!(
                    "Nginx TLS 握手与证书链验证通过 ({}, SNI={}, {})",
                    connect_addr, sni, verify_line
                ),
                skipped: false,
            }
        } else if !verify_line.is_empty() {
            EndpointProbeResult {
                ok: false,
                loaded_fingerprint: loaded_fp,
                detail: format!(
                    "Nginx TLS 证书链验证失败 ({}, SNI={}): {}",
                    connect_addr, sni, verify_line
                ),
                skipped: false,
            }
        } else {
            EndpointProbeResult {
                ok: output.status.success(),
                loaded_fingerprint: loaded_fp,
                detail: format!("Nginx TLS 握手完成 ({}, SNI={})", connect_addr, sni),
                skipped: false,
            }
        }
    }

    async fn probe_hy2_quic(
        &self,
        cfg: &AppConfig,
        db: &Database,
        connect_addr: Option<&str>,
        sni: &str,
    ) -> EndpointProbeResult {
        let target = match connect_addr.map(str::trim).filter(|s| !s.is_empty()) {
            Some(addr) => Some(addr.to_string()),
            None => match resolve_hy2_probe_target(cfg, db) {
                Ok(target) => target,
                Err(e) => return EndpointProbeResult {
                    ok: false, loaded_fingerprint: None, skipped: false,
                    detail: format!("读取 HY2 有效配置失败: {}", e),
                },
            },
        };
        let Some(addr) = target else {
            return EndpointProbeResult {
                ok: true, loaded_fingerprint: None, skipped: true,
                detail: "当前无有效启用的 Hysteria2 客户端或入站，服务按配置停用，跳过实时证书探测".to_string(),
            };
        };
        match crate::quic_probe::fingerprint(&addr, sni).await {
            Ok(fingerprint) => EndpointProbeResult {
                ok: true, loaded_fingerprint: Some(fingerprint), skipped: false,
                detail: format!("HY2 QUIC 实时握手、证书链与域名验证通过 ({}, SNI={})", addr, sni),
            },
            Err(e) => EndpointProbeResult {
                ok: false, loaded_fingerprint: None, skipped: false,
                detail: format!("HY2 QUIC 实时握手验证失败 ({}, SNI={}): {}", addr, sni, e),
            },
        }
    }
}

/// Insert a durable certificate renewal execution record (`cert_renewal_runs`, B11.3).
pub fn insert_cert_renewal_run(
    db: &Database,
    run: &CertRenewalRunRecord,
) -> Result<CertRenewalRunRecord, String> {
    let norm_cert_fp = normalize_cert_fingerprint(&run.cert_fingerprint);
    let norm_nginx_fp = normalize_cert_fingerprint(&run.nginx_fingerprint);
    let norm_hy2_fp = normalize_cert_fingerprint(&run.hy2_fingerprint);
    let effective_ok = run.exit_code == 0 && run.ok;

    let id = db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO cert_renewal_runs
                (hook_path, source, executed_at, exit_code, ok, cert_fingerprint, nginx_fingerprint, hy2_fingerprint, detail)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                run.hook_path,
                run.source,
                run.executed_at,
                run.exit_code,
                if effective_ok { 1 } else { 0 },
                norm_cert_fp,
                norm_nginx_fp,
                norm_hy2_fp,
                run.detail
            ],
        )
        .map_err(|e| format!("insert cert_renewal_runs failed: {}", e))?;
        Ok(conn.last_insert_rowid())
    })?;

    Ok(CertRenewalRunRecord {
        id,
        hook_path: run.hook_path.clone(),
        source: run.source.clone(),
        executed_at: run.executed_at,
        exit_code: run.exit_code,
        ok: effective_ok,
        cert_fingerprint: norm_cert_fp,
        nginx_fingerprint: norm_nginx_fp,
        hy2_fingerprint: norm_hy2_fp,
        detail: run.detail.clone(),
    })
}

pub fn list_recent_cert_renewal_runs(
    db: &Database,
    limit: usize,
) -> Result<Vec<CertRenewalRunRecord>, String> {
    db.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT id, hook_path, source, executed_at, exit_code, ok,
                        cert_fingerprint, nginx_fingerprint, hy2_fingerprint, detail
                 FROM cert_renewal_runs ORDER BY executed_at DESC, id DESC LIMIT ?1",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![limit.clamp(1, 100) as i64], |r| {
                Ok(CertRenewalRunRecord {
                    id: r.get(0)?,
                    hook_path: r.get(1)?,
                    source: r.get(2)?,
                    executed_at: r.get(3)?,
                    exit_code: r.get(4)?,
                    ok: r.get::<_, i64>(5)? != 0,
                    cert_fingerprint: r.get(6)?,
                    nginx_fingerprint: r.get(7)?,
                    hy2_fingerprint: r.get(8)?,
                    detail: r.get(9)?,
                })
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| e.to_string())?);
        }
        Ok(out)
    })
}

#[derive(Debug, Deserialize)]
struct CertRenewalStatusFilePayload {
    #[serde(default)]
    hook_path: String,
    #[serde(default)]
    source: Option<String>,
    executed_at: i64,
    exit_code: i64,
    #[serde(default)]
    ok: Option<bool>,
    #[serde(default)]
    cert_fingerprint: String,
    #[serde(default)]
    nginx_fingerprint: String,
    #[serde(default)]
    hy2_fingerprint: String,
    #[serde(default)]
    detail: String,
}

/// Read restricted state file `{data_dir}/cert-renewal-result.json` if present and import any unseen
/// renewal execution record into `cert_renewal_runs` (B11.3). Read-only with respect to cert renewal.
pub fn sync_renewal_result_file(
    cfg: &AppConfig,
    db: &Database,
) -> Result<Option<CertRenewalRunRecord>, String> {
    let path = Path::new(&cfg.data_dir).join("cert-renewal-result.json");
    if !path.exists() {
        return Ok(None);
    }
    let bytes = fs::read(&path).map_err(|e| format!("read {} failed: {}", path.display(), e))?;
    let payload: CertRenewalStatusFilePayload = serde_json::from_slice(&bytes)
        .map_err(|e| format!("parse {} failed: {}", path.display(), e))?;
    let hook_path = if payload.hook_path.trim().is_empty() {
        effective_hook_path(db)
    } else {
        payload.hook_path.trim().to_string()
    };

    let already_recorded: bool = db.with_conn(|conn| {
        conn.query_row(
            "SELECT 1 FROM cert_renewal_runs WHERE executed_at = ?1 AND exit_code = ?2 AND hook_path = ?3 LIMIT 1",
            params![payload.executed_at, payload.exit_code, hook_path],
            |_| Ok(true),
        )
        .optional()
        .map_err(|e| e.to_string())
        .map(|o| o.unwrap_or(false))
    })?;
    if already_recorded {
        return Ok(None);
    }

    let eff_ok = payload.exit_code == 0 && payload.ok.unwrap_or(true);
    let rec = insert_cert_renewal_run(
        db,
        &CertRenewalRunRecord {
            id: 0,
            hook_path,
            source: payload
                .source
                .unwrap_or_else(|| "status_file".to_string()),
            executed_at: payload.executed_at,
            exit_code: payload.exit_code,
            ok: eff_ok,
            cert_fingerprint: payload.cert_fingerprint,
            nginx_fingerprint: payload.nginx_fingerprint,
            hy2_fingerprint: payload.hy2_fingerprint,
            detail: payload.detail,
        },
    )?;

    if !rec.ok {
        let _ = db.raise_alert(
            ALERT_KEY_CERT_RENEWAL_FAILED,
            "critical",
            "cert",
            &format!(
                "证书续期 hook 执行失败 (exit_code={}, hook={}): {}",
                rec.exit_code, rec.hook_path, rec.detail
            ),
        );
    }
    Ok(Some(rec))
}

/// Persist a `CertCheckRecord` (including V5 dual-protocol fingerprint & renewal columns)
/// and raise/resolve B11 alerts via `db.raise_alert`/`db.resolve_alert` (automatically enqueued into B10 outbox).
pub fn persist_cert_check_and_sync_alerts(
    db: &Database,
    rec: &mut CertCheckRecord,
) -> Result<(), String> {
    ensure_v4_backup_ops_tables(db)?;
    let san_json = serde_json::to_string(&rec.san).unwrap_or_else(|_| "[]".to_string());
    let warn_days = effective_cert_warn_days(db);
    let critical_days = effective_cert_critical_days(db);

    let inserted_id = db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO cert_checks
                (checked_at, cert_path, key_path, subject, san_json, not_after, domain_expected,
                 domain_matched, permissions_ok, permission_detail, days_remaining,
                 tls_handshake_ok, tls_handshake_detail, hook_path, hook_ok, hook_detail,
                 overall_ok, error_message,
                 disk_fingerprint, nginx_loaded_fingerprint, hy2_loaded_fingerprint,
                 nginx_tls_ok, hy2_quic_ok, hy2_quic_detail, last_renewal_at, last_renewal_exit_code)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18,
                     ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26)",
            params![
                rec.checked_at,
                rec.cert_path,
                rec.key_path,
                rec.subject,
                san_json,
                rec.not_after,
                rec.domain_expected,
                if rec.domain_matched { 1 } else { 0 },
                if rec.permissions_ok { 1 } else { 0 },
                rec.permission_detail,
                rec.days_remaining,
                if rec.tls_handshake_ok { 1 } else { 0 },
                rec.tls_handshake_detail,
                rec.hook_path,
                if rec.hook_ok { 1 } else { 0 },
                rec.hook_detail,
                if rec.overall_ok { 1 } else { 0 },
                rec.error_message,
                rec.disk_fingerprint,
                rec.nginx_loaded_fingerprint,
                rec.hy2_loaded_fingerprint,
                if rec.nginx_tls_ok { 1 } else { 0 },
                if rec.hy2_quic_ok { 1 } else { 0 },
                rec.hy2_quic_detail,
                rec.last_renewal_at,
                rec.last_renewal_exit_code
            ],
        )
        .map_err(|e| format!("insert cert_checks failed: {}", e))?;
        Ok(conn.last_insert_rowid())
    })?;
    rec.id = inserted_id;

    // Alert 1: Expiration threshold (configurable, default <= 14 days warn, <= 7 days critical)
    if rec.days_remaining >= 0 && rec.days_remaining <= warn_days {
        let sev = if rec.days_remaining <= critical_days {
            "critical"
        } else {
            "warn"
        };
        let msg = format!(
            "TLS 证书 ({}) 仅剩 {} 天到期（截止 {}，阈值 warn={}d/critical={}d）",
            rec.domain_expected, rec.days_remaining, rec.not_after, warn_days, critical_days
        );
        let _ = db.raise_alert(ALERT_KEY_CERT_EXPIRY, sev, "cert", &msg);
    } else if rec.days_remaining > warn_days {
        let _ = db.resolve_alert(ALERT_KEY_CERT_EXPIRY);
    }

    // Alert 2: Stale loaded certificate on Nginx TLS and/or HY2 QUIC (B11.4)
    if rec.stale_loaded_cert {
        let msg = format!(
            "检测到旧证书驻留：磁盘指纹={} | Nginx加载={} (ok={}) | HY2加载={} (ok={})",
            &rec.disk_fingerprint[..rec.disk_fingerprint.len().min(16)],
            if rec.nginx_loaded_fingerprint.is_empty() {
                "none"
            } else {
                &rec.nginx_loaded_fingerprint[..rec.nginx_loaded_fingerprint.len().min(16)]
            },
            rec.nginx_tls_ok,
            if rec.hy2_loaded_fingerprint.is_empty() {
                "none"
            } else {
                &rec.hy2_loaded_fingerprint[..rec.hy2_loaded_fingerprint.len().min(16)]
            },
            rec.hy2_quic_ok
        );
        let _ = db.raise_alert(ALERT_KEY_CERT_STALE_LOADED, "critical", "cert", &msg);
    } else if rec.nginx_tls_ok && rec.hy2_quic_ok {
        let _ = db.resolve_alert(ALERT_KEY_CERT_STALE_LOADED);
    }

    // Alert 3: Renewal execution failure & recovery (B11.3 & B11-C)
    if let Some(last_ok) = rec.last_renewal_ok {
        if !last_ok {
            let _ = db.raise_alert(
                ALERT_KEY_CERT_RENEWAL_FAILED,
                "critical",
                "cert",
                &format!(
                    "最近证书续期执行失败 (exit_code={:?}, at={})",
                    rec.last_renewal_exit_code, rec.last_renewal_at
                ),
            );
        } else if !rec.stale_loaded_cert && rec.nginx_tls_ok && rec.hy2_quic_ok {
            let _ = db.resolve_alert(ALERT_KEY_CERT_RENEWAL_FAILED);
        }
    }

    // Alert 4: Structural / permission / pubkey / domain / hook / endpoint probe failures
    let mut issues = Vec::new();
    if !rec.permissions_ok {
        issues.push(format!("权限/读取异常: {}", rec.permission_detail));
    }
    if !rec.public_key_matched && !rec.disk_fingerprint.is_empty() {
        issues.push("证书与私钥公钥不匹配".to_string());
    }
    if !rec.domain_matched {
        issues.push(format!(
            "域名不匹配: 期望 {}, 证书主体 {}",
            rec.domain_expected, rec.subject
        ));
    }
    if !rec.hook_ok {
        issues.push(format!("续期 hook 异常: {}", rec.hook_detail));
    }
    if !rec.nginx_tls_ok {
        issues.push(format!("Nginx TLS 校验失败: {}", rec.tls_handshake_detail));
    }
    if !rec.hy2_quic_ok {
        issues.push(format!("HY2 QUIC 校验失败: {}", rec.hy2_quic_detail));
    }
    if !rec.tls_handshake_ok && rec.nginx_tls_ok && rec.hy2_quic_ok {
        issues.push(format!("TLS 实时校验失败: {}", rec.tls_handshake_detail));
    }
    if !rec.error_message.is_empty() {
        issues.push(rec.error_message.clone());
    }

    if !issues.is_empty() {
        let _ = db.raise_alert(
            ALERT_KEY_CERT_CHECK,
            "critical",
            "cert",
            &format!("证书生命周期巡检异常: {}", issues.join(" | ")),
        );
    } else {
        let _ = db.resolve_alert(ALERT_KEY_CERT_CHECK);
    }

    Ok(())
}

/// Run full B11 certificate lifecycle inspection using the default production prober.
pub async fn run_cert_lifecycle_check(
    cfg: &AppConfig,
    db: &Database,
    opts: CertCheckOverride,
) -> Result<CertCheckRecord, String> {
    let prober = ProductionCertProber;
    run_cert_lifecycle_check_with_prober(cfg, db, opts, &prober).await
}

/// Run full B11 read-only certificate lifecycle inspection with an injectable `CertEndpointProber`.
/// NEVER triggers certificate renewal; independently validates disk cert/key, permissions, hook
/// existence/executability, latest renewal run record, Nginx TLS loaded fingerprint, and HY2 QUIC
/// loaded fingerprint.
pub async fn run_cert_lifecycle_check_with_prober(
    cfg: &AppConfig,
    db: &Database,
    opts: CertCheckOverride,
    prober: &dyn CertEndpointProber,
) -> Result<CertCheckRecord, String> {
    // Sync any external renewal status file before inspecting
    let _ = sync_renewal_result_file(cfg, db);

    let now_ts = Utc::now().timestamp();
    let cert_path = opts
        .cert_path
        .unwrap_or_else(|| cfg.cert_fullchain_path.clone());
    let key_path = opts
        .key_path
        .unwrap_or_else(|| cfg.cert_privkey_path.clone());
    let expected_domain = opts
        .expected_domain
        .unwrap_or_else(|| cfg.public_host.clone());
    let hook_path = opts.hook_path.unwrap_or_else(|| effective_hook_path(db));
    let warn_days = effective_cert_warn_days(db);

    let latest_renewal = list_recent_cert_renewal_runs(db, 1)
        .ok()
        .and_then(|v| v.into_iter().next());
    let last_renewal_at = latest_renewal.as_ref().map(|r| r.executed_at).unwrap_or(0);
    let last_renewal_exit_code = latest_renewal.as_ref().map(|r| r.exit_code);
    let last_renewal_ok = latest_renewal.as_ref().map(|r| r.ok);

    let mut errors = Vec::new();

    // Dry-run fast path ONLY when files don't exist and no mock probe override was supplied
    if cfg.dry_run
        && !Path::new(&cert_path).exists()
        && !Path::new(&key_path).exists()
        && opts.mock_tls_result.is_none()
        && opts.mock_nginx_result.is_none()
        && opts.mock_hy2_result.is_none()
    {
        let (hook_exists, hook_executable, hook_ok, hook_detail) = if Path::new(&hook_path).exists()
        {
            check_renewal_hook_detailed(&hook_path)
        } else {
            (
                true,
                true,
                true,
                format!("dry-run 模拟续期 hook 就绪 ({})", hook_path),
            )
        };
        let dry_fp = sha256_bytes(format!("dry-run-cert:{}", expected_domain).as_bytes());
        let renewal_failed = last_renewal_ok == Some(false);
        let mut rec = CertCheckRecord {
            id: 0,
            checked_at: now_ts,
            cert_path,
            key_path,
            subject: format!("CN={}", expected_domain),
            san: vec![expected_domain.clone()],
            not_after: "dry-run (+60d)".to_string(),
            domain_expected: expected_domain,
            domain_matched: true,
            permissions_ok: true,
            permission_detail: "dry-run 模拟权限合规 (0600)".to_string(),
            days_remaining: 60,
            tls_handshake_ok: true,
            tls_handshake_detail: "dry-run 模拟 Nginx TLS 握手通过".to_string(),
            hook_path,
            hook_ok,
            hook_detail,
            overall_ok: hook_ok && !renewal_failed,
            error_message: if renewal_failed {
                format!(
                    "最近证书续期失败 (exit_code={:?})",
                    last_renewal_exit_code
                )
            } else {
                String::new()
            },
            disk_fingerprint: dry_fp.clone(),
            public_key_matched: true,
            nginx_tls_ok: true,
            nginx_loaded_fingerprint: dry_fp.clone(),
            hy2_quic_ok: true,
            hy2_loaded_fingerprint: dry_fp,
            hy2_quic_detail: "dry-run 模拟 HY2 QUIC 握手通过".to_string(),
            stale_loaded_cert: false,
            hook_exists,
            hook_executable,
            last_renewal_at,
            last_renewal_exit_code,
            last_renewal_ok,
        };
        persist_cert_check_and_sync_alerts(db, &mut rec)?;
        return Ok(rec);
    }

    // 1. Separate permissions check vs public-key matching check (B11.2 & B11-B)
    let (permissions_ok, permission_detail) = check_cert_and_key_permissions(&cert_path, &key_path);
    if !permissions_ok {
        errors.push(permission_detail.clone());
    }
    let public_key_matched = if Path::new(&cert_path).exists() && Path::new(&key_path).exists() {
        match verify_tls_cert_and_key(&cert_path, &key_path) {
            Ok(()) => true,
            Err(ve) => {
                errors.push(format!("证书/私钥公钥校验失败: {}", ve.message));
                false
            }
        }
    } else {
        false
    };

    // 2. Disk X.509 metadata, SAN, expiry, SHA-256 fingerprint, domain match
    let (subject, san, not_after, days_remaining, disk_fingerprint, domain_matched) =
        match inspect_cert_file_x509(&cert_path, now_ts) {
            Ok(info) => {
                let matched = domain_matches_cert(&expected_domain, &info.subject, &info.san);
                (
                    info.subject,
                    info.san,
                    info.not_after,
                    info.days_remaining,
                    info.sha256_fingerprint,
                    matched,
                )
            }
            Err(e) => {
                errors.push(e);
                (
                    String::new(),
                    Vec::new(),
                    String::new(),
                    -1,
                    String::new(),
                    false,
                )
            }
        };

    // 3. Renewal hook file presence & executability (distinct from renewal run success!)
    let (hook_exists, hook_executable, hook_ok, hook_detail) =
        check_renewal_hook_detailed(&hook_path);

    // 4. Independent Nginx TLS probe
    let nginx_probe = if let Some(m) = opts.mock_nginx_result {
        m
    } else if let Some((ok, detail)) = opts.mock_tls_result {
        EndpointProbeResult {
            ok,
            loaded_fingerprint: if ok && !disk_fingerprint.is_empty() {
                Some(disk_fingerprint.clone())
            } else {
                None
            },
            detail,
            skipped: false,
        }
    } else if opts.skip_tls_probe {
        EndpointProbeResult {
            ok: true,
            loaded_fingerprint: None,
            detail: "已按请求跳过 Nginx TLS 实时握手探测".to_string(),
            skipped: true,
        }
    } else {
        let connect_addr = opts
            .tls_connect_addr
            .unwrap_or_else(|| format!("127.0.0.1:{}", cfg.public_sub_port));
        prober
            .probe_nginx_tls(cfg, &connect_addr, &expected_domain)
            .await
    };

    // 5. Independent HY2 QUIC probe (NEVER falls back to Nginx TLS result!)
    let hy2_probe = if let Some(m) = opts.mock_hy2_result {
        m
    } else if opts.skip_hy2_probe || opts.skip_tls_probe {
        EndpointProbeResult {
            ok: true,
            loaded_fingerprint: None,
            detail: "已按请求跳过 HY2 QUIC 实时握手探测".to_string(),
            skipped: true,
        }
    } else {
        prober
            .probe_hy2_quic(cfg, db, opts.hy2_connect_addr.as_deref(), &expected_domain)
            .await
    };

    // 6. Compare loaded fingerprints independently against disk certificate SHA-256 fingerprint
    let nginx_loaded_fp = nginx_probe
        .loaded_fingerprint
        .as_deref()
        .map(normalize_cert_fingerprint)
        .unwrap_or_default();
    let hy2_loaded_fp = hy2_probe
        .loaded_fingerprint
        .as_deref()
        .map(normalize_cert_fingerprint)
        .unwrap_or_default();

    let nginx_stale = !nginx_probe.skipped
        && !disk_fingerprint.is_empty()
        && !nginx_loaded_fp.is_empty()
        && nginx_loaded_fp != disk_fingerprint;
    let hy2_stale = !hy2_probe.skipped
        && !disk_fingerprint.is_empty()
        && !hy2_loaded_fp.is_empty()
        && hy2_loaded_fp != disk_fingerprint;
    let stale_loaded_cert = nginx_stale || hy2_stale;

    let mut nginx_tls_ok = nginx_probe.ok;
    let mut tls_handshake_detail = nginx_probe.detail;
    if nginx_stale {
        nginx_tls_ok = false;
        let msg = format!(
            "Nginx TLS 仍驻留旧证书 (loaded={}, disk={})",
            &nginx_loaded_fp[..nginx_loaded_fp.len().min(16)],
            &disk_fingerprint[..disk_fingerprint.len().min(16)]
        );
        tls_handshake_detail = format!("{}; {}", tls_handshake_detail, msg);
        errors.push(msg);
    }

    let mut hy2_quic_ok = hy2_probe.ok;
    let mut hy2_quic_detail = hy2_probe.detail;
    if hy2_stale {
        hy2_quic_ok = false;
        let msg = format!(
            "HY2 QUIC 仍驻留旧证书 (loaded={}, disk={})",
            &hy2_loaded_fp[..hy2_loaded_fp.len().min(16)],
            &disk_fingerprint[..disk_fingerprint.len().min(16)]
        );
        hy2_quic_detail = format!("{}; {}", hy2_quic_detail, msg);
        errors.push(msg);
    }

    if last_renewal_ok == Some(false) {
        errors.push(format!(
            "最近证书续期执行失败 (exit_code={:?})",
            last_renewal_exit_code
        ));
    }

    // Aggregate `tls_handshake_ok` requires BOTH Nginx TLS and HY2 QUIC to pass (neither substitutes the other!)
    let tls_handshake_ok = nginx_tls_ok && hy2_quic_ok;

    let overall_ok = permissions_ok
        && public_key_matched
        && domain_matched
        && hook_ok
        && nginx_tls_ok
        && hy2_quic_ok
        && !stale_loaded_cert
        && last_renewal_ok != Some(false)
        && days_remaining > warn_days
        && errors.is_empty();

    let mut rec = CertCheckRecord {
        id: 0,
        checked_at: now_ts,
        cert_path,
        key_path,
        subject,
        san,
        not_after,
        domain_expected: expected_domain,
        domain_matched,
        permissions_ok,
        permission_detail,
        days_remaining,
        tls_handshake_ok,
        tls_handshake_detail,
        hook_path,
        hook_ok,
        hook_detail,
        overall_ok,
        error_message: errors.join("; "),
        disk_fingerprint,
        public_key_matched,
        nginx_tls_ok,
        nginx_loaded_fingerprint: nginx_loaded_fp,
        hy2_quic_ok,
        hy2_loaded_fingerprint: hy2_loaded_fp,
        hy2_quic_detail,
        stale_loaded_cert,
        hook_exists,
        hook_executable,
        last_renewal_at,
        last_renewal_exit_code,
        last_renewal_ok,
    };

    persist_cert_check_and_sync_alerts(db, &mut rec)?;
    Ok(rec)
}

/// Persist a renewal run outcome (`cert_renewal_runs`), raise `cert_renewal_failed` immediately on
/// failure, and trigger a fresh read-only dual-protocol lifecycle check (which auto-resolves alerts
/// ONLY when renewal succeeded AND both Nginx TLS and HY2 QUIC match the on-disk fingerprint).
pub async fn record_cert_renewal_run_and_recheck(
    cfg: &AppConfig,
    db: &Database,
    run: CertRenewalRunRecord,
    opts: CertCheckOverride,
    prober: &dyn CertEndpointProber,
) -> Result<(CertRenewalRunRecord, CertCheckRecord), String> {
    let saved = insert_cert_renewal_run(db, &run)?;
    if !saved.ok {
        let _ = db.raise_alert(
            ALERT_KEY_CERT_RENEWAL_FAILED,
            "critical",
            "cert",
            &format!(
                "证书续期失败 (exit_code={}, hook={}): {}",
                saved.exit_code, saved.hook_path, saved.detail
            ),
        );
    }
    let check = run_cert_lifecycle_check_with_prober(cfg, db, opts, prober).await?;
    Ok((saved, check))
}

/// Spawn the persistent background certificate lifecycle monitor (`B11.1` & `B11-A`).
/// Runs one read-only inspection immediately on boot, then repeats every `cert_check_interval_secs`
/// (default 6h, min 300s). Strictly read-only: NEVER triggers certificate renewal or creates backups.
#[allow(dead_code)]
pub fn spawn_cert_lifecycle_monitor(cfg: AppConfig, db: Database) {
    tokio::spawn(async move {
        let prober = ProductionCertProber;
        loop {
            if let Err(e) =
                run_cert_lifecycle_check_with_prober(&cfg, &db, CertCheckOverride::default(), &prober)
                    .await
            {
                eprintln!("[nodepulse] background cert lifecycle check error: {}", e);
            }
            let interval_secs = effective_cert_check_interval_secs(&db);
            tokio::time::sleep(Duration::from_secs(interval_secs)).await;
        }
    });
}

pub fn list_recent_cert_checks(db: &Database, limit: usize) -> Result<Vec<CertCheckRecord>, String> {
    ensure_v4_backup_ops_tables(db)?;
    db.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT id, checked_at, cert_path, key_path, subject, san_json, not_after,
                        domain_expected, domain_matched, permissions_ok, permission_detail,
                        days_remaining, tls_handshake_ok, tls_handshake_detail,
                        hook_path, hook_ok, hook_detail, overall_ok, error_message,
                        disk_fingerprint, nginx_loaded_fingerprint, hy2_loaded_fingerprint,
                        nginx_tls_ok, hy2_quic_ok, hy2_quic_detail, last_renewal_at, last_renewal_exit_code
                 FROM cert_checks ORDER BY id DESC LIMIT ?1",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![limit as i64], |r| {
                let san_raw: String = r.get(5)?;
                let san: Vec<String> = serde_json::from_str(&san_raw).unwrap_or_default();
                let disk_fp: String = r.get(19)?;
                let nginx_fp: String = r.get(20)?;
                let hy2_fp: String = r.get(21)?;
                let nginx_ok: bool = r.get::<_, i64>(22)? != 0;
                let hy2_ok: bool = r.get::<_, i64>(23)? != 0;
                let stale_loaded = (!disk_fp.is_empty() && !nginx_fp.is_empty() && nginx_fp != disk_fp)
                    || (!disk_fp.is_empty() && !hy2_fp.is_empty() && hy2_fp != disk_fp);
                let last_renewal_exit: Option<i64> = r.get(26)?;
                let hook_ok = r.get::<_, i64>(15)? != 0;
                Ok(CertCheckRecord {
                    id: r.get(0)?,
                    checked_at: r.get(1)?,
                    cert_path: r.get(2)?,
                    key_path: r.get(3)?,
                    subject: r.get(4)?,
                    san,
                    not_after: r.get(6)?,
                    domain_expected: r.get(7)?,
                    domain_matched: r.get::<_, i64>(8)? != 0,
                    permissions_ok: r.get::<_, i64>(9)? != 0,
                    permission_detail: r.get(10)?,
                    days_remaining: r.get(11)?,
                    tls_handshake_ok: r.get::<_, i64>(12)? != 0,
                    tls_handshake_detail: r.get(13)?,
                    hook_path: r.get(14)?,
                    hook_ok,
                    hook_detail: r.get(16)?,
                    overall_ok: r.get::<_, i64>(17)? != 0,
                    error_message: r.get(18)?,
                    disk_fingerprint: disk_fp,
                    public_key_matched: r.get::<_, i64>(9)? != 0,
                    nginx_tls_ok: nginx_ok,
                    nginx_loaded_fingerprint: nginx_fp,
                    hy2_quic_ok: hy2_ok,
                    hy2_loaded_fingerprint: hy2_fp,
                    hy2_quic_detail: r.get(24)?,
                    stale_loaded_cert: stale_loaded,
                    hook_exists: hook_ok,
                    hook_executable: hook_ok,
                    last_renewal_at: r.get(25)?,
                    last_renewal_exit_code: last_renewal_exit,
                    last_renewal_ok: last_renewal_exit.map(|c| c == 0),
                })
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| e.to_string())?);
        }
        Ok(out)
    })
}

fn validate_safe_tls_connect_addr(addr: &str, public_host: &str) -> Result<String, String> {
    let trimmed = addr.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("TLS 探测地址格式无效".to_string());
    }
    let Some((host, port_str)) = trimmed.rsplit_once(':') else {
        return Err("TLS 探测地址必须为 host:port 格式".to_string());
    };
    let port: u16 = port_str
        .parse()
        .map_err(|_| "TLS 探测端口无效".to_string())?;
    if port == 0 {
        return Err("TLS 探测端口不能为 0".to_string());
    }
    let clean_host = host.trim_matches(|c| c == '[' || c == ']');
    let allowed = clean_host == "127.0.0.1"
        || clean_host == "::1"
        || clean_host.eq_ignore_ascii_case("localhost")
        || (!public_host.is_empty() && clean_host.eq_ignore_ascii_case(public_host.trim()));
    if !allowed {
        return Err("安全限制：仅允许探测本机回环地址或已配置的 public_host".to_string());
    }
    Ok(trimmed.to_string())
}

// ============================================================================
// HTTP Handlers — BAK-01
// ============================================================================

#[derive(Debug, Deserialize, Default)]
struct ManualBackupReq {
    #[serde(default)]
    include_stats: bool,
    #[serde(default)]
    note: String,
}

fn backup_record_view(cfg: &AppConfig, r: &BackupRecord) -> Value {
    let file_exists = is_safe_filename(&r.filename) && backups_dir(cfg).join(&r.filename).exists();
    let manifest: Value =
        serde_json::from_str(&r.manifest_json).unwrap_or_else(|_| json!({}));
    json!({
        "id": r.id,
        "filename": r.filename,
        "format_version": r.format_version,
        "app_version": r.app_version,
        "git_sha": r.git_sha,
        "schema_version": r.schema_version,
        "include_stats": r.include_stats,
        "sha256": r.sha256,
        "size_bytes": r.size_bytes,
        "note": r.note,
        "created_by": r.created_by,
        "created_at": r.created_at,
        "source": r.source,
        "file_exists": file_exists,
        "manifest": manifest
    })
}

fn extract_optional_idem_key(headers: &HeaderMap, req_id: &str) -> Result<Option<String>, Response> {
    let Some(raw) = headers.get("idempotency-key") else {
        return Ok(None);
    };
    let s = raw
        .to_str()
        .map_err(|_| {
            json_err(
                StatusCode::BAD_REQUEST,
                req_id,
                "INVALID_IDEMPOTENCY_KEY",
                Some("Idempotency-Key"),
                "Idempotency-Key 请求头包含非法字符",
            )
        })?
        .trim();
    if s.is_empty() {
        return Ok(None);
    }
    if s.len() > 128 || s.chars().any(|c| c.is_control()) {
        return Err(json_err(
            StatusCode::BAD_REQUEST,
            req_id,
            "INVALID_IDEMPOTENCY_KEY",
            Some("Idempotency-Key"),
            "Idempotency-Key 长度需为 1-128 且不含控制字符",
        ));
    }
    Ok(Some(s.to_string()))
}

async fn create_manual_backup_handler(
    State(state): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let idem_key = match extract_optional_idem_key(&headers, &req_id) {
        Ok(k) => k,
        Err(r) => return r,
    };

    let (req, req_val): (ManualBackupReq, Value) = if body.is_empty() {
        (ManualBackupReq::default(), json!({}))
    } else {
        let raw_val: Value = match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(e) => {
                return json_err(
                    StatusCode::BAD_REQUEST,
                    &req_id,
                    "INVALID_JSON",
                    None,
                    format!("请求体 JSON 格式错误: {}", e),
                );
            }
        };
        let parsed: ManualBackupReq = match serde_json::from_value(raw_val.clone()) {
            Ok(v) => v,
            Err(e) => {
                return json_err(
                    StatusCode::BAD_REQUEST,
                    &req_id,
                    "INVALID_JSON",
                    None,
                    format!("请求体字段错误: {}", e),
                );
            }
        };
        (parsed, raw_val)
    };

    // B06: Scoped atomic idempotency claim so retrying the same key NEVER creates a second backup package
    let op_id = format!("op_bak_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let claimed_key = if let Some(ref key) = idem_key {
        let req_hash = canonical_json_hash(&req_val);
        let now = Utc::now().timestamp();
        match state.db.claim_idempotency(
            &actor,
            "create_manual_backup",
            "manual",
            key,
            &req_hash,
            &op_id,
            now,
            BACKUP_IDEMPOTENCY_TTL_SECS,
        ) {
            Ok(IdempotencyClaim::Claimed) => Some(key.clone()),
            Ok(IdempotencyClaim::ReplayCompleted {
                status_code,
                response_json,
                ..
            }) => {
                let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::CREATED);
                let mut val: Value =
                    serde_json::from_str(&response_json).unwrap_or_else(|_| json!({"ok": true}));
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("idempotent_replay".into(), json!(true));
                    obj.insert("request_id".into(), json!(req_id));
                }
                return json_ok(status, &req_id, val);
            }
            Ok(IdempotencyClaim::InProgress { operation_id })
            | Ok(IdempotencyClaim::PendingApply { operation_id, .. }) => {
                return json_err_with_op(
                    StatusCode::CONFLICT,
                    &req_id,
                    "IDEMPOTENCY_IN_PROGRESS",
                    Some("Idempotency-Key"),
                    Some(&operation_id),
                    "相同 Idempotency-Key 的手动备份正在创建中，请勿重复提交",
                );
            }
            Ok(IdempotencyClaim::PayloadMismatch) => {
                return json_err(
                    StatusCode::CONFLICT,
                    &req_id,
                    "IDEMPOTENCY_CONFLICT",
                    Some("Idempotency-Key"),
                    "相同 Idempotency-Key 不可用于不同参数的备份请求",
                );
            }
            Ok(IdempotencyClaim::Expired) => {
                return json_err(
                    StatusCode::CONFLICT,
                    &req_id,
                    "IDEMPOTENCY_KEY_EXPIRED",
                    Some("Idempotency-Key"),
                    "该 Idempotency-Key 已过期，请使用新的幂等键",
                );
            }
            Err(e) => {
                return json_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &req_id,
                    "DB_ERROR",
                    None,
                    e,
                );
            }
        }
    } else {
        None
    };

    let cfg = state.cfg.clone();
    let db = state.db.clone();
    let include_stats = req.include_stats;
    let note = req.note.clone();
    let actor_clone = actor.clone();

    let res = tokio::task::spawn_blocking(move || {
        create_manual_backup(&cfg, &db, include_stats, &note, &actor_clone)
    })
    .await;

    match res {
        Ok(Ok(rec)) => {
            let _ = state.db.resolve_alert(ALERT_KEY_MANUAL_BACKUP_FAILED);
            let _ = state.db.append_audit_log(
                &actor,
                "create_manual_backup",
                "backup",
                &rec.id,
                "ok",
                &req_id,
                0,
                &json!({
                    "filename": rec.filename,
                    "format_version": rec.format_version,
                    "include_stats": rec.include_stats,
                    "size_bytes": rec.size_bytes,
                    "sha256": rec.sha256
                })
                .to_string(),
            );
            let view = backup_record_view(&state.cfg, &rec);
            let resp_body = json!({
                "ok": true,
                "backup": view,
                "download_url": format!("/api/backups/{}/download", rec.id),
                "request_id": req_id
            });
            if let Some(ref key) = claimed_key {
                let _ = state.db.complete_idempotency(
                    &actor,
                    "create_manual_backup",
                    "manual",
                    key,
                    &rec.id,
                    StatusCode::CREATED.as_u16(),
                    &resp_body.to_string(),
                );
            }
            json_ok(StatusCode::CREATED, &req_id, resp_body)
        }
        Ok(Err(e)) => {
            if let Some(ref key) = claimed_key {
                let _ = state.db.release_failed_idempotency(
                    &actor,
                    "create_manual_backup",
                    "manual",
                    key,
                );
            }
            let _ = state.db.raise_alert(
                ALERT_KEY_MANUAL_BACKUP_FAILED,
                "critical",
                "backup",
                &format!("手动备份创建失败: {}", e),
            );
            let _ = state.db.append_audit_log(
                &actor,
                "create_manual_backup",
                "backup",
                "manual",
                "failed",
                &req_id,
                0,
                &json!({"error": e}).to_string(),
            );
            json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &req_id,
                "BACKUP_CREATE_FAILED",
                None,
                e,
            )
        }
        Err(e) => {
            if let Some(ref key) = claimed_key {
                let _ = state.db.release_failed_idempotency(
                    &actor,
                    "create_manual_backup",
                    "manual",
                    key,
                );
            }
            let msg = format!("备份任务执行异常: {}", e);
            let _ = state.db.raise_alert(
                ALERT_KEY_MANUAL_BACKUP_FAILED,
                "critical",
                "backup",
                &msg,
            );
            json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &req_id,
                "BACKUP_TASK_FAILED",
                None,
                msg,
            )
        }
    }
}

async fn list_backups_handler(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    match list_backup_records(&state.db) {
        Ok(list) => {
            let items: Vec<Value> = list
                .iter()
                .map(|r| backup_record_view(&state.cfg, r))
                .collect();
            json_ok(
                StatusCode::OK,
                &req_id,
                json!({
                    "ok": true,
                    "backup_dir": backups_dir(&state.cfg).to_string_lossy(),
                    "backups": items,
                    "request_id": req_id
                }),
            )
        }
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e),
    }
}

async fn download_backup_handler(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let req_id = new_request_id();
    let session = match require_auth_session(&state, &headers, &req_id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if !is_safe_backup_id(&id) {
        return json_err(
            StatusCode::BAD_REQUEST,
            &req_id,
            "INVALID_BACKUP_ID",
            Some("id"),
            "备份 ID 格式无效",
        );
    }
    // B14.3: Downloading backup packages (contains credential snapshots) requires password reauthentication
    let req_hash = canonical_json_hash(&json!({}));
    if let Err(r) = require_reauth(
        &state,
        &headers,
        &session,
        "download_backup",
        &id,
        &req_hash,
        "",
        &req_id,
    ) {
        return r;
    }
    let actor = session.username;
    let rec = match find_backup_record(&state.db, &id) {
        Ok(Some(r)) => r,
        Ok(None) => {
            return json_err(
                StatusCode::NOT_FOUND,
                &req_id,
                "BACKUP_NOT_FOUND",
                None,
                "备份记录不存在",
            );
        }
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e),
    };
    if !is_safe_filename(&rec.filename) {
        return json_err(
            StatusCode::BAD_REQUEST,
            &req_id,
            "INVALID_BACKUP_FILENAME",
            None,
            "备份文件名不安全",
        );
    }
    let path = backups_dir(&state.cfg).join(&rec.filename);
    let data = match fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            return json_err(
                StatusCode::NOT_FOUND,
                &req_id,
                "BACKUP_FILE_MISSING",
                None,
                format!("备份文件不存在或无法读取: {}", e),
            );
        }
    };

    let _ = state.db.append_audit_log(
        &actor,
        "download_backup",
        "backup",
        &rec.id,
        "ok",
        &req_id,
        0,
        &json!({"filename": rec.filename, "size_bytes": data.len()}).to_string(),
    );

    let mut resp_headers = no_store_headers(&req_id);
    resp_headers.insert(
        "content-type",
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename=\"{}\"", rec.filename)) {
        resp_headers.insert("content-disposition", cd);
    }
    if let Ok(hv) = HeaderValue::from_str(&rec.sha256) {
        resp_headers.insert("x-backup-sha256", hv);
    }
    (StatusCode::OK, resp_headers, data).into_response()
}

#[derive(Debug, Deserialize)]
struct ImportBackupWrapper {
    note: Option<String>,
    package: Value,
}

async fn import_backup_handler(
    State(state): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };

    // Support both raw BackupPackage JSON body and `{ "note": "...", "package": { ... } }` wrapper
    let (pkg_bytes, note_override): (Vec<u8>, Option<String>) =
        if let Ok(wrapper) = serde_json::from_slice::<ImportBackupWrapper>(&body) {
            match serde_json::to_vec_pretty(&wrapper.package) {
                Ok(b) => (b, wrapper.note),
                Err(e) => {
                    return json_err(
                        StatusCode::BAD_REQUEST,
                        &req_id,
                        "INVALID_JSON",
                        None,
                        format!("序列化导入备份包失败: {}", e),
                    );
                }
            }
        } else {
            (body.to_vec(), None)
        };

    let cfg = state.cfg.clone();
    let db = state.db.clone();
    let actor_clone = actor.clone();
    let res = tokio::task::spawn_blocking(move || {
        import_backup_package(&cfg, &db, &pkg_bytes, note_override.as_deref(), &actor_clone)
    })
    .await;

    match res {
        Ok(Ok(rec)) => {
            let _ = state.db.append_audit_log(
                &actor,
                "import_backup",
                "backup",
                &rec.id,
                "ok",
                &req_id,
                0,
                &json!({
                    "filename": rec.filename,
                    "format_version": rec.format_version,
                    "sha256": rec.sha256,
                    "size_bytes": rec.size_bytes
                })
                .to_string(),
            );
            json_ok(
                StatusCode::CREATED,
                &req_id,
                json!({
                    "ok": true,
                    "backup": backup_record_view(&state.cfg, &rec),
                    "request_id": req_id
                }),
            )
        }
        Ok(Err((status, code, msg))) => {
            let _ = state.db.append_audit_log(
                &actor,
                "import_backup",
                "backup",
                "import",
                "failed",
                &req_id,
                0,
                &json!({"code": code, "error": msg}).to_string(),
            );
            json_err(status, &req_id, &code, None, msg)
        }
        Err(e) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &req_id,
            "IMPORT_TASK_FAILED",
            None,
            format!("导入任务异常: {}", e),
        ),
    }
}

async fn verify_backup_handler(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    if !is_safe_backup_id(&id) {
        return json_err(
            StatusCode::BAD_REQUEST,
            &req_id,
            "INVALID_BACKUP_ID",
            Some("id"),
            "备份 ID 格式无效",
        );
    }

    let cfg = state.cfg.clone();
    let db = state.db.clone();
    let id_clone = id.clone();
    let res = tokio::task::spawn_blocking(move || verify_backup_by_id(&cfg, &db, &id_clone)).await;

    match res {
        Ok(Ok(Some(report))) => {
            let _ = state.db.append_audit_log(
                &actor,
                "verify_backup",
                "backup",
                &id,
                if report.valid { "ok" } else { "failed" },
                &req_id,
                0,
                &json!({
                    "valid": report.valid,
                    "integrity_check": report.integrity_check,
                    "errors": report.errors
                })
                .to_string(),
            );
            let status = if report.valid {
                StatusCode::OK
            } else {
                StatusCode::UNPROCESSABLE_ENTITY
            };
            json_ok(
                status,
                &req_id,
                json!({
                    "ok": report.valid,
                    "report": report,
                    "request_id": req_id
                }),
            )
        }
        Ok(Ok(None)) => json_err(
            StatusCode::NOT_FOUND,
            &req_id,
            "BACKUP_NOT_FOUND",
            None,
            "备份记录不存在",
        ),
        Ok(Err(e)) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &req_id,
            "VERIFY_ERROR",
            None,
            e,
        ),
        Err(e) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &req_id,
            "VERIFY_TASK_FAILED",
            None,
            format!("校验任务异常: {}", e),
        ),
    }
}

#[derive(Debug, Deserialize, Default)]
struct PreviewRestoreReq {
    scope: Option<String>,
}

async fn preview_restore_handler(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth_write(&state, &headers, &req_id) {
        return r;
    }
    if !is_safe_backup_id(&id) {
        return json_err(
            StatusCode::BAD_REQUEST,
            &req_id,
            "INVALID_BACKUP_ID",
            Some("id"),
            "备份 ID 格式无效",
        );
    }
    let req: PreviewRestoreReq = if body.is_empty() || body.iter().all(|b| b.is_ascii_whitespace()) {
        PreviewRestoreReq::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(e) => {
                return json_err(
                    StatusCode::BAD_REQUEST,
                    &req_id,
                    "INVALID_JSON",
                    None,
                    format!("请求体 JSON 格式错误: {}", e),
                );
            }
        }
    };
    let scope = match RestoreScope::parse(req.scope.as_deref()) {
        Ok(s) => s,
        Err(msg) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                &req_id,
                "INVALID_RESTORE_SCOPE",
                Some("scope"),
                msg,
            );
        }
    };

    let cfg = state.cfg.clone();
    let db = state.db.clone();
    let res =
        tokio::task::spawn_blocking(move || preview_restore_with_scope(&cfg, &db, &id, scope))
            .await;

    match res {
        Ok(Ok(preview)) => json_ok(
            StatusCode::OK,
            &req_id,
            json!({
                "ok": true,
                "preview_id": preview.preview_id,
                "scope": preview.scope,
                "base_revision": preview.base_revision,
                "backup_sha256": preview.backup_sha256,
                "expires_at": preview.expires_at,
                "preview": preview,
                "request_id": req_id
            }),
        ),
        Ok(Err((status, code, msg))) => json_err(status, &req_id, &code, None, msg),
        Err(e) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &req_id,
            "PREVIEW_TASK_FAILED",
            None,
            format!("预览恢复异常: {}", e),
        ),
    }
}

#[derive(Debug, Deserialize, Default)]
struct RestoreReq {
    #[serde(default)]
    preview_id: String,
    confirm: Option<bool>,
    scope: Option<String>,
}

async fn restore_backup_handler(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> Response {
    let req_id = new_request_id();
    let session = match require_auth_write_session(&state, &headers, &req_id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if !is_safe_backup_id(&id) {
        return json_err(
            StatusCode::BAD_REQUEST,
            &req_id,
            "INVALID_BACKUP_ID",
            Some("id"),
            "备份 ID 格式无效",
        );
    }

    let raw_val: Value = if body.is_empty() {
        return json_err(
            StatusCode::BAD_REQUEST,
            &req_id,
            "PREVIEW_REQUIRED",
            Some("preview_id"),
            "恢复请求必须提供 preview_id 与 confirm=true",
        );
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(e) => {
                return json_err(
                    StatusCode::BAD_REQUEST,
                    &req_id,
                    "INVALID_JSON",
                    None,
                    format!("请求体 JSON 格式错误: {}", e),
                );
            }
        }
    };
    let req: RestoreReq = match serde_json::from_value(raw_val.clone()) {
        Ok(v) => v,
        Err(e) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                &req_id,
                "INVALID_JSON",
                None,
                format!("恢复请求字段格式错误: {}", e),
            );
        }
    };
    if req.confirm != Some(true) {
        return json_err(
            StatusCode::BAD_REQUEST,
            &req_id,
            "RESTORE_NOT_CONFIRMED",
            Some("confirm"),
            "恢复操作必须显式传入 confirm=true",
        );
    }
    if req.preview_id.trim().is_empty() {
        return json_err(
            StatusCode::BAD_REQUEST,
            &req_id,
            "PREVIEW_REQUIRED",
            Some("preview_id"),
            "执行恢复前必须先获取有效的 preview_id",
        );
    }
    let req_scope = match req.scope.as_deref() {
        Some(raw) if !raw.trim().is_empty() => match RestoreScope::parse(Some(raw)) {
            Ok(s) => Some(s),
            Err(msg) => {
                return json_err(
                    StatusCode::BAD_REQUEST,
                    &req_id,
                    "INVALID_RESTORE_SCOPE",
                    Some("scope"),
                    msg,
                );
            }
        },
        _ => None,
    };

    // B06 + B14.3: Restore requires an explicit non-empty Idempotency-Key
    let idem_key = match extract_optional_idem_key(&headers, &req_id) {
        Ok(Some(k)) => k,
        Ok(None) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                &req_id,
                "IDEMPOTENCY_KEY_REQUIRED",
                Some("Idempotency-Key"),
                "备份恢复必须携带 Idempotency-Key 请求头",
            );
        }
        Err(r) => return r,
    };

    let request_hash = canonical_json_hash(&raw_val);
    let now = Utc::now().timestamp();
    let op_id = format!("op_restore_{}", &Uuid::new_v4().simple().to_string()[..12]);

    // B06: Idempotency check BEFORE consuming reauth grant so retries of an accepted restore return
    // the original operation_id without re-creating a task or requiring a new password prompt (B14.3.4).
    match state.db.claim_idempotency(
        &session.username,
        "restore_backup",
        &id,
        &idem_key,
        &request_hash,
        &op_id,
        now,
        BACKUP_IDEMPOTENCY_TTL_SECS,
    ) {
        Ok(IdempotencyClaim::Claimed) => {}
        Ok(IdempotencyClaim::ReplayCompleted {
            status_code,
            response_json,
            operation_id,
        }) => {
            let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::ACCEPTED);
            let mut val: Value =
                serde_json::from_str(&response_json).unwrap_or_else(|_| json!({"ok": true}));
            if let Some(obj) = val.as_object_mut() {
                obj.insert("idempotent_replay".into(), json!(true));
                obj.insert("request_id".into(), json!(req_id));
                if !operation_id.is_empty() && !obj.contains_key("operation_id") {
                    obj.insert("operation_id".into(), json!(operation_id));
                }
            }
            return json_ok(status, &req_id, val);
        }
        Ok(IdempotencyClaim::InProgress { operation_id })
        | Ok(IdempotencyClaim::PendingApply { operation_id, .. }) => {
            let cur_st = state
                .db
                .get_operation(&operation_id)
                .ok()
                .flatten()
                .map(|o| o.status)
                .unwrap_or_else(|| "queued".to_string());
            return json_ok(
                StatusCode::ACCEPTED,
                &req_id,
                json!({
                    "ok": true,
                    "accepted": true,
                    "idempotent_replay": true,
                    "operation_id": operation_id,
                    "operation_status": cur_st,
                    "status": cur_st,
                    "backup_id": id,
                    "request_id": req_id
                }),
            );
        }
        Ok(IdempotencyClaim::PayloadMismatch) => {
            return json_err(
                StatusCode::CONFLICT,
                &req_id,
                "IDEMPOTENCY_CONFLICT",
                Some("Idempotency-Key"),
                "相同 Idempotency-Key 不可用于不同恢复请求内容",
            );
        }
        Ok(IdempotencyClaim::Expired) => {
            return json_err(
                StatusCode::CONFLICT,
                &req_id,
                "IDEMPOTENCY_KEY_EXPIRED",
                Some("Idempotency-Key"),
                "该 Idempotency-Key 已过期，请使用新的幂等键重新确认恢复",
            );
        }
        Err(e) => {
            return json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &req_id,
                "DB_ERROR",
                None,
                e,
            );
        }
    }

    // B08.2: Validate preview_id binding (backup_id, backup_sha256, scope, expiry, base_revision)
    let (preview_rec, _backup_rec) = match validate_restore_preview_binding(
        &state.cfg,
        &state.db,
        &id,
        &req.preview_id,
        req_scope,
    ) {
        Ok(v) => v,
        Err((status, code, msg)) => {
            let _ = state.db.release_failed_idempotency(
                &session.username,
                "restore_backup",
                &id,
                &idem_key,
            );
            return json_err(status, &req_id, &code, Some("preview_id"), msg);
        }
    };

    let applied_rev = state
        .db
        .get_applied_config_version()
        .ok()
        .flatten()
        .map(|v| v.version)
        .unwrap_or(0);
    let journal_path = restore_journal_dir(&state.cfg, &op_id)
        .join("journal.json")
        .to_string_lossy()
        .to_string();

    let op = OperationRecord {
        id: op_id.clone(),
        kind: "backup_restore".to_string(),
        status: "queued".to_string(),
        phase: "preparing".to_string(),
        actor: session.username.clone(),
        request_id: req_id.clone(),
        idempotency_key: idem_key.clone(),
        desired_revision: preview_rec.base_revision,
        applied_revision: applied_rev,
        target_summary: format!("backup={} scope={}", id, preview_rec.scope),
        journal_path,
        payload_json: json!({
            "backup_id": id,
            "preview_id": preview_rec.preview_id,
            "scope": preview_rec.scope,
            "backup_sha256": preview_rec.backup_sha256,
            "base_revision": preview_rec.base_revision
        })
        .to_string(),
        result_json: "{}".to_string(),
        error_code: String::new(),
        error_message: String::new(),
        created_at: now,
        updated_at: now,
        finished_at: 0,
        version: 1,
    };

    // B14.3.4: Atomically consume exact single-use reauth grant AND persist durable `operations` acceptance in ONE tx
    if let Err(r) = require_reauth_and_accept_operation(
        &state,
        &headers,
        &session,
        "restore_backup",
        &id,
        &request_hash,
        &idem_key,
        &op,
        &req_id,
    ) {
        let _ = state.db.release_failed_idempotency(
            &session.username,
            "restore_backup",
            &id,
            &idem_key,
        );
        return r;
    }

    let accepted_body = json!({
        "ok": true,
        "accepted": true,
        "operation_id": op_id,
        "operation_status": "queued",
        "status": "queued",
        "backup_id": id,
        "preview_id": preview_rec.preview_id,
        "scope": preview_rec.scope,
        "desired_revision": preview_rec.base_revision,
        "applied_revision": applied_rev,
        "message": "恢复任务已持久化受理并在维护屏障中后台执行，请通过 /api/operations/{id} 查询进度；恢复成功后旧会话将自动失效",
        "request_id": req_id
    });

    let _ = state.db.complete_idempotency(
        &session.username,
        "restore_backup",
        &id,
        &idem_key,
        &op_id,
        StatusCode::ACCEPTED.as_u16(),
        &accepted_body.to_string(),
    );

    let cfg_bg = state.cfg.clone();
    let db_bg = state.db.clone();
    let coord_bg = state.coordinator.clone();
    let op_id_bg = op_id.clone();
    tokio::spawn(async move {
        let _ = execute_restore_operation(
            cfg_bg,
            db_bg,
            coord_bg,
            op_id_bg,
            RestoreFaultInjection::None,
        )
        .await;
    });

    json_ok(StatusCode::ACCEPTED, &req_id, accepted_body)
}

async fn delete_backup_handler(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    if !is_safe_backup_id(&id) {
        return json_err(
            StatusCode::BAD_REQUEST,
            &req_id,
            "INVALID_BACKUP_ID",
            Some("id"),
            "备份 ID 格式无效",
        );
    }

    match delete_backup_by_id(&state.cfg, &state.db, &id) {
        Ok(true) => {
            let _ = state.db.append_audit_log(
                &actor,
                "delete_backup",
                "backup",
                &id,
                "ok",
                &req_id,
                0,
                "{}",
            );
            json_ok(
                StatusCode::OK,
                &req_id,
                json!({"ok": true, "deleted_id": id, "request_id": req_id}),
            )
        }
        Ok(false) => json_err(
            StatusCode::NOT_FOUND,
            &req_id,
            "BACKUP_NOT_FOUND",
            None,
            "备份记录不存在",
        ),
        Err(e) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &req_id,
            "BACKUP_DELETE_FAILED",
            None,
            e,
        ),
    }
}

// ============================================================================
// HTTP Handlers — OPS-01
// ============================================================================

async fn get_diagnostics_handler(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    let cfg = state.cfg.clone();
    let db = state.db.clone();
    let tel = state.telemetry.clone();
    let res = tokio::task::spawn_blocking(move || run_diagnostics(&cfg, &db, &tel)).await;
    match res {
        Ok(report) => json_ok(
            StatusCode::OK,
            &req_id,
            json!({
                "ok": true,
                "diagnostics": report,
                "build": build_info(),
                "request_id": req_id
            }),
        ),
        Err(e) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &req_id,
            "DIAGNOSTICS_FAILED",
            None,
            format!("诊断执行异常: {}", e),
        ),
    }
}

async fn download_diagnostics_bundle_handler(
    State(state): State<AdminState>,
    headers: HeaderMap,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let cfg = state.cfg.clone();
    let db = state.db.clone();
    let tel = state.telemetry.clone();
    let res = tokio::task::spawn_blocking(move || {
        build_sanitized_diagnostics_bundle(&cfg, &db, &tel)
    })
    .await;

    let bundle = match res {
        Ok(b) => b,
        Err(e) => {
            return json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &req_id,
                "DIAGNOSTICS_BUNDLE_FAILED",
                None,
                format!("生成脱敏诊断包失败: {}", e),
            );
        }
    };

    let _ = state.db.append_audit_log(
        &actor,
        "export_diagnostics_bundle",
        "ops",
        "diagnostics",
        "ok",
        &req_id,
        0,
        "{}",
    );

    let ts = Utc::now().format("%Y%m%d-%H%M%S");
    let filename = format!("nodepulse-diagnostics-{}.json", ts);
    let mut resp_headers = no_store_headers(&req_id);
    resp_headers.insert(
        "content-type",
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename=\"{}\"", filename)) {
        resp_headers.insert("content-disposition", cd);
    }
    (
        StatusCode::OK,
        resp_headers,
        serde_json::to_string_pretty(&bundle).unwrap_or_else(|_| "{}".to_string()),
    )
        .into_response()
}

// ============================================================================
// HTTP Handlers — OPS-02 / B11 Certificate Lifecycle & Renewal Results
// ============================================================================

async fn get_cert_status_handler(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    let _ = sync_renewal_result_file(&state.cfg, &state.db);
    let now = Utc::now().timestamp();
    let history = list_recent_cert_checks(&state.db, 10).unwrap_or_default();
    let latest = history.first().cloned();
    let renewal_history = list_recent_cert_renewal_runs(&state.db, 10).unwrap_or_default();
    let latest_renewal = renewal_history.first().cloned();
    let disk_cert = read_cert_info(&state.cfg.cert_fullchain_path);
    let disk_fingerprint = read_disk_cert_fingerprint(&state.cfg.cert_fullchain_path)
        .or_else(|| latest.as_ref().map(|c| c.disk_fingerprint.clone()).filter(|s| !s.is_empty()))
        .unwrap_or_default();
    let (permissions_ok, permission_detail) =
        check_cert_and_key_permissions(&state.cfg.cert_fullchain_path, &state.cfg.cert_privkey_path);
    let public_key_matched = if Path::new(&state.cfg.cert_fullchain_path).exists()
        && Path::new(&state.cfg.cert_privkey_path).exists()
    {
        verify_tls_cert_and_key(&state.cfg.cert_fullchain_path, &state.cfg.cert_privkey_path)
            .is_ok()
    } else {
        latest.as_ref().map(|c| c.public_key_matched).unwrap_or(false)
    };
    let hook_path = effective_hook_path(&state.db);
    let (hook_exists, hook_executable, hook_ok, hook_detail) =
        check_renewal_hook_detailed(&hook_path);
    let warn_days = effective_cert_warn_days(&state.db);
    let critical_days = effective_cert_critical_days(&state.db);
    let interval_secs = effective_cert_check_interval_secs(&state.db);
    let stale = match &latest {
        None => true,
        Some(c) => now.saturating_sub(c.checked_at) > (interval_secs.saturating_mul(2) as i64),
    };
    let cert_alerts: Vec<_> = state
        .db
        .list_alerts(true)
        .unwrap_or_default()
        .into_iter()
        .filter(|a| a.category == "cert")
        .collect();

    let nginx_fp = latest
        .as_ref()
        .map(|c| c.nginx_loaded_fingerprint.clone())
        .unwrap_or_default();
    let hy2_fp = latest
        .as_ref()
        .map(|c| c.hy2_loaded_fingerprint.clone())
        .unwrap_or_default();
    let nginx_ok = latest.as_ref().map(|c| c.nginx_tls_ok).unwrap_or(false);
    let hy2_ok = latest.as_ref().map(|c| c.hy2_quic_ok).unwrap_or(false);
    let stale_loaded_cert = latest.as_ref().map(|c| c.stale_loaded_cert).unwrap_or(false)
        || (!disk_fingerprint.is_empty() && !nginx_fp.is_empty() && nginx_fp != disk_fingerprint)
        || (!disk_fingerprint.is_empty() && !hy2_fp.is_empty() && hy2_fp != disk_fingerprint);

    json_ok(
        StatusCode::OK,
        &req_id,
        json!({
            "ok": true,
            "cert_path": state.cfg.cert_fullchain_path,
            "key_path": state.cfg.cert_privkey_path,
            "expected_domain": state.cfg.public_host,
            "warn_days_threshold": warn_days,
            "critical_days_threshold": critical_days,
            "check_interval_secs": interval_secs,
            "stale": stale,
            "disk_cert": disk_cert,
            "disk_fingerprint": disk_fingerprint,
            "public_key_matched": public_key_matched,
            "permissions": {
                "ok": permissions_ok,
                "detail": permission_detail
            },
            "hook": {
                "path": hook_path,
                "exists": hook_exists,
                "executable": hook_executable,
                "ok": hook_ok,
                "detail": hook_detail
            },
            "endpoints": {
                "nginx_tls": {
                    "ok": nginx_ok,
                    "loaded_fingerprint": nginx_fp,
                    "matches_disk": !disk_fingerprint.is_empty() && nginx_fp == disk_fingerprint,
                    "detail": latest.as_ref().map(|c| c.tls_handshake_detail.clone()).unwrap_or_default()
                },
                "hy2_quic": {
                    "ok": hy2_ok,
                    "loaded_fingerprint": hy2_fp,
                    "matches_disk": !disk_fingerprint.is_empty() && hy2_fp == disk_fingerprint,
                    "detail": latest.as_ref().map(|c| c.hy2_quic_detail.clone()).unwrap_or_default()
                }
            },
            "stale_loaded_cert": stale_loaded_cert,
            "latest_renewal": latest_renewal,
            "renewal_history": renewal_history,
            "latest_check": latest,
            "history": history,
            "active_alerts": cert_alerts,
            "request_id": req_id
        }),
    )
}

#[derive(Debug, Deserialize, Default)]
struct RunCertCheckReq {
    tls_connect_addr: Option<String>,
    hy2_connect_addr: Option<String>,
    #[serde(default)]
    skip_tls_probe: bool,
    #[serde(default)]
    skip_hy2_probe: bool,
}

async fn run_cert_check_handler(
    State(state): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };

    let req: RunCertCheckReq = if body.is_empty() {
        RunCertCheckReq::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(e) => {
                return json_err(
                    StatusCode::BAD_REQUEST,
                    &req_id,
                    "INVALID_JSON",
                    None,
                    format!("请求体 JSON 格式错误: {}", e),
                );
            }
        }
    };

    let validated_addr = match req.tls_connect_addr {
        Some(ref addr) if !addr.trim().is_empty() => {
            match validate_safe_tls_connect_addr(addr, &state.cfg.public_host) {
                Ok(a) => Some(a),
                Err(msg) => {
                    return json_err(
                        StatusCode::BAD_REQUEST,
                        &req_id,
                        "INVALID_TLS_ADDR",
                        Some("tls_connect_addr"),
                        msg,
                    );
                }
            }
        }
        _ => None,
    };
    let validated_hy2_addr = match req.hy2_connect_addr {
        Some(ref addr) if !addr.trim().is_empty() => {
            match validate_safe_tls_connect_addr(addr, &state.cfg.public_host) {
                Ok(a) => Some(a),
                Err(msg) => {
                    return json_err(
                        StatusCode::BAD_REQUEST,
                        &req_id,
                        "INVALID_HY2_ADDR",
                        Some("hy2_connect_addr"),
                        msg,
                    );
                }
            }
        }
        _ => None,
    };

    let opts = CertCheckOverride {
        tls_connect_addr: validated_addr,
        hy2_connect_addr: validated_hy2_addr,
        skip_tls_probe: req.skip_tls_probe,
        skip_hy2_probe: req.skip_hy2_probe,
        ..Default::default()
    };

    match run_cert_lifecycle_check(&state.cfg, &state.db, opts).await {
        Ok(check) => {
            let _ = state.db.append_audit_log(
                &actor,
                "cert_check",
                "cert",
                &check.domain_expected,
                if check.overall_ok { "ok" } else { "warn_or_fail" },
                &req_id,
                0,
                &json!({
                    "days_remaining": check.days_remaining,
                    "domain_matched": check.domain_matched,
                    "permissions_ok": check.permissions_ok,
                    "public_key_matched": check.public_key_matched,
                    "hook_ok": check.hook_ok,
                    "nginx_tls_ok": check.nginx_tls_ok,
                    "hy2_quic_ok": check.hy2_quic_ok,
                    "stale_loaded_cert": check.stale_loaded_cert
                })
                .to_string(),
            );
            let active_alerts: Vec<_> = state
                .db
                .list_alerts(true)
                .unwrap_or_default()
                .into_iter()
                .filter(|a| a.category == "cert")
                .collect();
            json_ok(
                StatusCode::OK,
                &req_id,
                json!({
                    "ok": true,
                    "check": check,
                    "active_alerts": active_alerts,
                    "request_id": req_id
                }),
            )
        }
        Err(e) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &req_id,
            "CERT_CHECK_FAILED",
            None,
            e,
        ),
    }
}

#[derive(Debug, Deserialize)]
struct RecordCertRenewalResultReq {
    #[serde(default)]
    hook_path: String,
    #[serde(default)]
    source: Option<String>,
    executed_at: Option<i64>,
    exit_code: i64,
    ok: Option<bool>,
    #[serde(default)]
    cert_fingerprint: String,
    #[serde(default)]
    nginx_fingerprint: String,
    #[serde(default)]
    hy2_fingerprint: String,
    #[serde(default)]
    detail: String,
}

async fn record_cert_renewal_result_handler(
    State(state): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };

    let req: RecordCertRenewalResultReq = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                &req_id,
                "INVALID_JSON",
                None,
                format!("请求体 JSON 格式错误: {}", e),
            );
        }
    };

    let now = Utc::now().timestamp();
    let hook_path = if req.hook_path.trim().is_empty() {
        effective_hook_path(&state.db)
    } else {
        req.hook_path.trim().to_string()
    };
    let eff_ok = req.exit_code == 0 && req.ok.unwrap_or(true);
    let run = CertRenewalRunRecord {
        id: 0,
        hook_path: hook_path.clone(),
        source: req.source.unwrap_or_else(|| "api_hook".to_string()),
        executed_at: req.executed_at.unwrap_or(now),
        exit_code: req.exit_code,
        ok: eff_ok,
        cert_fingerprint: req.cert_fingerprint,
        nginx_fingerprint: req.nginx_fingerprint,
        hy2_fingerprint: req.hy2_fingerprint,
        detail: req.detail,
    };

    let prober = ProductionCertProber;
    match record_cert_renewal_run_and_recheck(
        &state.cfg,
        &state.db,
        run,
        CertCheckOverride::default(),
        &prober,
    )
    .await
    {
        Ok((saved, check)) => {
            let _ = state.db.append_audit_log(
                &actor,
                "record_cert_renewal_result",
                "cert",
                &hook_path,
                if saved.ok { "ok" } else { "failed" },
                &req_id,
                0,
                &json!({
                    "run_id": saved.id,
                    "exit_code": saved.exit_code,
                    "ok": saved.ok,
                    "cert_fingerprint": saved.cert_fingerprint,
                    "nginx_tls_ok": check.nginx_tls_ok,
                    "hy2_quic_ok": check.hy2_quic_ok,
                    "stale_loaded_cert": check.stale_loaded_cert
                })
                .to_string(),
            );
            let active_alerts: Vec<_> = state
                .db
                .list_alerts(true)
                .unwrap_or_default()
                .into_iter()
                .filter(|a| a.category == "cert")
                .collect();
            json_ok(
                StatusCode::CREATED,
                &req_id,
                json!({
                    "ok": true,
                    "renewal_run": saved,
                    "check": check,
                    "active_alerts": active_alerts,
                    "request_id": req_id
                }),
            )
        }
        Err(e) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &req_id,
            "CERT_RENEWAL_RECORD_FAILED",
            None,
            e,
        ),
    }
}

// ============================================================================
// Unit Tests — BAK-01-A, BAK-01-B, OPS-01-A, OPS-02-A
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{hash_password, issue_session, LoginRateLimiter, SESSION_COOKIE};
    use crate::cores::ApplyCoordinator;
    use crate::db::{TrafficBatchInput, TrafficPoint};
    use crate::policy::{
        compile_routing_template, detect_platform, render_subscription_with_options,
        RoutingTemplateConfig,
    };
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use std::sync::Arc;
    use tower::ServiceExt;

    struct TestEnv {
        _dir: StagingDir,
        cfg: Arc<AppConfig>,
        db: Database,
        state: AdminState,
        app: Router,
        cookie: String,
    }

    fn make_isolated_env(tag: &str, admin_pass: &str) -> TestEnv {
        let dir = StagingDir::create(tag).expect("create isolated test dir");
        let db_path = dir.join("nodepulse.db");
        let mut cfg = AppConfig::default();
        cfg.data_dir = dir.path.to_string_lossy().to_string();
        cfg.db_path = db_path.to_string_lossy().to_string();
        cfg.xray_config_path = dir.join("xray.json").to_string_lossy().to_string();
        cfg.hysteria_config_path = dir.join("hysteria.yaml").to_string_lossy().to_string();
        cfg.xray_bin = dir.join("mock-xray").to_string_lossy().to_string();
        cfg.hysteria_bin = dir.join("mock-hysteria").to_string_lossy().to_string();
        cfg.xray_api_addr = "127.0.0.1:0".to_string();
        cfg.hysteria_stats_addr = "127.0.0.1:0".to_string();
        cfg.cert_fullchain_path = dir.join("fullchain.pem").to_string_lossy().to_string();
        cfg.cert_privkey_path = dir.join("privkey.pem").to_string_lossy().to_string();
        cfg.dry_run = true;
        cfg.public_host = "node.example.com".to_string();
        cfg.admin_base_path = "/np-secret-panel".to_string();
        cfg.raw_prefix = "/raw-secret-prefix-99/".to_string();
        cfg.clash_prefix = "/clash-secret-prefix-88/".to_string();

        let db = Database::open(&cfg.db_path).expect("open file-backed sqlite db");
        ensure_v4_backup_ops_tables(&db).expect("create V4 backup_ops tables");
        db.set_setting("admin_username", "admin").unwrap();
        db.set_setting("admin_password_hash", &hash_password(admin_pass).unwrap())
            .unwrap();
        db.set_setting("region_label", "Default · Baseline").unwrap();

        let raw_tok = issue_session(&db, "admin").expect("issue session");
        let cookie = format!("{}={}", SESSION_COOKIE, raw_tok);

        let cfg_arc = Arc::new(cfg);
        let state = AdminState {
            cfg: cfg_arc.clone(),
            db: db.clone(),
            telemetry: LiveTelemetry::default(),
            limiter: LoginRateLimiter::default(),
            coordinator: ApplyCoordinator::default(),
        };
        let app = Router::new()
            .nest("/api", router())
            .with_state(state.clone());

        TestEnv {
            _dir: dir,
            cfg: cfg_arc,
            db,
            state,
            app,
            cookie,
        }
    }

    fn seed_production_like_data(env: &TestEnv) {
        let ib1_id = env
            .db
            .create_inbound(&Inbound {
                id: 0,
                tag: "in-443-tcp".into(),
                remark: "Node-VLESS".into(),
                protocol: "vless-reality".into(),
                listen: "0.0.0.0".into(),
                port: 443,
                enabled: true,
                settings_json: json!({
                    "dest": "127.0.0.1:45153",
                    "server_name": "node.example.com",
                    "private_key": "SUPER_SECRET_REALITY_PRIVKEY_99999",
                    "public_key": "PUBKEY_SAFE_1234567890",
                    "short_ids": ["abcd1234"],
                    "min_client_ver": "1.8.2"
                })
                .to_string(),
                total_up: 111_000,
                total_down: 222_000,
                version: 1,
            })
            .unwrap();

        let ib2_id = env
            .db
            .create_inbound(&Inbound {
                id: 0,
                tag: "in-443-udp".into(),
                remark: "Node-HY2".into(),
                protocol: "hysteria2".into(),
                listen: "0.0.0.0".into(),
                port: 443,
                enabled: true,
                settings_json: json!({
                    "masquerade_url": "https://127.0.0.1:45153",
                    "stats_secret": "HY2_SUPER_SECRET_STATS_KEY_777"
                })
                .to_string(),
                total_up: 333_000,
                total_down: 444_000,
                version: 1,
            })
            .unwrap();

        let u1_id = env
            .db
            .create_user(&User {
                id: 0,
                name: "vless".into(),
                core_id: "vless".into(),
                sub_token: "TOKEN_VLESS_PROD_99887766".into(),
                vless_uuid: "11111111-2222-4333-8444-555555555555".into(),
                vless_flow: "xtls-rprx-vision".into(),
                hy2_password: "HY2_PASS_VLESS_SECRET_111".into(),
                enabled: true,
                up_bytes: 4_200_015_604,
                down_bytes: 7_450_185_389,
                quota_bytes: 214_748_364_800,
                expire_at: 1_823_529_600,
                note: "prod-vless".into(),
                created_at: 1_795_593_912,
                version: 1,
                total_up_lifetime: 4_200_015_604,
                total_down_lifetime: 7_450_185_389,
                last_active_at: 0,
                last_sub_at: 0,
                auto_reset_enabled: true,
                reset_day: 15,
                last_reset_period: String::new(),
                last_reset_at: 0,
            })
            .unwrap();

        let u2_id = env
            .db
            .create_user(&User {
                id: 0,
                name: "美".into(),
                core_id: "美".into(),
                sub_token: "TOKEN_MEI_PROD_11223344".into(),
                vless_uuid: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".into(),
                vless_flow: "xtls-rprx-vision".into(),
                hy2_password: "HY2_PASS_MEI_SECRET_222".into(),
                enabled: true,
                up_bytes: 987_654_321,
                down_bytes: 1_234_567_890,
                quota_bytes: 107_374_182_400,
                expire_at: 1_855_000_000,
                note: "prod-mei".into(),
                created_at: 1_795_593_999,
                version: 1,
                total_up_lifetime: 987_654_321,
                total_down_lifetime: 1_234_567_890,
                last_active_at: 0,
                last_sub_at: 0,
                auto_reset_enabled: false,
                reset_day: 1,
                last_reset_period: String::new(),
                last_reset_at: 0,
            })
            .unwrap();

        env.db.set_user_inbounds(u1_id, &[ib1_id, ib2_id]).unwrap();
        env.db.set_user_inbounds(u2_id, &[ib1_id]).unwrap();

        let mut tpl = RoutingTemplateConfig::default();
        tpl.china_direct.push("example-direct.cn".into());
        let (_, report) = compile_routing_template(&tpl).unwrap();
        env.db
            .save_rule_template(
                "prod-v2-rules",
                &serde_json::to_string(&tpl).unwrap(),
                &report.checksum,
                "custom test template",
                "admin",
            )
            .unwrap();

        // Add traffic sample + permanent daily/monthly aggregate
        env.db
            .record_traffic_sample(&TrafficPoint {
                ts: Utc::now().timestamp(),
                up_bps: 1024.0,
                down_bps: 4096.0,
                up_delta: 5000,
                down_delta: 20000,
                proxy_up_bps: 512.0,
                proxy_down_bps: 2048.0,
                gap: false,
            })
            .unwrap();

        let mut user_readings = HashMap::new();
        user_readings.insert("vless".to_string(), (1000, 2000));
        env.db
            .commit_traffic_batch(&TrafficBatchInput {
                batch_id: "batch-test-1".into(),
                source: "xray".into(),
                protocol: "vless-reality".into(),
                core_generation: "gen1".into(),
                now_ts: 1_795_600_000,
                tz_offset_secs: 8 * 3600,
                user_readings,
                inbound_readings: HashMap::new(),
                cumulative: false,
                default_inbound_tag: Some("in-443-tcp".into()),
            })
            .unwrap();
    }

    async fn read_json(res: Response) -> (StatusCode, Value) {
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let val = serde_json::from_slice(&bytes).unwrap_or_else(|_| {
            json!({"raw": String::from_utf8_lossy(&bytes).to_string()})
        });
        (status, val)
    }

    fn mint_reauth_token(
        db: &Database,
        cookie: &str,
        action: &str,
        object_id: &str,
        req_body: &Value,
        idem_key: &str,
    ) -> String {
        let sess_hash = crate::auth::current_session_hash(Some(cookie)).expect("session hash");
        let req_hash = canonical_json_hash(req_body);
        let now = Utc::now().timestamp();
        let (tok, _) = db
            .create_reauth_grant_at(
                &sess_hash,
                "admin",
                action,
                object_id,
                &req_hash,
                idem_key,
                now + 3600,
                now,
            )
            .expect("mint reauth grant");
        tok
    }

    async fn wait_for_operation_terminal(db: &Database, op_id: &str) -> OperationRecord {
        for _ in 0..200 {
            if let Ok(Some(op)) = db.get_operation(op_id) {
                if matches!(
                    op.status.as_str(),
                    "succeeded" | "failed" | "rolled_back" | "degraded" | "cancelled"
                ) {
                    return op;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("operation {} did not reach terminal state in time", op_id);
    }

    fn create_mock_executable(dir: &StagingDir, base_name: &str) -> PathBuf {
        #[cfg(windows)]
        {
            let p = dir.join(&format!("{}.cmd", base_name));
            fs::write(&p, "@echo off\r\nexit /b 0\r\n").expect("write mock cmd");
            p
        }
        #[cfg(not(windows))]
        {
            use std::os::unix::fs::PermissionsExt;
            let p = dir.join(&format!("{}.sh", base_name));
            fs::write(&p, "#!/bin/sh\nexit 0\n").expect("write mock sh");
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).expect("chmod mock sh");
            p
        }
    }

    fn enable_test_webhook(db: &Database) {
        let now = Utc::now().timestamp();
        db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO webhook_configs (name, url, secret, enabled, max_retries, timeout_secs, updated_at)
                 VALUES ('test-hook', 'http://127.0.0.1:1/hook', 'wh-sec-1234', 1, 3, 2, ?1)",
                params![now],
            )
            .map_err(|e| e.to_string())?;
            Ok(())
        })
        .expect("insert enabled webhook_configs row");
    }

    fn generate_test_self_signed_cert(
        cert_path: &Path,
        key_path: &Path,
        cn: &str,
        days: u32,
    ) -> String {
        let out = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                &key_path.to_string_lossy(),
                "-out",
                &cert_path.to_string_lossy(),
                "-days",
                &days.to_string(),
                "-subj",
                &format!("/CN={}", cn),
                "-addext",
                &format!("subjectAltName=DNS:{}", cn),
            ])
            .output()
            .expect("invoke openssl req");
        assert!(
            out.status.success(),
            "openssl req failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(key_path, fs::Permissions::from_mode(0o600));
        }
        read_disk_cert_fingerprint(&cert_path.to_string_lossy())
            .expect("compute generated cert fingerprint")
    }

    /// Mock service controller supporting per-call failure sequencing so tests can fail forward
    /// core restart while succeeding (or failing) rollback restart deterministically.
    struct SequencedServiceController {
        fail_first_n_restarts: std::sync::Mutex<HashMap<String, usize>>,
        always_fail_restarts: std::sync::Mutex<HashSet<String>>,
        restarts: std::sync::Mutex<Vec<String>>,
    }

    impl SequencedServiceController {
        fn fail_once(service: &str) -> Self {
            let mut m = HashMap::new();
            m.insert(service.to_string(), 1);
            Self {
                fail_first_n_restarts: std::sync::Mutex::new(m),
                always_fail_restarts: std::sync::Mutex::new(HashSet::new()),
                restarts: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn always_fail(service: &str) -> Self {
            let mut s = HashSet::new();
            s.insert(service.to_string());
            Self {
                fail_first_n_restarts: std::sync::Mutex::new(HashMap::new()),
                always_fail_restarts: std::sync::Mutex::new(s),
                restarts: std::sync::Mutex::new(Vec::new()),
            }
        }
    }

    impl crate::cores::CoreServiceController for SequencedServiceController {
        fn restart_service(&self, name: &str) -> Result<(), String> {
            self.restarts.lock().unwrap().push(name.to_string());
            if self.always_fail_restarts.lock().unwrap().contains(name) {
                return Err(format!("sequenced always-fail restart {}", name));
            }
            let mut map = self.fail_first_n_restarts.lock().unwrap();
            if let Some(rem) = map.get_mut(name) {
                if *rem > 0 {
                    *rem -= 1;
                    return Err(format!("sequenced transient restart failure {}", name));
                }
            }
            Ok(())
        }

        fn stop_service(&self, _name: &str) -> Result<(), String> {
            Ok(())
        }

        fn health_check_core(
            &self,
            _cfg: &AppConfig,
            _service: &str,
            _endpoint_addr: &str,
            _hy2_secret: Option<&str>,
        ) -> Result<(), String> {
            Ok(())
        }

        fn service_generation(&self, service: &str) -> String {
            format!("boot=seq;mono=2000;pid=10;seq=1:{}", service)
        }
    }

    #[tokio::test]
    async fn cert_probe_skips_intentionally_stopped_hy2() {
        let env = make_isolated_env("cert-hy2-stopped", "TestPassword123!");
        seed_production_like_data(&env);
        env.db.with_conn(|conn| {
            conn.execute("UPDATE clients SET enabled = 0 WHERE protocol = 'hysteria2'", [])
                .map_err(|e| e.to_string())?;
            Ok(())
        }).unwrap();
        // Enabled inbound + legacy credentials do not mean a live listener exists:
        // the current client model has no enabled HY2 clients.
        let result = ProductionCertProber
            .probe_hy2_quic(&env.cfg, &env.db, None, "localhost")
            .await;
        assert!(result.skipped && result.ok, "{:?}", result);
        assert!(result.loaded_fingerprint.is_none());
    }

    #[tokio::test]
    async fn cert_probe_does_not_resurrect_stale_hy2_config() {
        let env = make_isolated_env("cert-hy2-stale", "TestPassword123!");
        fs::write(&env.cfg.hysteria_config_path, "listen: :443\n").unwrap();
        let result = ProductionCertProber
            .probe_hy2_quic(&env.cfg, &env.db, None, "localhost")
            .await;
        assert!(result.skipped && result.ok, "{:?}", result);
    }

    #[test]
    fn cert_probe_tracks_effective_clients_and_grants() {
        let env = make_isolated_env("cert-hy2-effective", "TestPassword123!");
        seed_production_like_data(&env);
        assert_eq!(resolve_hy2_probe_target(&env.cfg, &env.db).unwrap().as_deref(), Some("127.0.0.1:443"));
        env.db.with_conn(|conn| {
            conn.execute("UPDATE clients SET expire_at = 1 WHERE protocol = 'hysteria2'", []).map_err(|e| e.to_string())?;
            Ok(())
        }).unwrap();
        assert!(resolve_hy2_probe_target(&env.cfg, &env.db).unwrap().is_none());
        env.db.with_conn(|conn| {
            conn.execute("UPDATE clients SET expire_at = 0", []).map_err(|e| e.to_string())?;
            conn.execute("DELETE FROM client_inbounds", []).map_err(|e| e.to_string())?;
            Ok(())
        }).unwrap();
        assert!(resolve_hy2_probe_target(&env.cfg, &env.db).unwrap().is_none());
    }

    #[tokio::test]
    async fn cert_probe_explicit_unreachable_target_is_not_skipped() {
        let env = make_isolated_env("cert-hy2-explicit", "TestPassword123!");
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap().to_string();
        // A bound socket that never speaks QUIC must not become a successful/skipped check.
        let result = ProductionCertProber.probe_hy2_quic(&env.cfg, &env.db, Some(&addr), "localhost").await;
        assert!(!result.ok && !result.skipped && result.loaded_fingerprint.is_none());
        assert!(result.detail.contains("timed out"));
    }

    struct MockDualCertProber {
        nginx: std::sync::Mutex<EndpointProbeResult>,
        hy2: std::sync::Mutex<EndpointProbeResult>,
    }

    impl MockDualCertProber {
        fn new(nginx: EndpointProbeResult, hy2: EndpointProbeResult) -> Self {
            Self {
                nginx: std::sync::Mutex::new(nginx),
                hy2: std::sync::Mutex::new(hy2),
            }
        }

        fn set_nginx(&self, res: EndpointProbeResult) {
            *self.nginx.lock().unwrap() = res;
        }

        fn set_hy2(&self, res: EndpointProbeResult) {
            *self.hy2.lock().unwrap() = res;
        }
    }

    #[async_trait]
    impl CertEndpointProber for MockDualCertProber {
        async fn probe_nginx_tls(
            &self,
            _cfg: &AppConfig,
            _connect_addr: &str,
            _sni: &str,
        ) -> EndpointProbeResult {
            self.nginx.lock().unwrap().clone()
        }

        async fn probe_hy2_quic(
            &self,
            _cfg: &AppConfig,
            _db: &Database,
            _connect_addr: Option<&str>,
            _sni: &str,
        ) -> EndpointProbeResult {
            self.hy2.lock().unwrap().clone()
        }
    }

    #[tokio::test]
    async fn test_bak01_a_manual_backup_verify_preview_restore_and_reject_corrupt() {
        let src = make_isolated_env("bak01-src", "SourceAdminPass123!");
        seed_production_like_data(&src);

        // Render source subscription for comparison after restore
        let src_users = src.db.list_users().unwrap();
        let src_inbounds = src.db.list_inbounds().unwrap();
        let src_vless = src_users.iter().find(|u| u.name == "vless").unwrap().clone();
        let src_grants = src.db.get_user_inbound_ids(src_vless.id).unwrap();
        let src_tpl: RoutingTemplateConfig = serde_json::from_str(
            &src.db.get_active_rule_template().unwrap().unwrap().config_json,
        )
        .unwrap();
        let (src_sub_content, _) = render_subscription_with_options(
            detect_platform("", Some("mihomo"), false),
            &src_vless,
            &src_inbounds,
            Some(&src_grants),
            &src.cfg.public_host,
            false,
            Some(&src_tpl),
        )
        .unwrap();

        // 1. Explicit manual backup on source (format v4)
        let res = src
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/backups/manual")
                    .header("cookie", &src.cookie)
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"include_stats":true,"note":"pre-migration"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, body) = read_json(res).await;
        assert_eq!(status, StatusCode::CREATED, "manual backup body={}", body);
        let src_backup_id = body["backup"]["id"].as_str().unwrap().to_string();
        let src_filename = body["backup"]["filename"].as_str().unwrap().to_string();
        assert!(src_filename.ends_with(".npbak.json"));
        assert_eq!(body["backup"]["source"], "manual");
        assert_eq!(body["backup"]["format_version"], BACKUP_FORMAT_VERSION);
        assert_eq!(body["backup"]["include_stats"], true);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let fmode = fs::metadata(backups_dir(&src.cfg).join(&src_filename))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(fmode, 0o600, "backup file must be 0600");
            let dmode = fs::metadata(backups_dir(&src.cfg))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dmode, 0o700, "backups dir must be 0700");
        }

        // 2. Download backup package requires B14 reauth (403 without token, 200 + no-store with grant)
        let dl_no_reauth = src
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/backups/{}/download", src_backup_id))
                    .header("cookie", &src.cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dl_no_reauth.status(), StatusCode::FORBIDDEN);

        let dl_reauth_tok = mint_reauth_token(
            &src.db,
            &src.cookie,
            "download_backup",
            &src_backup_id,
            &json!({}),
            "",
        );
        let dl_res = src
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/backups/{}/download", src_backup_id))
                    .header("cookie", &src.cookie)
                    .header("x-reauth-token", &dl_reauth_tok)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dl_res.status(), StatusCode::OK);
        assert_eq!(
            dl_res.headers().get("cache-control").unwrap(),
            "no-store"
        );
        let downloaded_bytes = dl_res.into_body().collect().await.unwrap().to_bytes();

        // 3. Import into a fresh isolated target directory
        let dst = make_isolated_env("bak01-dst", "TargetAdminPass456!");
        dst.db
            .create_user(&User {
                id: 0,
                name: "temporary_user".into(),
                core_id: "temporary_user".into(),
                sub_token: "TEMP_TOKEN_00001111".into(),
                vless_uuid: "99999999-9999-4999-8999-999999999999".into(),
                vless_flow: "".into(),
                hy2_password: "temp_pw".into(),
                enabled: true,
                up_bytes: 10,
                down_bytes: 20,
                quota_bytes: 500,
                expire_at: 0,
                note: "".into(),
                created_at: 1_795_000_000,
                version: 1,
                total_up_lifetime: 10,
                total_down_lifetime: 20,
                last_active_at: 0,
                last_sub_at: 0,
                auto_reset_enabled: false,
                reset_day: 1,
                last_reset_period: String::new(),
                last_reset_at: 0,
            })
            .unwrap();

        let imp_res = dst
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/backups/import")
                    .header("cookie", &dst.cookie)
                    .header("content-type", "application/json")
                    .body(Body::from(downloaded_bytes.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (imp_status, imp_body) = read_json(imp_res).await;
        assert_eq!(imp_status, StatusCode::CREATED, "import body={}", imp_body);
        let dst_backup_id = imp_body["backup"]["id"].as_str().unwrap().to_string();
        assert_eq!(imp_body["backup"]["source"], "imported");

        // 4. Verify backup on target
        let ver_res = dst
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/backups/{}/verify", dst_backup_id))
                    .header("cookie", &dst.cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (ver_status, ver_body) = read_json(ver_res).await;
        assert_eq!(ver_status, StatusCode::OK);
        assert_eq!(ver_body["report"]["valid"], true);
        assert_eq!(ver_body["report"]["integrity_check"], "ok");

        // 5. Preview restore diff (must NOT mutate live target DB, persists bound preview_id)
        let prev_res = dst
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/backups/{}/preview-restore", dst_backup_id))
                    .header("cookie", &dst.cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (prev_status, prev_body) = read_json(prev_res).await;
        assert_eq!(prev_status, StatusCode::OK, "preview={}", prev_body);
        let preview_id = prev_body["preview_id"].as_str().unwrap().to_string();
        assert!(!preview_id.is_empty());
        assert_eq!(prev_body["scope"], "full");
        assert_eq!(prev_body["preview"]["admin_auth_changed"], true);
        let added: Vec<String> = prev_body["preview"]["users_added"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert!(added.contains(&"vless".to_string()));
        assert!(added.contains(&"美".to_string()));
        assert_eq!(prev_body["preview"]["users_removed"][0], "temporary_user");
        assert_eq!(dst.db.list_users().unwrap().len(), 1);

        // 6. Test rollback on mid-transaction restore failure (target stays intact)
        let rb_err = execute_db_restore_atomic(&dst.cfg, &dst.db, &dst_backup_id, true);
        assert!(rb_err.is_err());
        assert_eq!(dst.db.list_users().unwrap()[0].name, "temporary_user");

        // 7. Execute actual atomic restore on target (preview_id + confirm + Idempotency-Key + B14 reauth -> 202)
        let restore_payload = json!({"preview_id": preview_id, "confirm": true});
        let idem_key = "idem-restore-bak01-a";
        let rst_reauth_tok = mint_reauth_token(
            &dst.db,
            &dst.cookie,
            "restore_backup",
            &dst_backup_id,
            &restore_payload,
            idem_key,
        );
        let rst_res = dst
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/backups/{}/restore", dst_backup_id))
                    .header("cookie", &dst.cookie)
                    .header("content-type", "application/json")
                    .header("idempotency-key", idem_key)
                    .header("x-reauth-token", &rst_reauth_tok)
                    .body(Body::from(restore_payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (rst_status, rst_body) = read_json(rst_res).await;
        assert_eq!(rst_status, StatusCode::ACCEPTED, "restore={}", rst_body);
        assert_eq!(rst_body["accepted"], true);
        let op_id = rst_body["operation_id"].as_str().unwrap().to_string();

        let final_op = wait_for_operation_terminal(&dst.db, &op_id).await;
        assert_eq!(final_op.status, "succeeded", "op={:?}", final_op);
        let final_res: Value = serde_json::from_str(&final_op.result_json).unwrap();
        assert_eq!(final_res["sessions_invalidated"], true);

        // 8. Old admin session cookie on target MUST now be rejected (401)
        let after_res = dst
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/backups")
                    .header("cookie", &dst.cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            after_res.status(),
            StatusCode::UNAUTHORIZED,
            "old session MUST be revoked after restore"
        );

        // 9. Verify restored users, B13 clients, credentials, grants, usage, expiry, rules, subscription
        let dst_users = dst.db.list_users().unwrap();
        assert_eq!(dst_users.len(), 2);
        let dst_vless = dst_users.iter().find(|u| u.name == "vless").unwrap();
        assert_eq!(dst_vless.sub_token, src_vless.sub_token);
        assert_eq!(dst_vless.vless_uuid, src_vless.vless_uuid);
        assert_eq!(dst_vless.hy2_password, src_vless.hy2_password);
        assert_eq!(dst_vless.up_bytes, src_vless.up_bytes);
        assert_eq!(dst_vless.down_bytes, src_vless.down_bytes);
        assert_eq!(dst_vless.quota_bytes, src_vless.quota_bytes);
        assert_eq!(dst_vless.expire_at, src_vless.expire_at);
        assert_eq!(dst_vless.auto_reset_enabled, true);
        assert_eq!(dst_vless.reset_day, 15);

        let dst_mei = dst_users.iter().find(|u| u.name == "美").unwrap();
        assert_eq!(dst_mei.sub_token, "TOKEN_MEI_PROD_11223344");
        assert_eq!(dst_mei.hy2_password, "HY2_PASS_MEI_SECRET_222");

        let dst_grants_vless = dst.db.get_user_inbound_ids(dst_vless.id).unwrap();
        assert_eq!(dst_grants_vless.len(), 2);
        let dst_grants_mei = dst.db.get_user_inbound_ids(dst_mei.id).unwrap();
        assert_eq!(dst_grants_mei.len(), 1);

        let dst_tpl_rec = dst.db.get_active_rule_template().unwrap().unwrap();
        assert_eq!(dst_tpl_rec.name, "prod-v2-rules");
        let dst_tpl: RoutingTemplateConfig =
            serde_json::from_str(&dst_tpl_rec.config_json).unwrap();
        let dst_inbounds = dst.db.list_inbounds().unwrap();
        let (dst_sub_content, _) = render_subscription_with_options(
            detect_platform("", Some("mihomo"), false),
            dst_vless,
            &dst_inbounds,
            Some(&dst_grants_vless),
            &dst.cfg.public_host,
            false,
            Some(&dst_tpl),
        )
        .unwrap();
        assert_eq!(dst_sub_content, src_sub_content);

        // Audit logs & backup_records MUST survive restore (B08.7)
        assert!(list_backup_records(&dst.db).unwrap().len() >= 1);
        let audits = list_recent_audit_logs(&dst.db, 20);
        assert!(audits.iter().any(|a| a.action == "restore_backup" && a.result == "ok"));

        // 10. Corrupted checksum & unsupported format_version MUST be rejected
        let mut tampered: Value = serde_json::from_slice(&downloaded_bytes).unwrap();
        tampered["sqlite_sha256"] = json!("0000000000000000000000000000000000000000000000000000000000000000");
        let err_bad_sha = import_backup_package(
            &dst.cfg,
            &dst.db,
            &serde_json::to_vec(&tampered).unwrap(),
            None,
            "admin",
        );
        assert!(err_bad_sha.is_err());
        assert_eq!(err_bad_sha.unwrap_err().1, "BACKUP_CHECKSUM_MISMATCH");

        let mut future_ver: Value = serde_json::from_slice(&downloaded_bytes).unwrap();
        future_ver["format_version"] = json!(99);
        let err_bad_ver = import_backup_package(
            &dst.cfg,
            &dst.db,
            &serde_json::to_vec(&future_ver).unwrap(),
            None,
            "admin",
        );
        assert!(err_bad_ver.is_err());
        assert_eq!(err_bad_ver.unwrap_err().1, "UNSUPPORTED_BACKUP_VERSION");
    }

    #[tokio::test]
    async fn test_bak01_b_manual_only_and_no_extra_backup_on_restore_or_apply() {
        let env = make_isolated_env("bak01-b", "ManualOnlyPass123!");
        seed_production_like_data(&env);

        // Before any manual backup, backups dir has zero files
        assert!(!backups_dir(&env.cfg).exists());

        // Config apply MUST NOT create any business backup package
        let outcome = env
            .state
            .coordinator
            .apply_from_db(&env.cfg, &env.db, "test:config_save", "req-1", false, true)
            .await;
        assert!(outcome.ok);
        assert!(
            !backups_dir(&env.cfg).exists(),
            "config apply must NEVER create backups"
        );
        assert_eq!(list_backup_records(&env.db).unwrap().len(), 0);

        // Create ONE manual backup with include_stats = false
        let rec = create_manual_backup(&env.cfg, &env.db, false, "no-stats-snap", "admin").unwrap();
        assert!(!rec.include_stats);
        let manifest: BackupManifest = serde_json::from_str(&rec.manifest_json).unwrap();
        assert!(!manifest.include_stats);
        assert_eq!(manifest.table_counts.get("traffic_samples").copied().unwrap_or(0), 0);
        assert_eq!(manifest.table_counts.get("users").copied().unwrap_or(0), 2);

        // Live DB MUST still have its traffic_samples and permanent daily aggregates!
        let live_daily: i64 = env
            .db
            .with_conn(|c| {
                c.query_row("SELECT count(*) FROM traffic_agg_daily", [], |r| r.get(0))
                    .map_err(|e| e.to_string())
            })
            .unwrap();
        assert!(live_daily > 0, "live permanent aggregates must remain untouched");

        let count_files = || -> usize {
            fs::read_dir(backups_dir(&env.cfg))
                .unwrap()
                .filter_map(|e| e.ok())
                .count()
        };
        assert_eq!(count_files(), 1);
        assert_eq!(list_backup_records(&env.db).unwrap().len(), 1);

        // Verify, preview, failed restore, and real restore MUST NOT create any extra backup file!
        let _ = verify_backup_by_id(&env.cfg, &env.db, &rec.id).unwrap();
        let _ = preview_restore(&env.cfg, &env.db, &rec.id).unwrap();
        let _ = execute_db_restore_atomic(&env.cfg, &env.db, &rec.id, true);
        assert_eq!(count_files(), 1, "failed restore must not create extra backup");

        let _ = execute_db_restore_atomic(&env.cfg, &env.db, &rec.id, false).unwrap();
        assert_eq!(
            count_files(),
            1,
            "successful restore MUST NOT create any extra business backup package"
        );
        assert_eq!(list_backup_records(&env.db).unwrap().len(), 1);

        // Permanent daily aggregates on live host survive include_stats=false restore!
        let daily_after: i64 = env
            .db
            .with_conn(|c| {
                c.query_row("SELECT count(*) FROM traffic_agg_daily", [], |r| r.get(0))
                    .map_err(|e| e.to_string())
            })
            .unwrap();
        assert_eq!(daily_after, live_daily);

        // Manual delete removes file and DB record
        assert!(delete_backup_by_id(&env.cfg, &env.db, &rec.id).unwrap());
        assert_eq!(count_files(), 0);
        assert_eq!(list_backup_records(&env.db).unwrap().len(), 0);
    }

    #[tokio::test]
    async fn test_ops01_a_diagnostics_and_sanitized_bundle_contains_zero_secrets() {
        let env = make_isolated_env("ops01-a", "OpsDiagPass123!");
        seed_production_like_data(&env);

        // Intentionally plant sensitive strings in an alert & audit log to test defense-in-depth scrubbing
        let _ = env.db.raise_alert(
            "test_leak_attempt",
            "warn",
            "test",
            "leaked HY2_SUPER_SECRET_STATS_KEY_777 and TOKEN_VLESS_PROD_99887766",
        );
        let _ = env.db.append_audit_log(
            "admin",
            "test_action",
            "user",
            "1",
            "ok",
            "req-leak",
            0,
            r#"{"private_key":"SUPER_SECRET_REALITY_PRIVKEY_99999","hy2_password":"HY2_PASS_VLESS_SECRET_111"}"#,
        );

        // 1. GET /api/ops/diagnostics
        let diag_res = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/ops/diagnostics")
                    .header("cookie", &env.cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, diag_body) = read_json(diag_res).await;
        assert_eq!(status, StatusCode::OK, "diag={}", diag_body);
        assert_eq!(diag_body["diagnostics"]["database"]["integrity_ok"], true);
        assert!(diag_body["diagnostics"]["checks"].as_array().unwrap().len() >= 8);

        // 2. GET /api/ops/diagnostics/bundle
        let bdl_res = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/ops/diagnostics/bundle")
                    .header("cookie", &env.cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bdl_res.status(), StatusCode::OK);
        assert_eq!(
            bdl_res.headers().get("cache-control").unwrap(),
            "no-store"
        );
        let raw_bundle = String::from_utf8(
            bdl_res
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();

        // Assert ZERO secret leakage anywhere in the entire diagnostics bundle
        let forbidden_secrets = [
            "SUPER_SECRET_REALITY_PRIVKEY_99999",
            "HY2_SUPER_SECRET_STATS_KEY_777",
            "TOKEN_VLESS_PROD_99887766",
            "TOKEN_MEI_PROD_11223344",
            "11111111-2222-4333-8444-555555555555",
            "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            "HY2_PASS_VLESS_SECRET_111",
            "HY2_PASS_MEI_SECRET_222",
            "OpsDiagPass123!",
            "/np-secret-panel",
            "/raw-secret-prefix-99/",
            "/clash-secret-prefix-88/",
        ];
        for secret in forbidden_secrets {
            assert!(
                !raw_bundle.contains(secret),
                "OPS-01-A VIOLATION: secret '{}' leaked into diagnostics bundle!",
                secret
            );
        }
        // Non-secret structural info MUST still be present
        assert!(raw_bundle.contains("in-443-tcp"));
        assert!(raw_bundle.contains("node.example.com"));
        assert!(raw_bundle.contains("[redacted]"));
    }

    #[tokio::test]
    async fn test_ops02_a_cert_matching_expiry_hook_and_alerts() {
        // 1. Domain matching (exact, case-insensitive, RFC 6125 wildcard)
        assert!(domain_matches_cert(
            "node.example.com",
            "CN=node.example.com",
            &["node.example.com".into()]
        ));
        assert!(domain_matches_cert(
            "NODE.EXAMPLE.COM",
            "CN=other",
            &["*.example.com".into()]
        ));
        assert!(!domain_matches_cert(
            "a.b.example.com",
            "CN=*.example.com",
            &["*.example.com".into()]
        ));
        assert!(!domain_matches_cert(
            "example.com",
            "CN=*.example.com",
            &["*.example.com".into()]
        ));

        // 2. OpenSSL notAfter parsing (both single-digit double-space and two-digit day)
        let ts1 = parse_openssl_not_after_ts("Nov  5 12:00:00 2026 GMT").unwrap();
        let ts2 = parse_openssl_not_after_ts("Nov 25 12:00:00 2026 GMT").unwrap();
        assert_eq!(ts2 - ts1, 20 * 86400);

        // 3. Alert raising & auto-resolution lifecycle (expiry <= 14d, <= 7d, hook/TLS error, recovery)
        let env = make_isolated_env("ops02-a", "CertCheckPass123!");
        let now = Utc::now().timestamp();

        let mut expiring_rec = CertCheckRecord {
            id: 0,
            checked_at: now,
            cert_path: "/tmp/fullchain.pem".into(),
            key_path: "/tmp/privkey.pem".into(),
            subject: "CN=node.example.com".into(),
            san: vec!["node.example.com".into()],
            not_after: "Dec  5 00:00:00 2026 GMT".into(),
            domain_expected: "node.example.com".into(),
            domain_matched: true,
            permissions_ok: true,
            permission_detail: "0600 ok".into(),
            days_remaining: 10,
            tls_handshake_ok: false,
            tls_handshake_detail: "connection refused".into(),
            hook_path: DEFAULT_RENEWAL_HOOK_PATH.into(),
            hook_ok: false,
            hook_detail: "hook missing".into(),
            overall_ok: false,
            error_message: String::new(),
            disk_fingerprint: "a".repeat(64),
            public_key_matched: true,
            nginx_tls_ok: false,
            nginx_loaded_fingerprint: String::new(),
            hy2_quic_ok: false,
            hy2_loaded_fingerprint: String::new(),
            hy2_quic_detail: "not probed".into(),
            stale_loaded_cert: false,
            hook_exists: false,
            hook_executable: false,
            last_renewal_at: 0,
            last_renewal_exit_code: None,
            last_renewal_ok: None,
        };
        persist_cert_check_and_sync_alerts(&env.db, &mut expiring_rec).unwrap();
        assert!(expiring_rec.id > 0);

        let alerts = env.db.list_alerts(true).unwrap();
        let exp_alert = alerts
            .iter()
            .find(|a| a.dedup_key == ALERT_KEY_CERT_EXPIRY)
            .expect("expiry alert must be raised when days_remaining <= 14");
        assert_eq!(exp_alert.severity, "warn");
        assert!(alerts.iter().any(|a| a.dedup_key == ALERT_KEY_CERT_CHECK));

        // Simulate successful renewal + hook fixed + both Nginx TLS & HY2 QUIC pass
        let mut healthy_rec = expiring_rec.clone();
        healthy_rec.days_remaining = 85;
        healthy_rec.tls_handshake_ok = true;
        healthy_rec.tls_handshake_detail = "Verify return code: 0 (ok)".into();
        healthy_rec.nginx_tls_ok = true;
        healthy_rec.nginx_loaded_fingerprint = healthy_rec.disk_fingerprint.clone();
        healthy_rec.hy2_quic_ok = true;
        healthy_rec.hy2_loaded_fingerprint = healthy_rec.disk_fingerprint.clone();
        healthy_rec.hy2_quic_detail = "HY2 QUIC ok".into();
        healthy_rec.hook_exists = true;
        healthy_rec.hook_executable = true;
        healthy_rec.hook_ok = true;
        healthy_rec.hook_detail = "0755 ok".into();
        healthy_rec.overall_ok = true;
        persist_cert_check_and_sync_alerts(&env.db, &mut healthy_rec).unwrap();

        let active_after = env.db.list_alerts(true).unwrap();
        assert!(
            !active_after.iter().any(|a| a.dedup_key == ALERT_KEY_CERT_EXPIRY),
            "expiry alert must auto-resolve after renewal"
        );
        assert!(
            !active_after.iter().any(|a| a.dedup_key == ALERT_KEY_CERT_CHECK),
            "cert check alert must auto-resolve once hook & TLS pass"
        );

        // 4. Exercise HTTP routes POST /api/ops/cert/check and GET /api/ops/cert/status
        let chk_res = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/ops/cert/check")
                    .header("cookie", &env.cookie)
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (chk_status, chk_body) = read_json(chk_res).await;
        assert_eq!(chk_status, StatusCode::OK, "cert check={}", chk_body);
        assert_eq!(chk_body["check"]["domain_matched"], true);

        let st_res = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/ops/cert/status")
                    .header("cookie", &env.cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (st_status, st_body) = read_json(st_res).await;
        assert_eq!(st_status, StatusCode::OK);
        assert!(st_body["history"].as_array().unwrap().len() >= 3);

        // 5. Reject unsafe external SSRF target in tls_connect_addr
        let bad_addr_res = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/ops/cert/check")
                    .header("cookie", &env.cookie)
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"tls_connect_addr":"169.254.169.254:443"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_addr_res.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn test_b08_a_config_only_vs_full_restore_and_v3_legacy_migration() {
        // 1. Seed source with users + B13 independent clients + grants + permanent aggregates
        let src = make_isolated_env("b08a-src", "SrcAdminPass123!");
        seed_production_like_data(&src);
        let src_users = src.db.list_users().unwrap();
        let u_vless = src_users.iter().find(|u| u.name == "vless").unwrap().clone();
        let src_inbounds = src.db.list_inbounds().unwrap();
        let ib_vless = src_inbounds
            .iter()
            .find(|i| i.protocol == "vless-reality")
            .unwrap()
            .id;

        // Add a second independent B13 VLESS client under user `vless`
        let extra_client = src
            .db
            .create_client_with_inbounds(
                u_vless.id,
                "iphone-vless",
                "vless-reality",
                Some("22222222-3333-4444-8555-666666666666"),
                Some("xtls-rprx-vision"),
                None,
                Some("CLIENT_IPHONE_TOKEN_99990000"),
                true,
                0,
                "second-device",
                &[ib_vless],
            )
            .unwrap();

        // Take a v4 manual backup with stats
        let bak_rec = create_manual_backup(&src.cfg, &src.db, true, "v4-full-snap", "admin").unwrap();
        assert_eq!(bak_rec.format_version, 4);
        let bak_bytes = fs::read(backups_dir(&src.cfg).join(&bak_rec.filename)).unwrap();

        // 2. Import into target that already has DIFFERENT live traffic & permanent aggregates
        let dst = make_isolated_env("b08a-dst", "DstAdminPass123!");
        seed_production_like_data(&dst);
        // Simulate live traffic accumulated AFTER backup + modified quota/note on target
        dst.db
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE users SET up_bytes = 9_999_000, down_bytes = 8_888_000,
                                      total_up_lifetime = 9_999_000, total_down_lifetime = 8_888_000,
                                      quota_bytes = 123456, note = 'live-edited-note'
                     WHERE name = 'vless'",
                    [],
                )
                .map_err(|e| e.to_string())?;
                conn.execute(
                    "INSERT OR REPLACE INTO traffic_agg_daily
                        (day_key, user_id, user_label, protocol, inbound_tag, up_bytes, down_bytes, client_id, inbound_id, attribution)
                     VALUES ('2099-01-01', 1, 'vless', 'vless-reality', 'in-443-tcp', 777_000, 888_000, 1, 1, 'exact')",
                    [],
                )
                .map_err(|e| e.to_string())?;
                conn.execute(
                    "INSERT OR REPLACE INTO collector_checkpoints
                        (source, metric_key, core_generation, last_up, last_down, updated_at, data_epoch)
                     VALUES ('xray', 'old-ckpt', 'boot=old;mono=1;pid=1;seq=1', 500, 600, 1700000000, 1)",
                    [],
                )
                .map_err(|e| e.to_string())?;
                Ok(())
            })
            .unwrap();

        let imp_v4 = import_backup_package(&dst.cfg, &dst.db, &bak_bytes, None, "admin").unwrap();
        let epoch_before = dst.db.get_data_epoch().unwrap();

        // 2a. Preview & execute `config_only` restore -> MUST preserve live usage & permanent aggregates!
        let prev_cfg = preview_restore_with_scope(&dst.cfg, &dst.db, &imp_v4.id, RestoreScope::ConfigOnly).unwrap();
        assert_eq!(prev_cfg.scope, "config_only");
        assert!(!prev_cfg.clients_added.is_empty());

        let rst_cfg = execute_db_restore_atomic_scoped(
            &dst.cfg,
            &dst.db,
            &imp_v4.id,
            RestoreScope::ConfigOnly,
            false,
            false,
        )
        .unwrap();
        assert_eq!(rst_cfg.scope, "config_only");
        assert!(dst.db.get_data_epoch().unwrap() > epoch_before, "data_epoch must advance on config_only");

        let vless_after_cfg = dst
            .db
            .list_users()
            .unwrap()
            .into_iter()
            .find(|u| u.name == "vless")
            .unwrap();
        // Config restored from backup
        assert_eq!(vless_after_cfg.quota_bytes, u_vless.quota_bytes);
        assert_eq!(vless_after_cfg.note, "prod-vless");
        // Live traffic strictly preserved!
        assert_eq!(vless_after_cfg.up_bytes, 9_999_000);
        assert_eq!(vless_after_cfg.down_bytes, 8_888_000);
        assert_eq!(vless_after_cfg.total_up_lifetime, 9_999_000);
        assert_eq!(vless_after_cfg.total_down_lifetime, 8_888_000);
        // B13 second client restored!
        let dst_clients_cfg = dst.db.list_clients(false).unwrap();
        assert!(
            dst_clients_cfg
                .iter()
                .any(|c| c.core_identity == extra_client.core_identity && c.sub_token == "CLIENT_IPHONE_TOKEN_99990000")
        );
        // Permanent aggregate row from 2099-01-01 MUST still be intact!
        let live_2099: i64 = dst
            .db
            .with_conn(|c| {
                c.query_row(
                    "SELECT count(*) FROM traffic_agg_daily WHERE day_key = '2099-01-01'",
                    [],
                    |r| r.get(0),
                )
                .map_err(|e| e.to_string())
            })
            .unwrap();
        assert_eq!(live_2099, 1, "config_only MUST preserve live permanent aggregates");
        // Old collector_checkpoints MUST be cleared (B08.8)
        let ckpt_cnt: i64 = dst
            .db
            .with_conn(|c| {
                c.query_row("SELECT count(*) FROM collector_checkpoints", [], |r| r.get(0))
                    .map_err(|e| e.to_string())
            })
            .unwrap();
        assert_eq!(ckpt_cnt, 0, "collector_checkpoints must be cleared on restore");

        // 2b. Execute `full` restore -> restores backup usage + B13 clients + advances data_epoch again
        let epoch_mid = dst.db.get_data_epoch().unwrap();
        let rst_full = execute_db_restore_atomic_scoped(
            &dst.cfg,
            &dst.db,
            &imp_v4.id,
            RestoreScope::Full,
            false,
            false,
        )
        .unwrap();
        assert_eq!(rst_full.scope, "full");
        assert!(dst.db.get_data_epoch().unwrap() > epoch_mid);
        let vless_after_full = dst
            .db
            .list_users()
            .unwrap()
            .into_iter()
            .find(|u| u.name == "vless")
            .unwrap();
        assert_eq!(vless_after_full.up_bytes, u_vless.up_bytes);
        assert_eq!(vless_after_full.down_bytes, u_vless.down_bytes);
        let live_2099_after_full: i64 = dst
            .db
            .with_conn(|c| {
                c.query_row(
                    "SELECT count(*) FROM traffic_agg_daily WHERE day_key = '2099-01-01'",
                    [],
                    |r| r.get(0),
                )
                .map_err(|e| e.to_string())
            })
            .unwrap();
        assert_eq!(live_2099_after_full, 0, "full restore with include_stats=true rolls back aggregates to snapshot");

        // 3. Build a REAL legacy v3 backup (Schema V4 without `clients`/`client_inbounds`) and restore via V5 staging migration!
        let legacy_dir = StagingDir::create("b08a-v3-legacy").unwrap();
        let legacy_db_path = legacy_dir.join("legacy-v4.db");
        {
            let mut lconn = Connection::open(&legacy_db_path).unwrap();
            // Apply V1..V4 schema only (simulate pre-v0.3 backup snapshot)
            crate::migrations::run_migrations(&mut lconn).unwrap();
            // Simulate a v4 DB by rolling back V5 tables/migration record and leaving legacy users/user_inbounds
            lconn
                .execute_batch(
                    "DELETE FROM schema_migrations WHERE version >= 5;
                     DROP TABLE IF EXISTS clients;
                     DROP TABLE IF EXISTS client_inbounds;
                     DROP TABLE IF EXISTS core_identity_aliases;
                     DROP TABLE IF EXISTS identity_tombstones;
                     DROP TABLE IF EXISTS legacy_traffic_baseline;
                     DROP TABLE IF EXISTS traffic_agg_client_daily;
                     DROP TABLE IF EXISTS traffic_agg_client_monthly;
                     DROP TABLE IF EXISTS restore_previews;
                     DROP TABLE IF EXISTS cert_renewal_runs;
                     DROP TABLE IF EXISTS operations;
                     DROP TABLE IF EXISTS idempotency_records;
                     DROP TABLE IF EXISTS alert_outbox;
                     DROP TABLE IF EXISTS access_collector_cursors;
                     DROP TABLE IF EXISTS reauth_grants;",
                )
                .unwrap();
            // Recreate clean V4-only columns by opening fresh sqlite with V1..V4 SQL
        }
        // Build a true pristine V1..V4 sqlite DB (so ALTER TABLE in V5 migration runs cleanly in staging!)
        let pristine_v4_path = legacy_dir.join("pristine-v4.db");
        {
            let pconn = Connection::open(&pristine_v4_path).unwrap();
            pconn
                .execute_batch(
                    "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, checksum TEXT NOT NULL, applied_at INTEGER NOT NULL);
                     CREATE TABLE kv_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                     CREATE TABLE inbounds (id INTEGER PRIMARY KEY AUTOINCREMENT, tag TEXT UNIQUE NOT NULL, remark TEXT NOT NULL, protocol TEXT NOT NULL, listen TEXT NOT NULL DEFAULT '0.0.0.0', port INTEGER NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, settings_json TEXT NOT NULL DEFAULT '{}', total_up INTEGER NOT NULL DEFAULT 0, total_down INTEGER NOT NULL DEFAULT 0, version INTEGER NOT NULL DEFAULT 1);
                     CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL, sub_token TEXT UNIQUE NOT NULL, vless_uuid TEXT NOT NULL, vless_flow TEXT NOT NULL DEFAULT 'xtls-rprx-vision', hy2_password TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, up_bytes INTEGER NOT NULL DEFAULT 0, down_bytes INTEGER NOT NULL DEFAULT 0, quota_bytes INTEGER NOT NULL DEFAULT 0, expire_at INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, core_id TEXT NOT NULL DEFAULT '', version INTEGER NOT NULL DEFAULT 1, total_up_lifetime INTEGER NOT NULL DEFAULT 0, total_down_lifetime INTEGER NOT NULL DEFAULT 0, last_active_at INTEGER NOT NULL DEFAULT 0, last_sub_at INTEGER NOT NULL DEFAULT 0, auto_reset_enabled INTEGER NOT NULL DEFAULT 0, reset_day INTEGER NOT NULL DEFAULT 1, last_reset_period TEXT NOT NULL DEFAULT '', last_reset_at INTEGER NOT NULL DEFAULT 0);
                     CREATE TABLE user_inbounds (user_id INTEGER NOT NULL, inbound_id INTEGER NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (user_id, inbound_id));
                     CREATE TABLE rule_templates (version INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, status TEXT NOT NULL, config_json TEXT NOT NULL, checksum TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL DEFAULT 'admin', created_at INTEGER NOT NULL);
                     CREATE TABLE traffic_samples (ts INTEGER PRIMARY KEY, up_bps REAL NOT NULL, down_bps REAL NOT NULL, up_delta INTEGER NOT NULL DEFAULT 0, down_delta INTEGER NOT NULL DEFAULT 0, proxy_up_bps REAL NOT NULL DEFAULT 0, proxy_down_bps REAL NOT NULL DEFAULT 0, gap INTEGER NOT NULL DEFAULT 0);
                     CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, username TEXT NOT NULL, expires_at INTEGER NOT NULL, id TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL DEFAULT 0, last_seen_at INTEGER NOT NULL DEFAULT 0, client_ip TEXT NOT NULL DEFAULT '', user_agent TEXT NOT NULL DEFAULT '', revoked_at INTEGER NOT NULL DEFAULT 0);
                     CREATE TABLE config_versions (version INTEGER PRIMARY KEY AUTOINCREMENT, snapshot_json TEXT NOT NULL, xray_hash TEXT NOT NULL DEFAULT '', hy2_hash TEXT NOT NULL DEFAULT '', status TEXT NOT NULL, error_message TEXT NOT NULL DEFAULT '', trigger_source TEXT NOT NULL DEFAULT 'api', request_id TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, applied_at INTEGER NOT NULL DEFAULT 0);
                     CREATE TABLE collector_checkpoints (source TEXT NOT NULL, metric_key TEXT NOT NULL, core_generation TEXT NOT NULL DEFAULT '', last_up INTEGER NOT NULL DEFAULT 0, last_down INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL, PRIMARY KEY (source, metric_key));
                     CREATE TABLE collector_batches (batch_id TEXT PRIMARY KEY, source TEXT NOT NULL, core_generation TEXT NOT NULL DEFAULT '', total_up INTEGER NOT NULL DEFAULT 0, total_down INTEGER NOT NULL DEFAULT 0, committed_at INTEGER NOT NULL);
                     CREATE TABLE collector_gaps (id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT NOT NULL, started_at INTEGER NOT NULL, ended_at INTEGER NOT NULL DEFAULT 0, reason TEXT NOT NULL, last_checkpoint_at INTEGER NOT NULL DEFAULT 0);
                     CREATE TABLE traffic_agg_daily (day_key TEXT NOT NULL, user_id INTEGER NOT NULL, user_label TEXT NOT NULL DEFAULT '', protocol TEXT NOT NULL, inbound_tag TEXT NOT NULL, up_bytes INTEGER NOT NULL DEFAULT 0, down_bytes INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (day_key, user_id, protocol, inbound_tag));
                     CREATE TABLE traffic_agg_monthly (month_key TEXT NOT NULL, user_id INTEGER NOT NULL, user_label TEXT NOT NULL DEFAULT '', protocol TEXT NOT NULL, inbound_tag TEXT NOT NULL, up_bytes INTEGER NOT NULL DEFAULT 0, down_bytes INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (month_key, user_id, protocol, inbound_tag));
                     CREATE TABLE idempotency_keys (key TEXT PRIMARY KEY, endpoint TEXT NOT NULL, status_code INTEGER NOT NULL, response_json TEXT NOT NULL, created_at INTEGER NOT NULL);
                     CREATE TABLE alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, dedup_key TEXT UNIQUE NOT NULL, severity TEXT NOT NULL, category TEXT NOT NULL, message TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, first_seen_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL, resolved_at INTEGER NOT NULL DEFAULT 0, occurrences INTEGER NOT NULL DEFAULT 1);
                     CREATE TABLE audit_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, object_type TEXT NOT NULL, object_id TEXT NOT NULL, result TEXT NOT NULL, request_id TEXT NOT NULL DEFAULT '', config_version INTEGER NOT NULL DEFAULT 0, detail_json TEXT NOT NULL DEFAULT '{}');
                     CREATE TABLE traffic_reset_history (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, period_key TEXT NOT NULL, trigger_type TEXT NOT NULL, prev_up INTEGER NOT NULL, prev_down INTEGER NOT NULL, missed_periods INTEGER NOT NULL DEFAULT 0, executed_at INTEGER NOT NULL, UNIQUE(user_id, period_key));",
                )
                .unwrap();
            pconn.execute_batch(crate::obs_audit::V4_OBS_AUDIT_SQL).unwrap();
            pconn.execute_batch(V4_BACKUP_OPS_SQL).unwrap();
            pconn.execute_batch(crate::xray_upgrade::V4_XRAY_UPGRADE_SQL).unwrap();
            // Copy real V1..V4 checksums from a migrated DB so run_migrations recognizes V1..V4 and applies V5!
            let migs = dst.db.list_migrations().unwrap();
            for m in migs.into_iter().filter(|m| m.version <= 4) {
                pconn
                    .execute(
                        "INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (?1, ?2, ?3, ?4)",
                        params![m.version, m.name, m.checksum, m.applied_at],
                    )
                    .unwrap();
            }
            pconn
                .execute(
                    "INSERT INTO inbounds (id, tag, remark, protocol, listen, port, enabled, settings_json)
                     VALUES (1, 'legacy-vless', 'Legacy VLESS', 'vless-reality', '0.0.0.0', 443, 1, '{\"private_key\":\"pk\",\"public_key\":\"pub\"}')",
                    [],
                )
                .unwrap();
            pconn
                .execute(
                    "INSERT INTO users (id, name, core_id, sub_token, vless_uuid, vless_flow, hy2_password, enabled, up_bytes, down_bytes, quota_bytes, created_at, total_up_lifetime, total_down_lifetime)
                     VALUES (1, 'legacy_alice', 'legacy_alice', 'LEGACY_SUB_TOKEN_11223344', '33333333-4444-4555-8666-777777777777', 'xtls-rprx-vision', 'legacy_hy2_pw', 1, 5000, 9000, 1000000, 1790000000, 5000, 9000)",
                    [],
                )
                .unwrap();
            pconn
                .execute(
                    "INSERT INTO user_inbounds (user_id, inbound_id, created_at) VALUES (1, 1, 1790000000)",
                    [],
                )
                .unwrap();
        }
        let v4_sqlite_bytes = fs::read(&pristine_v4_path).unwrap();
        let v3_pkg = BackupPackage {
            format_version: 3,
            backup_id: "bk-legacy-v3".into(),
            manifest: BackupManifest {
                format_version: 3,
                generated_at: Utc::now().to_rfc3339(),
                generated_at_ts: Utc::now().timestamp(),
                app_version: "0.2.0".into(),
                git_sha: "75ae4d6".into(),
                git_dirty: false,
                build_time: "2026-11-26".into(),
                schema_version: 4,
                include_stats: true,
                note: "legacy-v3-backup".into(),
                created_by: "admin".into(),
                public_host: "node.example.com".into(),
                table_counts: BTreeMap::new(),
                dependencies: collect_dependency_manifest(&dst.cfg, DEFAULT_RENEWAL_HOOK_PATH),
            },
            sqlite_sha256: sha256_bytes(&v4_sqlite_bytes),
            sqlite_size_bytes: v4_sqlite_bytes.len() as u64,
            sqlite_snapshot_b64: BASE64_STANDARD.encode(&v4_sqlite_bytes),
        };
        let v3_bytes = serde_json::to_vec_pretty(&v3_pkg).unwrap();

        let imp_v3 = import_backup_package(&dst.cfg, &dst.db, &v3_bytes, None, "admin").unwrap();
        assert_eq!(imp_v3.format_version, 3);
        assert_eq!(imp_v3.schema_version, 4);

        let prev_v3 = preview_restore_with_scope(&dst.cfg, &dst.db, &imp_v3.id, RestoreScope::Full).unwrap();
        assert_eq!(prev_v3.migrated_from_schema, 4);
        assert_eq!(prev_v3.schema_version, 5);
        assert!(prev_v3.users_added.contains(&"legacy_alice".to_string()));
        assert!(!prev_v3.clients_added.is_empty(), "v3 staging migration must synthesize B13 default clients");

        let _ = execute_db_restore_atomic_scoped(
            &dst.cfg,
            &dst.db,
            &imp_v3.id,
            RestoreScope::Full,
            false,
            false,
        )
        .unwrap();
        let restored_clients = dst.db.list_clients(false).unwrap();
        assert!(
            restored_clients
                .iter()
                .any(|c| c.protocol == "vless-reality" && c.vless_uuid == "33333333-4444-4555-8666-777777777777"),
            "migrated v3 default VLESS client must preserve UUID"
        );
        let vless_cid = restored_clients
            .iter()
            .find(|c| c.protocol == "vless-reality")
            .unwrap()
            .id;
        assert_eq!(dst.db.get_client_inbound_ids(vless_cid).unwrap(), vec![1]);
        let baseline = dst.db.get_legacy_traffic_baseline(1).unwrap().unwrap();
        assert_eq!((baseline.legacy_up_cycle, baseline.legacy_down_cycle), (5000, 9000));
    }

    #[tokio::test]
    async fn test_b08_b_preview_stale_on_mutation_or_backup_replacement() {
        let env = make_isolated_env("b08b-stale", "StaleTestPass123!");
        seed_production_like_data(&env);
        let bak = create_manual_backup(&env.cfg, &env.db, true, "snap-1", "admin").unwrap();

        // 1. Obtain preview_id at current desired_revision
        let prev_res = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/backups/{}/preview-restore", bak.id))
                    .header("cookie", &env.cookie)
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"scope":"full"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (st, pbody) = read_json(prev_res).await;
        assert_eq!(st, StatusCode::OK, "preview={}", pbody);
        let pid1 = pbody["preview_id"].as_str().unwrap().to_string();

        // 2. Mutate business state (desired_revision advances) -> restore MUST return 409 PREVIEW_STALE!
        env.db.bump_desired_revision().unwrap();
        let payload1 = json!({"preview_id": pid1, "confirm": true});
        let idem1 = "idem-b08b-1";
        let reauth1 = mint_reauth_token(&env.db, &env.cookie, "restore_backup", &bak.id, &payload1, idem1);
        let r1 = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/backups/{}/restore", bak.id))
                    .header("cookie", &env.cookie)
                    .header("content-type", "application/json")
                    .header("idempotency-key", idem1)
                    .header("x-reauth-token", &reauth1)
                    .body(Body::from(payload1.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (s1, b1) = read_json(r1).await;
        assert_eq!(s1, StatusCode::CONFLICT, "mutated revision must 409: {}", b1);
        assert_eq!(b1["code"], "PREVIEW_STALE");

        // 3. Re-preview -> scope mismatch MUST return 409 PREVIEW_STALE
        let prev2 = preview_restore_with_scope(&env.cfg, &env.db, &bak.id, RestoreScope::ConfigOnly).unwrap();
        let payload2 = json!({"preview_id": prev2.preview_id, "confirm": true, "scope": "full"});
        let idem2 = "idem-b08b-2";
        let reauth2 = mint_reauth_token(&env.db, &env.cookie, "restore_backup", &bak.id, &payload2, idem2);
        let r2 = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/backups/{}/restore", bak.id))
                    .header("cookie", &env.cookie)
                    .header("content-type", "application/json")
                    .header("idempotency-key", idem2)
                    .header("x-reauth-token", &reauth2)
                    .body(Body::from(payload2.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (s2, b2) = read_json(r2).await;
        assert_eq!(s2, StatusCode::CONFLICT, "scope mismatch must 409: {}", b2);
        assert_eq!(b2["code"], "PREVIEW_STALE");

        // 4. Replace backup file contents on disk after preview -> restore MUST return 409 PREVIEW_STALE
        let prev3 = preview_restore_with_scope(&env.cfg, &env.db, &bak.id, RestoreScope::Full).unwrap();
        let bak_file = backups_dir(&env.cfg).join(&bak.filename);
        let mut raw = fs::read(&bak_file).unwrap();
        raw.push(b' ');
        fs::write(&bak_file, &raw).unwrap();

        let payload3 = json!({"preview_id": prev3.preview_id, "confirm": true});
        let idem3 = "idem-b08b-3";
        let reauth3 = mint_reauth_token(&env.db, &env.cookie, "restore_backup", &bak.id, &payload3, idem3);
        let r3 = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/backups/{}/restore", bak.id))
                    .header("cookie", &env.cookie)
                    .header("content-type", "application/json")
                    .header("idempotency-key", idem3)
                    .header("x-reauth-token", &reauth3)
                    .body(Body::from(payload3.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (s3, b3) = read_json(r3).await;
        assert_eq!(s3, StatusCode::CONFLICT, "replaced backup must 409: {}", b3);
        assert_eq!(b3["code"], "PREVIEW_STALE");
    }

    #[tokio::test]
    async fn test_b08_c_manual_backup_idempotency_alert_and_restore_rollback_vs_degraded() {
        // 1. Manual backup Idempotency-Key: retry MUST return same backup without creating a second file
        let env = make_isolated_env("b08c-idem", "IdemPass123!");
        seed_production_like_data(&env);
        enable_test_webhook(&env.db);

        let idem = "manual-bak-key-001";
        let body_str = r#"{"include_stats":true,"note":"idempotent-snap"}"#;
        let r1 = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/backups/manual")
                    .header("cookie", &env.cookie)
                    .header("content-type", "application/json")
                    .header("idempotency-key", idem)
                    .body(Body::from(body_str))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (s1, b1) = read_json(r1).await;
        assert_eq!(s1, StatusCode::CREATED, "b1={}", b1);
        let bid1 = b1["backup"]["id"].as_str().unwrap().to_string();

        // Retry with same key & payload -> replays original backup, zero second package!
        let r2 = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/backups/manual")
                    .header("cookie", &env.cookie)
                    .header("content-type", "application/json")
                    .header("idempotency-key", idem)
                    .body(Body::from(body_str))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (s2, b2) = read_json(r2).await;
        assert_eq!(s2, StatusCode::CREATED, "b2={}", b2);
        assert_eq!(b2["idempotent_replay"], true);
        assert_eq!(b2["backup"]["id"].as_str().unwrap(), bid1);
        assert_eq!(list_backup_records(&env.db).unwrap().len(), 1);
        assert_eq!(fs::read_dir(backups_dir(&env.cfg)).unwrap().count(), 1);

        // Same key with different payload -> 409 IDEMPOTENCY_CONFLICT
        let r3 = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/backups/manual")
                    .header("cookie", &env.cookie)
                    .header("content-type", "application/json")
                    .header("idempotency-key", idem)
                    .body(Body::from(r#"{"include_stats":false,"note":"different"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r3.status(), StatusCode::CONFLICT);

        // Manual backup failure raises `manual_backup_failed` alert + enqueues B10 outbox!
        let fail_env = make_isolated_env("b08c-bakfail", "FailPass123!");
        enable_test_webhook(&fail_env.db);
        // Block `{data_dir}/backups` with a regular file so `create_dir_all` fails deterministically
        fs::write(backups_dir(&fail_env.cfg), b"not-a-dir").unwrap();
        let rf = fail_env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/backups/manual")
                    .header("cookie", &fail_env.cookie)
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"include_stats":false}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rf.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let fail_alerts = fail_env.db.list_alerts(true).unwrap();
        assert!(
            fail_alerts
                .iter()
                .any(|a| a.dedup_key == ALERT_KEY_MANUAL_BACKUP_FAILED && a.severity == "critical")
        );
        let outbox = fail_env.db.list_alert_outbox(None, None, 20).unwrap();
        assert!(
            outbox
                .iter()
                .any(|o| o.alert_dedup_key == ALERT_KEY_MANUAL_BACKUP_FAILED && o.event_type == "firing")
        );

        // 2. Restore core apply failure -> full rollback (DB + xray config file + core verify) -> `rolled_back`
        let src_pkg_bytes =
            fs::read(backups_dir(&env.cfg).join(b1["backup"]["filename"].as_str().unwrap())).unwrap();

        let rb_dir = StagingDir::create("b08c-rb-dst").unwrap();
        let mock_xray = create_mock_executable(&rb_dir, "mock-xray");
        let mock_hy2 = create_mock_executable(&rb_dir, "mock-hy2");
        let cert_p = rb_dir.join("fullchain.pem");
        let key_p = rb_dir.join("privkey.pem");
        let _ = generate_test_self_signed_cert(&cert_p, &key_p, "node.example.com", 30);

        let mut cfg = AppConfig::default();
        cfg.data_dir = rb_dir.path.to_string_lossy().to_string();
        cfg.db_path = rb_dir.join("nodepulse.db").to_string_lossy().to_string();
        cfg.xray_config_path = rb_dir.join("xray.json").to_string_lossy().to_string();
        cfg.hysteria_config_path = rb_dir.join("hy2.yaml").to_string_lossy().to_string();
        cfg.xray_bin = mock_xray.to_string_lossy().to_string();
        cfg.hysteria_bin = mock_hy2.to_string_lossy().to_string();
        cfg.xray_api_addr = "127.0.0.1:0".to_string();
        cfg.hysteria_stats_addr = "127.0.0.1:0".to_string();
        cfg.cert_fullchain_path = cert_p.to_string_lossy().to_string();
        cfg.cert_privkey_path = key_p.to_string_lossy().to_string();
        cfg.dry_run = false;

        let db = Database::open(&cfg.db_path).unwrap();
        db.set_setting("admin_username", "admin").unwrap();
        db.set_setting("admin_password_hash", &hash_password("OrigPass999!").unwrap())
            .unwrap();
        db.set_setting("region_label", "ORIGINAL-REGION").unwrap();
        enable_test_webhook(&db);
        db.create_user(&User {
            id: 0,
            name: "original_user".into(),
            core_id: "original_user".into(),
            sub_token: "ORIG_TOKEN_12345678".into(),
            vless_uuid: "77777777-7777-4777-8777-777777777777".into(),
            vless_flow: "".into(),
            hy2_password: "orig_pw".into(),
            enabled: true,
            up_bytes: 42,
            down_bytes: 84,
            quota_bytes: 9999,
            expire_at: 0,
            note: "must-survive-failed-restore".into(),
            created_at: 1_795_000_000,
            version: 1,
            total_up_lifetime: 42,
            total_down_lifetime: 84,
            last_active_at: 0,
            last_sub_at: 0,
            auto_reset_enabled: false,
            reset_day: 1,
            last_reset_period: String::new(),
            last_reset_at: 0,
        })
        .unwrap();
        let orig_xray_bytes = br#"{"original":"xray-sentinel-before-restore"}"#;
        fs::write(&cfg.xray_config_path, orig_xray_bytes).unwrap();

        let raw_tok = issue_session(&db, "admin").unwrap();
        let dst_cookie = format!("{}={}", SESSION_COOKIE, raw_tok);
        let imported = import_backup_package(&cfg, &db, &src_pkg_bytes, None, "admin").unwrap();

        // Forward xray restart fails ONCE, rollback restart succeeds -> must reach `rolled_back`
        let seq_ctl = Arc::new(SequencedServiceController::fail_once("xray"));
        let state = AdminState {
            cfg: Arc::new(cfg.clone()),
            db: db.clone(),
            telemetry: LiveTelemetry::default(),
            limiter: LoginRateLimiter::default(),
            coordinator: ApplyCoordinator::with_controller(seq_ctl),
        };
        let app = Router::new().nest("/api", router()).with_state(state.clone());

        let prev = preview_restore_with_scope(&cfg, &db, &imported.id, RestoreScope::Full).unwrap();
        let rst_payload = json!({"preview_id": prev.preview_id, "confirm": true});
        let idem_rb = "idem-b08c-rb";
        let reauth_rb = mint_reauth_token(&db, &dst_cookie, "restore_backup", &imported.id, &rst_payload, idem_rb);

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/backups/{}/restore", imported.id))
                    .header("cookie", &dst_cookie)
                    .header("content-type", "application/json")
                    .header("idempotency-key", idem_rb)
                    .header("x-reauth-token", &reauth_rb)
                    .body(Body::from(rst_payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (st_rb, b_rb) = read_json(res).await;
        assert_eq!(st_rb, StatusCode::ACCEPTED, "b_rb={}", b_rb);
        let op_rb_id = b_rb["operation_id"].as_str().unwrap().to_string();

        let op_rb = wait_for_operation_terminal(&db, &op_rb_id).await;
        assert_eq!(op_rb.status, "rolled_back", "op_rb={:?}", op_rb);
        let op_rb_res: Value = serde_json::from_str(&op_rb.result_json).unwrap();
        assert_eq!(op_rb_res["db_rolled_back"], true);
        assert_eq!(op_rb_res["files_rolled_back"], true);
        assert_eq!(op_rb_res["cores_verified"], true);

        // DB, original session, and backup file count all intact!
        let users_after = db.list_users().unwrap();
        assert_eq!(users_after.len(), 1);
        assert_eq!(users_after[0].name, "original_user");
        assert_eq!(db.get_setting("region_label").unwrap().as_deref(), Some("ORIGINAL-REGION"));
        assert_eq!(fs::read_dir(backups_dir(&cfg)).unwrap().count(), 1);
        // Original session MUST remain valid after rollback!
        let chk_sess = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/backups")
                    .header("cookie", &dst_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(chk_sess.status(), StatusCode::OK);

        // 3. Partial rollback failure -> MUST be marked `degraded`, raise critical alert + retain journal!
        let always_fail_ctl = Arc::new(SequencedServiceController::always_fail("xray"));
        let deg_coord = ApplyCoordinator::with_controller(always_fail_ctl);
        let prev_deg = preview_restore_with_scope(&cfg, &db, &imported.id, RestoreScope::Full).unwrap();
        let op_deg_id = "op_restore_degraded_test".to_string();
        let now = Utc::now().timestamp();
        db.create_operation(&OperationRecord {
            id: op_deg_id.clone(),
            kind: "backup_restore".into(),
            status: "queued".into(),
            phase: "preparing".into(),
            actor: "admin".into(),
            request_id: "req-deg".into(),
            idempotency_key: "idem-deg".into(),
            desired_revision: prev_deg.base_revision,
            applied_revision: 0,
            target_summary: "degraded-test".into(),
            journal_path: restore_journal_dir(&cfg, &op_deg_id)
                .join("journal.json")
                .to_string_lossy()
                .to_string(),
            payload_json: json!({
                "backup_id": imported.id,
                "preview_id": prev_deg.preview_id,
                "scope": "full"
            })
            .to_string(),
            result_json: "{}".into(),
            error_code: String::new(),
            error_message: String::new(),
            created_at: now,
            updated_at: now,
            finished_at: 0,
            version: 1,
        })
        .unwrap();

        let op_deg = execute_restore_operation(
            Arc::new(cfg.clone()),
            db.clone(),
            deg_coord,
            op_deg_id.clone(),
            RestoreFaultInjection::None,
        )
        .await;
        assert_eq!(op_deg.status, "degraded", "partial rollback failure MUST mark degraded: {:?}", op_deg);
        assert!(
            restore_journal_dir(&cfg, &op_deg_id).join("journal.json").exists(),
            "degraded restore MUST retain private rollback materials"
        );
        let deg_alerts = db.list_alerts(true).unwrap();
        assert!(deg_alerts.iter().any(|a| a.dedup_key == ALERT_KEY_BACKUP_RESTORE_FAILED && a.severity == "critical"));
        assert!(deg_alerts.iter().any(|a| a.dedup_key == ALERT_KEY_RESTORE_JOURNAL_STORAGE));
        // Zero extra business backups created!
        assert_eq!(fs::read_dir(backups_dir(&cfg)).unwrap().count(), 1);
        assert_eq!(list_backup_records(&db).unwrap().len(), 1);
    }

    #[tokio::test]
    async fn test_b08_d_crash_recovery_three_phases_zero_extra_backups() {
        let src = make_isolated_env("b08d-src", "SrcPass123!");
        seed_production_like_data(&src);
        let src_rec = create_manual_backup(&src.cfg, &src.db, true, "crash-src", "admin").unwrap();
        let pkg_bytes = fs::read(backups_dir(&src.cfg).join(&src_rec.filename)).unwrap();

        for (label, fault, expected_phase_before_recover) in [
            ("after-db-commit", RestoreFaultInjection::CrashAfterDbCommit, "db_committed"),
            ("during-core-apply", RestoreFaultInjection::CrashDuringCoreApply, "applying_cores"),
            ("during-rollback", RestoreFaultInjection::CrashDuringRollback, "rolling_back"),
        ] {
            let dir = StagingDir::create(&format!("b08d-{}", label)).unwrap();
            let mock_xray = create_mock_executable(&dir, "mock-xray");
            let mock_hy2 = create_mock_executable(&dir, "mock-hy2");
            let cert_p = dir.join("fullchain.pem");
            let key_p = dir.join("privkey.pem");
            let _ = generate_test_self_signed_cert(&cert_p, &key_p, "node.example.com", 30);

            let mut cfg = AppConfig::default();
            cfg.data_dir = dir.path.to_string_lossy().to_string();
            cfg.db_path = dir.join("nodepulse.db").to_string_lossy().to_string();
            cfg.xray_config_path = dir.join("xray.json").to_string_lossy().to_string();
            cfg.hysteria_config_path = dir.join("hy2.yaml").to_string_lossy().to_string();
            cfg.xray_bin = mock_xray.to_string_lossy().to_string();
            cfg.hysteria_bin = mock_hy2.to_string_lossy().to_string();
            cfg.xray_api_addr = "127.0.0.1:0".to_string();
            cfg.hysteria_stats_addr = "127.0.0.1:0".to_string();
            cfg.cert_fullchain_path = cert_p.to_string_lossy().to_string();
            cfg.cert_privkey_path = key_p.to_string_lossy().to_string();
            cfg.dry_run = false;

            let db = Database::open(&cfg.db_path).unwrap();
            db.set_setting("admin_username", "admin").unwrap();
            db.set_setting("admin_password_hash", &hash_password("CrashPass123!").unwrap())
                .unwrap();
            db.set_setting("region_label", &format!("PRE-CRASH-{}", label))
                .unwrap();
            db.create_user(&User {
                id: 0,
                name: "pre_crash_user".into(),
                core_id: "pre_crash_user".into(),
                sub_token: "PRE_CRASH_TOKEN_99990000".into(),
                vless_uuid: "88888888-8888-4888-8888-888888888888".into(),
                vless_flow: "".into(),
                hy2_password: "pre_pw".into(),
                enabled: true,
                up_bytes: 123,
                down_bytes: 456,
                quota_bytes: 99999,
                expire_at: 0,
                note: "must-recover".into(),
                created_at: 1_795_000_000,
                version: 1,
                total_up_lifetime: 123,
                total_down_lifetime: 456,
                last_active_at: 0,
                last_sub_at: 0,
                auto_reset_enabled: false,
                reset_day: 1,
                last_reset_period: String::new(),
                last_reset_at: 0,
            })
            .unwrap();
            fs::write(&cfg.xray_config_path, b"{\"pre_crash\":true}").unwrap();

            let imported = import_backup_package(&cfg, &db, &pkg_bytes, None, "admin").unwrap();
            assert_eq!(fs::read_dir(backups_dir(&cfg)).unwrap().count(), 1);
            let prev = preview_restore_with_scope(&cfg, &db, &imported.id, RestoreScope::Full).unwrap();

            let op_id = format!("op_restore_crash_{}", label);
            let now = Utc::now().timestamp();
            db.create_operation(&OperationRecord {
                id: op_id.clone(),
                kind: "backup_restore".into(),
                status: "queued".into(),
                phase: "preparing".into(),
                actor: "admin".into(),
                request_id: format!("req-{}", label),
                idempotency_key: format!("idem-{}", label),
                desired_revision: prev.base_revision,
                applied_revision: 0,
                target_summary: label.into(),
                journal_path: restore_journal_dir(&cfg, &op_id)
                    .join("journal.json")
                    .to_string_lossy()
                    .to_string(),
                payload_json: json!({
                    "backup_id": imported.id,
                    "preview_id": prev.preview_id,
                    "scope": "full"
                })
                .to_string(),
                result_json: "{}".into(),
                error_code: String::new(),
                error_message: String::new(),
                created_at: now,
                updated_at: now,
                finished_at: 0,
                version: 1,
            })
            .unwrap();

            // For CrashDuringRollback, force forward xray apply to fail so rollback begins & crashes mid-way
            let crash_coord = if fault == RestoreFaultInjection::CrashDuringRollback {
                ApplyCoordinator::with_controller(Arc::new(SequencedServiceController::fail_once("xray")))
            } else {
                ApplyCoordinator::with_controller(Arc::new(crate::cores::MockServiceController::new()))
            };

            let crashed_op = execute_restore_operation(
                Arc::new(cfg.clone()),
                db.clone(),
                crash_coord,
                op_id.clone(),
                fault,
            )
            .await;
            assert_eq!(
                crashed_op.phase, expected_phase_before_recover,
                "crash point '{}' phase mismatch: {:?}",
                label, crashed_op
            );
            assert!(
                restore_journal_dir(&cfg, &op_id).join("journal.json").exists(),
                "private journal must exist on disk after crash at {}",
                label
            );

            // Simulate process restart: reopen DB + fresh healthy coordinator -> run boot reconciler
            let db_restarted = Database::open(&cfg.db_path).unwrap();
            let boot_coord =
                ApplyCoordinator::with_controller(Arc::new(crate::cores::MockServiceController::new()));
            let recovered = recover_pending_restore_operations(
                Arc::new(cfg.clone()),
                db_restarted.clone(),
                boot_coord.clone(),
            )
            .await;
            assert!(
                recovered.contains(&op_id),
                "reconciler must recover {} (got {:?})",
                op_id,
                recovered
            );
            assert!(boot_coord.is_recovery_completed());

            let final_op = db_restarted.get_operation(&op_id).unwrap().unwrap();
            assert_eq!(
                final_op.status, "rolled_back",
                "crash point '{}' must converge to rolled_back: {:?}",
                label, final_op
            );
            // Live DB restored cleanly back to pre-crash original user & settings!
            let users_post = db_restarted.list_users().unwrap();
            assert_eq!(users_post.len(), 1);
            assert_eq!(users_post[0].name, "pre_crash_user");
            assert_eq!((users_post[0].up_bytes, users_post[0].down_bytes), (123, 456));
            assert_eq!(
                db_restarted.get_setting("region_label").unwrap().as_deref(),
                Some(format!("PRE-CRASH-{}", label).as_str())
            );
            // Hard red-line: ZERO extra business backup packages created!
            assert_eq!(fs::read_dir(backups_dir(&cfg)).unwrap().count(), 1);
            assert_eq!(list_backup_records(&db_restarted).unwrap().len(), 1);
        }
    }

    #[tokio::test]
    async fn test_b11_a_b_c_background_monitor_dual_protocol_and_renewal_lifecycle() {
        let dir = StagingDir::create("b11-cert-lifecycle").unwrap();
        let cert_path = dir.join("fullchain.pem");
        let key_path = dir.join("privkey.pem");
        let cert_b_path = dir.join("cert_b.pem");
        let key_b_path = dir.join("key_b.pem");
        let hook_path = create_mock_executable(&dir, "10-nodepulse-reload");

        // Generate real cert A (expiring in 5 days -> critical <= 7d) and cert B (90 days valid, distinct keypair)
        let fp_a = generate_test_self_signed_cert(&cert_path, &key_path, "node.example.com", 5);
        let fp_b = generate_test_self_signed_cert(&cert_b_path, &key_b_path, "node.example.com", 90);
        assert_ne!(fp_a, fp_b);

        let mut cfg = AppConfig::default();
        cfg.data_dir = dir.path.to_string_lossy().to_string();
        cfg.db_path = dir.join("nodepulse.db").to_string_lossy().to_string();
        cfg.cert_fullchain_path = cert_path.to_string_lossy().to_string();
        cfg.cert_privkey_path = key_path.to_string_lossy().to_string();
        cfg.public_host = "node.example.com".to_string();
        cfg.dry_run = false;

        let db = Database::open(&cfg.db_path).unwrap();
        db.set_setting("admin_username", "admin").unwrap();
        db.set_setting("admin_password_hash", &hash_password("CertB11Pass123!").unwrap())
            .unwrap();
        db.set_setting("cert_renewal_hook_path", &hook_path.to_string_lossy())
            .unwrap();
        enable_test_webhook(&db);

        let raw_tok = issue_session(&db, "admin").unwrap();
        let cookie = format!("{}={}", SESSION_COOKIE, raw_tok);

        // --- B11-A: Background check without opening panel detects expiring cert -> alerts + B10 outbox ---
        let prober = MockDualCertProber::new(
            EndpointProbeResult {
                ok: true,
                loaded_fingerprint: Some(fp_a.clone()),
                detail: "nginx tls ok (cert A)".into(),
                skipped: false,
            },
            EndpointProbeResult {
                ok: true,
                loaded_fingerprint: Some(fp_a.clone()),
                detail: "hy2 quic ok (cert A)".into(),
                skipped: false,
            },
        );
        let chk_exp = run_cert_lifecycle_check_with_prober(
            &cfg,
            &db,
            CertCheckOverride::default(),
            &prober,
        )
        .await
        .unwrap();
        assert!(chk_exp.days_remaining <= 7);
        assert_eq!(chk_exp.disk_fingerprint, fp_a);
        assert!(chk_exp.nginx_tls_ok && chk_exp.hy2_quic_ok);
        assert!(!chk_exp.stale_loaded_cert);
        assert!(!chk_exp.overall_ok, "expiring cert must fail overall_ok");

        let alerts_a = db.list_alerts(true).unwrap();
        let exp_al = alerts_a
            .iter()
            .find(|a| a.dedup_key == ALERT_KEY_CERT_EXPIRY)
            .expect("B11-A: expiring cert must raise expiry alert");
        assert_eq!(exp_al.severity, "critical");
        let outbox_a = db.list_alert_outbox(None, None, 20).unwrap();
        assert!(
            outbox_a
                .iter()
                .any(|o| o.alert_dedup_key == ALERT_KEY_CERT_EXPIRY && o.event_type == "firing"),
            "B11-A: expiry alert must enter B10 outbox automatically"
        );

        // --- B11-B(1): Hook file is executable, yet renewal run FAILED (exit_code=1) -> must distinguish! ---
        let (fail_run, chk_fail_renew) = record_cert_renewal_run_and_recheck(
            &cfg,
            &db,
            CertRenewalRunRecord {
                id: 0,
                hook_path: hook_path.to_string_lossy().to_string(),
                source: "hook".into(),
                executed_at: Utc::now().timestamp(),
                exit_code: 1,
                ok: false,
                cert_fingerprint: fp_a.clone(),
                nginx_fingerprint: fp_a.clone(),
                hy2_fingerprint: fp_a.clone(),
                detail: "systemctl reload hysteria-server failed (exit 1)".into(),
            },
            CertCheckOverride::default(),
            &prober,
        )
        .await
        .unwrap();
        assert!(!fail_run.ok);
        assert_eq!(fail_run.exit_code, 1);
        assert!(chk_fail_renew.hook_exists && chk_fail_renew.hook_executable);
        assert_eq!(chk_fail_renew.last_renewal_ok, Some(false));
        assert_eq!(chk_fail_renew.last_renewal_exit_code, Some(1));
        assert!(!chk_fail_renew.overall_ok);
        assert!(
            db.list_alerts(true)
                .unwrap()
                .iter()
                .any(|a| a.dedup_key == ALERT_KEY_CERT_RENEWAL_FAILED && a.severity == "critical"),
            "B11-B: failed renewal exit code must raise cert_renewal_failed even when hook is executable"
        );

        // --- B11-B(2): Mismatched keypair (cert B + key A) -> public_key_matched = false ---
        fs::copy(&cert_b_path, &cert_path).unwrap();
        let chk_mismatch = run_cert_lifecycle_check_with_prober(
            &cfg,
            &db,
            CertCheckOverride::default(),
            &prober,
        )
        .await
        .unwrap();
        assert!(!chk_mismatch.public_key_matched);
        assert!(!chk_mismatch.overall_ok);

        // --- B11-B(3): Renewed disk cert B + key B, Nginx reloaded cert B, BUT HY2 still serves stale cert A! ---
        fs::copy(&key_b_path, &key_path).unwrap();
        prober.set_nginx(EndpointProbeResult {
            ok: true,
            loaded_fingerprint: Some(fp_b.clone()),
            detail: "nginx tls reloaded cert B".into(),
            skipped: false,
        });
        // HY2 still serves old cert A!
        prober.set_hy2(EndpointProbeResult {
            ok: true,
            loaded_fingerprint: Some(fp_a.clone()),
            detail: "hy2 quic still serving old cert A".into(),
            skipped: false,
        });
        let chk_stale = run_cert_lifecycle_check_with_prober(
            &cfg,
            &db,
            CertCheckOverride::default(),
            &prober,
        )
        .await
        .unwrap();
        assert_eq!(chk_stale.disk_fingerprint, fp_b);
        assert!(chk_stale.public_key_matched);
        assert!(chk_stale.nginx_tls_ok, "Nginx TLS reloaded cert B");
        assert!(
            !chk_stale.hy2_quic_ok,
            "B11-B: Nginx TLS success MUST NEVER substitute for stale HY2 QUIC cert!"
        );
        assert!(chk_stale.stale_loaded_cert);
        assert!(!chk_stale.tls_handshake_ok);
        assert!(!chk_stale.overall_ok);
        assert!(
            db.list_alerts(true)
                .unwrap()
                .iter()
                .any(|a| a.dedup_key == ALERT_KEY_CERT_STALE_LOADED && a.severity == "critical"),
            "stale HY2 cert must raise cert_stale_loaded alert"
        );

        // --- B11-C: HY2 reloads cert B + renewal succeeds -> both fingerprints match disk -> alerts auto-resolve & persist across restart ---
        prober.set_hy2(EndpointProbeResult {
            ok: true,
            loaded_fingerprint: Some(fp_b.clone()),
            detail: "hy2 quic reloaded cert B".into(),
            skipped: false,
        });
        let (ok_run, chk_recovered) = record_cert_renewal_run_and_recheck(
            &cfg,
            &db,
            CertRenewalRunRecord {
                id: 0,
                hook_path: hook_path.to_string_lossy().to_string(),
                source: "hook".into(),
                executed_at: Utc::now().timestamp() + 1,
                exit_code: 0,
                ok: true,
                cert_fingerprint: fp_b.clone(),
                nginx_fingerprint: fp_b.clone(),
                hy2_fingerprint: fp_b.clone(),
                detail: "nginx + hysteria-server reloaded with cert B".into(),
            },
            CertCheckOverride::default(),
            &prober,
        )
        .await
        .unwrap();
        assert!(ok_run.ok);
        assert!(chk_recovered.overall_ok, "recovered check={:?}", chk_recovered);
        assert!(!chk_recovered.stale_loaded_cert);
        assert_eq!(chk_recovered.nginx_loaded_fingerprint, fp_b);
        assert_eq!(chk_recovered.hy2_loaded_fingerprint, fp_b);

        let active_after = db.list_alerts(true).unwrap();
        assert!(
            active_after.iter().all(|a| a.category != "cert"),
            "all cert alerts must resolve once renewed & both endpoints verified: {:?}",
            active_after
        );
        let outbox_after = db.list_alert_outbox(None, None, 50).unwrap();
        assert!(
            outbox_after
                .iter()
                .any(|o| o.alert_dedup_key == ALERT_KEY_CERT_RENEWAL_FAILED && o.event_type == "resolved")
        );
        assert!(
            outbox_after
                .iter()
                .any(|o| o.alert_dedup_key == ALERT_KEY_CERT_STALE_LOADED && o.event_type == "resolved")
        );

        // Simulate restart: reopen SQLite DB and verify GET /api/ops/cert/status traces renewal + dual fingerprints + stale detection
        let db_reopened = Database::open(&cfg.db_path).unwrap();
        let state = AdminState {
            cfg: Arc::new(cfg.clone()),
            db: db_reopened.clone(),
            telemetry: LiveTelemetry::default(),
            limiter: LoginRateLimiter::default(),
            coordinator: ApplyCoordinator::default(),
        };
        let app = Router::new().nest("/api", router()).with_state(state);

        let st_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/ops/cert/status")
                    .header("cookie", &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (st_code, st_body) = read_json(st_res).await;
        assert_eq!(st_code, StatusCode::OK, "status={}", st_body);
        assert_eq!(st_body["stale"], false);
        assert_eq!(st_body["stale_loaded_cert"], false);
        assert_eq!(st_body["disk_fingerprint"], fp_b);
        assert_eq!(st_body["endpoints"]["nginx_tls"]["loaded_fingerprint"], fp_b);
        assert_eq!(st_body["endpoints"]["hy2_quic"]["loaded_fingerprint"], fp_b);
        assert_eq!(st_body["latest_renewal"]["exit_code"], 0);
        assert_eq!(st_body["latest_renewal"]["ok"], true);
        assert!(st_body["renewal_history"].as_array().unwrap().len() >= 2);

        // Verify stale check flag turns true when latest check is older than 2 * interval
        let old_ts = Utc::now().timestamp() - (DEFAULT_CERT_CHECK_INTERVAL_SECS as i64 * 3);
        db_reopened
            .with_conn(|c| {
                c.execute("UPDATE cert_checks SET checked_at = ?1", params![old_ts])
                    .map_err(|e| e.to_string())?;
                Ok(())
            })
            .unwrap();
        let stale_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/ops/cert/status")
                    .header("cookie", &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (_, stale_body) = read_json(stale_res).await;
        assert_eq!(stale_body["stale"], true, "old check must report stale=true");
    }

    #[tokio::test]
    async fn test_b11_http_renewal_endpoint_status_file_and_background_spawn() {
        let env = make_isolated_env("b11-http-bg", "CertHttpPass123!");
        enable_test_webhook(&env.db);

        // 1. Background monitor runs immediately on boot without opening panel
        spawn_cert_lifecycle_monitor((*env.cfg).clone(), env.db.clone());
        let mut bg_checks = Vec::new();
        for _ in 0..100 {
            bg_checks = list_recent_cert_checks(&env.db, 5).unwrap_or_default();
            if !bg_checks.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            !bg_checks.is_empty(),
            "spawn_cert_lifecycle_monitor must execute initial read-only check on startup"
        );

        // 2. Sync restricted state file `{data_dir}/cert-renewal-result.json` (idempotent on re-read)
        let status_file = Path::new(&env.cfg.data_dir).join("cert-renewal-result.json");
        let ts_file = Utc::now().timestamp() - 60;
        fs::write(
            &status_file,
            json!({
                "hook_path": DEFAULT_RENEWAL_HOOK_PATH,
                "executed_at": ts_file,
                "exit_code": 2,
                "ok": false,
                "detail": "hook status file reported exit 2"
            })
            .to_string(),
        )
        .unwrap();
        let synced1 = sync_renewal_result_file(&env.cfg, &env.db).unwrap();
        assert!(synced1.is_some());
        assert_eq!(synced1.unwrap().exit_code, 2);
        let synced2 = sync_renewal_result_file(&env.cfg, &env.db).unwrap();
        assert!(synced2.is_none(), "duplicate status file entry must not be re-imported");
        assert!(
            env.db
                .list_alerts(true)
                .unwrap()
                .iter()
                .any(|a| a.dedup_key == ALERT_KEY_CERT_RENEWAL_FAILED)
        );

        // 3. POST /api/ops/cert/renewal-result (failed run -> raises critical alert + outbox)
        let res_fail = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/ops/cert/renewal-result")
                    .header("cookie", &env.cookie)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "hook_path": DEFAULT_RENEWAL_HOOK_PATH,
                            "exit_code": 1,
                            "ok": false,
                            "detail": "certbot deploy hook failed"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (st_f, body_f) = read_json(res_fail).await;
        assert_eq!(st_f, StatusCode::CREATED, "fail renewal body={}", body_f);
        assert_eq!(body_f["renewal_run"]["ok"], false);
        assert_eq!(body_f["renewal_run"]["exit_code"], 1);

        // 4. POST /api/ops/cert/renewal-result (success run -> dry-run check passes & resolves renewal alert)
        let res_ok = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/ops/cert/renewal-result")
                    .header("cookie", &env.cookie)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "hook_path": DEFAULT_RENEWAL_HOOK_PATH,
                            "exit_code": 0,
                            "ok": true,
                            "detail": "renewed and reloaded both services"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (st_ok, body_ok) = read_json(res_ok).await;
        assert_eq!(st_ok, StatusCode::CREATED, "ok renewal body={}", body_ok);
        assert_eq!(body_ok["renewal_run"]["ok"], true);
        assert!(
            !env.db
                .list_alerts(true)
                .unwrap()
                .iter()
                .any(|a| a.dedup_key == ALERT_KEY_CERT_RENEWAL_FAILED),
            "renewal failure alert must auto-resolve after successful renewal & verified check"
        );
    }
}
