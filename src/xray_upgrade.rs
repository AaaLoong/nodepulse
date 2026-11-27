//! M3-C: Xray Official GitHub Releases Selection (OPS-03),
//! Background Automated Deployment (OPS-04), and Auto + Offline Manual Rollback (OPS-05).
//!
//! Hard constraints upheld:
//! - Strictly anchored to official `XTLS/Xray-core` GitHub Releases & official HTTPS asset URLs.
//! - Zero external crate additions required (uses `curl` via `tokio::process::Command` argument
//!   arrays, pure-Rust ZIP central-directory security inspection + ELF header check, and
//!   already-present crates in `Cargo.toml`).
//! - Retaining local Xray versions (`{data_dir}/xray-versions/{tag}/`) NEVER triggers or creates
//!   any business data backup archive (BAK-01 hard constraint).
//! - Rollback ALWAYS re-applies current DB user status (disabled / expired / over-quota / inbound
//!   grants / rotated credentials) so restoring an older verified config can NEVER re-admit
//!   revoked users.

use axum::{
    body::Bytes,
    extract::{Path as AxumPath, Query, State},
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::{get, post},
    Router,
};
use chrono::Utc;
use rusqlite::{params, OptionalExtension, ToSql};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::future::Future;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command as StdCommand, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::process::Command as AsyncCommand;
use uuid::Uuid;

use crate::admin_api::{
    json_err, json_err_with_op, json_ok, new_request_id, require_auth, require_auth_write,
    require_auth_write_session, require_reauth_and_accept_operation, AdminState,
};
use crate::auth::canonical_json_hash;
use crate::collector::{flush_before_restart, poll_xray_stats};
use crate::config::AppConfig;
use crate::cores::{
    get_core_statuses, load_acl_exceptions, pid_owns_tcp_endpoint, probe_xray_grpc_sys_stats,
    render_xray_config_for_clients, running_exe_matches_binary, sanitize_log_line, sha256_bytes,
    user_allowed_inbound, write_private_file_atomic, write_private_temp, AppliedSnapshot,
    ApplyCoordinator,
};
use crate::db::{
    ApplySnapshotInput, Client, Database, IdempotencyClaim, Inbound, OperationRecord, User,
};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub const XRAY_OFFICIAL_REPO: &str = "XTLS/Xray-core";
pub const XRAY_GITHUB_API_BASE: &str = "https://api.github.com/repos/XTLS/Xray-core";
pub const XRAY_DEFAULT_ASSET_DIR: &str = "/usr/local/share/xray";
pub const DEFAULT_XRAY_PROBE_URL: &str = "https://www.gstatic.com/generate_204";
pub const XRAY_UPGRADE_ALERT_KEY: &str = "xray_upgrade_failed";
pub const XRAY_IDEMPOTENCY_TTL_SECS: i64 = 7 * 86_400;
pub const PROBE_EMAIL_PREFIX: &str = "__np_probe_";
pub const RELEASE_CACHE_TTL_SECS: i64 = 300;
pub const MIN_DISK_MARGIN_BYTES: u64 = 128 * 1024 * 1024; // 128 MiB safety floor
pub const MAX_DOWNLOAD_BYTES: u64 = 160 * 1024 * 1024; // 160 MiB cap for official Xray archive
pub const MAX_DGST_BYTES: u64 = 64 * 1024; // 64 KiB cap for .dgst text
pub const KEEP_LOCAL_VERIFIED_VERSIONS: usize = 3; // Always keeps >= current + previous verified

/// V4 SQL schema snippet for OPS-03 / OPS-04 / OPS-05.
/// Idempotent so it can be embedded directly in V4 migration and called in isolated tests.
pub const V4_XRAY_UPGRADE_SQL: &str = "
CREATE TABLE IF NOT EXISTS xray_release_cache (
    tag TEXT PRIMARY KEY,
    release_id INTEGER NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    published_at TEXT NOT NULL DEFAULT '',
    prerelease INTEGER NOT NULL DEFAULT 0,
    draft INTEGER NOT NULL DEFAULT 0,
    html_url TEXT NOT NULL DEFAULT '',
    body TEXT NOT NULL DEFAULT '',
    assets_json TEXT NOT NULL DEFAULT '[]',
    matched_asset_json TEXT NOT NULL DEFAULT '{}',
    deployable INTEGER NOT NULL DEFAULT 0,
    undeployable_reason TEXT NOT NULL DEFAULT '',
    page_num INTEGER NOT NULL DEFAULT 1,
    cached_at INTEGER NOT NULL,
    rate_limit_reset_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_xray_release_cache_page_pub
    ON xray_release_cache (page_num ASC, published_at DESC);

CREATE TABLE IF NOT EXISTS xray_installed_versions (
    tag TEXT PRIMARY KEY,
    binary_path TEXT NOT NULL,
    asset_dir TEXT NOT NULL DEFAULT '',
    sha256 TEXT NOT NULL DEFAULT '',
    asset_name TEXT NOT NULL DEFAULT '',
    version_output TEXT NOT NULL DEFAULT '',
    verified_at INTEGER NOT NULL DEFAULT 0,
    config_version INTEGER NOT NULL DEFAULT 0,
    config_snapshot_json TEXT NOT NULL DEFAULT '{}',
    is_current INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'verified',
    installed_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_xray_installed_versions_current
    ON xray_installed_versions (is_current DESC, verified_at DESC);

CREATE TABLE IF NOT EXISTS xray_upgrade_tasks (
    task_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    from_version TEXT NOT NULL DEFAULT '',
    target_tag TEXT NOT NULL,
    repo TEXT NOT NULL DEFAULT 'XTLS/Xray-core',
    release_id INTEGER NOT NULL DEFAULT 0,
    asset_id INTEGER NOT NULL DEFAULT 0,
    asset_name TEXT NOT NULL DEFAULT '',
    download_url TEXT NOT NULL DEFAULT '',
    dgst_url TEXT NOT NULL DEFAULT '',
    expected_sha256 TEXT NOT NULL DEFAULT '',
    actual_sha256 TEXT NOT NULL DEFAULT '',
    platform TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    use_saved_config INTEGER NOT NULL DEFAULT 0,
    stage_timings_json TEXT NOT NULL DEFAULT '{}',
    health_check_json TEXT NOT NULL DEFAULT '{}',
    error_message TEXT NOT NULL DEFAULT '',
    rollback_result TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL DEFAULT 'admin',
    request_id TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    finished_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_xray_upgrade_tasks_created
    ON xray_upgrade_tasks (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_xray_upgrade_tasks_status
    ON xray_upgrade_tasks (status);
";

// ---------------------------------------------------------------------------
// Global in-process cancellation registry
// ---------------------------------------------------------------------------

fn cancel_registry() -> &'static StdMutex<HashMap<String, Arc<AtomicBool>>> {
    static REG: OnceLock<StdMutex<HashMap<String, Arc<AtomicBool>>>> = OnceLock::new();
    REG.get_or_init(|| StdMutex::new(HashMap::new()))
}

fn register_cancel_flag(task_id: &str) -> Arc<AtomicBool> {
    let flag = Arc::new(AtomicBool::new(false));
    if let Ok(mut guard) = cancel_registry().lock() {
        guard.insert(task_id.to_string(), flag.clone());
    }
    flag
}

fn trigger_cancel_flag(task_id: &str) {
    if let Ok(guard) = cancel_registry().lock() {
        if let Some(flag) = guard.get(task_id) {
            flag.store(true, Ordering::SeqCst);
        }
    }
}

fn unregister_cancel_flag(task_id: &str) {
    if let Ok(mut guard) = cancel_registry().lock() {
        guard.remove(task_id);
    }
}

pub fn is_cancellable_status(status: &str) -> bool {
    matches!(status, "queued" | "downloading" | "verifying" | "validating")
}

pub fn is_switch_phase_status(status: &str) -> bool {
    matches!(status, "switching" | "restarting" | "health_checking")
}

pub fn is_terminal_status(status: &str) -> bool {
    matches!(
        status,
        "succeeded" | "failed" | "cancelled" | "rolled_back" | "degraded"
    )
}

// ---------------------------------------------------------------------------
// Data types & request/response contracts
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostPlatform {
    pub os: String,
    pub arch: String,
    pub platform_key: String,
    pub expected_asset_name: Option<String>,
    pub expected_dgst_name: Option<String>,
    /// ELF EI_CLASS: 1 = 32-bit, 2 = 64-bit, 0 = non-ELF (macOS/Windows)
    pub expected_elf_class: u8,
    /// ELF EI_DATA: 1 = little-endian, 2 = big-endian, 0 = non-ELF
    pub expected_elf_endian: u8,
    /// ELF e_machine (e.g. 62 = x86_64, 183 = aarch64)
    pub expected_elf_machine: u16,
    pub supported: bool,
    pub unsupported_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitHubReleaseAsset {
    pub id: i64,
    pub name: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub browser_download_url: String,
    #[serde(default)]
    pub digest: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitHubReleaseRaw {
    pub id: i64,
    pub tag_name: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub prerelease: bool,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub published_at: Option<String>,
    #[serde(default)]
    pub html_url: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub assets: Vec<GitHubReleaseAsset>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchedAsset {
    pub asset_id: i64,
    pub asset_name: String,
    pub size: u64,
    pub download_url: String,
    pub api_url: String,
    pub digest_sha256: Option<String>,
    pub dgst_asset_id: Option<i64>,
    pub dgst_asset_name: Option<String>,
    pub dgst_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseSummary {
    pub tag: String,
    pub release_id: i64,
    pub name: String,
    pub published_at: String,
    pub prerelease: bool,
    pub draft: bool,
    pub html_url: String,
    pub body: String,
    pub deployable: bool,
    pub undeployable_reason: String,
    pub matched_asset: Option<MatchedAsset>,
    pub available_assets_count: usize,
    pub cached_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleasesPageResponse {
    pub ok: bool,
    pub repo: String,
    pub platform: HostPlatform,
    pub current_version: String,
    pub page: u32,
    pub per_page: u32,
    pub has_next_page: bool,
    pub from_cache: bool,
    pub stale: bool,
    pub cached_at: i64,
    pub rate_limited: bool,
    pub retry_after_at: i64,
    pub github_error: Option<String>,
    pub releases: Vec<ReleaseSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledXrayVersion {
    pub tag: String,
    pub binary_path: String,
    pub asset_dir: String,
    pub sha256: String,
    pub asset_name: String,
    pub version_output: String,
    pub verified_at: i64,
    pub config_version: i64,
    pub config_snapshot_json: String,
    pub is_current: bool,
    pub status: String,
    pub installed_at: i64,
    #[serde(default)]
    pub binary_exists: bool,
    #[serde(default)]
    pub offline_rollback_ready: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XrayUpgradeTask {
    pub task_id: String,
    pub kind: String,
    pub from_version: String,
    pub target_tag: String,
    pub repo: String,
    pub release_id: i64,
    pub asset_id: i64,
    pub asset_name: String,
    pub download_url: String,
    pub dgst_url: String,
    pub expected_sha256: String,
    pub actual_sha256: String,
    pub platform: String,
    pub status: String,
    pub cancel_requested: bool,
    pub use_saved_config: bool,
    pub stage_timings: Value,
    pub health_check: Value,
    pub error_message: String,
    pub rollback_result: String,
    pub actor: String,
    pub request_id: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub finished_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthCheckReport {
    pub ok: bool,
    pub expected_tag: String,
    pub actual_version: String,
    pub version_matched: bool,
    #[serde(default)]
    pub exe_matches_disk: bool,
    #[serde(default)]
    pub binary_sha256_ok: bool,
    #[serde(default)]
    pub config_sha256_ok: bool,
    pub service_active: bool,
    pub pid: u32,
    pub stats_api_reachable: bool,
    #[serde(default)]
    pub sys_stats_ok: bool,
    pub stats_query_ok: bool,
    pub inbounds_checked: usize,
    pub failed_ports: Vec<String>,
    #[serde(default)]
    pub proxy_probe_ok: bool,
    /// "passed" | "core_auth_failed" | "target_unreachable" | "skipped_no_vless_inbound"
    #[serde(default)]
    pub proxy_probe_status: String,
    #[serde(default)]
    pub proxy_probe_detail: String,
    #[serde(default)]
    pub probe_identity_cleaned: bool,
    pub checked_at: i64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyProbeOutcome {
    pub ok: bool,
    /// "passed" | "core_auth_failed" | "target_unreachable" | "skipped_no_vless_inbound"
    pub status: String,
    pub detail: String,
    #[serde(default)]
    pub direct_target_ok: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyProbeRequest {
    pub task_id: String,
    pub probe_email: String,
    pub probe_uuid: String,
    pub probe_flow: String,
    pub inbound_tag: String,
    pub connect_host: String,
    pub port: u16,
    pub server_name: String,
    pub public_key: String,
    pub short_id: String,
    pub fingerprint: String,
    pub probe_url: String,
    pub asset_dir: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeLifecycleMarker {
    pub task_id: String,
    pub active: bool,
    pub probe_email: String,
    pub inbound_tag: String,
    pub clean_config_sha256: String,
    pub xray_config_path: String,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct ExtractedXrayBundle {
    pub binary_path: PathBuf,
    pub asset_dir: PathBuf,
    pub extracted_files: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ZipSafetyLimits {
    pub max_entries: usize,
    pub max_single_file_bytes: u64,
    pub max_total_bytes: u64,
    pub max_compression_ratio: u64,
    pub ratio_check_min_bytes: u64,
}

impl Default for ZipSafetyLimits {
    fn default() -> Self {
        Self {
            max_entries: 64,
            max_single_file_bytes: 160 * 1024 * 1024, // 160 MiB
            max_total_bytes: 280 * 1024 * 1024,       // 280 MiB
            max_compression_ratio: 100,
            ratio_check_min_bytes: 4 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct ZipEntryMeta {
    pub name: String,
    pub compression_method: u16,
    pub crc32: u32,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub local_header_offset: u64,
    pub external_attr: u32,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct GitHubHttpResponse {
    pub status_code: u16,
    pub body: String,
    pub rate_limit_remaining: Option<i64>,
    pub rate_limit_reset_at: i64,
    pub has_next_page: bool,
}

#[derive(Debug, Clone)]
pub struct GitHubFetchError {
    pub message: String,
    pub status_code: u16,
    pub rate_limited: bool,
    pub retry_after_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryAction {
    pub task_id: String,
    pub previous_status: String,
    pub new_status: String,
    pub actual_version: String,
    pub note: String,
}

#[derive(Debug, Deserialize)]
pub struct ListReleasesQuery {
    pub page: Option<u32>,
    pub per_page: Option<u32>,
    pub refresh: Option<String>,
    pub include_prerelease: Option<bool>,
    pub channel: Option<String>,
    pub q: Option<String>,
    pub tag: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct DeployXrayRequest {
    pub tag: String,
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RollbackXrayRequest {
    pub target_tag: String,
    #[serde(default)]
    pub use_saved_config: bool,
    #[serde(default)]
    pub saved_config_version: Option<i64>,
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ListTasksQuery {
    pub limit: Option<usize>,
    pub status: Option<String>,
    pub kind: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct ReleaseSyncMeta {
    last_cached_at: i64,
    rate_limit_reset_at: i64,
    last_error: String,
    has_next_page: bool,
}

// ---------------------------------------------------------------------------
// Platform detection, tag validation & digest parsing (OPS-03)
// ---------------------------------------------------------------------------

pub fn detect_host_platform() -> HostPlatform {
    platform_for(std::env::consts::OS, std::env::consts::ARCH)
}

pub fn platform_for(os: &str, arch: &str) -> HostPlatform {
    let key = format!("{}/{}", os, arch);
    match (os, arch) {
        ("linux", "x86_64") => HostPlatform {
            os: os.into(),
            arch: arch.into(),
            platform_key: key,
            expected_asset_name: Some("Xray-linux-64.zip".into()),
            expected_dgst_name: Some("Xray-linux-64.zip.dgst".into()),
            expected_elf_class: 2,
            expected_elf_endian: 1,
            expected_elf_machine: 62, // EM_X86_64
            supported: true,
            unsupported_reason: None,
        },
        ("linux", "aarch64") => HostPlatform {
            os: os.into(),
            arch: arch.into(),
            platform_key: key,
            expected_asset_name: Some("Xray-linux-arm64-v8a.zip".into()),
            expected_dgst_name: Some("Xray-linux-arm64-v8a.zip.dgst".into()),
            expected_elf_class: 2,
            expected_elf_endian: 1,
            expected_elf_machine: 183, // EM_AARCH64
            supported: true,
            unsupported_reason: None,
        },
        ("linux", "x86") => HostPlatform {
            os: os.into(),
            arch: arch.into(),
            platform_key: key,
            expected_asset_name: Some("Xray-linux-32.zip".into()),
            expected_dgst_name: Some("Xray-linux-32.zip.dgst".into()),
            expected_elf_class: 1,
            expected_elf_endian: 1,
            expected_elf_machine: 3, // EM_386
            supported: true,
            unsupported_reason: None,
        },
        ("linux", "arm") => HostPlatform {
            os: os.into(),
            arch: arch.into(),
            platform_key: key,
            expected_asset_name: Some("Xray-linux-arm32-v7a.zip".into()),
            expected_dgst_name: Some("Xray-linux-arm32-v7a.zip.dgst".into()),
            expected_elf_class: 1,
            expected_elf_endian: 1,
            expected_elf_machine: 40, // EM_ARM
            supported: true,
            unsupported_reason: None,
        },
        ("linux", "riscv64") => HostPlatform {
            os: os.into(),
            arch: arch.into(),
            platform_key: key,
            expected_asset_name: Some("Xray-linux-riscv64.zip".into()),
            expected_dgst_name: Some("Xray-linux-riscv64.zip.dgst".into()),
            expected_elf_class: 2,
            expected_elf_endian: 1,
            expected_elf_machine: 243, // EM_RISCV
            supported: true,
            unsupported_reason: None,
        },
        ("linux", "s390x") => HostPlatform {
            os: os.into(),
            arch: arch.into(),
            platform_key: key,
            expected_asset_name: Some("Xray-linux-s390x.zip".into()),
            expected_dgst_name: Some("Xray-linux-s390x.zip.dgst".into()),
            expected_elf_class: 2,
            expected_elf_endian: 2,
            expected_elf_machine: 22, // EM_S390
            supported: true,
            unsupported_reason: None,
        },
        ("linux", "loongarch64") => HostPlatform {
            os: os.into(),
            arch: arch.into(),
            platform_key: key,
            expected_asset_name: Some("Xray-linux-loong64.zip".into()),
            expected_dgst_name: Some("Xray-linux-loong64.zip.dgst".into()),
            expected_elf_class: 2,
            expected_elf_endian: 1,
            expected_elf_machine: 258, // EM_LOONGARCH
            supported: true,
            unsupported_reason: None,
        },
        ("macos", "aarch64") => HostPlatform {
            os: os.into(),
            arch: arch.into(),
            platform_key: key,
            expected_asset_name: Some("Xray-macos-arm64-v8a.zip".into()),
            expected_dgst_name: Some("Xray-macos-arm64-v8a.zip.dgst".into()),
            expected_elf_class: 0,
            expected_elf_endian: 0,
            expected_elf_machine: 0,
            supported: true,
            unsupported_reason: None,
        },
        ("macos", "x86_64") => HostPlatform {
            os: os.into(),
            arch: arch.into(),
            platform_key: key,
            expected_asset_name: Some("Xray-macos-64.zip".into()),
            expected_dgst_name: Some("Xray-macos-64.zip.dgst".into()),
            expected_elf_class: 0,
            expected_elf_endian: 0,
            expected_elf_machine: 0,
            supported: true,
            unsupported_reason: None,
        },
        ("windows", "x86_64") => HostPlatform {
            os: os.into(),
            arch: arch.into(),
            platform_key: key,
            expected_asset_name: Some("Xray-windows-64.zip".into()),
            expected_dgst_name: Some("Xray-windows-64.zip.dgst".into()),
            expected_elf_class: 0,
            expected_elf_endian: 0,
            expected_elf_machine: 0,
            supported: true,
            unsupported_reason: None,
        },
        ("windows", "aarch64") => HostPlatform {
            os: os.into(),
            arch: arch.into(),
            platform_key: key,
            expected_asset_name: Some("Xray-windows-arm64-v8a.zip".into()),
            expected_dgst_name: Some("Xray-windows-arm64-v8a.zip.dgst".into()),
            expected_elf_class: 0,
            expected_elf_endian: 0,
            expected_elf_machine: 0,
            supported: true,
            unsupported_reason: None,
        },
        _ => HostPlatform {
            os: os.into(),
            arch: arch.into(),
            platform_key: key.clone(),
            expected_asset_name: None,
            expected_dgst_name: None,
            expected_elf_class: 0,
            expected_elf_endian: 0,
            expected_elf_machine: 0,
            supported: false,
            unsupported_reason: Some(format!(
                "当前服务器平台 ({}) 无对应的官方 XTLS/Xray-core 预编译发布资产",
                key
            )),
        },
    }
}

pub fn validate_release_tag(raw: &str) -> Result<String, String> {
    let tag = raw.trim();
    if tag.is_empty() || tag.len() > 64 {
        return Err("版本 tag 长度须在 1 至 64 字符之间".to_string());
    }
    if tag.contains("..") || tag.starts_with('.') || tag.starts_with('-') {
        return Err("版本 tag 包含非法前缀或路径片段".to_string());
    }
    if !tag
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err("版本 tag 仅允许 ASCII 字母、数字、点、短横线和下划线".to_string());
    }
    Ok(tag.to_string())
}

pub fn normalize_xray_version(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let first_line = trimmed.lines().next().unwrap_or(trimmed).trim();
    let token = if let Some(rest) = first_line.strip_prefix("Xray ") {
        rest.split_whitespace().next().unwrap_or("")
    } else {
        first_line.split_whitespace().next().unwrap_or("")
    };
    let clean = token.trim_start_matches(['v', 'V']);
    if clean.is_empty() || !clean.chars().next().unwrap().is_ascii_digit() {
        return trimmed.to_string();
    }
    format!("v{}", clean)
}

pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn is_official_github_download_url(url: &str) -> bool {
    url.starts_with("https://github.com/XTLS/Xray-core/releases/download/")
        || url.starts_with("https://api.github.com/repos/XTLS/Xray-core/releases/assets/")
}

pub fn parse_asset_digest_sha256(digest: Option<&str>) -> Option<String> {
    let raw = digest?.trim();
    let hex_part = raw
        .strip_prefix("sha256:")
        .or_else(|| raw.strip_prefix("SHA256:"))
        .map(str::trim)?;
    if is_valid_sha256_hex(hex_part) {
        Some(hex_part.to_ascii_lowercase())
    } else {
        None
    }
}

/// Parse official Xray `.dgst` content (supports `SHA2-256=<hex>`, `SHA256=<hex>`,
/// and `SHA2-256(file)= <hex>` formats).
pub fn parse_dgst_sha256(content: &str) -> Result<String, String> {
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((lhs, rhs)) = trimmed.split_once('=') {
            let key = lhs.trim().to_ascii_uppercase();
            if key == "SHA2-256"
                || key == "SHA256"
                || key == "SHA-256"
                || key.starts_with("SHA2-256(")
                || key.starts_with("SHA256(")
                || key.starts_with("SHA2-256 (")
                || key.starts_with("SHA256 (")
            {
                let candidate = rhs.trim().split_whitespace().next().unwrap_or("");
                if is_valid_sha256_hex(candidate) {
                    return Ok(candidate.to_ascii_lowercase());
                }
            }
        }
    }
    Err("无法从官方 .dgst 文件解析有效的 SHA2-256 校验值".to_string())
}

/// Cross-check GitHub asset `digest` and `.dgst` SHA-256.
/// If both exist, they MUST match; if neither exists, fail closed.
pub fn resolve_expected_sha256(
    asset_digest_sha256: Option<&str>,
    dgst_content: Option<&str>,
) -> Result<String, String> {
    let from_api = asset_digest_sha256
        .map(str::trim)
        .filter(|s| is_valid_sha256_hex(s))
        .map(|s| s.to_ascii_lowercase());
    let from_dgst = match dgst_content {
        Some(text) => Some(parse_dgst_sha256(text)?),
        None => None,
    };

    match (from_api, from_dgst) {
        (Some(a), Some(b)) => {
            if a != b {
                return Err(format!(
                    "官方 SHA-256 摘要不一致：GitHub API digest ({}) 与 .dgst ({}) 冲突",
                    a, b
                ));
            }
            Ok(a)
        }
        (Some(a), None) => Ok(a),
        (None, Some(b)) => Ok(b),
        (None, None) => Err("缺少官方 SHA-256 摘要（.dgst 与 GitHub asset digest 均不可用），拒绝未校验部署".to_string()),
    }
}

pub fn match_release_asset(
    release: &GitHubReleaseRaw,
    platform: &HostPlatform,
    cached_at: i64,
) -> ReleaseSummary {
    let name = release
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&release.tag_name)
        .to_string();
    let published_at = release.published_at.clone().unwrap_or_default();
    let html_url = release.html_url.clone().unwrap_or_else(|| {
        format!(
            "https://github.com/{}/releases/tag/{}",
            XRAY_OFFICIAL_REPO, release.tag_name
        )
    });
    let body = release.body.clone().unwrap_or_default();
    let available_assets_count = release.assets.len();

    if release.draft {
        return ReleaseSummary {
            tag: release.tag_name.clone(),
            release_id: release.id,
            name,
            published_at,
            prerelease: release.prerelease,
            draft: true,
            html_url,
            body,
            deployable: false,
            undeployable_reason: "该 Release 仍为草稿状态 (draft)，不可部署".to_string(),
            matched_asset: None,
            available_assets_count,
            cached_at,
        };
    }

    if !platform.supported {
        return ReleaseSummary {
            tag: release.tag_name.clone(),
            release_id: release.id,
            name,
            published_at,
            prerelease: release.prerelease,
            draft: false,
            html_url,
            body,
            deployable: false,
            undeployable_reason: platform
                .unsupported_reason
                .clone()
                .unwrap_or_else(|| format!("不支持当前平台 {}", platform.platform_key)),
            matched_asset: None,
            available_assets_count,
            cached_at,
        };
    }

    let expected_zip = platform.expected_asset_name.as_deref().unwrap_or("");
    let expected_dgst = platform.expected_dgst_name.as_deref().unwrap_or("");

    let zip_asset = release
        .assets
        .iter()
        .find(|a| a.name == expected_zip && a.state.as_deref().unwrap_or("uploaded") == "uploaded");

    let Some(zip) = zip_asset else {
        let reason = if release.assets.is_empty() {
            format!(
                "该 Release 未包含任何发布资产（期望 {}，适配 {}）",
                expected_zip, platform.platform_key
            )
        } else {
            format!(
                "该 Release 缺少适配当前平台 ({}) 的官方资产 {}",
                platform.platform_key, expected_zip
            )
        };
        return ReleaseSummary {
            tag: release.tag_name.clone(),
            release_id: release.id,
            name,
            published_at,
            prerelease: release.prerelease,
            draft: false,
            html_url,
            body,
            deployable: false,
            undeployable_reason: reason,
            matched_asset: None,
            available_assets_count,
            cached_at,
        };
    };

    if !is_official_github_download_url(&zip.browser_download_url) {
        return ReleaseSummary {
            tag: release.tag_name.clone(),
            release_id: release.id,
            name,
            published_at,
            prerelease: release.prerelease,
            draft: false,
            html_url,
            body,
            deployable: false,
            undeployable_reason: "资产下载地址不属于官方 XTLS/Xray-core GitHub Releases 域".to_string(),
            matched_asset: None,
            available_assets_count,
            cached_at,
        };
    }

    let dgst_asset = release
        .assets
        .iter()
        .find(|a| a.name == expected_dgst && is_official_github_download_url(&a.browser_download_url));
    let digest_sha256 = parse_asset_digest_sha256(zip.digest.as_deref());

    let matched = MatchedAsset {
        asset_id: zip.id,
        asset_name: zip.name.clone(),
        size: zip.size,
        download_url: zip.browser_download_url.clone(),
        api_url: zip.url.clone(),
        digest_sha256: digest_sha256.clone(),
        dgst_asset_id: dgst_asset.map(|d| d.id),
        dgst_asset_name: dgst_asset.map(|d| d.name.clone()),
        dgst_url: dgst_asset.map(|d| d.browser_download_url.clone()),
    };

    if digest_sha256.is_none() && dgst_asset.is_none() {
        return ReleaseSummary {
            tag: release.tag_name.clone(),
            release_id: release.id,
            name,
            published_at,
            prerelease: release.prerelease,
            draft: false,
            html_url,
            body,
            deployable: false,
            undeployable_reason: format!(
                "缺少官方 SHA-256 校验来源（无 {} 且无 GitHub asset digest），禁止未校验部署",
                expected_dgst
            ),
            matched_asset: Some(matched),
            available_assets_count,
            cached_at,
        };
    }

    ReleaseSummary {
        tag: release.tag_name.clone(),
        release_id: release.id,
        name,
        published_at,
        prerelease: release.prerelease,
        draft: false,
        html_url,
        body,
        deployable: true,
        undeployable_reason: String::new(),
        matched_asset: Some(matched),
        available_assets_count,
        cached_at,
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust ZIP security inspection & ELF platform verification (OPS-04)
// ---------------------------------------------------------------------------

fn read_u16_le(b: &[u8], off: usize) -> Result<u16, String> {
    if off + 2 > b.len() {
        return Err("ZIP 数据意外截断 (u16)".into());
    }
    Ok(u16::from_le_bytes([b[off], b[off + 1]]))
}

fn read_u32_le(b: &[u8], off: usize) -> Result<u32, String> {
    if off + 4 > b.len() {
        return Err("ZIP 数据意外截断 (u32)".into());
    }
    Ok(u32::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
    ]))
}

/// Strictly validate a ZIP archive's Central Directory & Local File Headers in pure Rust:
/// blocks path traversal (`..`), absolute paths, backslashes, NUL bytes, symlinks, special device
/// files, excessive entry count, oversized files, and zip bombs before ANY extraction occurs.
pub fn inspect_zip_archive(
    zip_bytes: &[u8],
    limits: &ZipSafetyLimits,
) -> Result<Vec<ZipEntryMeta>, String> {
    if zip_bytes.len() < 22 {
        return Err("无效的 ZIP 归档：文件长度不足".into());
    }

    // Search backwards for End of Central Directory signature 0x06054b50
    let search_start = zip_bytes.len().saturating_sub(22 + 65535);
    let mut eocd_off = None;
    let mut pos = zip_bytes.len() - 22;
    loop {
        if zip_bytes[pos..pos + 4] == [0x50, 0x4b, 0x05, 0x06] {
            let comment_len = read_u16_le(zip_bytes, pos + 20)? as usize;
            if pos + 22 + comment_len == zip_bytes.len() {
                eocd_off = Some(pos);
                break;
            }
        }
        if pos == search_start {
            break;
        }
        pos -= 1;
    }
    let eocd = eocd_off.ok_or_else(|| "无效的 ZIP 归档：未找到 EOCD 目录尾".to_string())?;

    let entry_count = read_u16_le(zip_bytes, eocd + 10)? as usize;
    let cd_size = read_u32_le(zip_bytes, eocd + 12)? as usize;
    let cd_offset = read_u32_le(zip_bytes, eocd + 16)? as usize;

    if entry_count == 0 {
        return Err("ZIP 归档为空，不包含任何条目".into());
    }
    if entry_count > limits.max_entries {
        return Err(format!(
            "ZIP 条目数量异常 ({} > 上限 {})，疑似异常归档",
            entry_count, limits.max_entries
        ));
    }
    if cd_offset.saturating_add(cd_size) > eocd {
        return Err("ZIP Central Directory 边界越界".into());
    }

    let mut entries = Vec::with_capacity(entry_count);
    let mut seen_names = HashSet::new();
    let mut total_uncompressed: u64 = 0;
    let mut cur = cd_offset;

    for idx in 0..entry_count {
        if cur + 46 > cd_offset + cd_size {
            return Err(format!("ZIP Central Directory 第 {} 项截断", idx));
        }
        if zip_bytes[cur..cur + 4] != [0x50, 0x4b, 0x01, 0x02] {
            return Err(format!("ZIP Central Directory 第 {} 项签名非法", idx));
        }

        let compression_method = read_u16_le(zip_bytes, cur + 10)?;
        let crc32 = read_u32_le(zip_bytes, cur + 16)?;
        let compressed_size = read_u32_le(zip_bytes, cur + 20)? as u64;
        let uncompressed_size = read_u32_le(zip_bytes, cur + 24)? as u64;
        let name_len = read_u16_le(zip_bytes, cur + 28)? as usize;
        let extra_len = read_u16_le(zip_bytes, cur + 30)? as usize;
        let comment_len = read_u16_le(zip_bytes, cur + 32)? as usize;
        let external_attr = read_u32_le(zip_bytes, cur + 38)?;
        let local_header_offset = read_u32_le(zip_bytes, cur + 42)? as u64;

        let name_start = cur + 46;
        let name_end = name_start + name_len;
        let next_cur = name_end + extra_len + comment_len;
        if next_cur > cd_offset + cd_size {
            return Err(format!("ZIP 条目 {} 变长字段越界", idx));
        }

        let name = std::str::from_utf8(&zip_bytes[name_start..name_end])
            .map_err(|_| format!("ZIP 条目 {} 文件名非有效 UTF-8", idx))?
            .to_string();

        validate_zip_entry_name(&name)?;
        if !seen_names.insert(name.clone()) {
            return Err(format!("ZIP 存在重复条目 '{}'，拒绝解压", name));
        }

        // Check Unix file mode in upper 16 bits of external_attr
        let unix_mode = (external_attr >> 16) & 0o170000;
        if unix_mode == 0o120000 {
            return Err(format!("ZIP 包含禁止的符号链接条目 '{}'", name));
        }
        if unix_mode != 0 && unix_mode != 0o100000 && unix_mode != 0o040000 {
            return Err(format!(
                "ZIP 包含禁止的特殊文件类型条目 '{}' (mode=0o{:o})",
                name, unix_mode
            ));
        }

        if uncompressed_size > limits.max_single_file_bytes {
            return Err(format!(
                "ZIP 条目 '{}' 解压大小 ({} B) 超过单文件上限 ({} B)",
                name, uncompressed_size, limits.max_single_file_bytes
            ));
        }
        total_uncompressed = total_uncompressed.saturating_add(uncompressed_size);
        if total_uncompressed > limits.max_total_bytes {
            return Err(format!(
                "ZIP 总解压大小 ({} B) 超过安全上限 ({} B)，疑似 ZIP Bomb",
                total_uncompressed, limits.max_total_bytes
            ));
        }
        if uncompressed_size >= limits.ratio_check_min_bytes {
            if compressed_size == 0
                || uncompressed_size / compressed_size > limits.max_compression_ratio
            {
                return Err(format!(
                    "ZIP 条目 '{}' 压缩比异常 ({} -> {} B)，疑似 ZIP Bomb",
                    name, compressed_size, uncompressed_size
                ));
            }
        }

        // Verify matching Local File Header
        let lfh = local_header_offset as usize;
        if lfh + 30 > cd_offset || zip_bytes[lfh..lfh + 4] != [0x50, 0x4b, 0x03, 0x04] {
            return Err(format!("ZIP 条目 '{}' Local File Header 非法或越界", name));
        }
        let lfh_name_len = read_u16_le(zip_bytes, lfh + 26)? as usize;
        if lfh + 30 + lfh_name_len > cd_offset {
            return Err(format!("ZIP 条目 '{}' Local File Header 文件名越界", name));
        }
        let lfh_name = std::str::from_utf8(&zip_bytes[lfh + 30..lfh + 30 + lfh_name_len])
            .map_err(|_| format!("ZIP 条目 '{}' Local Header 文件名非 UTF-8", name))?;
        if lfh_name != name {
            return Err(format!(
                "ZIP 条目名不一致：Central='{}' vs Local='{}'",
                name, lfh_name
            ));
        }

        entries.push(ZipEntryMeta {
            name,
            compression_method,
            crc32,
            compressed_size,
            uncompressed_size,
            local_header_offset,
            external_attr,
        });
        cur = next_cur;
    }

    Ok(entries)
}

fn validate_zip_entry_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("ZIP 包含空文件名条目".into());
    }
    if name.contains('\0') {
        return Err(format!("ZIP 条目 '{}' 包含 NUL 字节", name));
    }
    if name.starts_with('/') || name.contains('\\') {
        return Err(format!("ZIP 条目 '{}' 包含非法绝对路径或反斜杠", name));
    }
    if name.as_bytes().len() >= 2 && name.as_bytes()[1] == b':' {
        return Err(format!("ZIP 条目 '{}' 包含非法盘符前缀", name));
    }
    for comp in name.split('/') {
        if comp == ".." || comp == "." {
            return Err(format!("ZIP 条目 '{}' 存在路径穿越片段 '{}'", name, comp));
        }
    }
    Ok(())
}

/// Extract a Stored (method 0) ZIP entry directly in pure Rust.
fn extract_stored_zip_entry(zip_bytes: &[u8], entry: &ZipEntryMeta) -> Result<Vec<u8>, String> {
    if entry.compression_method != 0 {
        return Err(format!(
            "条目 '{}' 压缩方式 {} 非 Stored(0)",
            entry.name, entry.compression_method
        ));
    }
    let lfh = entry.local_header_offset as usize;
    let lfh_name_len = read_u16_le(zip_bytes, lfh + 26)? as usize;
    let lfh_extra_len = read_u16_le(zip_bytes, lfh + 28)? as usize;
    let data_start = lfh + 30 + lfh_name_len + lfh_extra_len;
    let data_end = data_start
        .checked_add(entry.uncompressed_size as usize)
        .ok_or_else(|| "ZIP 数据偏移溢出".to_string())?;
    if data_end > zip_bytes.len() {
        return Err(format!("ZIP 条目 '{}' 数据区越界", entry.name));
    }
    Ok(zip_bytes[data_start..data_end].to_vec())
}

/// Extract strictly whitelisted files (`xray`, optional `geoip.dat`, `geosite.dat`) from a ZIP
/// archive into `dest_dir` after full pure-Rust security inspection.
pub fn safe_extract_xray_zip(
    zip_path: &Path,
    dest_dir: &Path,
    limits: &ZipSafetyLimits,
) -> Result<ExtractedXrayBundle, String> {
    let zip_bytes =
        fs::read(zip_path).map_err(|e| format!("读取 ZIP 文件 {} 失败: {}", zip_path.display(), e))?;
    let entries = inspect_zip_archive(&zip_bytes, limits)?;

    // Strictly allowlist top-level official Xray release files
    let allowed: HashSet<&str> = ["xray", "geoip.dat", "geosite.dat"].into_iter().collect();
    let targets: Vec<&ZipEntryMeta> = entries
        .iter()
        .filter(|e| allowed.contains(e.name.as_str()))
        .collect();

    if !targets.iter().any(|e| e.name == "xray") {
        return Err("ZIP 归档中未找到顶层 'xray' 二进制条目".into());
    }

    fs::create_dir_all(dest_dir)
        .map_err(|e| format!("创建版本目录 {} 失败: {}", dest_dir.display(), e))?;

    let mut extracted = Vec::new();
    for entry in targets {
        let out_path = dest_dir.join(&entry.name);
        if entry.compression_method == 0 {
            let bytes = extract_stored_zip_entry(&zip_bytes, entry)?;
            write_file_atomic_with_mode(
                &out_path,
                &bytes,
                if entry.name == "xray" { 0o755 } else { 0o644 },
            )?;
        } else if entry.compression_method == 8 {
            extract_deflated_entry_via_helper(
                zip_path,
                &entry.name,
                &out_path,
                limits.max_single_file_bytes,
            )?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = if entry.name == "xray" { 0o755 } else { 0o644 };
                let _ = fs::set_permissions(&out_path, fs::Permissions::from_mode(mode));
            }
        } else {
            return Err(format!(
                "ZIP 条目 '{}' 使用不支持的压缩方式 {}",
                entry.name, entry.compression_method
            ));
        }
        extracted.push(entry.name.clone());
    }

    Ok(ExtractedXrayBundle {
        binary_path: dest_dir.join("xray"),
        asset_dir: dest_dir.to_path_buf(),
        extracted_files: extracted,
    })
}

fn extract_deflated_entry_via_helper(
    zip_path: &Path,
    entry_name: &str,
    out_path: &Path,
    max_bytes: u64,
) -> Result<(), String> {
    let tmp_path = out_path.with_extension(format!("part.{}", Uuid::new_v4().simple()));
    let py_script = r#"
import sys, zipfile
zpath, member, dst, limit = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
with zipfile.ZipFile(zpath, 'r') as zf:
    info = zf.getinfo(member)
    if info.file_size > limit:
        raise RuntimeError(f"entry size {info.file_size} exceeds limit {limit}")
    total = 0
    with zf.open(info, 'r') as src, open(dst, 'wb') as out:
        while True:
            chunk = src.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise RuntimeError(f"decompressed bytes exceeded limit {limit}")
            out.write(chunk)
"#;

    let py_res = StdCommand::new("python3")
        .args([
            "-c",
            py_script,
            &zip_path.to_string_lossy(),
            entry_name,
            &tmp_path.to_string_lossy(),
            &max_bytes.to_string(),
        ])
        .output();

    match py_res {
        Ok(out) if out.status.success() => {
            if let Err(e) = fs::rename(&tmp_path, out_path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!("替换解压文件 {} 失败: {}", out_path.display(), e));
            }
            Ok(())
        }
        Ok(out) => {
            let _ = fs::remove_file(&tmp_path);
            // Fallback to `unzip -p` if python3 failed due to environment
            let unzip_out = StdCommand::new("unzip")
                .args(["-p", &zip_path.to_string_lossy(), entry_name])
                .output();
            match unzip_out {
                Ok(u) if u.status.success() => {
                    if (u.stdout.len() as u64) > max_bytes {
                        return Err(format!(
                            "解压条目 '{}' 大小超出上限 {} B",
                            entry_name, max_bytes
                        ));
                    }
                    write_file_atomic_with_mode(out_path, &u.stdout, 0o644)
                }
                _ => Err(format!(
                    "安全解压条目 '{}' 失败: {}",
                    entry_name,
                    String::from_utf8_lossy(&out.stderr).trim()
                )),
            }
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            let unzip_out = StdCommand::new("unzip")
                .args(["-p", &zip_path.to_string_lossy(), entry_name])
                .output()
                .map_err(|ue| format!("python3({}) 与 unzip({}) 均不可用", e, ue))?;
            if !unzip_out.status.success() {
                return Err(format!(
                    "unzip 解压 '{}' 失败: {}",
                    entry_name,
                    String::from_utf8_lossy(&unzip_out.stderr).trim()
                ));
            }
            if (unzip_out.stdout.len() as u64) > max_bytes {
                return Err(format!(
                    "解压条目 '{}' 大小超出上限 {} B",
                    entry_name, max_bytes
                ));
            }
            write_file_atomic_with_mode(out_path, &unzip_out.stdout, 0o644)
        }
    }
}

/// Verify ELF header magic, class (32/64-bit), endianness, and e_machine against `HostPlatform`.
pub fn verify_elf_bytes(header: &[u8], platform: &HostPlatform) -> Result<(), String> {
    if platform.os != "linux" {
        return Ok(());
    }
    if header.len() < 20 {
        return Err("候选二进制文件过短，不是有效的 Linux ELF 可执行文件".into());
    }
    if &header[0..4] != b"\x7fELF" {
        return Err("候选二进制缺少 ELF 魔数 (\\x7fELF)，拒绝执行".into());
    }
    let class = header[4];
    let endian = header[5];
    let machine = if endian == 1 {
        u16::from_le_bytes([header[18], header[19]])
    } else if endian == 2 {
        u16::from_be_bytes([header[18], header[19]])
    } else {
        return Err(format!("候选二进制 ELF 字节序非法: {}", endian));
    };

    if class != platform.expected_elf_class
        || endian != platform.expected_elf_endian
        || machine != platform.expected_elf_machine
    {
        return Err(format!(
            "候选二进制 ELF 架构不匹配：期望 {} (class={}, endian={}, machine={})，实际 (class={}, endian={}, machine={})",
            platform.platform_key,
            platform.expected_elf_class,
            platform.expected_elf_endian,
            platform.expected_elf_machine,
            class,
            endian,
            machine
        ));
    }
    Ok(())
}

pub fn verify_elf_file(bin_path: &Path, platform: &HostPlatform) -> Result<(), String> {
    let mut f = File::open(bin_path)
        .map_err(|e| format!("打开候选二进制 {} 失败: {}", bin_path.display(), e))?;
    let mut header = [0u8; 20];
    f.read_exact(&mut header)
        .map_err(|e| format!("读取候选二进制 ELF 头失败: {}", e))?;
    verify_elf_bytes(&header, platform)
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut f = File::open(path).map_err(|e| format!("打开文件 {} 失败: {}", path.display(), e))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("读取文件 {} 失败: {}", path.display(), e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn write_file_atomic_with_mode(target_path: &Path, content: &[u8], _mode: u32) -> Result<(), String> {
    let parent = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| format!("创建目录 {} 失败: {}", parent.display(), e))?;
    let stem = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp_path = parent.join(format!(
        ".{}.tmp.{}.{}",
        stem,
        std::process::id(),
        Uuid::new_v4().simple()
    ));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(_mode);
    }
    let mut f = opts
        .open(&tmp_path)
        .map_err(|e| format!("创建临时文件 {} 失败: {}", tmp_path.display(), e))?;
    f.write_all(content)
        .map_err(|e| format!("写入临时文件 {} 失败: {}", tmp_path.display(), e))?;
    f.sync_all()
        .map_err(|e| format!("同步临时文件 {} 失败: {}", tmp_path.display(), e))?;
    drop(f);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(_mode));
    }

    if let Err(e) = fs::rename(&tmp_path, target_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "原子替换 {} 失败: {}",
            target_path.display(),
            e
        ));
    }
    Ok(())
}

/// Atomically copy `src_bin` into `target_bin`'s directory as a `0755` temporary file, fsync,
/// and `rename` over `target_bin` so running/new processes never see a partially-written binary.
pub fn atomic_copy_binary(src_bin: &Path, target_bin: &Path) -> Result<(), String> {
    let bytes =
        fs::read(src_bin).map_err(|e| format!("读取二进制 {} 失败: {}", src_bin.display(), e))?;
    write_file_atomic_with_mode(target_bin, &bytes, 0o755)
}

// ---------------------------------------------------------------------------
// Sanitization & Rollback Config Reconciliation (OPS-04 / OPS-05)
// ---------------------------------------------------------------------------

pub fn sanitize_error_text(raw: &str) -> String {
    raw.lines()
        .map(sanitize_log_line)
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn sanitize_json_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                let kl = k.to_ascii_lowercase();
                if kl.contains("privatekey")
                    || kl.contains("private_key")
                    || kl.contains("password")
                    || kl.contains("secret")
                    || kl.contains("token")
                    || kl == "authorization"
                {
                    out.insert(k.clone(), json!("[redacted]"));
                } else if k == "clients" {
                    if let Some(arr) = v.as_array() {
                        let redacted_clients: Vec<Value> = arr
                            .iter()
                            .map(|c| {
                                if let Some(obj) = c.as_object() {
                                    let mut co = obj.clone();
                                    if co.contains_key("id") {
                                        co.insert("id".into(), json!("[redacted-uuid]"));
                                    }
                                    Value::Object(co)
                                } else {
                                    c.clone()
                                }
                            })
                            .collect();
                        out.insert(k.clone(), Value::Array(redacted_clients));
                    } else {
                        out.insert(k.clone(), sanitize_json_value(v));
                    }
                } else {
                    out.insert(k.clone(), sanitize_json_value(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(sanitize_json_value).collect()),
        other => other.clone(),
    }
}

/// Re-apply CURRENT DB user/client/grant/expiry/quota state onto a saved verified Xray configuration JSON.
///
/// Guarantees OPS-05 / B09.7 / B13 security invariant: rolling back to an earlier verified config
/// structure can NEVER re-enable a disabled, deleted, expired, over-quota, or inbound-revoked user
/// or client, nor resurrect a rotated-out credential or any ephemeral `__np_probe_*` identity.
pub fn reconcile_config_with_current_clients(
    saved_cfg: &Value,
    inbounds: &[Inbound],
    users: &[User],
    clients_list: &[Client],
    legacy_grants: &HashMap<i64, Vec<i64>>,
    client_grants: Option<&HashMap<i64, Vec<i64>>>,
    now_ts: i64,
) -> Result<Value, String> {
    let mut cfg_val = saved_cfg.clone();
    let user_map: HashMap<i64, &User> = users.iter().map(|u| (u.id, u)).collect();
    let active_users: Vec<&User> = users.iter().filter(|u| u.is_active(now_ts)).collect();
    let use_client_model = !clients_list.is_empty() || client_grants.is_some();

    let inbound_by_tag: HashMap<&str, &Inbound> = inbounds
        .iter()
        .filter(|i| i.enabled && i.protocol == "vless-reality")
        .map(|i| (i.tag.as_str(), i))
        .collect();

    let Some(xray_inbounds) = cfg_val.get_mut("inbounds").and_then(|v| v.as_array_mut()) else {
        return Err("已保存配置快照缺少 inbounds 数组，无法用于回滚".to_string());
    };

    for ib in xray_inbounds.iter_mut() {
        let protocol = ib
            .get("protocol")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        if protocol != "vless" {
            continue;
        }
        let tag = ib
            .get("tag")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();

        let reconciled_clients: Vec<Value> = if let Some(db_ib) = inbound_by_tag.get(tag.as_str()) {
            if use_client_model {
                clients_list
                    .iter()
                    .filter(|c| {
                        if c.protocol != "vless-reality" || c.vless_uuid.trim().is_empty() {
                            return false;
                        }
                        if c.core_identity.starts_with(PROBE_EMAIL_PREFIX) {
                            return false;
                        }
                        let Some(owner) = user_map.get(&c.user_id) else {
                            return false;
                        };
                        if !c.is_effective_active(owner, now_ts) {
                            return false;
                        }
                        client_grants
                            .and_then(|m| m.get(&c.id))
                            .map(|ids| ids.contains(&db_ib.id))
                            .unwrap_or(false)
                    })
                    .map(|c| {
                        let mut obj = json!({
                            "id": c.vless_uuid,
                            "email": c.xray_inbound_email(db_ib.id),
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
                    .filter(|u| {
                        !u.effective_core_id().starts_with(PROBE_EMAIL_PREFIX)
                            && user_allowed_inbound(Some(legacy_grants), u.id, db_ib.id)
                    })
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
            }
        } else {
            // Inbound was deleted or disabled in current DB: strip all clients so revoked inbound stays closed
            Vec::new()
        };

        if let Some(settings) = ib.get_mut("settings").and_then(|v| v.as_object_mut()) {
            settings.insert("clients".into(), Value::Array(reconciled_clients));
        }
    }

    Ok(cfg_val)
}

#[allow(dead_code)]
pub fn reconcile_config_with_current_users(
    saved_cfg: &Value,
    inbounds: &[Inbound],
    users: &[User],
    grants: &HashMap<i64, Vec<i64>>,
    now_ts: i64,
) -> Result<Value, String> {
    reconcile_config_with_current_clients(saved_cfg, inbounds, users, &[], grants, None, now_ts)
}

pub fn reconcile_config_with_apply_snapshot(
    saved_cfg: &Value,
    snap: &ApplySnapshotInput,
    now_ts: i64,
) -> Result<Value, String> {
    let client_grants_opt = if snap.clients.is_empty() && snap.client_grants.is_empty() {
        None
    } else {
        Some(&snap.client_grants)
    };
    reconcile_config_with_current_clients(
        saved_cfg,
        &snap.inbounds,
        &snap.users,
        &snap.clients,
        &snap.grants,
        client_grants_opt,
        now_ts,
    )
}

/// Produce a secret-free structural diff between current rendered Xray config and saved verified config.
pub fn compute_sanitized_config_diff(current_cfg: &Value, saved_cfg: &Value) -> Value {
    let cur_safe = sanitize_json_value(current_cfg);
    let saved_safe = sanitize_json_value(saved_cfg);

    let mut changed_sections = Vec::new();
    let cur_obj = cur_safe.as_object();
    let saved_obj = saved_safe.as_object();

    let mut keys = BTreeMap::<String, ()>::new();
    if let Some(m) = cur_obj {
        for k in m.keys() {
            keys.insert(k.clone(), ());
        }
    }
    if let Some(m) = saved_obj {
        for k in m.keys() {
            keys.insert(k.clone(), ());
        }
    }

    for k in keys.keys() {
        let cv = cur_obj.and_then(|m| m.get(k));
        let sv = saved_obj.and_then(|m| m.get(k));
        if cv != sv {
            changed_sections.push(json!({
                "section": k,
                "current": cv.cloned().unwrap_or(Value::Null),
                "saved_verified": sv.cloned().unwrap_or(Value::Null),
            }));
        }
    }

    json!({
        "changed_count": changed_sections.len(),
        "changed_sections": changed_sections,
        "redacted": true
    })
}

fn render_xray_from_snapshot(cfg: &AppConfig, snap: &ApplySnapshotInput) -> Value {
    let client_grants_opt = if snap.clients.is_empty() && snap.client_grants.is_empty() {
        None
    } else {
        Some(&snap.client_grants)
    };
    render_xray_config_for_clients(
        cfg,
        &snap.inbounds,
        &snap.users,
        &snap.clients,
        Some(&snap.grants),
        client_grants_opt,
        &snap.acl_exceptions,
    )
}

fn render_current_xray_snapshot_from_db(
    cfg: &AppConfig,
    db: &Database,
) -> Result<(Value, ApplySnapshotInput), String> {
    let snap = db.read_apply_snapshot()?;
    let val = render_xray_from_snapshot(cfg, &snap);
    Ok((val, snap))
}

// ---------------------------------------------------------------------------
// Pluggable Traits: GitHubClient, ProxyProbeVerifier & SystemRuntime
// ---------------------------------------------------------------------------

pub trait GitHubClient: Send + Sync {
    fn fetch_releases(
        &self,
        page: u32,
        per_page: u32,
    ) -> BoxFuture<'_, Result<GitHubHttpResponse, GitHubFetchError>>;

    fn fetch_release_by_tag(
        &self,
        tag: &str,
    ) -> BoxFuture<'_, Result<GitHubHttpResponse, GitHubFetchError>>;

    fn download_file(
        &self,
        url: &str,
        dest: &Path,
        max_bytes: u64,
    ) -> BoxFuture<'_, Result<u64, String>>;
}

pub trait ProxyProbeVerifier: Send + Sync {
    fn verify_vless_reality_proxy<'a>(
        &'a self,
        cfg: &'a AppConfig,
        req: &'a ProxyProbeRequest,
    ) -> BoxFuture<'a, ProxyProbeOutcome>;
}

pub trait SystemRuntime: Send + Sync {
    fn host_platform(&self) -> HostPlatform;
    fn available_disk_bytes(&self, path: &Path) -> Result<u64, String>;
    fn extract_zip_safe(
        &self,
        zip_path: &Path,
        dest_dir: &Path,
        limits: &ZipSafetyLimits,
    ) -> Result<ExtractedXrayBundle, String>;
    fn verify_elf(&self, bin_path: &Path, platform: &HostPlatform) -> Result<(), String>;
    /// Read version reported by an on-disk Xray binary file (used for candidate pre-verification).
    fn xray_version(&self, bin_path: &Path) -> Result<String, String>;
    /// Read version of the ACTUALLY RUNNING Xray service process (never mistakes an unstarted
    /// on-disk candidate binary for the running version).
    fn running_xray_version(&self, cfg: &AppConfig) -> Result<String, String>;
    fn validate_xray_config(
        &self,
        bin_path: &Path,
        config_path: &Path,
        asset_dir: &Path,
    ) -> Result<(), String>;
    fn atomic_swap_binary(&self, src_bin: &Path, target_bin: &Path) -> Result<(), String>;
    fn flush_stats<'a>(
        &'a self,
        cfg: &'a AppConfig,
        db: &'a Database,
        coordinator: &'a ApplyCoordinator,
    ) -> BoxFuture<'a, ()>;
    fn restart_xray<'a>(
        &'a self,
        cfg: &'a AppConfig,
        db: &'a Database,
        coordinator: &'a ApplyCoordinator,
    ) -> BoxFuture<'a, Result<(), String>>;
    fn health_check<'a>(
        &'a self,
        cfg: &'a AppConfig,
        expected_tag: &'a str,
        inbounds: &'a [Inbound],
    ) -> BoxFuture<'a, Result<HealthCheckReport, String>>;

    fn live_xray_asset_dir(&self, cfg: &AppConfig) -> PathBuf {
        if cfg.xray_bin.trim() == "/usr/local/bin/xray" {
            PathBuf::from(XRAY_DEFAULT_ASSET_DIR)
        } else {
            Path::new(&cfg.data_dir).join("xray-assets")
        }
    }

    fn verify_running_binary_and_config_sha256(
        &self,
        cfg: &AppConfig,
        _pid: u32,
        expected_bin_sha: &str,
        expected_cfg_sha: &str,
    ) -> Result<(bool, bool, String), String> {
        if cfg.dry_run {
            return Ok((true, true, "dry-run sha256 ok".into()));
        }
        let disk_bin_sha = sha256_file(Path::new(&cfg.xray_bin))?;
        let bin_ok = expected_bin_sha.is_empty() || disk_bin_sha == expected_bin_sha;
        let cfg_sha = sha256_file(Path::new(&cfg.xray_config_path))?;
        let cfg_ok = expected_cfg_sha.is_empty() || cfg_sha == expected_cfg_sha;
        let detail = format!("bin_sha_ok={}, cfg_sha_ok={}", bin_ok, cfg_ok);
        Ok((bin_ok, cfg_ok, detail))
    }

    fn verify_required_geo_assets(
        &self,
        cfg: &AppConfig,
        staged_asset_dir: &Path,
        config_json: &str,
    ) -> Result<BTreeMap<String, String>, String> {
        verify_geo_assets_in_dirs(
            staged_asset_dir,
            &self.live_xray_asset_dir(cfg),
            config_json,
            false,
        )
    }

    fn verify_vless_reality_proxy<'a>(
        &'a self,
        cfg: &'a AppConfig,
        req: &'a ProxyProbeRequest,
    ) -> BoxFuture<'a, ProxyProbeOutcome> {
        Box::pin(async move {
            let verifier = ProductionProxyProbeVerifier;
            verifier.verify_vless_reality_proxy(cfg, req).await
        })
    }
}

fn verify_geo_assets_in_dirs(
    staged_asset_dir: &Path,
    live_asset_dir: &Path,
    config_json: &str,
    enforce_required: bool,
) -> Result<BTreeMap<String, String>, String> {
    let mut hashes = BTreeMap::new();
    let needs_geoip = config_json.contains("\"geoip:");
    let needs_geosite = config_json.contains("\"geosite:");
    for (dat, required) in [("geoip.dat", needs_geoip), ("geosite.dat", needs_geosite)] {
        let staged_path = staged_asset_dir.join(dat);
        let live_path = live_asset_dir.join(dat);
        let chosen = if staged_path.exists() {
            Some(staged_path)
        } else if live_path.exists() {
            Some(live_path)
        } else {
            None
        };
        if let Some(p) = chosen {
            let meta = fs::metadata(&p)
                .map_err(|e| format!("读取 Geo 资源 {} 元信息失败: {}", p.display(), e))?;
            if meta.len() == 0 {
                return Err(format!("Geo 资源 {} 为空文件 (0 bytes)", p.display()));
            }
            let digest = sha256_file(&p)?;
            hashes.insert(dat.to_string(), digest);
        } else if enforce_required && required {
            return Err(format!(
                "缺少配置所需的 Geo 资源文件 {}（已在 {} 与 {} 检查）",
                dat,
                staged_asset_dir.display(),
                live_asset_dir.display()
            ));
        }
    }
    Ok(hashes)
}

// ---------------------------------------------------------------------------
// Production GitHub client using `curl` argument arrays (zero shell injection)
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
pub struct CurlGitHubClient;

impl CurlGitHubClient {
    async fn api_get(&self, url: &str) -> Result<GitHubHttpResponse, GitHubFetchError> {
        let tmp_dir = std::env::temp_dir();
        let uid = Uuid::new_v4().simple().to_string();
        let hdr_path = tmp_dir.join(format!("np-gh-hdr-{}.txt", uid));
        let body_path = tmp_dir.join(format!("np-gh-body-{}.json", uid));

        let mut cmd = AsyncCommand::new("curl");
        cmd.args([
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            "10",
            "--max-time",
            "25",
            "--max-filesize",
            "8388608",
            "-H",
            "Accept: application/vnd.github+json",
            "-H",
            "X-GitHub-Api-Version: 2022-11-28",
            "-H",
            "User-Agent: NodePulse-Xray-Updater/0.2",
            "--dump-header",
        ])
        .arg(&hdr_path)
        .arg("--output")
        .arg(&body_path)
        .args(["--write-out", "%{http_code}"])
        .arg(url);

        if let Ok(token) = std::env::var("GITHUB_TOKEN") {
            let t = token.trim();
            if !t.is_empty() {
                cmd.args(["-H", &format!("Authorization: Bearer {}", t)]);
            }
        }

        let output = cmd.output().await.map_err(|e| GitHubFetchError {
            message: format!("调用 curl 请求 GitHub API 失败: {}", e),
            status_code: 0,
            rate_limited: false,
            retry_after_at: 0,
        })?;

        let status_code = String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse::<u16>()
            .unwrap_or(0);
        let hdr_text = fs::read_to_string(&hdr_path).unwrap_or_default();
        let body_text = fs::read_to_string(&body_path).unwrap_or_default();
        let _ = fs::remove_file(&hdr_path);
        let _ = fs::remove_file(&body_path);

        if !output.status.success() && status_code == 0 {
            return Err(GitHubFetchError {
                message: format!(
                    "连接 GitHub API 失败: {}",
                    sanitize_error_text(String::from_utf8_lossy(&output.stderr).trim())
                ),
                status_code: 0,
                rate_limited: false,
                retry_after_at: 0,
            });
        }

        let (remaining, reset_at, retry_after_secs, has_next_page) = parse_github_headers(&hdr_text);
        let now = Utc::now().timestamp();
        let computed_retry_at = if reset_at > now {
            reset_at
        } else if retry_after_secs > 0 {
            now + retry_after_secs
        } else {
            0
        };

        let is_rate_limited = status_code == 429
            || (status_code == 403
                && (remaining == Some(0)
                    || body_text.to_ascii_lowercase().contains("rate limit")));

        if is_rate_limited {
            return Err(GitHubFetchError {
                message: format!(
                    "GitHub API 触发速率限制 (HTTP {})，请等待配额重置或稍后重试",
                    status_code
                ),
                status_code,
                rate_limited: true,
                retry_after_at: if computed_retry_at > 0 {
                    computed_retry_at
                } else {
                    now + 60
                },
            });
        }

        if status_code == 404 {
            return Err(GitHubFetchError {
                message: "GitHub 未找到对应的官方 Release（可能仅为普通 Git Tag 而非已发布的 Release）".into(),
                status_code: 404,
                rate_limited: false,
                retry_after_at: 0,
            });
        }

        if !(200..300).contains(&status_code) {
            let api_msg = serde_json::from_str::<Value>(&body_text)
                .ok()
                .and_then(|v| v.get("message").and_then(|m| m.as_str()).map(String::from))
                .unwrap_or_else(|| format!("HTTP {}", status_code));
            return Err(GitHubFetchError {
                message: format!("GitHub API 返回异常 ({}): {}", status_code, api_msg),
                status_code,
                rate_limited: false,
                retry_after_at: computed_retry_at,
            });
        }

        Ok(GitHubHttpResponse {
            status_code,
            body: body_text,
            rate_limit_remaining: remaining,
            rate_limit_reset_at: reset_at,
            has_next_page,
        })
    }
}

pub fn parse_github_headers(hdr_text: &str) -> (Option<i64>, i64, i64, bool) {
    let mut remaining = None;
    let mut reset_at = 0i64;
    let mut retry_after = 0i64;
    let mut has_next = false;

    for line in hdr_text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "x-ratelimit-remaining" => {
                if let Ok(n) = val.parse::<i64>() {
                    remaining = Some(n);
                }
            }
            "x-ratelimit-reset" => {
                if let Ok(n) = val.parse::<i64>() {
                    reset_at = n;
                }
            }
            "retry-after" => {
                if let Ok(n) = val.parse::<i64>() {
                    retry_after = n;
                }
            }
            "link" => {
                if val.contains("rel=\"next\"") {
                    has_next = true;
                }
            }
            _ => {}
        }
    }
    (remaining, reset_at, retry_after, has_next)
}

impl GitHubClient for CurlGitHubClient {
    fn fetch_releases(
        &self,
        page: u32,
        per_page: u32,
    ) -> BoxFuture<'_, Result<GitHubHttpResponse, GitHubFetchError>> {
        Box::pin(async move {
            let url = format!(
                "{}/releases?page={}&per_page={}",
                XRAY_GITHUB_API_BASE, page, per_page
            );
            self.api_get(&url).await
        })
    }

    fn fetch_release_by_tag(
        &self,
        tag: &str,
    ) -> BoxFuture<'_, Result<GitHubHttpResponse, GitHubFetchError>> {
        let encoded = urlencoding::encode(tag).into_owned();
        Box::pin(async move {
            let url = format!("{}/releases/tags/{}", XRAY_GITHUB_API_BASE, encoded);
            self.api_get(&url).await
        })
    }

    fn download_file(
        &self,
        url: &str,
        dest: &Path,
        max_bytes: u64,
    ) -> BoxFuture<'_, Result<u64, String>> {
        let url_owned = url.to_string();
        let dest_owned = dest.to_path_buf();
        Box::pin(async move {
            if !is_official_github_download_url(&url_owned) {
                return Err(format!(
                    "拒绝从非官方来源下载资产: {}",
                    sanitize_error_text(&url_owned)
                ));
            }
            if let Some(parent) = dest_owned.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("创建下载目录 {} 失败: {}", parent.display(), e))?;
            }

            let part_path = dest_owned.with_extension(format!("dl.{}", Uuid::new_v4().simple()));
            let mut last_err = String::new();

            for attempt in 1..=3u32 {
                let _ = fs::remove_file(&part_path);
                let mut cmd = AsyncCommand::new("curl");
                cmd.args([
                    "--silent",
                    "--show-error",
                    "--fail-with-body",
                    "--location",
                    "--proto",
                    "=https",
                    "--proto-redir",
                    "=https",
                    "--connect-timeout",
                    "15",
                    "--max-time",
                    "180",
                    "--max-filesize",
                    &max_bytes.to_string(),
                    "-H",
                    "User-Agent: NodePulse-Xray-Updater/0.2",
                    "--output",
                ])
                .arg(&part_path)
                .arg(&url_owned);

                match cmd.output().await {
                    Ok(out) if out.status.success() => {
                        let meta = fs::metadata(&part_path)
                            .map_err(|e| format!("读取已下载文件元信息失败: {}", e))?;
                        if meta.len() == 0 {
                            last_err = "下载文件为空 (0 bytes)".into();
                        } else if meta.len() > max_bytes {
                            let _ = fs::remove_file(&part_path);
                            return Err(format!(
                                "下载文件大小 ({} B) 超出安全上限 ({} B)",
                                meta.len(),
                                max_bytes
                            ));
                        } else {
                            fs::rename(&part_path, &dest_owned).map_err(|e| {
                                let _ = fs::remove_file(&part_path);
                                format!("保存下载文件失败: {}", e)
                            })?;
                            return Ok(meta.len());
                        }
                    }
                    Ok(out) => {
                        last_err = format!(
                            "第 {}/3 次下载失败 (exit {}): {}",
                            attempt,
                            out.status,
                            sanitize_error_text(String::from_utf8_lossy(&out.stderr).trim())
                        );
                    }
                    Err(e) => {
                        last_err = format!("第 {}/3 次启动 curl 下载失败: {}", attempt, e);
                    }
                }
                let _ = fs::remove_file(&part_path);
                if attempt < 3 {
                    tokio::time::sleep(Duration::from_secs(attempt as u64 * 2)).await;
                }
            }

            Err(last_err)
        })
    }
}

// ---------------------------------------------------------------------------
// Production SystemRuntime implementation
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
pub struct ProductionSystemRuntime;

fn probe_tcp_addr(addr: &str) -> bool {
    let Ok(sa) = addr.parse::<SocketAddr>() else {
        return false;
    };
    TcpStream::connect_timeout(&sa, Duration::from_millis(500)).is_ok()
}

fn read_available_disk_bytes(path: &Path) -> Result<u64, String> {
    let check_dir = if path.exists() {
        path.to_path_buf()
    } else {
        path.parent()
            .filter(|p| p.exists())
            .unwrap_or_else(|| Path::new("/"))
            .to_path_buf()
    };
    let out = StdCommand::new("df")
        .args(["-PB1", &check_dir.to_string_lossy()])
        .output()
        .map_err(|e| format!("检查磁盘空间失败 (df): {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "df 检查磁盘空间失败: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text
        .lines()
        .nth(1)
        .ok_or_else(|| "无法解析 df 输出".to_string())?;
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 4 {
        return Err("df 输出列数不足".to_string());
    }
    cols[3]
        .parse::<u64>()
        .map_err(|e| format!("解析磁盘可用字节数失败: {}", e))
}

fn exec_xray_version(bin_path: &Path) -> Result<String, String> {
    if !bin_path.exists() {
        return Err(format!("Xray 二进制不存在: {}", bin_path.display()));
    }
    let out = StdCommand::new(bin_path)
        .arg("version")
        .output()
        .map_err(|e| format!("执行 {} version 失败: {}", bin_path.display(), e))?;
    if !out.status.success() {
        return Err(format!(
            "{} version 退出异常 ({}): {}",
            bin_path.display(),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let first_line = stdout
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("Xray ") || !l.is_empty())
        .unwrap_or("")
        .to_string();
    if first_line.is_empty() {
        return Err("xray version 输出为空".into());
    }
    Ok(first_line)
}

fn exec_xray_config_test(
    bin_path: &Path,
    config_path: &Path,
    asset_dir: &Path,
) -> Result<(), String> {
    if !bin_path.exists() {
        return Err(format!("Xray 二进制不存在: {}", bin_path.display()));
    }
    let asset_env = if asset_dir.join("geoip.dat").exists() || asset_dir.join("geosite.dat").exists()
    {
        asset_dir.to_string_lossy().into_owned()
    } else {
        XRAY_DEFAULT_ASSET_DIR.to_string()
    };
    let out = StdCommand::new(bin_path)
        .env("XRAY_LOCATION_ASSET", &asset_env)
        .args(["run", "-test", "-c", &config_path.to_string_lossy()])
        .output()
        .map_err(|e| format!("执行候选 Xray 配置预检失败: {}", e))?;
    if !out.status.success() {
        let msg = format!(
            "{} {}",
            String::from_utf8_lossy(&out.stderr).trim(),
            String::from_utf8_lossy(&out.stdout).trim()
        );
        return Err(format!(
            "候选 Xray 配置验证不通过: {}",
            sanitize_error_text(msg.trim())
        ));
    }
    Ok(())
}

async fn run_async_cmd_with_reap_timeout(
    mut cmd: AsyncCommand,
    timeout: Duration,
    label: &str,
) -> Result<(Option<i32>, Vec<u8>, Vec<u8>), String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("{} 启动失败: {}", label, e))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let wait_and_drain = async {
        let read_stdout = async move {
            let mut buf = Vec::new();
            if let Some(out) = stdout_pipe {
                let _ = out.take(64 * 1024).read_to_end(&mut buf).await;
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
            let status = status_res.map_err(|e| format!("{} wait 失败: {}", label, e))?;
            Ok((status.code(), stdout, stderr))
        }
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            Err(format!("{} 超时 ({} ms 已终止并回收子进程)", label, timeout.as_millis()))
        }
    }
}

/// Pure B09.6 failure classifier distinguishing local VLESS REALITY handshake/auth/core
/// failure (`core_auth_failed`) from upstream external probe target unavailability (`target_unreachable`).
pub fn classify_proxy_probe_failure(
    xray_exited_err: Option<&str>,
    proxy_exit_code: Option<i32>,
    proxy_http_code: u16,
    proxy_stderr: &str,
    xray_stderr: &str,
    direct_result: Option<&Result<(Option<i32>, u16, String), String>>,
    probe_url: &str,
) -> ProxyProbeOutcome {
    if let Some(xe) = xray_exited_err {
        return ProxyProbeOutcome {
            ok: false,
            status: "core_auth_failed".into(),
            detail: format!("本地探针 Xray 客户端异常退出: {}", sanitize_error_text(xe)),
            direct_target_ok: None,
        };
    }

    if proxy_exit_code == Some(0) && (200..400).contains(&proxy_http_code) {
        return ProxyProbeOutcome {
            ok: true,
            status: "passed".into(),
            detail: format!(
                "VLESS REALITY 端到端受控 HTTPS 代理验证通过 (HTTP {}, target={})",
                proxy_http_code, probe_url
            ),
            direct_target_ok: Some(true),
        };
    }

    // If an HTTP status >= 400 was received back through the proxy tunnel, the VLESS REALITY
    // handshake & proxy stream succeeded, and the target itself rejected/errored.
    if proxy_http_code >= 400 {
        return ProxyProbeOutcome {
            ok: false,
            status: "target_unreachable".into(),
            detail: format!(
                "本地 VLESS REALITY 代理已联通，但外部探针目标 {} 返回非预期 HTTP {}",
                probe_url, proxy_http_code
            ),
            direct_target_ok: Some(false),
        };
    }

    let stderr_low = format!(
        "{}\n{}",
        proxy_stderr.to_ascii_lowercase(),
        xray_stderr.to_ascii_lowercase()
    );
    let local_socks_unreachable = stderr_low.contains("failed to connect to 127.0.0.1")
        || stderr_low.contains("connection refused") && stderr_low.contains("127.0.0.1");
    let explicit_proxy_auth_err = local_socks_unreachable
        || proxy_exit_code == Some(97)
        || stderr_low.contains("socks")
        || stderr_low.contains("invalid user")
        || stderr_low.contains("rejected")
        || stderr_low.contains("reality")
        || stderr_low.contains("xtls")
        || stderr_low.contains("failed to process outbound traffic");

    let direct_ok = matches!(
        direct_result,
        Some(Ok((Some(0), code, _))) if (200..400).contains(code)
    );
    let direct_checked = direct_result.is_some();

    if direct_ok {
        return ProxyProbeOutcome {
            ok: false,
            status: "core_auth_failed".into(),
            detail: format!(
                "直连外部探针目标 {} 成功，但经由 VLESS REALITY 代理请求失败 (curl exit={:?}, err={})",
                probe_url,
                proxy_exit_code,
                sanitize_error_text(proxy_stderr.trim())
            ),
            direct_target_ok: Some(true),
        };
    }

    if local_socks_unreachable || (explicit_proxy_auth_err && !direct_checked) {
        return ProxyProbeOutcome {
            ok: false,
            status: "core_auth_failed".into(),
            detail: format!(
                "本地 VLESS REALITY 握手/认证或核心代理通道故障 (curl exit={:?}, err={})",
                proxy_exit_code,
                sanitize_error_text(proxy_stderr.trim())
            ),
            direct_target_ok: direct_checked.then_some(false),
        };
    }

    // If direct probe ALSO failed AND xray client stderr shows REALITY/auth rejection, treat as core_auth_failed
    if stderr_low.contains("invalid user")
        || stderr_low.contains("rejected")
        || stderr_low.contains("handshake")
        || stderr_low.contains("failed to read response")
        || stderr_low.contains("xtls")
    {
        return ProxyProbeOutcome {
            ok: false,
            status: "core_auth_failed".into(),
            detail: format!(
                "VLESS REALITY 握手/认证失败 (err={}, xray={})",
                sanitize_error_text(proxy_stderr.trim()),
                sanitize_error_text(xray_stderr.trim())
            ),
            direct_target_ok: direct_checked.then_some(false),
        };
    }

    ProxyProbeOutcome {
        ok: false,
        status: "target_unreachable".into(),
        detail: format!(
            "核心代理链路未报告认证拒绝，但外部探针目标 {} 不可达 (proxy exit={:?}, err={}, direct_ok={})",
            probe_url,
            proxy_exit_code,
            sanitize_error_text(proxy_stderr.trim()),
            direct_ok
        ),
        direct_target_ok: direct_checked.then_some(false),
    }
}

#[derive(Clone, Default)]
pub struct ProductionProxyProbeVerifier;

impl ProxyProbeVerifier for ProductionProxyProbeVerifier {
    fn verify_vless_reality_proxy<'a>(
        &'a self,
        cfg: &'a AppConfig,
        req: &'a ProxyProbeRequest,
    ) -> BoxFuture<'a, ProxyProbeOutcome> {
        let cfg_clone = cfg.clone();
        let req_clone = req.clone();
        Box::pin(async move {
            if cfg_clone.dry_run {
                return ProxyProbeOutcome {
                    ok: true,
                    status: "passed".into(),
                    detail: "dry-run proxy probe passed".into(),
                    direct_target_ok: Some(true),
                };
            }
            if req_clone.public_key.trim().is_empty() {
                return ProxyProbeOutcome {
                    ok: false,
                    status: "core_auth_failed".into(),
                    detail: "VLESS REALITY 入站缺少 public_key 且无法派生公钥，无法执行端到端探针".into(),
                    direct_target_ok: None,
                };
            }

            let listener = match TcpListener::bind("127.0.0.1:0") {
                Ok(l) => l,
                Err(e) => {
                    return ProxyProbeOutcome {
                        ok: false,
                        status: "core_auth_failed".into(),
                        detail: format!("分配本地隔离探针端口失败: {}", e),
                        direct_target_ok: None,
                    };
                }
            };
            let socks_port = match listener.local_addr() {
                Ok(a) => a.port(),
                Err(e) => {
                    return ProxyProbeOutcome {
                        ok: false,
                        status: "core_auth_failed".into(),
                        detail: format!("读取本地探针端口失败: {}", e),
                        direct_target_ok: None,
                    };
                }
            };
            drop(listener);

            let staging_root = Path::new(&cfg_clone.data_dir).join("xray-staging");
            let client_cfg_path = staging_root.join(format!("probe-client-{}.json", req_clone.task_id));

            let mut user_obj = json!({
                "id": req_clone.probe_uuid,
                "encryption": "none"
            });
            if !req_clone.probe_flow.trim().is_empty() {
                user_obj["flow"] = json!(req_clone.probe_flow.trim());
            }

            let client_cfg = json!({
                "log": { "loglevel": "warning" },
                "inbounds": [
                    {
                        "tag": "probe-socks",
                        "listen": "127.0.0.1",
                        "port": socks_port,
                        "protocol": "socks",
                        "settings": { "auth": "noauth", "udp": false }
                    }
                ],
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "vless",
                        "settings": {
                            "vnext": [
                                {
                                    "address": req_clone.connect_host,
                                    "port": req_clone.port,
                                    "users": [user_obj]
                                }
                            ]
                        },
                        "streamSettings": {
                            "network": "tcp",
                            "security": "reality",
                            "realitySettings": {
                                "show": false,
                                "fingerprint": req_clone.fingerprint,
                                "serverName": req_clone.server_name,
                                "publicKey": req_clone.public_key,
                                "shortId": req_clone.short_id,
                                "spiderX": "/"
                            }
                        }
                    }
                ]
            });

            let client_cfg_bytes = match serde_json::to_vec_pretty(&client_cfg) {
                Ok(b) => b,
                Err(e) => {
                    return ProxyProbeOutcome {
                        ok: false,
                        status: "core_auth_failed".into(),
                        detail: format!("序列化探针客户端配置失败: {}", e),
                        direct_target_ok: None,
                    };
                }
            };
            if let Err(e) = write_private_file_atomic(&client_cfg_path, &client_cfg_bytes) {
                return ProxyProbeOutcome {
                    ok: false,
                    status: "core_auth_failed".into(),
                    detail: format!("写入探针客户端配置失败: {}", e),
                    direct_target_ok: None,
                };
            }

            let asset_env = if req_clone.asset_dir.join("geoip.dat").exists()
                || req_clone.asset_dir.join("geosite.dat").exists()
            {
                req_clone.asset_dir.to_string_lossy().into_owned()
            } else {
                XRAY_DEFAULT_ASSET_DIR.to_string()
            };

            let mut xray_cmd = AsyncCommand::new(&cfg_clone.xray_bin);
            xray_cmd
                .env("XRAY_LOCATION_ASSET", &asset_env)
                .args(["run", "-c", &client_cfg_path.to_string_lossy()])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);

            let mut xray_child = match xray_cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    let _ = fs::remove_file(&client_cfg_path);
                    return ProxyProbeOutcome {
                        ok: false,
                        status: "core_auth_failed".into(),
                        detail: format!("启动隔离探针 Xray 客户端失败: {}", e),
                        direct_target_ok: None,
                    };
                }
            };

            let socks_addr: SocketAddr = format!("127.0.0.1:{}", socks_port).parse().unwrap();
            let mut ready = false;
            let mut early_exit_err: Option<String> = None;
            for _ in 0..30 {
                if let Ok(Some(st)) = xray_child.try_wait() {
                    let mut err_buf = Vec::new();
                    if let Some(se) = xray_child.stderr.take() {
                        let _ = se.take(16 * 1024).read_to_end(&mut err_buf).await;
                    }
                    early_exit_err = Some(format!(
                        "exit={} {}",
                        st,
                        String::from_utf8_lossy(&err_buf).trim()
                    ));
                    break;
                }
                if TcpStream::connect_timeout(&socks_addr, Duration::from_millis(80)).is_ok() {
                    ready = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }

            if !ready {
                let _ = xray_child.kill().await;
                let _ = xray_child.wait().await;
                let _ = fs::remove_file(&client_cfg_path);
                let msg = early_exit_err
                    .unwrap_or_else(|| format!("127.0.0.1:{} 未在 3s 内就绪", socks_port));
                return classify_proxy_probe_failure(
                    Some(&msg),
                    None,
                    0,
                    "",
                    "",
                    None,
                    &req_clone.probe_url,
                );
            }

            let null_sink = if cfg!(windows) { "NUL" } else { "/dev/null" };
            let mut curl_cmd = AsyncCommand::new("curl");
            curl_cmd
                .args([
                    "--silent",
                    "--show-error",
                    "--socks5-hostname",
                    &format!("127.0.0.1:{}", socks_port),
                    "--connect-timeout",
                    "5",
                    "--max-time",
                    "8",
                    "--output",
                    null_sink,
                    "--write-out",
                    "%{http_code}",
                    "--",
                ])
                .arg(&req_clone.probe_url);

            let proxy_res =
                run_async_cmd_with_reap_timeout(curl_cmd, Duration::from_secs(10), "curl proxy probe")
                    .await;

            // Always kill + wait reap temporary probe client process and delete temp client config
            let _ = xray_child.kill().await;
            let _ = xray_child.wait().await;
            let mut xray_stderr_text = String::new();
            if let Some(se) = xray_child.stderr.take() {
                let mut buf = Vec::new();
                let _ = tokio::time::timeout(
                    Duration::from_millis(200),
                    se.take(16 * 1024).read_to_end(&mut buf),
                )
                .await;
                xray_stderr_text = String::from_utf8_lossy(&buf).trim().to_string();
            }
            let _ = fs::remove_file(&client_cfg_path);

            let (proxy_exit, proxy_http, proxy_stderr) = match proxy_res {
                Ok((code, out, err)) => {
                    let http = String::from_utf8_lossy(&out)
                        .trim()
                        .parse::<u16>()
                        .unwrap_or(0);
                    (code, http, String::from_utf8_lossy(&err).trim().to_string())
                }
                Err(timeout_msg) => (None, 0, timeout_msg),
            };

            if proxy_exit == Some(0) && (200..400).contains(&proxy_http) {
                return classify_proxy_probe_failure(
                    None,
                    proxy_exit,
                    proxy_http,
                    &proxy_stderr,
                    &xray_stderr_text,
                    None,
                    &req_clone.probe_url,
                );
            }

            // Disambiguate local proxy/auth fault vs external target unreachable using direct probe
            let mut direct_cmd = AsyncCommand::new("curl");
            direct_cmd
                .args([
                    "--silent",
                    "--show-error",
                    "--noproxy",
                    "*",
                    "--connect-timeout",
                    "4",
                    "--max-time",
                    "5",
                    "--output",
                    null_sink,
                    "--write-out",
                    "%{http_code}",
                    "--",
                ])
                .arg(&req_clone.probe_url);
            let direct_res = run_async_cmd_with_reap_timeout(
                direct_cmd,
                Duration::from_secs(7),
                "curl direct probe",
            )
            .await
            .map(|(code, out, err)| {
                let http = String::from_utf8_lossy(&out)
                    .trim()
                    .parse::<u16>()
                    .unwrap_or(0);
                (code, http, String::from_utf8_lossy(&err).trim().to_string())
            });

            classify_proxy_probe_failure(
                None,
                proxy_exit,
                proxy_http,
                &proxy_stderr,
                &xray_stderr_text,
                Some(&direct_res),
                &req_clone.probe_url,
            )
        })
    }
}

impl SystemRuntime for ProductionSystemRuntime {
    fn host_platform(&self) -> HostPlatform {
        detect_host_platform()
    }

    fn available_disk_bytes(&self, path: &Path) -> Result<u64, String> {
        read_available_disk_bytes(path)
    }

    fn extract_zip_safe(
        &self,
        zip_path: &Path,
        dest_dir: &Path,
        limits: &ZipSafetyLimits,
    ) -> Result<ExtractedXrayBundle, String> {
        safe_extract_xray_zip(zip_path, dest_dir, limits)
    }

    fn verify_elf(&self, bin_path: &Path, platform: &HostPlatform) -> Result<(), String> {
        verify_elf_file(bin_path, platform)
    }

    fn xray_version(&self, bin_path: &Path) -> Result<String, String> {
        exec_xray_version(bin_path)
    }

    fn running_xray_version(&self, cfg: &AppConfig) -> Result<String, String> {
        if cfg.dry_run {
            return Ok("Xray 26.11.0 (dry-run)".to_string());
        }
        let statuses = get_core_statuses(cfg);
        let Some(x) = statuses.into_iter().find(|s| s.service == "xray") else {
            return Err("未找到 xray 服务状态".to_string());
        };
        if !x.active || x.pid == 0 {
            return Err(format!(
                "xray 服务当前未运行 (state={}, pid={})",
                x.state_text, x.pid
            ));
        }
        let norm = normalize_xray_version(&x.version);
        if norm.is_empty() || !norm.starts_with('v') {
            return Err(format!("无法从运行中进程 (pid={}) 获取有效版本: {}", x.pid, x.version));
        }
        Ok(x.version)
    }

    fn validate_xray_config(
        &self,
        bin_path: &Path,
        config_path: &Path,
        asset_dir: &Path,
    ) -> Result<(), String> {
        exec_xray_config_test(bin_path, config_path, asset_dir)
    }

    fn atomic_swap_binary(&self, src_bin: &Path, target_bin: &Path) -> Result<(), String> {
        atomic_copy_binary(src_bin, target_bin)
    }

    fn flush_stats<'a>(
        &'a self,
        cfg: &'a AppConfig,
        db: &'a Database,
        coordinator: &'a ApplyCoordinator,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            flush_before_restart(cfg, db, coordinator).await;
        })
    }

    fn restart_xray<'a>(
        &'a self,
        cfg: &'a AppConfig,
        db: &'a Database,
        coordinator: &'a ApplyCoordinator,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            coordinator.restart_core_unlocked(cfg, db, "xray").await
        })
    }

    fn verify_running_binary_and_config_sha256(
        &self,
        cfg: &AppConfig,
        pid: u32,
        expected_bin_sha: &str,
        expected_cfg_sha: &str,
    ) -> Result<(bool, bool, String), String> {
        if cfg.dry_run {
            return Ok((true, true, "dry-run binary & config sha256 ok".into()));
        }
        let disk_bin_sha = sha256_file(Path::new(&cfg.xray_bin))?;
        #[allow(unused_mut)]
        let mut bin_ok = expected_bin_sha.is_empty() || disk_bin_sha == expected_bin_sha;
        #[allow(unused_mut)]
        let mut proc_detail = String::new();
        #[cfg(target_os = "linux")]
        {
            if pid == 0 {
                bin_ok = false;
                proc_detail = "pid=0".into();
            } else {
                let exe_match =
                    running_exe_matches_binary(pid, Path::new(&cfg.xray_bin)).unwrap_or(false);
                let proc_exe = Path::new("/proc").join(pid.to_string()).join("exe");
                let proc_sha = sha256_file(&proc_exe).unwrap_or_default();
                if !exe_match || proc_sha.is_empty() || proc_sha != disk_bin_sha {
                    bin_ok = false;
                    proc_detail = format!(
                        "proc_exe_match={}, proc_sha={}, disk_sha={}",
                        exe_match, proc_sha, disk_bin_sha
                    );
                } else if !expected_bin_sha.is_empty() && proc_sha != expected_bin_sha {
                    bin_ok = false;
                    proc_detail = format!(
                        "proc_sha({}) != expected_sha({})",
                        proc_sha, expected_bin_sha
                    );
                }
            }
        }
        let _ = pid;
        let actual_cfg_sha = sha256_file(Path::new(&cfg.xray_config_path))?;
        let cfg_ok = expected_cfg_sha.is_empty() || actual_cfg_sha == expected_cfg_sha;
        let detail = format!(
            "bin_sha_ok={}, cfg_sha_ok={}{}",
            bin_ok,
            cfg_ok,
            if proc_detail.is_empty() {
                String::new()
            } else {
                format!(" ({})", proc_detail)
            }
        );
        Ok((bin_ok, cfg_ok, detail))
    }

    fn verify_required_geo_assets(
        &self,
        cfg: &AppConfig,
        staged_asset_dir: &Path,
        config_json: &str,
    ) -> Result<BTreeMap<String, String>, String> {
        verify_geo_assets_in_dirs(
            staged_asset_dir,
            &self.live_xray_asset_dir(cfg),
            config_json,
            !cfg.dry_run,
        )
    }

    fn health_check<'a>(
        &'a self,
        cfg: &'a AppConfig,
        expected_tag: &'a str,
        inbounds: &'a [Inbound],
    ) -> BoxFuture<'a, Result<HealthCheckReport, String>> {
        let cfg_clone = cfg.clone();
        let expected_norm = normalize_xray_version(expected_tag);
        let vless_ports: Vec<(String, String, u16)> = inbounds
            .iter()
            .filter(|i| i.enabled && i.protocol == "vless-reality")
            .map(|i| (i.tag.clone(), i.listen.clone(), i.port))
            .collect();

        Box::pin(async move {
            let now = Utc::now().timestamp();
            if cfg_clone.dry_run {
                return Ok(HealthCheckReport {
                    ok: true,
                    expected_tag: expected_norm.clone(),
                    actual_version: expected_norm,
                    version_matched: true,
                    exe_matches_disk: true,
                    binary_sha256_ok: true,
                    config_sha256_ok: true,
                    service_active: true,
                    pid: 1001,
                    stats_api_reachable: true,
                    sys_stats_ok: true,
                    stats_query_ok: true,
                    inbounds_checked: vless_ports.len(),
                    failed_ports: Vec::new(),
                    proxy_probe_ok: true,
                    proxy_probe_status: "passed".into(),
                    proxy_probe_detail: "dry-run proxy probe passed".into(),
                    probe_identity_cleaned: true,
                    checked_at: now,
                    detail: "dry-run health check passed".into(),
                });
            }

            let mut last_report = HealthCheckReport {
                ok: false,
                expected_tag: expected_norm.clone(),
                actual_version: String::new(),
                version_matched: false,
                exe_matches_disk: false,
                binary_sha256_ok: false,
                config_sha256_ok: false,
                service_active: false,
                pid: 0,
                stats_api_reachable: false,
                sys_stats_ok: false,
                stats_query_ok: false,
                inbounds_checked: vless_ports.len(),
                failed_ports: Vec::new(),
                proxy_probe_ok: false,
                proxy_probe_status: "not_run".into(),
                proxy_probe_detail: String::new(),
                probe_identity_cleaned: true,
                checked_at: now,
                detail: String::new(),
            };

            for _ in 0..15 {
                let statuses = get_core_statuses(&cfg_clone);
                let xray_st = statuses.into_iter().find(|s| s.service == "xray");
                let service_active = xray_st.as_ref().map(|s| s.active).unwrap_or(false);
                let pid = xray_st.as_ref().map(|s| s.pid).unwrap_or(0);
                // `probe_core` reads version strictly from `/proc/{pid}/exe` when active,
                // never mistaking an unstarted on-disk candidate for the running process.
                let raw_ver = xray_st
                    .as_ref()
                    .filter(|s| s.active && s.pid > 0)
                    .map(|s| s.version.clone())
                    .unwrap_or_default();
                let norm_ver = normalize_xray_version(&raw_ver);
                let exe_matches_disk = service_active
                    && pid > 0
                    && running_exe_matches_binary(pid, Path::new(&cfg_clone.xray_bin))
                        .unwrap_or(false);
                let (binary_sha256_ok, config_sha256_ok) =
                    match self.verify_running_binary_and_config_sha256(&cfg_clone, pid, "", "") {
                        Ok((b_ok, c_ok, _)) => (b_ok && exe_matches_disk, c_ok),
                        Err(_) => (false, false),
                    };
                let version_matched = service_active
                    && pid > 0
                    && exe_matches_disk
                    && binary_sha256_ok
                    && !expected_norm.is_empty()
                    && norm_ver.starts_with('v')
                    && norm_ver.eq_ignore_ascii_case(&expected_norm);

                let api_owned_by_pid = service_active
                    && pid > 0
                    && pid_owns_tcp_endpoint(pid, &cfg_clone.xray_api_addr).unwrap_or(false);
                let sys_stats_ok = if api_owned_by_pid {
                    let bin_c = cfg_clone.xray_bin.clone();
                    let api_c = cfg_clone.xray_api_addr.clone();
                    tokio::task::spawn_blocking(move || {
                        probe_xray_grpc_sys_stats(&bin_c, &api_c).is_ok()
                    })
                    .await
                    .unwrap_or(false)
                } else {
                    false
                };
                let stats_api_reachable = api_owned_by_pid && sys_stats_ok;

                let stats_query_ok = if stats_api_reachable {
                    poll_xray_stats(&cfg_clone).await.is_ok()
                } else {
                    false
                };

                let mut failed_ports = Vec::new();
                for (tag, listen, port) in &vless_ports {
                    let bind_ip = if listen.trim().is_empty() {
                        "0.0.0.0"
                    } else {
                        listen.trim()
                    };
                    let own_addr = if bind_ip.contains(':') && !bind_ip.starts_with('[') {
                        format!("[{}]:{}", bind_ip, port)
                    } else {
                        format!("{}:{}", bind_ip, port)
                    };
                    let connect_addr = if bind_ip == "0.0.0.0" || bind_ip == "::" {
                        format!("127.0.0.1:{}", port)
                    } else {
                        own_addr.clone()
                    };
                    let owned = service_active
                        && pid > 0
                        && pid_owns_tcp_endpoint(pid, &own_addr).unwrap_or(false);
                    if !owned || !probe_tcp_addr(&connect_addr) {
                        failed_ports.push(format!(
                            "{}:{} ({})",
                            tag,
                            port,
                            if !owned { "not-owned-by-xray-pid" } else { "tcp-unreachable" }
                        ));
                    }
                }

                let ok = version_matched
                    && exe_matches_disk
                    && binary_sha256_ok
                    && config_sha256_ok
                    && service_active
                    && pid > 0
                    && stats_api_reachable
                    && sys_stats_ok
                    && stats_query_ok
                    && failed_ports.is_empty();

                last_report = HealthCheckReport {
                    ok,
                    expected_tag: expected_norm.clone(),
                    actual_version: norm_ver,
                    version_matched,
                    exe_matches_disk,
                    binary_sha256_ok,
                    config_sha256_ok,
                    service_active,
                    pid,
                    stats_api_reachable,
                    sys_stats_ok,
                    stats_query_ok,
                    inbounds_checked: vless_ports.len(),
                    failed_ports,
                    proxy_probe_ok: false,
                    proxy_probe_status: "not_run".into(),
                    proxy_probe_detail: String::new(),
                    probe_identity_cleaned: true,
                    checked_at: Utc::now().timestamp(),
                    detail: if ok {
                        "运行进程二进制(/proc/pid/exe)、版本、摘要、systemd PID、gRPC StatsService 与入站监听归属全部校验通过".into()
                    } else {
                        format!(
                            "校验未通过: version_matched={}, exe_matches_disk={}, bin_sha={}, cfg_sha={}, active={}, pid={}, api_grpc={}, stats_query={}",
                            version_matched, exe_matches_disk, binary_sha256_ok, config_sha256_ok, service_active, pid, sys_stats_ok, stats_query_ok
                        )
                    },
                };

                if ok {
                    return Ok(last_report);
                }
                tokio::time::sleep(Duration::from_millis(400)).await;
            }

            Err(format!(
                "Xray 健康检查失败 ({}): actual='{}', expected='{}', failed_ports={:?}",
                last_report.detail,
                last_report.actual_version,
                last_report.expected_tag,
                last_report.failed_ports
            ))
        })
    }
}

// ---------------------------------------------------------------------------
// Database persistence layer (uses `Database::with_conn`)
// ---------------------------------------------------------------------------

pub fn ensure_schema(db: &Database) -> Result<(), String> {
    db.with_conn(|conn| {
        conn.execute_batch(V4_XRAY_UPGRADE_SQL)
            .map_err(|e| format!("初始化 Xray 升级表失败: {}", e))
    })
}

fn load_release_sync_meta(db: &Database) -> ReleaseSyncMeta {
    let last_cached_at = db
        .get_setting("xray_releases_last_cached_at")
        .ok()
        .flatten()
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    let rate_limit_reset_at = db
        .get_setting("xray_releases_rate_limit_reset_at")
        .ok()
        .flatten()
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    let last_error = db
        .get_setting("xray_releases_last_error")
        .ok()
        .flatten()
        .unwrap_or_default();
    let has_next_page = db
        .get_setting("xray_releases_has_next_page")
        .ok()
        .flatten()
        .map(|s| s == "1")
        .unwrap_or(false);
    ReleaseSyncMeta {
        last_cached_at,
        rate_limit_reset_at,
        last_error,
        has_next_page,
    }
}

fn save_release_sync_meta(db: &Database, meta: &ReleaseSyncMeta) {
    let _ = db.set_setting(
        "xray_releases_last_cached_at",
        &meta.last_cached_at.to_string(),
    );
    let _ = db.set_setting(
        "xray_releases_rate_limit_reset_at",
        &meta.rate_limit_reset_at.to_string(),
    );
    let _ = db.set_setting("xray_releases_last_error", &meta.last_error);
    let _ = db.set_setting(
        "xray_releases_has_next_page",
        if meta.has_next_page { "1" } else { "0" },
    );
}

fn upsert_release_cache_row(
    db: &Database,
    raw: &GitHubReleaseRaw,
    summary: &ReleaseSummary,
    page_num: u32,
    rate_limit_reset_at: i64,
) -> Result<(), String> {
    let assets_json = serde_json::to_string(&raw.assets).unwrap_or_else(|_| "[]".into());
    let matched_json = summary
        .matched_asset
        .as_ref()
        .and_then(|m| serde_json::to_string(m).ok())
        .unwrap_or_else(|| "{}".into());

    db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO xray_release_cache (
                tag, release_id, name, published_at, prerelease, draft, html_url, body,
                assets_json, matched_asset_json, deployable, undeployable_reason,
                page_num, cached_at, rate_limit_reset_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
             ON CONFLICT(tag) DO UPDATE SET
                release_id = excluded.release_id,
                name = excluded.name,
                published_at = excluded.published_at,
                prerelease = excluded.prerelease,
                draft = excluded.draft,
                html_url = excluded.html_url,
                body = excluded.body,
                assets_json = excluded.assets_json,
                matched_asset_json = excluded.matched_asset_json,
                deployable = excluded.deployable,
                undeployable_reason = excluded.undeployable_reason,
                page_num = excluded.page_num,
                cached_at = excluded.cached_at,
                rate_limit_reset_at = excluded.rate_limit_reset_at",
            params![
                summary.tag,
                summary.release_id,
                summary.name,
                summary.published_at,
                if summary.prerelease { 1i64 } else { 0i64 },
                if summary.draft { 1i64 } else { 0i64 },
                summary.html_url,
                summary.body,
                assets_json,
                matched_json,
                if summary.deployable { 1i64 } else { 0i64 },
                summary.undeployable_reason,
                page_num as i64,
                summary.cached_at,
                rate_limit_reset_at,
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    })
}

fn list_cached_releases(
    db: &Database,
    platform: &HostPlatform,
    include_prerelease: bool,
    only_prerelease: bool,
    search_q: Option<&str>,
    page: u32,
    per_page: u32,
) -> Result<(Vec<ReleaseSummary>, i64, bool), String> {
    let all_rows = db.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT tag, release_id, name, published_at, prerelease, draft, html_url, body,
                        assets_json, cached_at
                 FROM xray_release_cache
                 ORDER BY published_at DESC, release_id DESC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                let assets_str: String = r.get(8)?;
                let assets: Vec<GitHubReleaseAsset> =
                    serde_json::from_str(&assets_str).unwrap_or_default();
                let raw = GitHubReleaseRaw {
                    id: r.get(1)?,
                    tag_name: r.get(0)?,
                    name: Some(r.get::<_, String>(2)?),
                    published_at: Some(r.get::<_, String>(3)?),
                    prerelease: r.get::<_, i64>(4)? != 0,
                    draft: r.get::<_, i64>(5)? != 0,
                    html_url: Some(r.get::<_, String>(6)?),
                    body: Some(r.get::<_, String>(7)?),
                    assets,
                };
                let cached_at: i64 = r.get(9)?;
                Ok((raw, cached_at))
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| e.to_string())?);
        }
        Ok(out)
    })?;

    let q_lower = search_q
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());

    let mut latest_cached = 0i64;
    let mut filtered = Vec::new();
    for (raw, cached_at) in all_rows {
        if cached_at > latest_cached {
            latest_cached = cached_at;
        }
        if only_prerelease && !raw.prerelease {
            continue;
        }
        if !include_prerelease && raw.prerelease {
            continue;
        }
        let summary = match_release_asset(&raw, platform, cached_at);
        if let Some(ref q) = q_lower {
            let hit = summary.tag.to_ascii_lowercase().contains(q)
                || summary.name.to_ascii_lowercase().contains(q)
                || summary.body.to_ascii_lowercase().contains(q);
            if !hit {
                continue;
            }
        }
        filtered.push(summary);
    }

    let offset = ((page.saturating_sub(1)) as usize).saturating_mul(per_page as usize);
    let end = offset.saturating_add(per_page as usize);
    let has_next = filtered.len() > end;
    let slice = if offset >= filtered.len() {
        Vec::new()
    } else {
        filtered[offset..filtered.len().min(end)].to_vec()
    };

    Ok((slice, latest_cached, has_next))
}

fn get_cached_release_by_tag(
    db: &Database,
    tag: &str,
    platform: &HostPlatform,
) -> Result<Option<ReleaseSummary>, String> {
    db.with_conn(|conn| {
        let row = conn
            .query_row(
                "SELECT tag, release_id, name, published_at, prerelease, draft, html_url, body,
                        assets_json, cached_at
                 FROM xray_release_cache WHERE tag = ?1",
                params![tag],
                |r| {
                    let assets_str: String = r.get(8)?;
                    let assets: Vec<GitHubReleaseAsset> =
                        serde_json::from_str(&assets_str).unwrap_or_default();
                    let raw = GitHubReleaseRaw {
                        id: r.get(1)?,
                        tag_name: r.get(0)?,
                        name: Some(r.get::<_, String>(2)?),
                        published_at: Some(r.get::<_, String>(3)?),
                        prerelease: r.get::<_, i64>(4)? != 0,
                        draft: r.get::<_, i64>(5)? != 0,
                        html_url: Some(r.get::<_, String>(6)?),
                        body: Some(r.get::<_, String>(7)?),
                        assets,
                    };
                    let cached_at: i64 = r.get(9)?;
                    Ok(match_release_asset(&raw, platform, cached_at))
                },
            )
            .optional()
            .map_err(|e| e.to_string())?;
        Ok(row)
    })
}

pub fn upsert_installed_version(db: &Database, rec: &InstalledXrayVersion) -> Result<(), String> {
    db.with_conn(|conn| {
        if rec.is_current {
            conn.execute("UPDATE xray_installed_versions SET is_current = 0", [])
                .map_err(|e| e.to_string())?;
        }
        conn.execute(
            "INSERT INTO xray_installed_versions (
                tag, binary_path, asset_dir, sha256, asset_name, version_output,
                verified_at, config_version, config_snapshot_json, is_current, status, installed_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(tag) DO UPDATE SET
                binary_path = excluded.binary_path,
                asset_dir = excluded.asset_dir,
                sha256 = excluded.sha256,
                asset_name = excluded.asset_name,
                version_output = excluded.version_output,
                verified_at = excluded.verified_at,
                config_version = excluded.config_version,
                config_snapshot_json = excluded.config_snapshot_json,
                is_current = excluded.is_current,
                status = excluded.status,
                installed_at = excluded.installed_at",
            params![
                rec.tag,
                rec.binary_path,
                rec.asset_dir,
                rec.sha256,
                rec.asset_name,
                rec.version_output,
                rec.verified_at,
                rec.config_version,
                rec.config_snapshot_json,
                if rec.is_current { 1i64 } else { 0i64 },
                rec.status,
                rec.installed_at,
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    })
}

pub fn list_installed_versions(db: &Database) -> Result<Vec<InstalledXrayVersion>, String> {
    db.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT tag, binary_path, asset_dir, sha256, asset_name, version_output,
                        verified_at, config_version, config_snapshot_json, is_current, status, installed_at
                 FROM xray_installed_versions
                 ORDER BY is_current DESC, verified_at DESC, installed_at DESC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                let binary_path: String = r.get(1)?;
                let status: String = r.get(10)?;
                let exists = !binary_path.is_empty() && Path::new(&binary_path).exists();
                Ok(InstalledXrayVersion {
                    tag: r.get(0)?,
                    binary_path,
                    asset_dir: r.get(2)?,
                    sha256: r.get(3)?,
                    asset_name: r.get(4)?,
                    version_output: r.get(5)?,
                    verified_at: r.get(6)?,
                    config_version: r.get(7)?,
                    config_snapshot_json: r.get(8)?,
                    is_current: r.get::<_, i64>(9)? != 0,
                    offline_rollback_ready: exists && status == "verified",
                    status,
                    installed_at: r.get(11)?,
                    binary_exists: exists,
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

pub fn get_installed_version(
    db: &Database,
    tag: &str,
) -> Result<Option<InstalledXrayVersion>, String> {
    let all = list_installed_versions(db)?;
    Ok(all.into_iter().find(|v| v.tag == tag))
}

fn get_previous_verified_version(
    db: &Database,
    exclude_tag: &str,
) -> Result<Option<InstalledXrayVersion>, String> {
    let all = list_installed_versions(db)?;
    Ok(all
        .into_iter()
        .find(|v| v.tag != exclude_tag && v.offline_rollback_ready))
}

fn mark_current_installed_version(db: &Database, tag: &str) -> Result<(), String> {
    db.with_conn(|conn| {
        conn.execute("UPDATE xray_installed_versions SET is_current = 0", [])
            .map_err(|e| e.to_string())?;
        conn.execute(
            "UPDATE xray_installed_versions SET is_current = 1, status = 'verified', verified_at = ?2 WHERE tag = ?1",
            params![tag, Utc::now().timestamp()],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    })
}

/// Snapshot the currently running Xray binary into `{data_dir}/xray-versions/{tag}/xray` and
/// register it in `xray_installed_versions` so local offline rollback always has the pre-upgrade
/// verified version available. NEVER creates a business backup archive!
fn ensure_current_binary_archived(
    cfg: &AppConfig,
    db: &Database,
    runtime: &dyn SystemRuntime,
) -> Result<Option<InstalledXrayVersion>, String> {
    let live_bin = Path::new(&cfg.xray_bin);
    if !live_bin.exists() {
        return Ok(None);
    }

    let ver_output = match runtime.xray_version(live_bin) {
        Ok(v) => v,
        Err(_) => return Ok(None),
    };
    let tag = normalize_xray_version(&ver_output);
    if tag.is_empty() || validate_release_tag(&tag).is_err() {
        return Ok(None);
    }

    // Never archive an unstarted on-disk candidate binary as the currently running verified version.
    if !cfg.dry_run {
        match runtime.running_xray_version(cfg) {
            Ok(running_raw) => {
                let running_tag = normalize_xray_version(&running_raw);
                if !running_tag.eq_ignore_ascii_case(&tag) {
                    return Ok(None);
                }
            }
            Err(_) => {
                return Ok(None);
            }
        }
    }

    let version_dir = Path::new(&cfg.data_dir).join("xray-versions").join(&tag);
    let archived_bin = version_dir.join("xray");
    if !archived_bin.exists() {
        atomic_copy_binary(live_bin, &archived_bin)?;
    }

    // Copy local geoip/geosite assets if present so version dir is self-contained for offline rollback
    let live_asset_dir = runtime.live_xray_asset_dir(cfg);
    for dat in ["geoip.dat", "geosite.dat"] {
        let live_dat = live_asset_dir.join(dat);
        let src_dat = if live_dat.exists() {
            Some(live_dat)
        } else {
            None
        };
        let dst_dat = version_dir.join(dat);
        if let Some(src_path) = src_dat {
            if !dst_dat.exists() {
                let bytes = fs::read(&src_path)
                    .map_err(|e| format!("读取当前 Geo 资源 {} 失败: {}", src_path.display(), e))?;
                write_file_atomic_with_mode(&dst_dat, &bytes, 0o644)
                    .map_err(|e| format!("归档 Geo 资源 {} 失败: {}", dst_dat.display(), e))?;
            }
        }
    }

    let bin_sha = sha256_file(&archived_bin)?;
    let (cur_cfg_val, cur_snap) = render_current_xray_snapshot_from_db(cfg, db)?;
    let cfg_ver = cur_snap.prev_applied_version;
    let cfg_snapshot_json =
        serde_json::to_string(&cur_cfg_val).unwrap_or_else(|_| "{}".to_string());
    let now = Utc::now().timestamp();

    let rec = InstalledXrayVersion {
        tag: tag.clone(),
        binary_path: archived_bin.to_string_lossy().into_owned(),
        asset_dir: version_dir.to_string_lossy().into_owned(),
        sha256: bin_sha,
        asset_name: runtime
            .host_platform()
            .expected_asset_name
            .unwrap_or_else(|| "local-xray".into()),
        version_output: ver_output,
        verified_at: now,
        config_version: cfg_ver,
        config_snapshot_json: cfg_snapshot_json,
        is_current: true,
        status: "verified".into(),
        installed_at: now,
        binary_exists: true,
        offline_rollback_ready: true,
    };
    upsert_installed_version(db, &rec)?;
    Ok(Some(rec))
}

/// Retain at least the current version + the most recent previous verified version (up to
/// `KEEP_LOCAL_VERIFIED_VERSIONS` verified versions). Older retired directories may be pruned.
fn prune_old_local_versions(db: &Database) {
    let Ok(versions) = list_installed_versions(db) else {
        return;
    };
    let mut kept = 0usize;
    for v in versions {
        if v.is_current || kept < KEEP_LOCAL_VERIFIED_VERSIONS.max(2) {
            if v.offline_rollback_ready || v.is_current {
                kept += 1;
            }
            continue;
        }
        // Only prune beyond keep window
        if let Some(parent) = Path::new(&v.binary_path).parent() {
            if parent.ends_with(&v.tag) && parent.to_string_lossy().contains("xray-versions") {
                let _ = fs::remove_dir_all(parent);
            }
        }
        let _ = db.with_conn(|conn| {
            conn.execute(
                "UPDATE xray_installed_versions SET status = 'retired' WHERE tag = ?1 AND is_current = 0",
                params![v.tag],
            )
            .map_err(|e| e.to_string())?;
            Ok(())
        });
    }
}

fn row_to_task(r: &rusqlite::Row<'_>) -> rusqlite::Result<XrayUpgradeTask> {
    let timings_str: String = r.get(16)?;
    let health_str: String = r.get(17)?;
    Ok(XrayUpgradeTask {
        task_id: r.get(0)?,
        kind: r.get(1)?,
        from_version: r.get(2)?,
        target_tag: r.get(3)?,
        repo: r.get(4)?,
        release_id: r.get(5)?,
        asset_id: r.get(6)?,
        asset_name: r.get(7)?,
        download_url: r.get(8)?,
        dgst_url: r.get(9)?,
        expected_sha256: r.get(10)?,
        actual_sha256: r.get(11)?,
        platform: r.get(12)?,
        status: r.get(13)?,
        cancel_requested: r.get::<_, i64>(14)? != 0,
        use_saved_config: r.get::<_, i64>(15)? != 0,
        stage_timings: serde_json::from_str(&timings_str).unwrap_or_else(|_| json!({})),
        health_check: serde_json::from_str(&health_str).unwrap_or_else(|_| json!({})),
        error_message: r.get(18)?,
        rollback_result: r.get(19)?,
        actor: r.get(20)?,
        request_id: r.get(21)?,
        created_at: r.get(22)?,
        updated_at: r.get(23)?,
        finished_at: r.get(24)?,
    })
}

const TASK_SELECT_COLS: &str = "
    task_id, kind, from_version, target_tag, repo, release_id, asset_id, asset_name,
    download_url, dgst_url, expected_sha256, actual_sha256, platform, status,
    cancel_requested, use_saved_config, stage_timings_json, health_check_json,
    error_message, rollback_result, actor, request_id, created_at, updated_at, finished_at
";

pub fn insert_task(db: &Database, task: &XrayUpgradeTask) -> Result<(), String> {
    let timings_str = serde_json::to_string(&task.stage_timings).unwrap_or_else(|_| "{}".into());
    let health_str = serde_json::to_string(&task.health_check).unwrap_or_else(|_| "{}".into());
    let cancel_i = if task.cancel_requested { 1i64 } else { 0i64 };
    let saved_i = if task.use_saved_config { 1i64 } else { 0i64 };
    let op_kind = if task.kind == "rollback" {
        "xray_rollback"
    } else {
        "xray_deploy"
    };
    let target_summary = format!("{} -> {}", task.from_version, task.target_tag);
    let payload_json = json!({
        "tag": task.target_tag,
        "from_version": task.from_version,
        "kind": task.kind,
        "use_saved_config": task.use_saved_config
    })
    .to_string();

    db.with_conn(|conn| {
        let vals: [&dyn ToSql; 25] = [
            &task.task_id,
            &task.kind,
            &task.from_version,
            &task.target_tag,
            &task.repo,
            &task.release_id,
            &task.asset_id,
            &task.asset_name,
            &task.download_url,
            &task.dgst_url,
            &task.expected_sha256,
            &task.actual_sha256,
            &task.platform,
            &task.status,
            &cancel_i,
            &saved_i,
            &timings_str,
            &health_str,
            &task.error_message,
            &task.rollback_result,
            &task.actor,
            &task.request_id,
            &task.created_at,
            &task.updated_at,
            &task.finished_at,
        ];
        conn.execute(
            "INSERT INTO xray_upgrade_tasks (
                task_id, kind, from_version, target_tag, repo, release_id, asset_id, asset_name,
                download_url, dgst_url, expected_sha256, actual_sha256, platform, status,
                cancel_requested, use_saved_config, stage_timings_json, health_check_json,
                error_message, rollback_result, actor, request_id, created_at, updated_at, finished_at
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,
                ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25
             )",
            &vals[..],
        )
        .map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT OR IGNORE INTO operations
                (id, kind, status, phase, actor, request_id, idempotency_key,
                 desired_revision, applied_revision, target_summary, journal_path,
                 payload_json, result_json, error_code, error_message,
                 created_at, updated_at, finished_at, version)
             VALUES (?1, ?2, ?3, ?3, ?4, ?5, '', 0, 0, ?6, '', ?7, '{}', '', '', ?8, ?9, ?10, 1)",
            params![
                task.task_id,
                op_kind,
                task.status,
                task.actor,
                task.request_id,
                target_summary,
                payload_json,
                task.created_at,
                task.updated_at,
                task.finished_at
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    })
}

pub fn get_task(db: &Database, task_id: &str) -> Result<Option<XrayUpgradeTask>, String> {
    db.with_conn(|conn| {
        let sql = format!(
            "SELECT {} FROM xray_upgrade_tasks WHERE task_id = ?1",
            TASK_SELECT_COLS
        );
        conn.query_row(&sql, params![task_id], row_to_task)
            .optional()
            .map_err(|e| e.to_string())
    })
}

pub fn list_tasks(
    db: &Database,
    limit: usize,
    status_filter: Option<&str>,
    kind_filter: Option<&str>,
) -> Result<Vec<XrayUpgradeTask>, String> {
    let lim = limit.clamp(1, 100) as i64;
    db.with_conn(|conn| {
        let mut sql = format!("SELECT {} FROM xray_upgrade_tasks WHERE 1=1", TASK_SELECT_COLS);
        let mut owned_vals: Vec<String> = Vec::new();
        if let Some(s) = status_filter.filter(|x| !x.is_empty()) {
            owned_vals.push(s.to_string());
            sql.push_str(&format!(" AND status = ?{}", owned_vals.len()));
        }
        if let Some(k) = kind_filter.filter(|x| !x.is_empty()) {
            owned_vals.push(k.to_string());
            sql.push_str(&format!(" AND kind = ?{}", owned_vals.len()));
        }
        sql.push_str(&format!(
            " ORDER BY created_at DESC LIMIT ?{}",
            owned_vals.len() + 1
        ));

        let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
        let mut params_vec: Vec<&dyn ToSql> = owned_vals.iter().map(|s| s as &dyn ToSql).collect();
        params_vec.push(&lim);
        let rows = stmt
            .query_map(&params_vec[..], row_to_task)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| e.to_string())?);
        }
        Ok(out)
    })
}

pub fn find_active_task(db: &Database) -> Result<Option<XrayUpgradeTask>, String> {
    db.with_conn(|conn| {
        let sql = format!(
            "SELECT {} FROM xray_upgrade_tasks
             WHERE status IN ('queued','downloading','verifying','validating','switching','restarting','health_checking','rolling_back')
             ORDER BY created_at DESC LIMIT 1",
            TASK_SELECT_COLS
        );
        conn.query_row(&sql, [], row_to_task)
            .optional()
            .map_err(|e| e.to_string())
    })
}

fn list_non_terminal_tasks(db: &Database) -> Result<Vec<XrayUpgradeTask>, String> {
    db.with_conn(|conn| {
        let sql = format!(
            "SELECT {} FROM xray_upgrade_tasks
             WHERE status IN ('queued','downloading','verifying','validating','switching','restarting','health_checking','rolling_back')
             ORDER BY created_at ASC",
            TASK_SELECT_COLS
        );
        let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], row_to_task)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| e.to_string())?);
        }
        Ok(out)
    })
}

fn update_task_status_and_timings(
    db: &Database,
    task_id: &str,
    status: &str,
    stage_timings: &Value,
) -> Result<(), String> {
    let now = Utc::now().timestamp();
    let timings_str = serde_json::to_string(stage_timings).unwrap_or_else(|_| "{}".into());
    db.with_conn(|conn| {
        conn.execute(
            "UPDATE xray_upgrade_tasks SET status = ?1, stage_timings_json = ?2, updated_at = ?3
             WHERE task_id = ?4",
            params![status, timings_str, now, task_id],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    })?;
    let _ = db.update_operation_state(task_id, status, status, None, None, None, None, false);
    Ok(())
}

fn update_task_hashes(
    db: &Database,
    task_id: &str,
    expected_sha256: &str,
    actual_sha256: &str,
) -> Result<(), String> {
    let now = Utc::now().timestamp();
    db.with_conn(|conn| {
        conn.execute(
            "UPDATE xray_upgrade_tasks SET expected_sha256 = ?1, actual_sha256 = ?2, updated_at = ?3
             WHERE task_id = ?4",
            params![expected_sha256, actual_sha256, now, task_id],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    })
}

fn finish_task_record_with_code(
    db: &Database,
    task_id: &str,
    status: &str,
    stage_timings: &Value,
    health_check: &Value,
    error_code: &str,
    error_message: &str,
    rollback_result: &str,
) -> Result<(), String> {
    let now = Utc::now().timestamp();
    let timings_str = serde_json::to_string(stage_timings).unwrap_or_else(|_| "{}".into());
    let sanitized_hc = sanitize_json_value(health_check);
    let health_str = serde_json::to_string(&sanitized_hc).unwrap_or_else(|_| "{}".into());
    let clean_err = sanitize_error_text(error_message);
    let clean_rb = sanitize_error_text(rollback_result);
    db.with_conn(|conn| {
        conn.execute(
            "UPDATE xray_upgrade_tasks
             SET status = ?1, stage_timings_json = ?2, health_check_json = ?3,
                 error_message = ?4, rollback_result = ?5, updated_at = ?6, finished_at = ?6
             WHERE task_id = ?7",
            params![
                status,
                timings_str,
                health_str,
                clean_err,
                clean_rb,
                now,
                task_id
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    })?;
    let applied_rev = if matches!(status, "succeeded" | "rolled_back") {
        db.get_applied_config_version()
            .ok()
            .flatten()
            .map(|r| r.version)
    } else {
        None
    };
    let op_result = json!({
        "task_id": task_id,
        "status": status,
        "stage_timings": stage_timings,
        "health_check": sanitized_hc,
        "rollback_result": clean_rb,
    })
    .to_string();
    let err_code_opt = if error_code.trim().is_empty() {
        None
    } else {
        Some(error_code.trim())
    };
    let err_msg_opt = if clean_err.trim().is_empty() {
        None
    } else {
        Some(clean_err.as_str())
    };
    let _ = db.update_operation_state(
        task_id,
        status,
        status,
        applied_rev,
        Some(&op_result),
        err_code_opt,
        err_msg_opt,
        true,
    );
    Ok(())
}

fn finish_task_record(
    db: &Database,
    task_id: &str,
    status: &str,
    stage_timings: &Value,
    health_check: &Value,
    error_message: &str,
    rollback_result: &str,
) -> Result<(), String> {
    let derived_code = if status == "succeeded" {
        ""
    } else if status == "cancelled" {
        "CANCELLED"
    } else if status == "rolled_back" {
        "XRAY_UPGRADE_ROLLED_BACK"
    } else if status == "degraded" {
        "XRAY_UPGRADE_DEGRADED"
    } else {
        "XRAY_UPGRADE_FAILED"
    };
    finish_task_record_with_code(
        db,
        task_id,
        status,
        stage_timings,
        health_check,
        derived_code,
        error_message,
        rollback_result,
    )
}

fn is_cancel_requested(db: &Database, task_id: &str, flag: &AtomicBool) -> bool {
    if flag.load(Ordering::SeqCst) {
        return true;
    }
    let task_cancel = db
        .with_conn(|conn| {
            conn.query_row(
                "SELECT cancel_requested FROM xray_upgrade_tasks WHERE task_id = ?1",
                params![task_id],
                |r| Ok(r.get::<_, i64>(0)? != 0),
            )
            .optional()
            .map_err(|e| e.to_string())
        })
        .ok()
        .flatten()
        .unwrap_or(false);
    if task_cancel {
        return true;
    }
    db.get_operation(task_id)
        .ok()
        .flatten()
        .map(|op| op.status == "cancelled")
        .unwrap_or(false)
}

fn set_cancel_requested_in_db(db: &Database, task_id: &str) -> Result<String, String> {
    let now = Utc::now().timestamp();
    db.with_conn(|conn| {
        let status: Option<String> = conn
            .query_row(
                "SELECT status FROM xray_upgrade_tasks WHERE task_id = ?1",
                params![task_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let Some(st) = status else {
            return Err("NOT_FOUND".into());
        };
        if is_terminal_status(&st) {
            return Err(format!("TERMINAL:{}", st));
        }
        if is_switch_phase_status(&st) {
            return Err(format!("IN_SWITCH:{}", st));
        }
        conn.execute(
            "UPDATE xray_upgrade_tasks SET cancel_requested = 1, updated_at = ?1 WHERE task_id = ?2",
            params![now, task_id],
        )
        .map_err(|e| e.to_string())?;
        Ok(st)
    })
}

// ---------------------------------------------------------------------------
// OPS-03 Releases service (testable with injected GitHubClient)
// ---------------------------------------------------------------------------

pub async fn fetch_releases_page_with_client(
    cfg: &AppConfig,
    db: &Database,
    gh: &dyn GitHubClient,
    platform: &HostPlatform,
    page: u32,
    per_page: u32,
    force_refresh: bool,
    include_prerelease: bool,
    only_prerelease: bool,
    search_q: Option<&str>,
) -> ReleasesPageResponse {
    let _ = ensure_schema(db);
    let page = page.clamp(1, 50);
    let per_page = per_page.clamp(1, 50);
    let now = Utc::now().timestamp();
    let current_version = detect_current_running_version(cfg);
    let meta = load_release_sync_meta(db);

    let cache_fresh = !force_refresh
        && page == 1
        && meta.last_cached_at > 0
        && (now - meta.last_cached_at) < RELEASE_CACHE_TTL_SECS
        && meta.last_error.is_empty();

    if cache_fresh {
        let (releases, cached_at, has_next_cached) = list_cached_releases(
            db,
            platform,
            include_prerelease,
            only_prerelease,
            search_q,
            page,
            per_page,
        )
        .unwrap_or_else(|_| (Vec::new(), meta.last_cached_at, false));
        if !releases.is_empty() {
            return ReleasesPageResponse {
                ok: true,
                repo: XRAY_OFFICIAL_REPO.into(),
                platform: platform.clone(),
                current_version,
                page,
                per_page,
                has_next_page: has_next_cached || meta.has_next_page,
                from_cache: true,
                stale: false,
                cached_at: if cached_at > 0 {
                    cached_at
                } else {
                    meta.last_cached_at
                },
                rate_limited: false,
                retry_after_at: meta.rate_limit_reset_at,
                github_error: None,
                releases,
            };
        }
    }

    match gh.fetch_releases(page, per_page).await {
        Ok(resp) => {
            let parsed: Result<Vec<GitHubReleaseRaw>, _> = serde_json::from_str(&resp.body);
            match parsed {
                Ok(raw_list) => {
                    let mut summaries = Vec::with_capacity(raw_list.len());
                    for raw in &raw_list {
                        let summary = match_release_asset(raw, platform, now);
                        let _ = upsert_release_cache_row(
                            db,
                            raw,
                            &summary,
                            page,
                            resp.rate_limit_reset_at,
                        );
                        if only_prerelease && !summary.prerelease {
                            continue;
                        }
                        if !include_prerelease && summary.prerelease {
                            continue;
                        }
                        if let Some(q) = search_q.map(str::trim).filter(|s| !s.is_empty()) {
                            let ql = q.to_ascii_lowercase();
                            if !summary.tag.to_ascii_lowercase().contains(&ql)
                                && !summary.name.to_ascii_lowercase().contains(&ql)
                                && !summary.body.to_ascii_lowercase().contains(&ql)
                            {
                                continue;
                            }
                        }
                        summaries.push(summary);
                    }
                    save_release_sync_meta(
                        db,
                        &ReleaseSyncMeta {
                            last_cached_at: now,
                            rate_limit_reset_at: resp.rate_limit_reset_at,
                            last_error: String::new(),
                            has_next_page: resp.has_next_page,
                        },
                    );
                    ReleasesPageResponse {
                        ok: true,
                        repo: XRAY_OFFICIAL_REPO.into(),
                        platform: platform.clone(),
                        current_version,
                        page,
                        per_page,
                        has_next_page: resp.has_next_page,
                        from_cache: false,
                        stale: false,
                        cached_at: now,
                        rate_limited: false,
                        retry_after_at: resp.rate_limit_reset_at,
                        github_error: None,
                        releases: summaries,
                    }
                }
                Err(e) => {
                    let err_msg = format!("解析 GitHub Releases JSON 失败: {}", e);
                    let (cached, cached_at, has_next) = list_cached_releases(
                        db,
                        platform,
                        include_prerelease,
                        only_prerelease,
                        search_q,
                        page,
                        per_page,
                    )
                    .unwrap_or_else(|_| (Vec::new(), meta.last_cached_at, false));
                    ReleasesPageResponse {
                        ok: true,
                        repo: XRAY_OFFICIAL_REPO.into(),
                        platform: platform.clone(),
                        current_version,
                        page,
                        per_page,
                        has_next_page: has_next,
                        from_cache: true,
                        stale: true,
                        cached_at,
                        rate_limited: false,
                        retry_after_at: meta.rate_limit_reset_at,
                        github_error: Some(err_msg),
                        releases: cached,
                    }
                }
            }
        }
        Err(fetch_err) => {
            save_release_sync_meta(
                db,
                &ReleaseSyncMeta {
                    last_cached_at: meta.last_cached_at,
                    rate_limit_reset_at: fetch_err.retry_after_at,
                    last_error: fetch_err.message.clone(),
                    has_next_page: meta.has_next_page,
                },
            );
            let (cached, cached_at, has_next) = list_cached_releases(
                db,
                platform,
                include_prerelease,
                only_prerelease,
                search_q,
                page,
                per_page,
            )
            .unwrap_or_else(|_| (Vec::new(), meta.last_cached_at, false));

            ReleasesPageResponse {
                ok: true,
                repo: XRAY_OFFICIAL_REPO.into(),
                platform: platform.clone(),
                current_version,
                page,
                per_page,
                has_next_page: has_next,
                from_cache: true,
                stale: true,
                cached_at: if cached_at > 0 {
                    cached_at
                } else {
                    meta.last_cached_at
                },
                rate_limited: fetch_err.rate_limited,
                retry_after_at: fetch_err.retry_after_at,
                github_error: Some(fetch_err.message),
                releases: cached,
            }
        }
    }
}

pub async fn fetch_release_by_tag_with_client(
    db: &Database,
    gh: &dyn GitHubClient,
    platform: &HostPlatform,
    tag: &str,
    force_refresh: bool,
) -> Result<(ReleaseSummary, bool, Option<String>, i64), (StatusCode, &'static str, String)> {
    let _ = ensure_schema(db);
    let clean_tag = validate_release_tag(tag)
        .map_err(|m| (StatusCode::BAD_REQUEST, "INVALID_RELEASE_TAG", m))?;
    let now = Utc::now().timestamp();

    if !force_refresh {
        if let Ok(Some(cached)) = get_cached_release_by_tag(db, &clean_tag, platform) {
            if (now - cached.cached_at) < RELEASE_CACHE_TTL_SECS {
                return Ok((cached, true, None, 0));
            }
        }
    }

    match gh.fetch_release_by_tag(&clean_tag).await {
        Ok(resp) => {
            let raw: GitHubReleaseRaw = serde_json::from_str(&resp.body).map_err(|e| {
                (
                    StatusCode::BAD_GATEWAY,
                    "GITHUB_PARSE_ERROR",
                    format!("解析官方 Release JSON 失败: {}", e),
                )
            })?;
            let summary = match_release_asset(&raw, platform, now);
            let _ = upsert_release_cache_row(db, &raw, &summary, 1, resp.rate_limit_reset_at);
            Ok((summary, false, None, resp.rate_limit_reset_at))
        }
        Err(err) => {
            if err.status_code == 404 {
                return Err((
                    StatusCode::NOT_FOUND,
                    "RELEASE_NOT_FOUND",
                    format!(
                        "未在官方 {} Releases 中找到版本 '{}'（仅支持已发布的 GitHub Release，不支持无发布资产的纯 Git Tag）",
                        XRAY_OFFICIAL_REPO, clean_tag
                    ),
                ));
            }
            if let Ok(Some(cached)) = get_cached_release_by_tag(db, &clean_tag, platform) {
                return Ok((cached, true, Some(err.message), err.retry_after_at));
            }
            let status = if err.rate_limited {
                StatusCode::TOO_MANY_REQUESTS
            } else {
                StatusCode::BAD_GATEWAY
            };
            Err((status, "GITHUB_FETCH_FAILED", err.message))
        }
    }
}

fn detect_current_running_version(cfg: &AppConfig) -> String {
    let statuses = get_core_statuses(cfg);
    if let Some(x) = statuses.into_iter().find(|s| s.service == "xray") {
        if x.active && x.pid > 0 {
            let norm = normalize_xray_version(&x.version);
            if !norm.is_empty() && norm.starts_with('v') {
                return norm;
            }
        }
    }
    "unknown".to_string()
}

// ---------------------------------------------------------------------------
// OPS-04 Background Auto-Deploy Engine (testable with injected deps)
// ---------------------------------------------------------------------------

struct StageTimer {
    timings: Map<String, Value>,
    stage_started: Instant,
    current_stage: String,
}

impl StageTimer {
    fn new(initial_stage: &str) -> Self {
        Self {
            timings: Map::new(),
            stage_started: Instant::now(),
            current_stage: initial_stage.to_string(),
        }
    }

    fn enter(&mut self, next_stage: &str) -> Value {
        let elapsed_ms = self.stage_started.elapsed().as_millis() as u64;
        self.timings
            .insert(format!("{}_ms", self.current_stage), json!(elapsed_ms));
        self.current_stage = next_stage.to_string();
        self.stage_started = Instant::now();
        Value::Object(self.timings.clone())
    }

    fn finish(&mut self) -> Value {
        let elapsed_ms = self.stage_started.elapsed().as_millis() as u64;
        self.timings
            .insert(format!("{}_ms", self.current_stage), json!(elapsed_ms));
        Value::Object(self.timings.clone())
    }
}

fn record_upgrade_audit(
    db: &Database,
    task: &XrayUpgradeTask,
    action: &str,
    result: &str,
    stage_timings: &Value,
    health: &Value,
    detail_extra: Value,
) {
    let mut detail = json!({
        "task_id": task.task_id,
        "kind": task.kind,
        "repo": task.repo,
        "from_version": task.from_version,
        "target_tag": task.target_tag,
        "release_id": task.release_id,
        "asset_id": task.asset_id,
        "asset_name": task.asset_name,
        "expected_sha256": task.expected_sha256,
        "actual_sha256": task.actual_sha256,
        "platform": task.platform,
        "stage_timings": stage_timings,
        "health_check": sanitize_json_value(health),
    });
    if let (Some(dst), Some(src)) = (detail.as_object_mut(), detail_extra.as_object()) {
        for (k, v) in src {
            dst.insert(k.clone(), sanitize_json_value(v));
        }
    }
    let _ = db.append_audit_log(
        &task.actor,
        action,
        "xray_core",
        &task.target_tag,
        result,
        &task.request_id,
        0,
        &detail.to_string(),
    );
}

fn resolve_xray_probe_url(db: &Database) -> String {
    if let Ok(Some(raw)) = db.get_setting("xray_probe_url") {
        let u = raw.trim();
        if !u.is_empty()
            && u.len() <= 512
            && (u.starts_with("https://") || u.starts_with("http://"))
            && !u.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return u.to_string();
        }
    }
    DEFAULT_XRAY_PROBE_URL.to_string()
}

fn probe_marker_path(cfg: &AppConfig, task_id: &str) -> PathBuf {
    Path::new(&cfg.data_dir)
        .join("xray-staging")
        .join(format!("probe-{}.json", task_id))
}

fn probe_clean_backup_path(cfg: &AppConfig, task_id: &str) -> PathBuf {
    Path::new(&cfg.data_dir)
        .join("xray-staging")
        .join(format!("probe-{}.clean.json", task_id))
}

fn strip_probe_clients_from_config(cfg_val: &mut Value) -> bool {
    let mut removed = false;
    let Some(inbounds) = cfg_val.get_mut("inbounds").and_then(|v| v.as_array_mut()) else {
        return false;
    };
    for ib in inbounds.iter_mut() {
        if let Some(clients) = ib
            .get_mut("settings")
            .and_then(|s| s.get_mut("clients"))
            .and_then(|c| c.as_array_mut())
        {
            let before = clients.len();
            clients.retain(|c| {
                let email = c.get("email").and_then(|v| v.as_str()).unwrap_or("");
                !email.trim().starts_with(PROBE_EMAIL_PREFIX)
            });
            if clients.len() != before {
                removed = true;
            }
        }
    }
    removed
}

fn build_proxy_probe_request(
    cfg: &AppConfig,
    db: &Database,
    task_id: &str,
    inbounds: &[Inbound],
    clean_cfg_val: &Value,
    asset_dir: &Path,
) -> Result<Option<(ProxyProbeRequest, Value)>, String> {
    let Some(ib) = inbounds
        .iter()
        .find(|i| i.enabled && i.protocol == "vless-reality")
    else {
        return Ok(None);
    };

    let s: Value = serde_json::from_str(&ib.settings_json).unwrap_or_else(|_| json!({}));
    let server_name = s
        .get("server_name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or(&cfg.public_host)
        .to_string();
    let short_id = s
        .get("short_ids")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.first())
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let fingerprint = s
        .get("fingerprint")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or("chrome")
        .to_string();
    let mut public_key = s
        .get("public_key")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    if public_key.is_empty() && !cfg.dry_run {
        if let Some(priv_k) = s
            .get("private_key")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            if let Ok(derived) = crate::validate::derive_reality_public_key(&cfg.xray_bin, priv_k) {
                public_key = derived;
            }
        }
    }

    let listen_trim = ib.listen.trim();
    let connect_host = if listen_trim.is_empty() || listen_trim == "0.0.0.0" || listen_trim == "::" {
        "127.0.0.1".to_string()
    } else {
        listen_trim.to_string()
    };

    let mut probe_cfg_val = clean_cfg_val.clone();
    let probe_email = format!("{}{}", PROBE_EMAIL_PREFIX, task_id);
    let probe_uuid = Uuid::new_v4().to_string();
    let mut probe_flow = "xtls-rprx-vision".to_string();

    let Some(xray_ibs) = probe_cfg_val.get_mut("inbounds").and_then(|v| v.as_array_mut()) else {
        return Err("渲染后的 Xray 配置缺少 inbounds 数组".to_string());
    };
    let mut injected = false;
    for xib in xray_ibs.iter_mut() {
        let tag = xib.get("tag").and_then(|v| v.as_str()).unwrap_or("");
        let proto = xib.get("protocol").and_then(|v| v.as_str()).unwrap_or("");
        if proto == "vless" && tag == ib.tag {
            if let Some(clients) = xib
                .get_mut("settings")
                .and_then(|st| st.get_mut("clients"))
                .and_then(|c| c.as_array_mut())
            {
                if let Some(first_flow) = clients
                    .first()
                    .and_then(|c| c.get("flow"))
                    .and_then(|f| f.as_str())
                {
                    probe_flow = first_flow.to_string();
                }
                let mut probe_client = json!({
                    "id": probe_uuid,
                    "email": probe_email,
                    "level": 0
                });
                if !probe_flow.is_empty() {
                    probe_client["flow"] = json!(probe_flow);
                }
                clients.push(probe_client);
                injected = true;
                break;
            }
        }
    }
    if !injected {
        return Ok(None);
    }

    let probe_url = resolve_xray_probe_url(db);
    Ok(Some((
        ProxyProbeRequest {
            task_id: task_id.to_string(),
            probe_email,
            probe_uuid,
            probe_flow,
            inbound_tag: ib.tag.clone(),
            connect_host,
            port: ib.port,
            server_name,
            public_key,
            short_id,
            fingerprint,
            probe_url,
            asset_dir: asset_dir.to_path_buf(),
        },
        probe_cfg_val,
    )))
}

fn verify_geo_hashes_match_on_disk(
    live_asset_dir: &Path,
    staged_asset_dir: &Path,
    expected_geo_hashes: &BTreeMap<String, String>,
) -> Result<(), String> {
    for (dat, exp_sha) in expected_geo_hashes {
        let live_path = live_asset_dir.join(dat);
        let staged_path = staged_asset_dir.join(dat);
        let check_path = if live_path.exists() {
            live_path
        } else if staged_path.exists() {
            staged_path
        } else {
            return Err(format!("已校验的 Geo 资源 {} 在目标目录缺失", dat));
        };
        let actual = sha256_file(&check_path)?;
        if actual != *exp_sha {
            return Err(format!(
                "Geo 资源 {} SHA-256 校验不匹配（期望 {}，实际 {}）",
                check_path.display(),
                exp_sha,
                actual
            ));
        }
    }
    Ok(())
}

fn install_geo_assets_atomically(
    src_dir: &Path,
    dst_dir: &Path,
    expected_hashes: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, Option<Vec<u8>>>, (String, BTreeMap<String, Option<Vec<u8>>>)> {
    let mut prev_bytes: BTreeMap<String, Option<Vec<u8>>> = BTreeMap::new();
    for (dat, exp_sha) in expected_hashes {
        let src_path = src_dir.join(dat);
        if !src_path.exists() {
            continue;
        }
        let bytes = match fs::read(&src_path) {
            Ok(b) => b,
            Err(e) => {
                return Err((
                    format!("读取 Geo 资源 {} 失败: {}", src_path.display(), e),
                    prev_bytes,
                ));
            }
        };
        if sha256_bytes(&bytes) != *exp_sha {
            return Err((
                format!("暂存 Geo 资源 {} SHA-256 与已校验摘要不一致", src_path.display()),
                prev_bytes,
            ));
        }
        let dst_path = dst_dir.join(dat);
        prev_bytes.insert(dat.clone(), fs::read(&dst_path).ok());
        if let Err(e) = write_file_atomic_with_mode(&dst_path, &bytes, 0o644) {
            return Err((
                format!("写入 Geo 资源 {} 失败: {}", dst_path.display(), e),
                prev_bytes,
            ));
        }
        match sha256_file(&dst_path) {
            Ok(actual) if actual == *exp_sha => {}
            Ok(actual) => {
                return Err((
                    format!(
                        "目标 Geo 资源 {} 写入后摘要不一致 (期望 {}, 实际 {})",
                        dst_path.display(),
                        exp_sha,
                        actual
                    ),
                    prev_bytes,
                ));
            }
            Err(e) => {
                return Err((
                    format!("校验目标 Geo 资源 {} 失败: {}", dst_path.display(), e),
                    prev_bytes,
                ));
            }
        }
    }
    Ok(prev_bytes)
}

fn restore_geo_assets(dst_dir: &Path, prev_bytes: &BTreeMap<String, Option<Vec<u8>>>) -> bool {
    let mut all_ok = true;
    for (dat, old_opt) in prev_bytes {
        let dst_path = dst_dir.join(dat);
        match old_opt {
            Some(old) => {
                if write_file_atomic_with_mode(&dst_path, old, 0o644).is_err() {
                    all_ok = false;
                }
            }
            None => {
                if dst_path.exists() && fs::remove_file(&dst_path).is_err() {
                    all_ok = false;
                }
            }
        }
    }
    all_ok
}

fn empty_failed_report(expected_tag: &str, detail: &str) -> HealthCheckReport {
    HealthCheckReport {
        ok: false,
        expected_tag: normalize_xray_version(expected_tag),
        actual_version: String::new(),
        version_matched: false,
        exe_matches_disk: false,
        binary_sha256_ok: false,
        config_sha256_ok: false,
        service_active: false,
        pid: 0,
        stats_api_reachable: false,
        sys_stats_ok: false,
        stats_query_ok: false,
        inbounds_checked: 0,
        failed_ports: Vec::new(),
        proxy_probe_ok: false,
        proxy_probe_status: "core_auth_failed".into(),
        proxy_probe_detail: detail.to_string(),
        probe_identity_cleaned: true,
        checked_at: Utc::now().timestamp(),
        detail: detail.to_string(),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn verify_switched_xray_with_probe(
    cfg: &AppConfig,
    db: &Database,
    coordinator: &ApplyCoordinator,
    runtime: &dyn SystemRuntime,
    task_id: &str,
    expected_tag: &str,
    expected_bin_sha: &str,
    expected_geo_hashes: &BTreeMap<String, String>,
    clean_cfg_val: &Value,
    clean_cfg_pretty: &str,
    clean_cfg_sha: &str,
    inbounds: &[Inbound],
    asset_dir: &Path,
) -> Result<HealthCheckReport, (HealthCheckReport, String, bool)> {
    let mut base_report = match runtime.health_check(cfg, expected_tag, inbounds).await {
        Ok(r) => r,
        Err(e) => {
            return Err((empty_failed_report(expected_tag, &e), e, false));
        }
    };

    // Enforce binary SHA-256, /proc/{pid}/exe match, clean config SHA-256, and geo resource digests
    let (bin_sha_ok, cfg_sha_ok, sha_detail) = match runtime.verify_running_binary_and_config_sha256(
        cfg,
        base_report.pid,
        expected_bin_sha,
        clean_cfg_sha,
    ) {
        Ok(v) => v,
        Err(e) => {
            base_report.ok = false;
            base_report.detail = format!("摘要校验失败: {}", e);
            return Err((base_report, e, false));
        }
    };
    base_report.binary_sha256_ok = bin_sha_ok;
    base_report.config_sha256_ok = cfg_sha_ok;

    if !cfg.dry_run {
        if let Err(e) = verify_geo_hashes_match_on_disk(
            &runtime.live_xray_asset_dir(cfg),
            asset_dir,
            expected_geo_hashes,
        ) {
            base_report.ok = false;
            base_report.detail = e.clone();
            return Err((base_report, e, false));
        }
    }

    if !bin_sha_ok || !cfg_sha_ok {
        let msg = format!("二进制或配置 SHA-256 一致性校验失败: {}", sha_detail);
        base_report.ok = false;
        base_report.detail = msg.clone();
        return Err((base_report, msg, false));
    }

    // Build ephemeral VLESS REALITY probe identity (never inserted into users/clients DB!)
    let probe_opt = match build_proxy_probe_request(
        cfg,
        db,
        task_id,
        inbounds,
        clean_cfg_val,
        asset_dir,
    ) {
        Ok(v) => v,
        Err(e) => {
            base_report.ok = false;
            base_report.proxy_probe_ok = false;
            base_report.proxy_probe_status = "core_auth_failed".into();
            base_report.proxy_probe_detail = e.clone();
            base_report.probe_identity_cleaned = true;
            base_report.detail = e.clone();
            return Err((base_report, e, false));
        }
    };

    let Some((probe_req, probe_cfg_val)) = probe_opt else {
        base_report.proxy_probe_ok = true;
        base_report.proxy_probe_status = "skipped_no_vless_inbound".into();
        base_report.proxy_probe_detail =
            "当前无已启用的 VLESS REALITY 入站，跳过代理端到端探针".into();
        base_report.probe_identity_cleaned = true;
        base_report.ok = base_report.ok && bin_sha_ok && cfg_sha_ok;
        return Ok(base_report);
    };

    let marker_path = probe_marker_path(cfg, task_id);
    let clean_backup_path = probe_clean_backup_path(cfg, task_id);
    let marker = ProbeLifecycleMarker {
        task_id: task_id.to_string(),
        active: true,
        probe_email: probe_req.probe_email.clone(),
        inbound_tag: probe_req.inbound_tag.clone(),
        clean_config_sha256: clean_cfg_sha.to_string(),
        xray_config_path: cfg.xray_config_path.clone(),
        created_at: Utc::now().timestamp(),
    };
    if let Ok(marker_bytes) = serde_json::to_vec_pretty(&marker) {
        if let Err(e) = write_private_file_atomic(&marker_path, &marker_bytes) {
            base_report.ok = false;
            base_report.proxy_probe_ok = false;
            base_report.proxy_probe_status = "core_auth_failed".into();
            base_report.proxy_probe_detail = format!("持久化探针状态失败: {}", e);
            base_report.probe_identity_cleaned = true;
            return Err((base_report, e, false));
        }
    }
    let _ = write_private_file_atomic(&clean_backup_path, clean_cfg_pretty.as_bytes());

    let mut injected_live = false;
    let outcome = if !cfg.dry_run {
        let probe_cfg_pretty = match serde_json::to_string_pretty(&probe_cfg_val) {
            Ok(s) => s,
            Err(e) => {
                let _ = fs::remove_file(&marker_path);
                let _ = fs::remove_file(&clean_backup_path);
                let msg = format!("序列化探针配置失败: {}", e);
                base_report.ok = false;
                base_report.proxy_probe_ok = false;
                base_report.proxy_probe_status = "core_auth_failed".into();
                base_report.proxy_probe_detail = msg.clone();
                base_report.probe_identity_cleaned = true;
                return Err((base_report, msg, false));
            }
        };

        let config_path = Path::new(&cfg.xray_config_path);
        match write_private_file_atomic(config_path, probe_cfg_pretty.as_bytes()) {
            Ok(()) => {
                injected_live = true;
                if let Err(re) = runtime.restart_xray(cfg, db, coordinator).await {
                    ProxyProbeOutcome {
                        ok: false,
                        status: "core_auth_failed".into(),
                        detail: format!("注入临时探针后重载 Xray 失败: {}", re),
                        direct_target_ok: None,
                    }
                } else {
                    runtime.verify_vless_reality_proxy(cfg, &probe_req).await
                }
            }
            Err(we) => ProxyProbeOutcome {
                ok: false,
                status: "core_auth_failed".into(),
                detail: format!("写入临时探针配置失败: {}", we),
                direct_target_ok: None,
            },
        }
    } else {
        runtime.verify_vless_reality_proxy(cfg, &probe_req).await
    };

    // ALWAYS restore clean config (removing __np_probe_*) and reload Xray regardless of probe outcome!
    let mut cleaned_ok = true;
    let mut cleanup_err = String::new();
    if !cfg.dry_run && injected_live {
        let config_path = Path::new(&cfg.xray_config_path);
        if let Err(e) = write_private_file_atomic(config_path, clean_cfg_pretty.as_bytes()) {
            cleaned_ok = false;
            cleanup_err = format!("恢复洁净配置失败: {}", e);
        } else if let Err(e) = runtime.restart_xray(cfg, db, coordinator).await {
            cleaned_ok = false;
            cleanup_err = format!("恢复洁净配置后重载 Xray 失败: {}", e);
        } else {
            let clean_sha_ok = sha256_file(config_path)
                .map(|s| s == clean_cfg_sha)
                .unwrap_or(false);
            let still_has_probe = fs::read_to_string(config_path)
                .map(|txt| txt.contains(PROBE_EMAIL_PREFIX))
                .unwrap_or(true);
            if !clean_sha_ok || still_has_probe {
                cleaned_ok = false;
                cleanup_err = "洁净配置恢复后仍存在残留探针或摘要不匹配".into();
            }
        }
    }
    if cleaned_ok {
        let _ = fs::remove_file(&marker_path);
        let _ = fs::remove_file(&clean_backup_path);
    }

    // Re-verify running process + clean config SHA-256 after probe cleanup
    let mut final_report = if cleaned_ok {
        match runtime.health_check(cfg, expected_tag, inbounds).await {
            Ok(r) => r,
            Err(e) => {
                let mut r = base_report;
                r.ok = false;
                r.detail = e;
                r
            }
        }
    } else {
        let mut r = base_report;
        r.ok = false;
        r
    };

    let (post_bin_ok, post_cfg_ok, _) = runtime
        .verify_running_binary_and_config_sha256(cfg, final_report.pid, expected_bin_sha, clean_cfg_sha)
        .unwrap_or((false, false, String::new()));

    final_report.binary_sha256_ok = post_bin_ok && final_report.exe_matches_disk;
    final_report.config_sha256_ok = post_cfg_ok && cleaned_ok;
    final_report.proxy_probe_ok = outcome.ok;
    final_report.proxy_probe_status = outcome.status.clone();
    final_report.proxy_probe_detail = if cleaned_ok {
        outcome.detail.clone()
    } else {
        format!("{} (探针清理失败: {})", outcome.detail, cleanup_err)
    };
    final_report.probe_identity_cleaned = cleaned_ok;

    let base_healthy = final_report.version_matched
        && final_report.exe_matches_disk
        && final_report.binary_sha256_ok
        && final_report.config_sha256_ok
        && final_report.service_active
        && final_report.pid > 0
        && final_report.stats_api_reachable
        && final_report.sys_stats_ok
        && final_report.stats_query_ok
        && final_report.failed_ports.is_empty();

    final_report.ok = base_healthy && final_report.proxy_probe_ok && final_report.probe_identity_cleaned;

    if final_report.ok {
        final_report.detail = format!(
            "运行进程、二进制/配置 SHA-256、StatsService 与 VLESS REALITY 端到端探针 ({}) 全部校验通过，临时探针已清理",
            final_report.proxy_probe_status
        );
        Ok(final_report)
    } else {
        let err_msg = if !cleaned_ok {
            format!("临时探针清理失败: {}", cleanup_err)
        } else if !outcome.ok {
            format!(
                "VLESS REALITY 端到端代理验证未通过 [{}]: {}",
                outcome.status, outcome.detail
            )
        } else {
            format!("探针清理后运行健康校验未通过: {}", final_report.detail)
        };
        final_report.detail = err_msg.clone();
        let target_unreachable_only =
            base_healthy && cleaned_ok && !outcome.ok && outcome.status == "target_unreachable";
        Err((final_report, err_msg, target_unreachable_only))
    }
}

async fn cleanup_residual_probes(
    cfg: &AppConfig,
    db: &Database,
    coordinator: Option<&ApplyCoordinator>,
    runtime: &dyn SystemRuntime,
) -> Result<usize, String> {
    let staging_root = Path::new(&cfg.data_dir).join("xray-staging");
    let mut marker_paths: Vec<PathBuf> = Vec::new();
    let mut clean_backup_paths: Vec<PathBuf> = Vec::new();
    let mut client_cfg_paths: Vec<PathBuf> = Vec::new();

    if let Ok(entries) = fs::read_dir(&staging_root) {
        for ent in entries.flatten() {
            let name = ent.file_name().to_string_lossy().into_owned();
            if name.starts_with("probe-client-") && name.ends_with(".json") {
                client_cfg_paths.push(ent.path());
            } else if name.starts_with("probe-") && name.ends_with(".clean.json") {
                clean_backup_paths.push(ent.path());
            } else if name.starts_with("probe-") && name.ends_with(".json") {
                marker_paths.push(ent.path());
            }
        }
    }

    let config_path = Path::new(&cfg.xray_config_path);
    let live_has_probe = if !cfg.dry_run && config_path.exists() {
        fs::read_to_string(config_path)
            .map(|txt| txt.contains(PROBE_EMAIL_PREFIX))
            .unwrap_or(false)
    } else {
        false
    };

    if marker_paths.is_empty()
        && clean_backup_paths.is_empty()
        && client_cfg_paths.is_empty()
        && !live_has_probe
    {
        return Ok(0);
    }

    let _coord_guard = match coordinator {
        Some(c) => Some(c.acquire().await),
        None => None,
    };

    let mut cleaned_count = marker_paths.len();
    for p in &client_cfg_paths {
        let _ = fs::remove_file(p);
    }

    if !cfg.dry_run && (live_has_probe || !marker_paths.is_empty()) {
        // Restore authoritative clean config from DB snapshot (or strip __np_probe_* from live config)
        let clean_bytes_opt: Option<Vec<u8>> = if let Ok((clean_val, _)) =
            render_current_xray_snapshot_from_db(cfg, db)
        {
            serde_json::to_vec_pretty(&clean_val).ok()
        } else if config_path.exists() {
            fs::read_to_string(config_path)
                .ok()
                .and_then(|txt| serde_json::from_str::<Value>(&txt).ok())
                .map(|mut v| {
                    strip_probe_clients_from_config(&mut v);
                    serde_json::to_vec_pretty(&v).unwrap_or_default()
                })
        } else {
            None
        };

        if let Some(clean_bytes) = clean_bytes_opt {
            if live_has_probe || config_path.exists() {
                write_private_file_atomic(config_path, &clean_bytes)?;
                if let Some(c) = coordinator {
                    let _ = runtime.restart_xray(cfg, db, c).await;
                }
                if fs::read_to_string(config_path)
                    .map(|t| t.contains(PROBE_EMAIL_PREFIX))
                    .unwrap_or(false)
                {
                    return Err("清理残留探针身份失败：配置文件仍包含 __np_probe_".into());
                }
            }
        }
        if live_has_probe && cleaned_count == 0 {
            cleaned_count = 1;
        }
    }

    for p in &marker_paths {
        let _ = fs::remove_file(p);
    }
    for p in &clean_backup_paths {
        let _ = fs::remove_file(p);
    }

    Ok(cleaned_count)
}

pub async fn execute_deploy_task_with_deps(
    cfg: Arc<AppConfig>,
    db: Database,
    coordinator: ApplyCoordinator,
    task_id: String,
    gh: Arc<dyn GitHubClient>,
    runtime: Arc<dyn SystemRuntime>,
) {
    let cancel_flag = register_cancel_flag(&task_id);
    let staging_dir = Path::new(&cfg.data_dir)
        .join("xray-staging")
        .join(&task_id);

    let res = run_deploy_pipeline(
        &cfg,
        &db,
        &coordinator,
        &task_id,
        gh.as_ref(),
        runtime.as_ref(),
        &cancel_flag,
        &staging_dir,
    )
    .await;

    let _ = fs::remove_dir_all(&staging_dir);
    unregister_cancel_flag(&task_id);

    if let Err(unexpected) = res {
        let _ = db.raise_alert(
            XRAY_UPGRADE_ALERT_KEY,
            "critical",
            "xray_upgrade",
            &format!("Xray 升级任务 {} 异常失败: {}", task_id, unexpected),
        );
        if let Ok(Some(task)) = get_task(&db, &task_id) {
            if !is_terminal_status(&task.status) {
                let _ = finish_task_record(
                    &db,
                    &task_id,
                    "failed",
                    &task.stage_timings,
                    &task.health_check,
                    &unexpected,
                    "",
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_deploy_pipeline(
    cfg: &AppConfig,
    db: &Database,
    coordinator: &ApplyCoordinator,
    task_id: &str,
    gh: &dyn GitHubClient,
    runtime: &dyn SystemRuntime,
    cancel_flag: &AtomicBool,
    staging_dir: &Path,
) -> Result<(), String> {
    let mut task = get_task(db, task_id)?
        .ok_or_else(|| format!("任务 {} 不存在", task_id))?;
    let mut timer = StageTimer::new("queued");
    let platform = runtime.host_platform();

    let fail_pre_switch = |timer: &mut StageTimer, task: &XrayUpgradeTask, code: &str, msg: &str| {
        let t = timer.finish();
        let _ = db.raise_alert(
            XRAY_UPGRADE_ALERT_KEY,
            "critical",
            "xray_upgrade",
            &format!("Xray 升级至 {} 失败: {}", task.target_tag, msg),
        );
        let _ = finish_task_record_with_code(db, task_id, "failed", &t, &json!({}), code, msg, "");
        record_upgrade_audit(
            db,
            task,
            "xray_upgrade_failed",
            "failed",
            &t,
            &json!({}),
            json!({"error": msg, "error_code": code}),
        );
    };

    // Helper closure for early cancellation before switch stage
    let abort_cancelled = |timer: &mut StageTimer, task: &XrayUpgradeTask| {
        let timings = timer.finish();
        let _ = finish_task_record(
            db,
            task_id,
            "cancelled",
            &timings,
            &json!({}),
            "管理员已取消升级任务（未触及当前运行核心）",
            "",
        );
        record_upgrade_audit(
            db,
            task,
            "xray_upgrade_cancelled",
            "cancelled",
            &timings,
            &json!({}),
            json!({}),
        );
    };

    if is_cancel_requested(db, task_id, cancel_flag) {
        abort_cancelled(&mut timer, &task);
        return Ok(());
    }

    // ---- Stage 1: Disk space check + Download ----
    let timings = timer.enter("downloading");
    update_task_status_and_timings(db, task_id, "downloading", &timings)?;

    let required_bytes = MIN_DISK_MARGIN_BYTES;
    match runtime.available_disk_bytes(Path::new(&cfg.data_dir)) {
        Ok(avail) if avail < required_bytes => {
            let msg = format!(
                "磁盘剩余空间不足：当前可用 {} MiB，升级至少需预留 {} MiB 安全裕量",
                avail / (1024 * 1024),
                required_bytes / (1024 * 1024)
            );
            fail_pre_switch(&mut timer, &task, "INSUFFICIENT_DISK_SPACE", &msg);
            return Ok(());
        }
        Err(e) => {
            let msg = format!("无法检查磁盘剩余空间，终止升级: {}", e);
            fail_pre_switch(&mut timer, &task, "DISK_CHECK_FAILED", &msg);
            return Ok(());
        }
        Ok(_) => {}
    }

    fs::create_dir_all(staging_dir)
        .map_err(|e| format!("创建暂存目录 {} 失败: {}", staging_dir.display(), e))?;
    let zip_path = staging_dir.join(&task.asset_name);

    if let Err(e) = gh
        .download_file(&task.download_url, &zip_path, MAX_DOWNLOAD_BYTES)
        .await
    {
        let msg = format!("下载官方资产 {} 失败: {}", task.asset_name, e);
        fail_pre_switch(&mut timer, &task, "DOWNLOAD_FAILED", &msg);
        return Ok(());
    }

    let dgst_text = if !task.dgst_url.is_empty() {
        let dgst_path = staging_dir.join(format!("{}.dgst", task.asset_name));
        match gh.download_file(&task.dgst_url, &dgst_path, MAX_DGST_BYTES).await {
            Ok(_) => fs::read_to_string(&dgst_path).ok(),
            Err(e) => {
                if !is_valid_sha256_hex(&task.expected_sha256) {
                    let msg = format!("下载官方校验文件 (.dgst) 失败且无 API 摘要回退: {}", e);
                    fail_pre_switch(&mut timer, &task, "DGST_DOWNLOAD_FAILED", &msg);
                    return Ok(());
                }
                None
            }
        }
    } else {
        None
    };

    if is_cancel_requested(db, task_id, cancel_flag) {
        abort_cancelled(&mut timer, &task);
        return Ok(());
    }

    // ---- Stage 2: Integrity verification (SHA-256 + safe ZIP extract + ELF + xray version) ----
    let timings = timer.enter("verifying");
    update_task_status_and_timings(db, task_id, "verifying", &timings)?;

    let expected_sha = match resolve_expected_sha256(
        if task.expected_sha256.is_empty() {
            None
        } else {
            Some(task.expected_sha256.as_str())
        },
        dgst_text.as_deref(),
    ) {
        Ok(s) => s,
        Err(e) => {
            fail_pre_switch(&mut timer, &task, "DIGEST_UNAVAILABLE", &e);
            return Ok(());
        }
    };

    let actual_zip_sha = sha256_file(&zip_path)?;
    task.expected_sha256 = expected_sha.clone();
    task.actual_sha256 = actual_zip_sha.clone();
    update_task_hashes(db, task_id, &expected_sha, &actual_zip_sha)?;

    if actual_zip_sha != expected_sha {
        let msg = format!(
            "SHA-256 完整性校验失败：期望 {}，实际 {}（已拦截，未修改当前核心）",
            expected_sha, actual_zip_sha
        );
        fail_pre_switch(&mut timer, &task, "SHA256_MISMATCH", &msg);
        return Ok(());
    }

    let version_dir = Path::new(&cfg.data_dir)
        .join("xray-versions")
        .join(&task.target_tag);
    let extract_stage_dir = staging_dir.join("extracted");

    let extracted = match runtime.extract_zip_safe(
        &zip_path,
        &extract_stage_dir,
        &ZipSafetyLimits::default(),
    ) {
        Ok(b) => b,
        Err(e) => {
            let msg = format!("安全解压归档失败: {}", e);
            fail_pre_switch(&mut timer, &task, "ZIP_EXTRACT_FAILED", &msg);
            return Ok(());
        }
    };

    if let Err(e) = crate::access_analytics::validate_core_candidate(cfg, &extracted.binary_path) {
        fail_pre_switch(&mut timer, &task, "ACCESS_COLLECTOR_REQUIRED", &e);
        return Ok(());
    }
    if let Err(e) = runtime.verify_elf(&extracted.binary_path, &platform) {
        fail_pre_switch(&mut timer, &task, "ELF_VERIFY_FAILED", &e);
        return Ok(());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&extracted.binary_path, fs::Permissions::from_mode(0o755));
    }

    let candidate_ver_output = match runtime.xray_version(&extracted.binary_path) {
        Ok(v) => v,
        Err(e) => {
            let msg = format!("候选二进制版本自检失败: {}", e);
            fail_pre_switch(&mut timer, &task, "VERSION_PROBE_FAILED", &msg);
            return Ok(());
        }
    };
    let candidate_norm_ver = normalize_xray_version(&candidate_ver_output);
    let target_norm_ver = normalize_xray_version(&task.target_tag);
    if !candidate_norm_ver.is_empty()
        && !target_norm_ver.is_empty()
        && !candidate_norm_ver.eq_ignore_ascii_case(&target_norm_ver)
    {
        let msg = format!(
            "候选二进制报告版本 ({}) 与选定 Release tag ({}) 不符，终止切换",
            candidate_norm_ver, target_norm_ver
        );
        fail_pre_switch(&mut timer, &task, "VERSION_MISMATCH", &msg);
        return Ok(());
    }

    if is_cancel_requested(db, task_id, cancel_flag) {
        abort_cancelled(&mut timer, &task);
        return Ok(());
    }

    // ---- Stage 3: Pre-switch config validation with candidate binary ----
    let timings = timer.enter("validating");
    update_task_status_and_timings(db, task_id, "validating", &timings)?;

    let (pre_cfg_val, _) = render_current_xray_snapshot_from_db(cfg, db)?;
    let pre_cfg_pretty = serde_json::to_string_pretty(&pre_cfg_val).map_err(|e| e.to_string())?;
    let pre_tmp_cfg =
        write_private_temp(&staging_dir.join("candidate-config.json"), pre_cfg_pretty.as_bytes())?;
    let pre_validate_res =
        runtime.validate_xray_config(&extracted.binary_path, &pre_tmp_cfg, &extracted.asset_dir);
    let _ = fs::remove_file(&pre_tmp_cfg);
    if let Err(e) = pre_validate_res {
        fail_pre_switch(&mut timer, &task, "CONFIG_VALIDATE_FAILED", &e);
        return Ok(());
    }

    // Promote candidate bundle into persistent version directory `{data_dir}/xray-versions/{tag}/`
    // Propagate ANY read/write error on binary OR geoip.dat/geosite.dat!
    if let Err(e) = fs::create_dir_all(&version_dir) {
        let msg = format!("创建版本目录 {} 失败: {}", version_dir.display(), e);
        fail_pre_switch(&mut timer, &task, "STAGING_DIR_ERROR", &msg);
        return Ok(());
    }
    let version_bin = version_dir.join("xray");
    if let Err(e) = atomic_copy_binary(&extracted.binary_path, &version_bin) {
        fail_pre_switch(&mut timer, &task, "STAGING_BINARY_COPY_FAILED", &e);
        return Ok(());
    }
    let candidate_bin_sha = sha256_file(&version_bin)?;

    let live_asset_dir = runtime.live_xray_asset_dir(cfg);
    let mut staged_geo_hashes = BTreeMap::new();
    for dat in ["geoip.dat", "geosite.dat"] {
        let src_extracted = extracted.asset_dir.join(dat);
        let src_live = live_asset_dir.join(dat);
        let src_opt = if src_extracted.exists() {
            Some(src_extracted)
        } else if src_live.exists() {
            Some(src_live)
        } else {
            None
        };
        if let Some(src) = src_opt {
            let bytes = match fs::read(&src) {
                Ok(b) => b,
                Err(e) => {
                    let msg = format!("读取 Geo 资源 {} 失败: {}", src.display(), e);
                    fail_pre_switch(&mut timer, &task, "GEO_READ_FAILED", &msg);
                    return Ok(());
                }
            };
            let src_sha = sha256_bytes(&bytes);
            let dst = version_dir.join(dat);
            if let Err(e) = write_file_atomic_with_mode(&dst, &bytes, 0o644) {
                let msg = format!("写入版本 Geo 资源 {} 失败: {}", dst.display(), e);
                fail_pre_switch(&mut timer, &task, "GEO_WRITE_FAILED", &msg);
                return Ok(());
            }
            let dst_sha = sha256_file(&dst)?;
            if dst_sha != src_sha {
                let msg = format!("暂存 Geo 资源 {} SHA-256 校验不一致", dst.display());
                fail_pre_switch(&mut timer, &task, "GEO_SHA256_MISMATCH", &msg);
                return Ok(());
            }
            staged_geo_hashes.insert(dat.to_string(), src_sha);
        }
    }

    // ---- Stage 4: Serialized Switch Phase (NON-CANCELLABLE once entered!) ----
    let _switch_guard = coordinator.acquire().await;

    // Final cancellation check right before crossing into non-cancellable switch phase
    if is_cancel_requested(db, task_id, cancel_flag) {
        abort_cancelled(&mut timer, &task);
        return Ok(());
    }

    let timings = timer.enter("switching");
    update_task_status_and_timings(db, task_id, "switching", &timings)?;

    // B09.3: Freeze authoritative DB snapshot INSIDE coordinator.acquire() barrier!
    let (latest_cfg_val, latest_snap) = render_current_xray_snapshot_from_db(cfg, db)?;
    let latest_inbounds = latest_snap.inbounds.clone();
    let latest_cfg_ver = latest_snap.prev_applied_version;
    let latest_cfg_pretty =
        serde_json::to_string_pretty(&latest_cfg_val).map_err(|e| e.to_string())?;
    let latest_cfg_sha = sha256_bytes(latest_cfg_pretty.as_bytes());

    let recheck_tmp =
        write_private_temp(&staging_dir.join("switch-config.json"), latest_cfg_pretty.as_bytes())?;
    let recheck_res = runtime.validate_xray_config(&version_bin, &recheck_tmp, &version_dir);
    let _ = fs::remove_file(&recheck_tmp);
    if let Err(e) = recheck_res {
        let msg = format!("切换前最新配置复检失败（未触及运行核心）: {}", e);
        fail_pre_switch(&mut timer, &task, "SWITCH_VALIDATE_FAILED", &msg);
        return Ok(());
    }

    // Verify candidate binary & staged geo asset SHA-256 + required geo assets INSIDE lock
    let current_cand_sha = sha256_file(&version_bin)?;
    if current_cand_sha != candidate_bin_sha {
        let msg = format!(
            "候选二进制 {} 摘要被篡改（期望 {}，实际 {}），终止切换",
            version_bin.display(),
            candidate_bin_sha,
            current_cand_sha
        );
        fail_pre_switch(&mut timer, &task, "CANDIDATE_SHA256_CHANGED", &msg);
        return Ok(());
    }
    if let Err(e) = verify_geo_hashes_match_on_disk(&version_dir, &version_dir, &staged_geo_hashes) {
        fail_pre_switch(&mut timer, &task, "GEO_SHA256_MISMATCH", &e);
        return Ok(());
    }
    let required_geo_hashes = match runtime.verify_required_geo_assets(
        cfg,
        &version_dir,
        &latest_cfg_pretty,
    ) {
        Ok(h) => h,
        Err(e) => {
            fail_pre_switch(&mut timer, &task, "GEO_ASSET_MISSING", &e);
            return Ok(());
        }
    };
    for (dat, sha) in required_geo_hashes {
        staged_geo_hashes.entry(dat).or_insert(sha);
    }

    // Archive current live binary into `xray_installed_versions` BEFORE touching it (offline rollback guarantee)
    let prev_version_rec = ensure_current_binary_archived(cfg, db, runtime)?;
    let prev_live_cfg_bytes = fs::read(&cfg.xray_config_path).ok();

    // Flush pending billable stats BEFORE stopping/restarting Xray (SPEC OPS-04 / CFG-03)
    runtime.flush_stats(cfg, db, coordinator).await;

    // Install geo assets + live config + binary atomically, failing/rolling back on ANY error (R09 fix!)
    let target_bin = Path::new(&cfg.xray_bin);
    let config_path = Path::new(&cfg.xray_config_path);
    let mut prev_geo_bytes: BTreeMap<String, Option<Vec<u8>>> = BTreeMap::new();

    if !cfg.dry_run {
        match install_geo_assets_atomically(&version_dir, &live_asset_dir, &staged_geo_hashes) {
            Ok(prev_geo) => {
                prev_geo_bytes = prev_geo;
            }
            Err((e, partial_prev)) => {
                let restored_geo = restore_geo_assets(&live_asset_dir, &partial_prev);
                let msg = format!("原子更新 Geo 资源失败（未重启核心）: {}", e);
                if restored_geo {
                    fail_pre_switch(&mut timer, &task, "GEO_INSTALL_FAILED", &msg);
                } else {
                    let t = timer.finish();
                    let _ = db.raise_alert(
                        XRAY_UPGRADE_ALERT_KEY,
                        "critical",
                        "xray_upgrade",
                        &msg,
                    );
                    finish_task_record_with_code(
                        db,
                        task_id,
                        "degraded",
                        &t,
                        &json!({}),
                        "GEO_INSTALL_DEGRADED",
                        &msg,
                        "Geo 资源写入与回退均失败",
                    )?;
                }
                return Ok(());
            }
        }

        // CRITICAL R09 FIX: ALWAYS propagate config write errors and NEVER restart old config on failure!
        if let Err(e) = write_private_file_atomic(config_path, latest_cfg_pretty.as_bytes()) {
            let _ = restore_geo_assets(&live_asset_dir, &prev_geo_bytes);
            let msg = format!(
                "写入新 Xray 配置文件 {} 失败（已拦截，未重启旧配置）: {}",
                config_path.display(),
                e
            );
            fail_pre_switch(&mut timer, &task, "CONFIG_WRITE_FAILED", &msg);
            return Ok(());
        }

        let actual_cfg_sha = sha256_file(config_path).unwrap_or_default();
        if actual_cfg_sha != latest_cfg_sha {
            let _ = restore_geo_assets(&live_asset_dir, &prev_geo_bytes);
            if let Some(ref old_cfg) = prev_live_cfg_bytes {
                let _ = write_private_file_atomic(config_path, old_cfg);
            }
            let msg = format!(
                "写入后 Xray 配置 {} SHA-256 校验不一致（期望 {}，实际 {}），已中止切换",
                config_path.display(),
                latest_cfg_sha,
                actual_cfg_sha
            );
            fail_pre_switch(&mut timer, &task, "CONFIG_SHA256_MISMATCH", &msg);
            return Ok(());
        }

        if let Err(e) = runtime.atomic_swap_binary(&version_bin, target_bin) {
            let cfg_restored = match prev_live_cfg_bytes {
                Some(ref old_cfg) => write_private_file_atomic(config_path, old_cfg).is_ok(),
                None => fs::remove_file(config_path).is_ok() || !config_path.exists(),
            };
            let geo_restored = restore_geo_assets(&live_asset_dir, &prev_geo_bytes);
            let msg = format!("原子替换 Xray 二进制失败: {}", e);
            if cfg_restored && geo_restored {
                fail_pre_switch(&mut timer, &task, "BINARY_SWAP_FAILED", &msg);
            } else {
                let t = timer.finish();
                let _ = db.raise_alert(XRAY_UPGRADE_ALERT_KEY, "critical", "xray_upgrade", &msg);
                finish_task_record_with_code(
                    db,
                    task_id,
                    "degraded",
                    &t,
                    &json!({}),
                    "BINARY_SWAP_DEGRADED",
                    &msg,
                    "二进制替换失败且配置文件回退部分异常",
                )?;
            }
            return Ok(());
        }
    } else if let Err(e) = runtime.atomic_swap_binary(&version_bin, target_bin) {
        let msg = format!("原子替换 Xray 二进制失败: {}", e);
        fail_pre_switch(&mut timer, &task, "BINARY_SWAP_FAILED", &msg);
        return Ok(());
    }

    // ---- Stage 5: Restart Xray ----
    let timings = timer.enter("restarting");
    update_task_status_and_timings(db, task_id, "restarting", &timings)?;

    let restart_res = runtime.restart_xray(cfg, db, coordinator).await;

    // ---- Stage 6: Full Health Check + Ephemeral VLESS REALITY Proxy Probe ----
    let timings = timer.enter("health_checking");
    update_task_status_and_timings(db, task_id, "health_checking", &timings)?;

    let check_res = match restart_res {
        Ok(()) => {
            verify_switched_xray_with_probe(
                cfg,
                db,
                coordinator,
                runtime,
                task_id,
                &task.target_tag,
                &candidate_bin_sha,
                &staged_geo_hashes,
                &latest_cfg_val,
                &latest_cfg_pretty,
                &latest_cfg_sha,
                &latest_inbounds,
                &version_dir,
            )
            .await
        }
        Err(e) => {
            let msg = format!("重启 Xray 服务失败: {}", e);
            Err((empty_failed_report(&task.target_tag, &msg), msg, false))
        }
    };

    match check_res {
        Ok(report) => {
            let now = Utc::now().timestamp();
            let installed_rec = InstalledXrayVersion {
                tag: task.target_tag.clone(),
                binary_path: version_bin.to_string_lossy().into_owned(),
                asset_dir: version_dir.to_string_lossy().into_owned(),
                sha256: candidate_bin_sha,
                asset_name: task.asset_name.clone(),
                version_output: candidate_ver_output,
                verified_at: now,
                config_version: latest_cfg_ver,
                config_snapshot_json: serde_json::to_string(&latest_cfg_val)
                    .unwrap_or_else(|_| "{}".into()),
                is_current: true,
                status: "verified".into(),
                installed_at: now,
                binary_exists: true,
                offline_rollback_ready: true,
            };
            let _ = upsert_installed_version(db, &installed_rec);
            prune_old_local_versions(db);

            let t = timer.finish();
            let health_val = serde_json::to_value(&report).unwrap_or_else(|_| json!({}));
            finish_task_record(db, task_id, "succeeded", &t, &health_val, "", "")?;
            let _ = db.resolve_alert(XRAY_UPGRADE_ALERT_KEY);
            let _ = db.resolve_alert("xray_upgrade_degraded");
            record_upgrade_audit(
                db,
                &task,
                "xray_upgrade_succeeded",
                "ok",
                &t,
                &health_val,
                json!({}),
            );
            Ok(())
        }
        Err((orig_report, orig_err, target_unreachable_only)) => {
            let orig_report_val = serde_json::to_value(&orig_report).unwrap_or_else(|_| json!({}));

            // B09.6: When core proxy/handshake/API/SHA are all verified healthy and ONLY external
            // probe target is unreachable, DO NOT falsely mark succeeded; surface clear reason &
            // manual retry/rollback guidance without pretending target outage is a binary failure.
            if target_unreachable_only {
                let rb_note = "核心服务、配置与 VLESS REALITY 本地握手均正常，但外部探针目标不可达；拒绝虚报升级成功，未自动回滚二进制，请检查外网或 kv_settings.xray_probe_url 后重试或手动离线回滚".to_string();
                let _ = db.raise_alert(
                    XRAY_UPGRADE_ALERT_KEY,
                    "critical",
                    "xray_upgrade",
                    &format!("Xray 升级至 {} 验证受阻（外部探针目标不可达）: {}", task.target_tag, orig_err),
                );
                let t = timer.finish();
                finish_task_record_with_code(
                    db,
                    task_id,
                    "degraded",
                    &t,
                    &orig_report_val,
                    "PROXY_TARGET_UNREACHABLE",
                    &orig_err,
                    &rb_note,
                )?;
                record_upgrade_audit(
                    db,
                    &task,
                    "xray_upgrade_target_unreachable",
                    "degraded",
                    &t,
                    &orig_report_val,
                    json!({"error": orig_err, "rollback_result": rb_note}),
                );
                return Ok(());
            }

            // ---- Automatic Rollback (SPEC OPS-05 / B09.6) ----
            let rb_timings = timer.enter("rolling_back");
            update_task_status_and_timings(db, task_id, "rolling_back", &rb_timings)?;

            let fallback = prev_version_rec
                .or_else(|| get_previous_verified_version(db, &task.target_tag).ok().flatten());

            let (final_status, err_code, rb_summary, rb_health_val) = match fallback {
                Some(prev) if Path::new(&prev.binary_path).exists() => {
                    let prev_bin = Path::new(&prev.binary_path);
                    let prev_bin_sha = if !prev.sha256.is_empty() {
                        prev.sha256.clone()
                    } else {
                        sha256_file(prev_bin).unwrap_or_default()
                    };
                    let prev_asset_dir = if !prev.asset_dir.is_empty() {
                        PathBuf::from(&prev.asset_dir)
                    } else {
                        prev_bin.parent().unwrap_or_else(|| Path::new(XRAY_DEFAULT_ASSET_DIR)).to_path_buf()
                    };

                    // Re-read current authoritative snapshot inside switch lock so rollback NEVER
                    // resurrects a revoked/disabled/expired/over-quota user or client (B09.7 / B13)
                    let rb_snap = db.read_apply_snapshot()?;
                    let rb_cur_val = render_xray_from_snapshot(cfg, &rb_snap);
                    let rb_cur_pretty =
                        serde_json::to_string_pretty(&rb_cur_val).map_err(|e| e.to_string())?;
                    let rb_tmp = write_private_temp(
                        &staging_dir.join("rb-cur.json"),
                        rb_cur_pretty.as_bytes(),
                    )?;
                    let cur_valid_for_prev =
                        runtime.validate_xray_config(prev_bin, &rb_tmp, &prev_asset_dir).is_ok();
                    let _ = fs::remove_file(&rb_tmp);

                    let rb_cfg_val_res = if cur_valid_for_prev {
                        Ok(rb_cur_val)
                    } else if let Some(saved_v) = prev_live_cfg_bytes
                        .as_deref()
                        .and_then(|b| serde_json::from_slice::<Value>(b).ok())
                        .or_else(|| serde_json::from_str::<Value>(&prev.config_snapshot_json).ok())
                        .filter(|v| v.get("inbounds").is_some())
                    {
                        reconcile_config_with_apply_snapshot(&saved_v, &rb_snap, Utc::now().timestamp())
                    } else {
                        Err("无兼容的回滚配置快照".to_string())
                    };

                    let swap_back = runtime.atomic_swap_binary(prev_bin, target_bin);
                    let geo_restore_ok = if !cfg.dry_run {
                        restore_geo_assets(&live_asset_dir, &prev_geo_bytes)
                    } else {
                        true
                    };

                    let cfg_restore_res = match rb_cfg_val_res {
                        Ok(ref val) => {
                            let pretty = serde_json::to_string_pretty(val).map_err(|e| e.to_string())?;
                            let sha = sha256_bytes(pretty.as_bytes());
                            if !cfg.dry_run {
                                write_private_file_atomic(config_path, pretty.as_bytes())
                                    .map(|_| (val.clone(), pretty, sha))
                            } else {
                                Ok((val.clone(), pretty, sha))
                            }
                        }
                        Err(e) => Err(e),
                    };

                    match (swap_back, geo_restore_ok, cfg_restore_res) {
                        (Ok(()), true, Ok((rb_val, rb_pretty, rb_sha))) => {
                            let rb_restart = runtime.restart_xray(cfg, db, coordinator).await;
                            let rb_geo_hashes = runtime
                                .verify_required_geo_assets(cfg, &prev_asset_dir, &rb_pretty)
                                .unwrap_or_default();
                            let rb_check = match rb_restart {
                                Ok(()) => {
                                    verify_switched_xray_with_probe(
                                        cfg,
                                        db,
                                        coordinator,
                                        runtime,
                                        &format!("{}-rb", task_id),
                                        &prev.tag,
                                        &prev_bin_sha,
                                        &rb_geo_hashes,
                                        &rb_val,
                                        &rb_pretty,
                                        &rb_sha,
                                        &rb_snap.inbounds,
                                        &prev_asset_dir,
                                    )
                                    .await
                                }
                                Err(re) => {
                                    Err((empty_failed_report(&prev.tag, &re), re, false))
                                }
                            };
                            match rb_check {
                                Ok(rb_rep) => {
                                    let _ = mark_current_installed_version(db, &prev.tag);
                                    let mut rb_val_json =
                                        serde_json::to_value(&rb_rep).unwrap_or_else(|_| json!({}));
                                    if let Some(obj) = rb_val_json.as_object_mut() {
                                        obj.insert(
                                            "candidate_probe_status".into(),
                                            json!(orig_report.proxy_probe_status),
                                        );
                                        obj.insert(
                                            "candidate_health_check".into(),
                                            orig_report_val.clone(),
                                        );
                                    }
                                    (
                                        "rolled_back",
                                        "XRAY_UPGRADE_ROLLED_BACK",
                                        format!("已自动回滚至上一验证可用版本 {} 且严格健康与代理探针校验通过", prev.tag),
                                        rb_val_json,
                                    )
                                }
                                Err((rb_fail_rep, rb_err, _)) => (
                                    "degraded",
                                    "XRAY_ROLLBACK_HEALTH_FAILED",
                                    format!("自动回滚至 {} 后严格验证失败: {}", prev.tag, rb_err),
                                    json!({
                                        "rollback_error": rb_err,
                                        "rollback_health_check": rb_fail_rep,
                                        "candidate_health_check": orig_report_val
                                    }),
                                ),
                            }
                        }
                        (Ok(()), false, _) => (
                            "degraded",
                            "XRAY_ROLLBACK_GEO_FAILED",
                            "二进制已回滚但恢复 Geo 资源文件失败".into(),
                            json!({"candidate_health_check": orig_report_val}),
                        ),
                        (Ok(()), true, Err(ce)) => (
                            "degraded",
                            "XRAY_ROLLBACK_CONFIG_FAILED",
                            format!("二进制已回滚但写入回滚配置失败: {}", ce),
                            json!({"candidate_health_check": orig_report_val}),
                        ),
                        (Err(e), _, _) => (
                            "degraded",
                            "XRAY_ROLLBACK_BINARY_FAILED",
                            format!("自动回滚替换原二进制 {} 失败: {}", prev.tag, e),
                            json!({"candidate_health_check": orig_report_val}),
                        ),
                    }
                }
                _ => (
                    "degraded",
                    "XRAY_NO_ROLLBACK_TARGET",
                    "本地未找到上一已验证可用版本，无法自动回滚，请人工介入".into(),
                    json!({"candidate_health_check": orig_report_val}),
                ),
            };

            let _ = db.raise_alert(
                XRAY_UPGRADE_ALERT_KEY,
                "critical",
                "xray_upgrade",
                &format!(
                    "Xray 升级至 {} 失败 ({})，状态={}：{}",
                    task.target_tag, orig_err, final_status, rb_summary
                ),
            );

            let t = timer.finish();
            finish_task_record_with_code(
                db,
                task_id,
                final_status,
                &t,
                &rb_health_val,
                err_code,
                &orig_err,
                &rb_summary,
            )?;
            record_upgrade_audit(
                db,
                &task,
                if final_status == "rolled_back" {
                    "xray_upgrade_auto_rolled_back"
                } else {
                    "xray_upgrade_degraded"
                },
                final_status,
                &t,
                &rb_health_val,
                json!({"error": orig_err, "rollback_result": rb_summary}),
            );
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// OPS-05 Offline Manual Rollback Engine
// ---------------------------------------------------------------------------

pub enum RollbackPrecheckOutcome {
    Ready {
        target_rec: InstalledXrayVersion,
        config_to_apply: Value,
        used_saved_config: bool,
    },
    IncompatibleConfig {
        validation_error: String,
        diff: Value,
        saved_config_version: i64,
        has_saved_config: bool,
    },
}

/// Pure local precheck for OPS-05 manual rollback (zero network access).
/// 1. Verifies local binary file exists and matches stored SHA-256.
/// 2. Always tries CURRENT live config first (from `read_apply_snapshot` + `render_xray_config_for_clients`).
/// 3. If incompatible and `use_saved_config == false`, returns sanitized diff + hint.
/// 4. If incompatible and `use_saved_config == true`, takes saved verified config snapshot AND
///    reconciles `clients` strictly against CURRENT authoritative DB client/user/grant/expiry/quota state!
pub fn precheck_offline_rollback(
    cfg: &AppConfig,
    db: &Database,
    runtime: &dyn SystemRuntime,
    target_tag: &str,
    use_saved_config: bool,
    saved_config_version: Option<i64>,
) -> Result<RollbackPrecheckOutcome, (StatusCode, &'static str, String)> {
    let clean_tag = validate_release_tag(target_tag)
        .map_err(|m| (StatusCode::BAD_REQUEST, "INVALID_RELEASE_TAG", m))?;
    let target_rec = get_installed_version(db, &clean_tag)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "DB_ERROR", e))?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                "LOCAL_VERSION_NOT_FOUND",
                format!("本地未记录可回滚版本 '{}'", clean_tag),
            )
        })?;

    let target_bin = Path::new(&target_rec.binary_path);
    crate::access_analytics::validate_core_candidate(cfg, target_bin)
        .map_err(|e| (StatusCode::CONFLICT, "ACCESS_COLLECTOR_REQUIRED", e))?;
    if !target_bin.exists() {
        return Err((
            StatusCode::CONFLICT,
            "LOCAL_BINARY_MISSING",
            format!(
                "版本 '{}' 的本地二进制产物已缺失 ({})，无法执行离线回滚",
                clean_tag, target_rec.binary_path
            ),
        ));
    }

    // Verify stored SHA-256 integrity of archived local binary
    if !target_rec.sha256.is_empty() {
        let actual_sha = sha256_file(target_bin)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "IO_ERROR", e))?;
        if actual_sha != target_rec.sha256 {
            return Err((
                StatusCode::CONFLICT,
                "LOCAL_BINARY_CORRUPTED",
                format!(
                    "本地存档版本 '{}' 二进制 SHA-256 校验不匹配（期望 {}，实际 {}），拒绝回滚",
                    clean_tag, target_rec.sha256, actual_sha
                ),
            ));
        }
    }

    let (current_cfg_val, snap) = render_current_xray_snapshot_from_db(cfg, db)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "DB_ERROR", e))?;

    let asset_dir = if !target_rec.asset_dir.is_empty() {
        PathBuf::from(&target_rec.asset_dir)
    } else {
        target_bin
            .parent()
            .unwrap_or_else(|| Path::new(XRAY_DEFAULT_ASSET_DIR))
            .to_path_buf()
    };

    let tmp_base = Path::new(&cfg.data_dir)
        .join("xray-staging")
        .join(format!("rb-precheck-{}.json", Uuid::new_v4().simple()));
    let cur_bytes = serde_json::to_vec_pretty(&current_cfg_val)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "JSON_ERROR", e.to_string()))?;
    let tmp_cur = write_private_temp(&tmp_base, &cur_bytes)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "IO_ERROR", e))?;
    let cur_test_res = runtime.validate_xray_config(target_bin, &tmp_cur, &asset_dir);
    let _ = fs::remove_file(&tmp_cur);

    if cur_test_res.is_ok() {
        return Ok(RollbackPrecheckOutcome::Ready {
            target_rec,
            config_to_apply: current_cfg_val,
            used_saved_config: false,
        });
    }

    let validation_error = cur_test_res.unwrap_err();

    // Load candidate saved verified config (explicit version if requested, else target_rec's snapshot)
    let saved_val_opt: Option<(Value, i64)> = if let Some(req_ver) = saved_config_version {
        db.list_config_versions(50)
            .ok()
            .and_then(|list| list.into_iter().find(|r| r.version == req_ver))
            .and_then(|r| {
                serde_json::from_str::<AppliedSnapshot>(&r.snapshot_json)
                    .ok()
                    .map(|hist_snap| {
                        let ex = load_acl_exceptions(db);
                        let cg = if hist_snap.clients.is_empty() && hist_snap.client_grants.is_empty()
                        {
                            None
                        } else {
                            Some(&hist_snap.client_grants)
                        };
                        let lg = if hist_snap.grants.is_empty() {
                            None
                        } else {
                            Some(&hist_snap.grants)
                        };
                        (
                            render_xray_config_for_clients(
                                cfg,
                                &hist_snap.inbounds,
                                &hist_snap.users,
                                &hist_snap.clients,
                                lg,
                                cg,
                                &ex,
                            ),
                            r.version,
                        )
                    })
            })
    } else {
        serde_json::from_str::<Value>(&target_rec.config_snapshot_json)
            .ok()
            .filter(|v| v.get("inbounds").is_some())
            .map(|v| (v, target_rec.config_version))
    };

    if !use_saved_config {
        let (diff, saved_ver, has_saved) = match saved_val_opt {
            Some((ref sv, ver)) => (compute_sanitized_config_diff(&current_cfg_val, sv), ver, true),
            None => (
                json!({"changed_count": 0, "changed_sections": [], "redacted": true}),
                0,
                false,
            ),
        };
        return Ok(RollbackPrecheckOutcome::IncompatibleConfig {
            validation_error,
            diff,
            saved_config_version: saved_ver,
            has_saved_config: has_saved,
        });
    }

    let (saved_cfg_val, _) = saved_val_opt.ok_or_else(|| {
        (
            StatusCode::CONFLICT,
            "NO_SAVED_CONFIG_AVAILABLE",
            format!(
                "当前配置与目标版本 '{}' 不兼容 ({})，且该版本无可用的已验证配置快照",
                clean_tag, validation_error
            ),
        )
    })?;

    // CRITICAL OPS-05 / B09.7 / B13 SECURITY INVARIANT:
    // Re-apply CURRENT DB user/client disable / delete / expire / quota / grant / rotated UUID state!
    let reconciled_cfg = reconcile_config_with_apply_snapshot(&saved_cfg_val, &snap, Utc::now().timestamp())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "RECONCILE_ERROR", e))?;

    let rec_bytes = serde_json::to_vec_pretty(&reconciled_cfg)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "JSON_ERROR", e.to_string()))?;
    let tmp_rec = write_private_temp(&tmp_base, &rec_bytes)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "IO_ERROR", e))?;
    let rec_test_res = runtime.validate_xray_config(target_bin, &tmp_rec, &asset_dir);
    let _ = fs::remove_file(&tmp_rec);

    if let Err(e) = rec_test_res {
        return Err((
            StatusCode::CONFLICT,
            "SAVED_CONFIG_ALSO_INCOMPATIBLE",
            format!("已保存配置在重核当前用户授权后仍无法通过目标核心校验: {}", e),
        ));
    }

    Ok(RollbackPrecheckOutcome::Ready {
        target_rec,
        config_to_apply: reconciled_cfg,
        used_saved_config: true,
    })
}

pub async fn execute_rollback_task_with_deps(
    cfg: Arc<AppConfig>,
    db: Database,
    coordinator: ApplyCoordinator,
    task_id: String,
    use_saved_config: bool,
    saved_config_version: Option<i64>,
    runtime: Arc<dyn SystemRuntime>,
) {
    let cancel_flag = register_cancel_flag(&task_id);
    let res = run_rollback_pipeline(
        &cfg,
        &db,
        &coordinator,
        &task_id,
        use_saved_config,
        saved_config_version,
        runtime.as_ref(),
        &cancel_flag,
    )
    .await;
    unregister_cancel_flag(&task_id);
    if let Err(e) = res {
        let _ = db.raise_alert(
            XRAY_UPGRADE_ALERT_KEY,
            "critical",
            "xray_upgrade",
            &format!("Xray 回滚任务 {} 异常失败: {}", task_id, e),
        );
        if let Ok(Some(task)) = get_task(&db, &task_id) {
            if !is_terminal_status(&task.status) {
                let _ = finish_task_record(
                    &db,
                    &task_id,
                    "degraded",
                    &task.stage_timings,
                    &task.health_check,
                    &e,
                    "回滚执行遇到未预期错误",
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_rollback_pipeline(
    cfg: &AppConfig,
    db: &Database,
    coordinator: &ApplyCoordinator,
    task_id: &str,
    use_saved_config: bool,
    saved_config_version: Option<i64>,
    runtime: &dyn SystemRuntime,
    cancel_flag: &AtomicBool,
) -> Result<(), String> {
    let task = get_task(db, task_id)?
        .ok_or_else(|| format!("回滚任务 {} 不存在", task_id))?;
    let mut timer = StageTimer::new("queued");

    if is_cancel_requested(db, task_id, cancel_flag) {
        let t = timer.finish();
        finish_task_record(db, task_id, "cancelled", &t, &json!({}), "管理员已取消回滚任务", "")?;
        return Ok(());
    }

    // Acquire serialized switch lock before re-validating latest DB state & swapping
    let _switch_guard = coordinator.acquire().await;

    let timings = timer.enter("validating");
    update_task_status_and_timings(db, task_id, "validating", &timings)?;

    let (target_rec, cfg_to_apply, used_saved) = match precheck_offline_rollback(
        cfg,
        db,
        runtime,
        &task.target_tag,
        use_saved_config,
        saved_config_version,
    ) {
        Ok(RollbackPrecheckOutcome::Ready {
            target_rec,
            config_to_apply,
            used_saved_config,
        }) => (target_rec, config_to_apply, used_saved_config),
        Ok(RollbackPrecheckOutcome::IncompatibleConfig {
            validation_error, ..
        }) => {
            let t = timer.finish();
            let _ = db.raise_alert(
                XRAY_UPGRADE_ALERT_KEY,
                "critical",
                "xray_upgrade",
                &format!("Xray 离线回滚至 {} 配置不兼容: {}", task.target_tag, validation_error),
            );
            finish_task_record_with_code(
                db,
                task_id,
                "failed",
                &t,
                &json!({}),
                "ROLLBACK_CONFIG_INCOMPATIBLE",
                &validation_error,
                "",
            )?;
            return Ok(());
        }
        Err((_, code, msg)) => {
            let t = timer.finish();
            let _ = db.raise_alert(
                XRAY_UPGRADE_ALERT_KEY,
                "critical",
                "xray_upgrade",
                &format!("Xray 离线回滚至 {} 预检失败: {}", task.target_tag, msg),
            );
            finish_task_record_with_code(db, task_id, "failed", &t, &json!({}), code, &msg, "")?;
            return Ok(());
        }
    };

    if is_cancel_requested(db, task_id, cancel_flag) {
        let t = timer.finish();
        finish_task_record(db, task_id, "cancelled", &t, &json!({}), "管理员已取消回滚任务", "")?;
        return Ok(());
    }

    let cfg_pretty = serde_json::to_string_pretty(&cfg_to_apply).map_err(|e| e.to_string())?;
    let cfg_sha = sha256_bytes(cfg_pretty.as_bytes());
    let target_src_bin = Path::new(&target_rec.binary_path);
    let target_bin_sha = if !target_rec.sha256.is_empty() {
        target_rec.sha256.clone()
    } else {
        sha256_file(target_src_bin)?
    };
    let version_asset_dir = if !target_rec.asset_dir.is_empty() {
        PathBuf::from(&target_rec.asset_dir)
    } else {
        target_src_bin
            .parent()
            .unwrap_or_else(|| Path::new(XRAY_DEFAULT_ASSET_DIR))
            .to_path_buf()
    };

    let geo_hashes = match runtime.verify_required_geo_assets(cfg, &version_asset_dir, &cfg_pretty) {
        Ok(h) => h,
        Err(e) => {
            let t = timer.finish();
            let _ = db.raise_alert(
                XRAY_UPGRADE_ALERT_KEY,
                "critical",
                "xray_upgrade",
                &format!("Xray 回滚至 {} 缺少必要 Geo 资源: {}", target_rec.tag, e),
            );
            finish_task_record_with_code(
                db,
                task_id,
                "failed",
                &t,
                &json!({}),
                "GEO_ASSET_MISSING",
                &e,
                "",
            )?;
            return Ok(());
        }
    };

    // Enter non-cancellable switch phase
    let timings = timer.enter("switching");
    update_task_status_and_timings(db, task_id, "switching", &timings)?;

    // Ensure current binary is archived if not yet recorded (still zero business backup!)
    let _ = ensure_current_binary_archived(cfg, db, runtime);
    runtime.flush_stats(cfg, db, coordinator).await;

    let target_bin = Path::new(&cfg.xray_bin);
    let config_path = Path::new(&cfg.xray_config_path);
    let live_asset_dir = runtime.live_xray_asset_dir(cfg);
    let prev_live_cfg_bytes = fs::read(config_path).ok();
    let mut prev_geo_bytes = BTreeMap::new();

    if !cfg.dry_run {
        match install_geo_assets_atomically(&version_asset_dir, &live_asset_dir, &geo_hashes) {
            Ok(prev) => prev_geo_bytes = prev,
            Err((e, partial)) => {
                let _ = restore_geo_assets(&live_asset_dir, &partial);
                let t = timer.finish();
                let _ = db.raise_alert(
                    XRAY_UPGRADE_ALERT_KEY,
                    "critical",
                    "xray_upgrade",
                    &format!("Xray 回滚至 {} 更新 Geo 资源失败: {}", target_rec.tag, e),
                );
                finish_task_record_with_code(
                    db,
                    task_id,
                    "failed",
                    &t,
                    &json!({}),
                    "GEO_INSTALL_FAILED",
                    &e,
                    "回滚写入 Geo 资源失败（未触及运行核心）",
                )?;
                return Ok(());
            }
        }

        // Write reconciled config BEFORE swapping binary or restarting (never ignore write errors!)
        if let Err(e) = write_private_file_atomic(config_path, cfg_pretty.as_bytes()) {
            let _ = restore_geo_assets(&live_asset_dir, &prev_geo_bytes);
            let t = timer.finish();
            let _ = db.raise_alert(
                XRAY_UPGRADE_ALERT_KEY,
                "critical",
                "xray_upgrade",
                &format!("Xray 回滚至 {} 写入配置失败: {}", target_rec.tag, e),
            );
            finish_task_record_with_code(
                db,
                task_id,
                "failed",
                &t,
                &json!({}),
                "CONFIG_WRITE_FAILED",
                &e,
                "回滚写入配置失败（已中止，未重启旧配置）",
            )?;
            return Ok(());
        }

        let written_cfg_sha = sha256_file(config_path).unwrap_or_default();
        if written_cfg_sha != cfg_sha {
            let _ = restore_geo_assets(&live_asset_dir, &prev_geo_bytes);
            if let Some(ref old) = prev_live_cfg_bytes {
                let _ = write_private_file_atomic(config_path, old);
            }
            let msg = format!(
                "回滚配置写入后 SHA-256 不一致（期望 {}，实际 {}）",
                cfg_sha, written_cfg_sha
            );
            let t = timer.finish();
            let _ = db.raise_alert(XRAY_UPGRADE_ALERT_KEY, "critical", "xray_upgrade", &msg);
            finish_task_record_with_code(
                db,
                task_id,
                "failed",
                &t,
                &json!({}),
                "CONFIG_SHA256_MISMATCH",
                &msg,
                "",
            )?;
            return Ok(());
        }
    }

    if let Err(e) = runtime.atomic_swap_binary(target_src_bin, target_bin) {
        if !cfg.dry_run {
            if let Some(ref old) = prev_live_cfg_bytes {
                let _ = write_private_file_atomic(config_path, old);
            }
            let _ = restore_geo_assets(&live_asset_dir, &prev_geo_bytes);
        }
        let t = timer.finish();
        let _ = db.raise_alert(
            XRAY_UPGRADE_ALERT_KEY,
            "critical",
            "xray_upgrade",
            &format!("Xray 回滚至 {} 替换二进制失败: {}", target_rec.tag, e),
        );
        finish_task_record_with_code(
            db,
            task_id,
            "degraded",
            &t,
            &json!({}),
            "BINARY_SWAP_FAILED",
            &e,
            "回滚替换二进制失败",
        )?;
        return Ok(());
    }

    let timings = timer.enter("restarting");
    update_task_status_and_timings(db, task_id, "restarting", &timings)?;

    let restart_res = runtime.restart_xray(cfg, db, coordinator).await;

    let timings = timer.enter("health_checking");
    update_task_status_and_timings(db, task_id, "health_checking", &timings)?;

    let inbounds = db.list_inbounds().unwrap_or_default();
    let health_res = match restart_res {
        Ok(()) => {
            verify_switched_xray_with_probe(
                cfg,
                db,
                coordinator,
                runtime,
                task_id,
                &target_rec.tag,
                &target_bin_sha,
                &geo_hashes,
                &cfg_to_apply,
                &cfg_pretty,
                &cfg_sha,
                &inbounds,
                &version_asset_dir,
            )
            .await
        }
        Err(e) => {
            let msg = format!("回滚后重启 Xray 失败: {}", e);
            Err((empty_failed_report(&target_rec.tag, &msg), msg, false))
        }
    };

    match health_res {
        Ok(report) => {
            let _ = mark_current_installed_version(db, &target_rec.tag);
            let _ = db.resolve_alert(XRAY_UPGRADE_ALERT_KEY);
            let _ = db.resolve_alert("xray_upgrade_degraded");
            let t = timer.finish();
            let health_val = serde_json::to_value(&report).unwrap_or_else(|_| json!({}));
            let rb_msg = if used_saved {
                format!(
                    "离线回滚至 {} 成功（已使用历史验证配置并按当前用户/客户端禁用/到期/配额/授权状态重核，且端到端探针校验通过）",
                    target_rec.tag
                )
            } else {
                format!(
                    "离线回滚至 {} 成功（沿用当前生效配置并通过严格健康与端到端代理验证）",
                    target_rec.tag
                )
            };
            finish_task_record(db, task_id, "succeeded", &t, &health_val, "", &rb_msg)?;
            record_upgrade_audit(
                db,
                &task,
                "xray_rollback_succeeded",
                "ok",
                &t,
                &health_val,
                json!({"used_saved_config": used_saved, "rollback_result": rb_msg}),
            );
            Ok(())
        }
        Err((report, e, target_unreachable_only)) => {
            let actual = if !report.actual_version.is_empty() {
                report.actual_version.clone()
            } else {
                runtime
                    .running_xray_version(cfg)
                    .map(|v| normalize_xray_version(&v))
                    .unwrap_or_else(|_| "unknown".into())
            };
            let _ = db.raise_alert(
                XRAY_UPGRADE_ALERT_KEY,
                "critical",
                "xray_upgrade",
                &format!(
                    "Xray 手动回滚至 {} 后严格验证失败（当前运行 {}）: {}",
                    target_rec.tag, actual, e
                ),
            );
            let t = timer.finish();
            let health_val = serde_json::to_value(&report).unwrap_or_else(|_| json!({"ok": false}));
            let err_code = if target_unreachable_only {
                "PROXY_TARGET_UNREACHABLE"
            } else {
                "XRAY_ROLLBACK_HEALTH_FAILED"
            };
            finish_task_record_with_code(
                db,
                task_id,
                "degraded",
                &t,
                &health_val,
                err_code,
                &e,
                &format!("回滚降级：当前运行版本 {}，请检查网络或日志并修复", actual),
            )?;
            record_upgrade_audit(
                db,
                &task,
                "xray_rollback_degraded",
                "degraded",
                &t,
                &health_val,
                json!({"error": e, "actual_version": actual, "error_code": err_code}),
            );
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// Startup recovery after NodePulse restart (SPEC OPS-04-B)
// ---------------------------------------------------------------------------

pub async fn recover_pending_tasks(
    cfg: Arc<AppConfig>,
    db: Database,
    coordinator: ApplyCoordinator,
) {
    let runtime: Arc<dyn SystemRuntime> = Arc::new(ProductionSystemRuntime);
    let _ = recover_pending_tasks_with_runtime(cfg, db, coordinator, runtime).await;
}

pub async fn recover_pending_tasks_with_runtime(
    cfg: Arc<AppConfig>,
    db: Database,
    coordinator: ApplyCoordinator,
    runtime: Arc<dyn SystemRuntime>,
) -> Vec<RecoveryAction> {
    let _ = ensure_schema(&db);
    // B09.5: Always detect & clean any leftover `__np_probe_*` identities and probe markers on startup!
    let _ = cleanup_residual_probes(&cfg, &db, Some(&coordinator), runtime.as_ref()).await;
    // Ensure currently installed Xray binary is registered in local rollback table
    let _ = ensure_current_binary_archived(&cfg, &db, runtime.as_ref());

    let pending = match list_non_terminal_tasks(&db) {
        Ok(list) => list,
        Err(_) => return Vec::new(),
    };

    let mut actions = Vec::new();
    let live_asset_dir = runtime.live_xray_asset_dir(&cfg);

    for task in pending {
        let staging_dir = Path::new(&cfg.data_dir)
            .join("xray-staging")
            .join(&task.task_id);
        let _ = fs::remove_dir_all(&staging_dir);

        let actual_ver = runtime
            .running_xray_version(&cfg)
            .map(|v| normalize_xray_version(&v))
            .unwrap_or_else(|_| "unknown".into());

        if is_cancellable_status(&task.status) {
            // Interrupted before switching — live binary was never modified
            let msg = format!(
                "NodePulse 重启导致前置阶段 ({}) 中断，当前运行版本 ({}) 未受影响",
                task.status, actual_ver
            );
            let _ = db.raise_alert(
                XRAY_UPGRADE_ALERT_KEY,
                "critical",
                "xray_upgrade",
                &msg,
            );
            let _ = finish_task_record(
                &db,
                &task.task_id,
                "failed",
                &task.stage_timings,
                &json!({"recovered_after_restart": true, "actual_version": actual_ver, "probe_identity_cleaned": true}),
                &msg,
                "",
            );
            actions.push(RecoveryAction {
                task_id: task.task_id,
                previous_status: task.status,
                new_status: "failed".into(),
                actual_version: actual_ver,
                note: msg,
            });
            continue;
        }

        // Interrupted during switching / restarting / health_checking / rolling_back:
        // Probe actual running state with full config + binary SHA-256 + proxy probe verification!
        let target_norm = normalize_xray_version(&task.target_tag);
        let from_norm = normalize_xray_version(&task.from_version);
        let (clean_cfg_val, snap) = match render_current_xray_snapshot_from_db(&cfg, &db) {
            Ok(v) => v,
            Err(_) => {
                let note = "NodePulse 重启恢复读取数据库快照失败".to_string();
                let _ = db.raise_alert(XRAY_UPGRADE_ALERT_KEY, "critical", "xray_upgrade", &note);
                let _ = finish_task_record(
                    &db,
                    &task.task_id,
                    "degraded",
                    &task.stage_timings,
                    &json!({"recovered_after_restart": true, "actual_version": actual_ver}),
                    &note,
                    "",
                );
                actions.push(RecoveryAction {
                    task_id: task.task_id,
                    previous_status: task.status,
                    new_status: "degraded".into(),
                    actual_version: actual_ver,
                    note,
                });
                continue;
            }
        };
        let clean_cfg_pretty = serde_json::to_string_pretty(&clean_cfg_val).unwrap_or_else(|_| "{}".into());
        let clean_cfg_sha = sha256_bytes(clean_cfg_pretty.as_bytes());
        let inbounds = snap.inbounds.clone();

        if actual_ver.eq_ignore_ascii_case(&target_norm) {
            let target_bin_sha = sha256_file(Path::new(&cfg.xray_bin)).unwrap_or_default();
            let geo_hashes = runtime
                .verify_required_geo_assets(&cfg, &live_asset_dir, &clean_cfg_pretty)
                .unwrap_or_default();
            let verify_res = verify_switched_xray_with_probe(
                &cfg,
                &db,
                &coordinator,
                runtime.as_ref(),
                &format!("{}-rec", task.task_id),
                &task.target_tag,
                &target_bin_sha,
                &geo_hashes,
                &clean_cfg_val,
                &clean_cfg_pretty,
                &clean_cfg_sha,
                &inbounds,
                &live_asset_dir,
            )
            .await;

            match verify_res {
                Ok(report) => {
                    let _ = mark_current_installed_version(&db, &task.target_tag);
                    let _ = db.resolve_alert(XRAY_UPGRADE_ALERT_KEY);
                    let _ = db.resolve_alert("xray_upgrade_degraded");
                    let health_val = serde_json::to_value(&report).unwrap_or_else(|_| json!({}));
                    let note = format!(
                        "NodePulse 重启后核对：目标版本 {} 已稳定运行且健康/配置摘要/端到端探针校验通过",
                        task.target_tag
                    );
                    let _ = finish_task_record(
                        &db,
                        &task.task_id,
                        "succeeded",
                        &task.stage_timings,
                        &health_val,
                        "",
                        &note,
                    );
                    actions.push(RecoveryAction {
                        task_id: task.task_id,
                        previous_status: task.status,
                        new_status: "succeeded".into(),
                        actual_version: actual_ver,
                        note,
                    });
                    continue;
                }
                Err((_fail_rep, hc_err, _)) => {
                    if let Ok(Some(prev)) = get_previous_verified_version(&db, &task.target_tag) {
                        let _coord_guard = coordinator.acquire().await;
                        let prev_bin = Path::new(&prev.binary_path);
                        let prev_sha = if !prev.sha256.is_empty() {
                            prev.sha256.clone()
                        } else {
                            sha256_file(prev_bin).unwrap_or_default()
                        };
                        let prev_asset_dir = if !prev.asset_dir.is_empty() {
                            PathBuf::from(&prev.asset_dir)
                        } else {
                            live_asset_dir.clone()
                        };
                        let write_clean_ok = if !cfg.dry_run {
                            write_private_file_atomic(
                                Path::new(&cfg.xray_config_path),
                                clean_cfg_pretty.as_bytes(),
                            )
                            .is_ok()
                        } else {
                            true
                        };
                        if write_clean_ok
                            && runtime.atomic_swap_binary(prev_bin, Path::new(&cfg.xray_bin)).is_ok()
                            && runtime.restart_xray(&cfg, &db, &coordinator).await.is_ok()
                        {
                            let rb_geo = runtime
                                .verify_required_geo_assets(&cfg, &prev_asset_dir, &clean_cfg_pretty)
                                .unwrap_or_default();
                            if let Ok(rb_rep) = verify_switched_xray_with_probe(
                                &cfg,
                                &db,
                                &coordinator,
                                runtime.as_ref(),
                                &format!("{}-rec-rb", task.task_id),
                                &prev.tag,
                                &prev_sha,
                                &rb_geo,
                                &clean_cfg_val,
                                &clean_cfg_pretty,
                                &clean_cfg_sha,
                                &inbounds,
                                &prev_asset_dir,
                            )
                            .await
                            {
                                let _ = mark_current_installed_version(&db, &prev.tag);
                                let note = format!(
                                    "重启后检测到目标版本验证失败 ({})，已自动恢复至上一可用版本 {}",
                                    hc_err, prev.tag
                                );
                                let _ = db.raise_alert(
                                    XRAY_UPGRADE_ALERT_KEY,
                                    "critical",
                                    "xray_upgrade",
                                    &note,
                                );
                                let rb_val =
                                    serde_json::to_value(&rb_rep).unwrap_or_else(|_| json!({}));
                                let _ = finish_task_record(
                                    &db,
                                    &task.task_id,
                                    "rolled_back",
                                    &task.stage_timings,
                                    &rb_val,
                                    &hc_err,
                                    &note,
                                );
                                actions.push(RecoveryAction {
                                    task_id: task.task_id,
                                    previous_status: task.status,
                                    new_status: "rolled_back".into(),
                                    actual_version: prev.tag,
                                    note,
                                });
                                continue;
                            }
                        }
                    }
                    let note = format!(
                        "NodePulse 在切换期间重启且目标版本健康检查失败: {}",
                        hc_err
                    );
                    let _ = db.raise_alert(XRAY_UPGRADE_ALERT_KEY, "critical", "xray_upgrade", &note);
                    let _ = finish_task_record(
                        &db,
                        &task.task_id,
                        "degraded",
                        &task.stage_timings,
                        &json!({"recovered_after_restart": true, "actual_version": actual_ver, "probe_identity_cleaned": true}),
                        &hc_err,
                        &note,
                    );
                    actions.push(RecoveryAction {
                        task_id: task.task_id,
                        previous_status: task.status,
                        new_status: "degraded".into(),
                        actual_version: actual_ver,
                        note,
                    });
                }
            }
        } else if !from_norm.is_empty() && actual_ver.eq_ignore_ascii_case(&from_norm) {
            let from_bin_sha = sha256_file(Path::new(&cfg.xray_bin)).unwrap_or_default();
            let geo_hashes = runtime
                .verify_required_geo_assets(&cfg, &live_asset_dir, &clean_cfg_pretty)
                .unwrap_or_default();
            let mut hc_rep_opt = verify_switched_xray_with_probe(
                &cfg,
                &db,
                &coordinator,
                runtime.as_ref(),
                &format!("{}-rec-from", task.task_id),
                &from_norm,
                &from_bin_sha,
                &geo_hashes,
                &clean_cfg_val,
                &clean_cfg_pretty,
                &clean_cfg_sha,
                &inbounds,
                &live_asset_dir,
            )
            .await
            .ok();

            // If disk binary or config was partially switched before crash while old process kept running,
            // restore archived `from_norm` binary + clean config onto disk and re-verify strictly.
            if hc_rep_opt.is_none() {
                if let Ok(Some(prev)) = get_installed_version(&db, &from_norm) {
                    if Path::new(&prev.binary_path).exists() {
                        let _coord_guard = coordinator.acquire().await;
                        let prev_bin = Path::new(&prev.binary_path);
                        let prev_sha = if !prev.sha256.is_empty() {
                            prev.sha256.clone()
                        } else {
                            sha256_file(prev_bin).unwrap_or_default()
                        };
                        let prev_asset_dir = if !prev.asset_dir.is_empty() {
                            PathBuf::from(&prev.asset_dir)
                        } else {
                            live_asset_dir.clone()
                        };
                        let write_clean_ok = if !cfg.dry_run {
                            write_private_file_atomic(
                                Path::new(&cfg.xray_config_path),
                                clean_cfg_pretty.as_bytes(),
                            )
                            .is_ok()
                        } else {
                            true
                        };
                        if write_clean_ok
                            && runtime
                                .atomic_swap_binary(prev_bin, Path::new(&cfg.xray_bin))
                                .is_ok()
                            && runtime.restart_xray(&cfg, &db, &coordinator).await.is_ok()
                        {
                            let rb_geo = runtime
                                .verify_required_geo_assets(&cfg, &prev_asset_dir, &clean_cfg_pretty)
                                .unwrap_or_default();
                            if let Ok(rep) = verify_switched_xray_with_probe(
                                &cfg,
                                &db,
                                &coordinator,
                                runtime.as_ref(),
                                &format!("{}-rec-from-rb", task.task_id),
                                &from_norm,
                                &prev_sha,
                                &rb_geo,
                                &clean_cfg_val,
                                &clean_cfg_pretty,
                                &clean_cfg_sha,
                                &inbounds,
                                &prev_asset_dir,
                            )
                            .await
                            {
                                let _ = mark_current_installed_version(&db, &from_norm);
                                hc_rep_opt = Some(rep);
                            }
                        }
                    }
                }
            }
            let hc_ok = hc_rep_opt.is_some();
            let new_status = if hc_ok { "rolled_back" } else { "degraded" };
            let note = if hc_ok {
                format!("NodePulse 在切换阶段重启，核对确认当前已恢复并稳定运行原版本 {}", from_norm)
            } else {
                format!("NodePulse 在切换阶段重启，原版本 {} 当前健康检查异常", from_norm)
            };
            let _ = db.raise_alert(XRAY_UPGRADE_ALERT_KEY, "critical", "xray_upgrade", &note);
            let health_val = hc_rep_opt
                .and_then(|r| serde_json::to_value(&r).ok())
                .unwrap_or_else(|| json!({"recovered_after_restart": true, "actual_version": actual_ver, "probe_identity_cleaned": true}));
            let _ = finish_task_record(
                &db,
                &task.task_id,
                new_status,
                &task.stage_timings,
                &health_val,
                "切换过程中 NodePulse 重启",
                &note,
            );
            actions.push(RecoveryAction {
                task_id: task.task_id,
                previous_status: task.status,
                new_status: new_status.into(),
                actual_version: actual_ver,
                note,
            });
        } else {
            let note = format!(
                "NodePulse 在切换阶段重启，当前实际运行版本 ({}) 与目标 ({}) 及原版本 ({}) 均不一致",
                actual_ver, task.target_tag, task.from_version
            );
            let _ = db.raise_alert(XRAY_UPGRADE_ALERT_KEY, "critical", "xray_upgrade", &note);
            let _ = finish_task_record(
                &db,
                &task.task_id,
                "degraded",
                &task.stage_timings,
                &json!({"recovered_after_restart": true, "actual_version": actual_ver, "probe_identity_cleaned": true}),
                &note,
                "",
            );
            actions.push(RecoveryAction {
                task_id: task.task_id,
                previous_status: task.status,
                new_status: "degraded".into(),
                actual_version: actual_ver,
                note,
            });
        }
    }

    actions
}

// ---------------------------------------------------------------------------
// Axum HTTP Router & Handlers (mounted under `/api` in admin_api.rs)
// ---------------------------------------------------------------------------

pub fn router() -> Router<AdminState> {
    Router::new()
        .route("/ops/xray/releases", get(list_xray_releases))
        .route("/ops/xray/releases/:tag", get(get_xray_release_by_tag))
        .route("/ops/xray/deploy", post(deploy_xray_release))
        .route("/ops/xray/versions", get(list_xray_versions))
        .route("/ops/xray/rollback", post(rollback_xray_version))
        .route("/ops/xray/tasks", get(list_xray_tasks))
        .route("/ops/xray/tasks/:id", get(get_xray_task))
        .route("/ops/xray/tasks/:id/cancel", post(cancel_xray_task))
}

async fn list_xray_releases(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Query(q): Query<ListReleasesQuery>,
) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    let _ = ensure_schema(&state.db);

    let platform = detect_host_platform();
    let gh = CurlGitHubClient;
    let force_refresh = matches!(
        q.refresh.as_deref(),
        Some("1") | Some("true") | Some("TRUE") | Some("yes")
    );

    // Optional exact-tag shortcut via `?tag=v26.x.y`
    if let Some(ref tag) = q.tag {
        if !tag.trim().is_empty() {
            return match fetch_release_by_tag_with_client(
                &state.db,
                &gh,
                &platform,
                tag,
                force_refresh,
            )
            .await
            {
                Ok((summary, from_cache, gh_err, retry_at)) => json_ok(
                    StatusCode::OK,
                    &req_id,
                    json!({
                        "ok": true,
                        "repo": XRAY_OFFICIAL_REPO,
                        "platform": platform,
                        "current_version": detect_current_running_version(&state.cfg),
                        "page": 1,
                        "per_page": 1,
                        "has_next_page": false,
                        "from_cache": from_cache,
                        "stale": gh_err.is_some(),
                        "cached_at": summary.cached_at,
                        "rate_limited": retry_at > 0 && gh_err.is_some(),
                        "retry_after_at": retry_at,
                        "github_error": gh_err,
                        "releases": [summary],
                        "request_id": req_id
                    }),
                ),
                Err((status, code, msg)) => json_err(status, &req_id, code, Some("tag"), msg),
            };
        }
    }

    let (include_pre, only_pre) = match q.channel.as_deref() {
        Some("stable") => (false, false),
        Some("prerelease") => (true, true),
        _ => (q.include_prerelease.unwrap_or(true), false),
    };

    let resp = fetch_releases_page_with_client(
        &state.cfg,
        &state.db,
        &gh,
        &platform,
        q.page.unwrap_or(1),
        q.per_page.unwrap_or(20),
        force_refresh,
        include_pre,
        only_pre,
        q.q.as_deref(),
    )
    .await;

    let mut val = serde_json::to_value(&resp).unwrap_or_else(|_| json!({"ok": true}));
    if let Some(obj) = val.as_object_mut() {
        obj.insert("request_id".into(), json!(req_id));
    }
    json_ok(StatusCode::OK, &req_id, val)
}

async fn get_xray_release_by_tag(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(tag): AxumPath<String>,
    Query(q): Query<ListReleasesQuery>,
) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    let platform = detect_host_platform();
    let gh = CurlGitHubClient;
    let force_refresh = matches!(
        q.refresh.as_deref(),
        Some("1") | Some("true") | Some("TRUE") | Some("yes")
    );

    match fetch_release_by_tag_with_client(&state.db, &gh, &platform, &tag, force_refresh).await {
        Ok((release, from_cache, gh_err, retry_at)) => json_ok(
            StatusCode::OK,
            &req_id,
            json!({
                "ok": true,
                "repo": XRAY_OFFICIAL_REPO,
                "platform": platform,
                "current_version": detect_current_running_version(&state.cfg),
                "from_cache": from_cache,
                "stale": gh_err.is_some(),
                "retry_after_at": retry_at,
                "github_error": gh_err,
                "release": release,
                "request_id": req_id
            }),
        ),
        Err((status, code, msg)) => json_err(status, &req_id, code, Some("tag"), msg),
    }
}

fn require_idempotency_key(
    headers: &HeaderMap,
    body_key: Option<&str>,
    req_id: &str,
) -> Result<String, Response> {
    let hdr_key = match headers.get("idempotency-key") {
        Some(raw) => {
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
                None
            } else {
                if s.len() > 128 || s.chars().any(|c| c.is_control()) {
                    return Err(json_err(
                        StatusCode::BAD_REQUEST,
                        req_id,
                        "INVALID_IDEMPOTENCY_KEY",
                        Some("Idempotency-Key"),
                        "Idempotency-Key 长度须为 1-128 且不含控制字符",
                    ));
                }
                Some(s.to_string())
            }
        }
        None => None,
    };

    let b_key = body_key
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.len() > 128 || s.chars().any(|c| c.is_control()) {
                Err(json_err(
                    StatusCode::BAD_REQUEST,
                    req_id,
                    "INVALID_IDEMPOTENCY_KEY",
                    Some("idempotency_key"),
                    "idempotency_key 长度须为 1-128 且不含控制字符",
                ))
            } else {
                Ok(s.to_string())
            }
        })
        .transpose()?;

    match (hdr_key, b_key) {
        (Some(h), Some(b)) if h != b => Err(json_err(
            StatusCode::BAD_REQUEST,
            req_id,
            "INVALID_IDEMPOTENCY_KEY",
            Some("Idempotency-Key"),
            "Idempotency-Key 请求头与请求体字段不一致",
        )),
        (Some(h), _) => Ok(h),
        (None, Some(b)) => Ok(b),
        (None, None) => Err(json_err(
            StatusCode::BAD_REQUEST,
            req_id,
            "MISSING_IDEMPOTENCY_KEY",
            Some("Idempotency-Key"),
            "该敏感运维操作必须提供 Idempotency-Key 请求头",
        )),
    }
}

fn claim_xray_op_idempotency(
    db: &Database,
    actor: &str,
    action: &str,
    idem_key: &str,
    req_hash: &str,
    proposed_op_id: &str,
    req_id: &str,
) -> Result<(), Response> {
    let now = Utc::now().timestamp();
    match db.claim_idempotency(
        actor,
        action,
        "xray_core",
        idem_key,
        req_hash,
        proposed_op_id,
        now,
        XRAY_IDEMPOTENCY_TTL_SECS,
    ) {
        Ok(IdempotencyClaim::Claimed) => Ok(()),
        Ok(IdempotencyClaim::ReplayCompleted {
            status_code,
            response_json,
            operation_id,
        }) => {
            let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::ACCEPTED);
            let mut val: Value = serde_json::from_str(&response_json).unwrap_or_else(|_| json!({"ok": true}));
            if let Some(obj) = val.as_object_mut() {
                obj.insert("idempotent_replay".into(), json!(true));
                obj.insert("request_id".into(), json!(req_id));
                if !operation_id.is_empty() {
                    obj.entry("operation_id").or_insert_with(|| json!(operation_id));
                    obj.entry("task_id").or_insert_with(|| json!(operation_id));
                    if let Ok(Some(op)) = db.get_operation(&operation_id) {
                        obj.insert("operation_status".into(), json!(op.status));
                    }
                }
            }
            Err(json_ok(status, req_id, val))
        }
        Ok(IdempotencyClaim::InProgress { operation_id }) => Err(json_err_with_op(
            StatusCode::CONFLICT,
            req_id,
            "IDEMPOTENCY_IN_PROGRESS",
            Some("Idempotency-Key"),
            Some(&operation_id),
            "相同 Idempotency-Key 的 Xray 操作正在处理中，请稍后查询任务状态",
        )),
        Ok(IdempotencyClaim::PendingApply { operation_id, .. }) => Err(json_err_with_op(
            StatusCode::CONFLICT,
            req_id,
            "IDEMPOTENCY_PENDING_APPLY",
            Some("Idempotency-Key"),
            Some(&operation_id),
            "相同 Idempotency-Key 的 Xray 操作已提交待执行，请查询任务状态",
        )),
        Ok(IdempotencyClaim::PayloadMismatch) => Err(json_err(
            StatusCode::CONFLICT,
            req_id,
            "IDEMPOTENCY_CONFLICT",
            Some("Idempotency-Key"),
            "相同 Idempotency-Key 不可用于不同请求内容",
        )),
        Ok(IdempotencyClaim::Expired) => Err(json_err(
            StatusCode::CONFLICT,
            req_id,
            "IDEMPOTENCY_KEY_EXPIRED",
            Some("Idempotency-Key"),
            "该 Idempotency-Key 已超过保留期，请使用新的幂等键重新确认操作",
        )),
        Err(e) => Err(json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            req_id,
            "DB_ERROR",
            None,
            e,
        )),
    }
}

async fn deploy_xray_release(
    State(state): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let req_id = new_request_id();
    let sess = match require_auth_write_session(&state, &headers, &req_id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(e) = ensure_schema(&state.db) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e);
    }

    let raw_val: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                &req_id,
                "INVALID_JSON",
                None,
                format!("JSON 请求体解析失败: {}", e),
            );
        }
    };
    let req_hash = canonical_json_hash(&raw_val);
    let req: DeployXrayRequest = match serde_json::from_value(raw_val) {
        Ok(r) => r,
        Err(e) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                &req_id,
                "INVALID_REQUEST",
                None,
                format!("请求字段格式错误: {}", e),
            );
        }
    };

    let idem_key = match require_idempotency_key(&headers, req.idempotency_key.as_deref(), &req_id) {
        Ok(k) => k,
        Err(r) => return r,
    };

    let clean_tag = match validate_release_tag(&req.tag) {
        Ok(t) => t,
        Err(msg) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                &req_id,
                "INVALID_RELEASE_TAG",
                Some("tag"),
                msg,
            )
        }
    };

    let now = Utc::now().timestamp();
    let task_id = format!("xray-up-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let actor = sess.username.clone();

    if let Err(resp) = claim_xray_op_idempotency(
        &state.db,
        &actor,
        "xray_deploy",
        &idem_key,
        &req_hash,
        &task_id,
        &req_id,
    ) {
        return resp;
    }

    let release_slot = || {
        let _ = state
            .db
            .release_failed_idempotency(&actor, "xray_deploy", "xray_core", &idem_key);
    };

    let from_version = detect_current_running_version(&state.cfg);
    let snap_meta = state.db.read_apply_snapshot().ok();
    let desired_rev = snap_meta.as_ref().map(|s| s.desired_revision).unwrap_or(0);
    let applied_rev = snap_meta.as_ref().map(|s| s.prev_applied_version).unwrap_or(0);

    let op = OperationRecord {
        id: task_id.clone(),
        kind: "xray_deploy".into(),
        status: "queued".into(),
        phase: "queued".into(),
        actor: actor.clone(),
        request_id: req_id.clone(),
        idempotency_key: idem_key.clone(),
        desired_revision: desired_rev,
        applied_revision: applied_rev,
        target_summary: format!("{} -> {}", from_version, clean_tag),
        journal_path: probe_marker_path(&state.cfg, &task_id)
            .to_string_lossy()
            .into_owned(),
        payload_json: json!({
            "tag": clean_tag,
            "from_version": from_version
        })
        .to_string(),
        result_json: "{}".into(),
        error_code: String::new(),
        error_message: String::new(),
        created_at: now,
        updated_at: now,
        finished_at: 0,
        version: 1,
    };

    if let Err(r) = require_reauth_and_accept_operation(
        &state,
        &headers,
        &sess,
        "xray_deploy",
        req.tag.trim(),
        &req_hash,
        &idem_key,
        &op,
        &req_id,
    ) {
        release_slot();
        return r;
    }

    let fail_accepted_op = |code: &str, msg: &str| {
        let _ = state.db.update_operation_state(
            &task_id,
            "failed",
            "precheck_failed",
            None,
            None,
            Some(code),
            Some(msg),
            true,
        );
        release_slot();
    };

    if let Ok(Some(active)) = find_active_task(&state.db) {
        if active.kind == "upgrade" && active.target_tag == clean_tag {
            let _ = state.db.update_operation_state(
                &task_id,
                "cancelled",
                "deduplicated",
                None,
                Some(&json!({"deduplicated_into": active.task_id}).to_string()),
                Some("DEDUPLICATED"),
                Some("已合并至进行中的同版本升级任务"),
                true,
            );
            let resp_body = json!({
                "ok": true,
                "accepted": true,
                "deduplicated": true,
                "task_id": active.task_id,
                "operation_id": active.task_id,
                "operation_status": active.status,
                "desired_revision": desired_rev,
                "applied_revision": applied_rev,
                "task": active,
                "request_id": req_id
            });
            let _ = state.db.complete_idempotency(
                &actor,
                "xray_deploy",
                "xray_core",
                &idem_key,
                &active.task_id,
                StatusCode::ACCEPTED.as_u16(),
                &resp_body.to_string(),
            );
            return json_ok(StatusCode::ACCEPTED, &req_id, resp_body);
        }
        let msg = format!(
            "已有正在执行的 Xray 任务 ({} -> {}, 状态: {})，请等待其完成或先取消",
            active.task_id, active.target_tag, active.status
        );
        fail_accepted_op("UPGRADE_TASK_IN_PROGRESS", &msg);
        return json_err(
            StatusCode::CONFLICT,
            &req_id,
            "UPGRADE_TASK_IN_PROGRESS",
            None,
            msg,
        );
    }

    let platform = detect_host_platform();
    let gh = CurlGitHubClient;
    let (release, _, _, _) =
        match fetch_release_by_tag_with_client(&state.db, &gh, &platform, &clean_tag, false).await {
            Ok(v) => v,
            Err((status, code, msg)) => {
                fail_accepted_op(code, &msg);
                return json_err(status, &req_id, code, Some("tag"), msg);
            }
        };

    if !release.deployable {
        fail_accepted_op("RELEASE_NOT_DEPLOYABLE", &release.undeployable_reason);
        return json_err(
            StatusCode::UNPROCESSABLE_ENTITY,
            &req_id,
            "RELEASE_NOT_DEPLOYABLE",
            Some("tag"),
            release.undeployable_reason,
        );
    }
    let Some(asset) = release.matched_asset else {
        let msg = "未找到适配当前平台的官方发布资产";
        fail_accepted_op("ASSET_NOT_FOUND", msg);
        return json_err(
            StatusCode::UNPROCESSABLE_ENTITY,
            &req_id,
            "ASSET_NOT_FOUND",
            Some("tag"),
            msg,
        );
    };

    let task = XrayUpgradeTask {
        task_id: task_id.clone(),
        kind: "upgrade".into(),
        from_version,
        target_tag: release.tag.clone(),
        repo: XRAY_OFFICIAL_REPO.into(),
        release_id: release.release_id,
        asset_id: asset.asset_id,
        asset_name: asset.asset_name.clone(),
        download_url: asset.download_url.clone(),
        dgst_url: asset.dgst_url.clone().unwrap_or_default(),
        expected_sha256: asset.digest_sha256.clone().unwrap_or_default(),
        actual_sha256: String::new(),
        platform: platform.platform_key.clone(),
        status: "queued".into(),
        cancel_requested: false,
        use_saved_config: false,
        stage_timings: json!({}),
        health_check: json!({}),
        error_message: String::new(),
        rollback_result: String::new(),
        actor: actor.clone(),
        request_id: req_id.clone(),
        created_at: now,
        updated_at: now,
        finished_at: 0,
    };

    if let Err(e) = insert_task(&state.db, &task) {
        fail_accepted_op("DB_ERROR", &e);
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e);
    }

    let _ = state.db.append_audit_log(
        &actor,
        "xray_upgrade_queued",
        "xray_core",
        &task.target_tag,
        "queued",
        &req_id,
        0,
        &json!({
            "task_id": task.task_id,
            "operation_id": task.task_id,
            "repo": task.repo,
            "release_id": task.release_id,
            "asset_id": task.asset_id,
            "asset_name": task.asset_name,
            "from_version": task.from_version,
            "platform": task.platform
        })
        .to_string(),
    );

    let resp_body = json!({
        "ok": true,
        "accepted": true,
        "task_id": task_id,
        "operation_id": task_id,
        "operation_status": "queued",
        "desired_revision": desired_rev,
        "applied_revision": applied_rev,
        "task": task,
        "request_id": req_id
    });

    let _ = state.db.complete_idempotency(
        &actor,
        "xray_deploy",
        "xray_core",
        &idem_key,
        &task_id,
        StatusCode::ACCEPTED.as_u16(),
        &resp_body.to_string(),
    );

    let cfg_bg = state.cfg.clone();
    let db_bg = state.db.clone();
    let coord_bg = state.coordinator.clone();
    let tid_bg = task.task_id.clone();
    tokio::spawn(async move {
        execute_deploy_task_with_deps(
            cfg_bg,
            db_bg,
            coord_bg,
            tid_bg,
            Arc::new(CurlGitHubClient),
            Arc::new(ProductionSystemRuntime),
        )
        .await;
    });

    json_ok(StatusCode::ACCEPTED, &req_id, resp_body)
}

async fn list_xray_versions(
    State(state): State<AdminState>,
    headers: HeaderMap,
) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    if let Err(e) = ensure_schema(&state.db) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e);
    }

    // Bootstrap current live binary into local versions table if missing (never creates business backup)
    let runtime = ProductionSystemRuntime;
    let _ = ensure_current_binary_archived(&state.cfg, &state.db, &runtime);

    let versions = match list_installed_versions(&state.db) {
        Ok(v) => v,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e),
    };

    // Strip raw secrets from config_snapshot_json when returning to UI
    let safe_versions: Vec<Value> = versions
        .iter()
        .map(|v| {
            let mut val = serde_json::to_value(v).unwrap_or_else(|_| json!({}));
            if let Some(obj) = val.as_object_mut() {
                let has_snapshot = serde_json::from_str::<Value>(&v.config_snapshot_json)
                    .ok()
                    .and_then(|j| j.get("inbounds").cloned())
                    .is_some();
                obj.remove("config_snapshot_json");
                obj.insert("has_saved_config".into(), json!(has_snapshot));
            }
            val
        })
        .collect();

    let rollback_candidates = versions
        .iter()
        .filter(|v| !v.is_current && v.offline_rollback_ready)
        .count();

    json_ok(
        StatusCode::OK,
        &req_id,
        json!({
            "ok": true,
            "current_version": detect_current_running_version(&state.cfg),
            "binary_path": state.cfg.xray_bin,
            "platform": detect_host_platform(),
            "offline_rollback_ready_count": rollback_candidates,
            "versions": safe_versions,
            "request_id": req_id
        }),
    )
}

async fn rollback_xray_version(
    State(state): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let req_id = new_request_id();
    let sess = match require_auth_write_session(&state, &headers, &req_id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(e) = ensure_schema(&state.db) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e);
    }

    let raw_val: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                &req_id,
                "INVALID_JSON",
                None,
                format!("JSON 请求体解析失败: {}", e),
            );
        }
    };
    let req_hash = canonical_json_hash(&raw_val);
    let req: RollbackXrayRequest = match serde_json::from_value(raw_val) {
        Ok(r) => r,
        Err(e) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                &req_id,
                "INVALID_REQUEST",
                None,
                format!("请求字段格式错误: {}", e),
            );
        }
    };

    let idem_key = match require_idempotency_key(&headers, req.idempotency_key.as_deref(), &req_id) {
        Ok(k) => k,
        Err(r) => return r,
    };

    let clean_tag = match validate_release_tag(&req.target_tag) {
        Ok(t) => t,
        Err(msg) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                &req_id,
                "INVALID_RELEASE_TAG",
                Some("target_tag"),
                msg,
            )
        }
    };

    let now = Utc::now().timestamp();
    let task_id = format!("xray-rb-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let actor = sess.username.clone();

    if let Err(resp) = claim_xray_op_idempotency(
        &state.db,
        &actor,
        "xray_rollback",
        &idem_key,
        &req_hash,
        &task_id,
        &req_id,
    ) {
        return resp;
    }

    let release_slot = || {
        let _ = state
            .db
            .release_failed_idempotency(&actor, "xray_rollback", "xray_core", &idem_key);
    };

    let from_version = detect_current_running_version(&state.cfg);
    let snap_meta = state.db.read_apply_snapshot().ok();
    let desired_rev = snap_meta.as_ref().map(|s| s.desired_revision).unwrap_or(0);
    let applied_rev = snap_meta.as_ref().map(|s| s.prev_applied_version).unwrap_or(0);

    let op = OperationRecord {
        id: task_id.clone(),
        kind: "xray_rollback".into(),
        status: "queued".into(),
        phase: "queued".into(),
        actor: actor.clone(),
        request_id: req_id.clone(),
        idempotency_key: idem_key.clone(),
        desired_revision: desired_rev,
        applied_revision: applied_rev,
        target_summary: format!("{} -> {}", from_version, clean_tag),
        journal_path: probe_marker_path(&state.cfg, &task_id)
            .to_string_lossy()
            .into_owned(),
        payload_json: json!({
            "target_tag": clean_tag,
            "use_saved_config": req.use_saved_config,
            "saved_config_version": req.saved_config_version,
            "from_version": from_version
        })
        .to_string(),
        result_json: "{}".into(),
        error_code: String::new(),
        error_message: String::new(),
        created_at: now,
        updated_at: now,
        finished_at: 0,
        version: 1,
    };

    if let Err(r) = require_reauth_and_accept_operation(
        &state,
        &headers,
        &sess,
        "xray_rollback",
        req.target_tag.trim(),
        &req_hash,
        &idem_key,
        &op,
        &req_id,
    ) {
        release_slot();
        return r;
    }

    let fail_accepted_op = |code: &str, msg: &str| {
        let _ = state.db.update_operation_state(
            &task_id,
            "failed",
            "precheck_failed",
            None,
            None,
            Some(code),
            Some(msg),
            true,
        );
        release_slot();
    };

    if let Ok(Some(active)) = find_active_task(&state.db) {
        if active.kind == "rollback" && active.target_tag == clean_tag {
            let _ = state.db.update_operation_state(
                &task_id,
                "cancelled",
                "deduplicated",
                None,
                Some(&json!({"deduplicated_into": active.task_id}).to_string()),
                Some("DEDUPLICATED"),
                Some("已合并至进行中的同目标回滚任务"),
                true,
            );
            let resp_body = json!({
                "ok": true,
                "accepted": true,
                "deduplicated": true,
                "task_id": active.task_id,
                "operation_id": active.task_id,
                "operation_status": active.status,
                "desired_revision": desired_rev,
                "applied_revision": applied_rev,
                "task": active,
                "request_id": req_id
            });
            let _ = state.db.complete_idempotency(
                &actor,
                "xray_rollback",
                "xray_core",
                &idem_key,
                &active.task_id,
                StatusCode::ACCEPTED.as_u16(),
                &resp_body.to_string(),
            );
            return json_ok(StatusCode::ACCEPTED, &req_id, resp_body);
        }
        let msg = format!(
            "已有正在执行的 Xray 任务 ({} -> {}, 状态: {})，请等待完成后再回滚",
            active.task_id, active.target_tag, active.status
        );
        fail_accepted_op("UPGRADE_TASK_IN_PROGRESS", &msg);
        return json_err(
            StatusCode::CONFLICT,
            &req_id,
            "UPGRADE_TASK_IN_PROGRESS",
            None,
            msg,
        );
    }

    let runtime = ProductionSystemRuntime;
    let precheck = match precheck_offline_rollback(
        &state.cfg,
        &state.db,
        &runtime,
        &clean_tag,
        req.use_saved_config,
        req.saved_config_version,
    ) {
        Ok(outcome) => outcome,
        Err((status, code, msg)) => {
            fail_accepted_op(code, &msg);
            return json_err(status, &req_id, code, Some("target_tag"), msg);
        }
    };

    let (target_rec, used_saved) = match precheck {
        RollbackPrecheckOutcome::Ready {
            target_rec,
            used_saved_config,
            ..
        } => (target_rec, used_saved_config),
        RollbackPrecheckOutcome::IncompatibleConfig {
            validation_error,
            diff,
            saved_config_version,
            has_saved_config,
        } => {
            fail_accepted_op("ROLLBACK_CONFIG_INCOMPATIBLE", &validation_error);
            return json_ok(
                StatusCode::CONFLICT,
                &req_id,
                json!({
                    "ok": false,
                    "code": "ROLLBACK_CONFIG_INCOMPATIBLE",
                    "error": validation_error,
                    "message": "当前生效配置与目标回滚核心不兼容，请查看脱敏配置差异并确认是否采用已验证配置方案（回滚时仍将严格按当前用户禁用/到期/配额/授权状态重新过滤）",
                    "target_tag": clean_tag,
                    "has_saved_config": has_saved_config,
                    "available_saved_config_version": saved_config_version,
                    "diff": diff,
                    "request_id": req_id
                }),
            );
        }
    };

    let task = XrayUpgradeTask {
        task_id: task_id.clone(),
        kind: "rollback".into(),
        from_version,
        target_tag: target_rec.tag.clone(),
        repo: XRAY_OFFICIAL_REPO.into(),
        release_id: 0,
        asset_id: 0,
        asset_name: target_rec.asset_name.clone(),
        download_url: String::new(),
        dgst_url: String::new(),
        expected_sha256: target_rec.sha256.clone(),
        actual_sha256: target_rec.sha256.clone(),
        platform: detect_host_platform().platform_key,
        status: "queued".into(),
        cancel_requested: false,
        use_saved_config: used_saved,
        stage_timings: json!({}),
        health_check: json!({}),
        error_message: String::new(),
        rollback_result: String::new(),
        actor: actor.clone(),
        request_id: req_id.clone(),
        created_at: now,
        updated_at: now,
        finished_at: 0,
    };

    if let Err(e) = insert_task(&state.db, &task) {
        fail_accepted_op("DB_ERROR", &e);
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e);
    }

    let _ = state.db.append_audit_log(
        &actor,
        "xray_rollback_queued",
        "xray_core",
        &task.target_tag,
        "queued",
        &req_id,
        target_rec.config_version,
        &json!({
            "task_id": task.task_id,
            "operation_id": task.task_id,
            "from_version": task.from_version,
            "target_tag": task.target_tag,
            "use_saved_config": used_saved,
            "offline": true
        })
        .to_string(),
    );

    let resp_body = json!({
        "ok": true,
        "accepted": true,
        "task_id": task_id,
        "operation_id": task_id,
        "operation_status": "queued",
        "desired_revision": desired_rev,
        "applied_revision": applied_rev,
        "offline": true,
        "used_saved_config": used_saved,
        "task": task,
        "request_id": req_id
    });

    let _ = state.db.complete_idempotency(
        &actor,
        "xray_rollback",
        "xray_core",
        &idem_key,
        &task_id,
        StatusCode::ACCEPTED.as_u16(),
        &resp_body.to_string(),
    );

    let cfg_bg = state.cfg.clone();
    let db_bg = state.db.clone();
    let coord_bg = state.coordinator.clone();
    let tid_bg = task.task_id.clone();
    let saved_ver = req.saved_config_version;
    tokio::spawn(async move {
        execute_rollback_task_with_deps(
            cfg_bg,
            db_bg,
            coord_bg,
            tid_bg,
            used_saved,
            saved_ver,
            Arc::new(ProductionSystemRuntime),
        )
        .await;
    });

    json_ok(StatusCode::ACCEPTED, &req_id, resp_body)
}

async fn list_xray_tasks(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Query(q): Query<ListTasksQuery>,
) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    if let Err(e) = ensure_schema(&state.db) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e);
    }
    match list_tasks(
        &state.db,
        q.limit.unwrap_or(30),
        q.status.as_deref(),
        q.kind.as_deref(),
    ) {
        Ok(tasks) => json_ok(
            StatusCode::OK,
            &req_id,
            json!({
                "ok": true,
                "tasks": tasks,
                "request_id": req_id
            }),
        ),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e),
    }
}

async fn get_xray_task(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    if let Err(e) = ensure_schema(&state.db) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e);
    }
    match get_task(&state.db, &id) {
        Ok(Some(task)) => json_ok(
            StatusCode::OK,
            &req_id,
            json!({
                "ok": true,
                "task": task,
                "operation_id": id,
                "operation_status": task.status,
                "cancellable": is_cancellable_status(&task.status),
                "request_id": req_id
            }),
        ),
        Ok(None) => json_err(StatusCode::NOT_FOUND, &req_id, "TASK_NOT_FOUND", None, "任务不存在"),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e),
    }
}

async fn cancel_xray_task(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(e) = ensure_schema(&state.db) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e);
    }

    match set_cancel_requested_in_db(&state.db, &id) {
        Ok(prev_status) => {
            trigger_cancel_flag(&id);
            let _ = state.db.append_audit_log(
                &actor,
                "xray_task_cancel_requested",
                "xray_task",
                &id,
                "ok",
                &req_id,
                0,
                &json!({"previous_status": prev_status}).to_string(),
            );
            json_ok(
                StatusCode::OK,
                &req_id,
                json!({
                    "ok": true,
                    "task_id": id,
                    "cancel_requested": true,
                    "previous_status": prev_status,
                    "message": "已发出取消信号，任务将在当前检查点安全终止",
                    "request_id": req_id
                }),
            )
        }
        Err(code) if code == "NOT_FOUND" => {
            json_err(StatusCode::NOT_FOUND, &req_id, "TASK_NOT_FOUND", None, "任务不存在")
        }
        Err(code) if code.starts_with("IN_SWITCH:") => json_err(
            StatusCode::CONFLICT,
            &req_id,
            "CANCEL_NOT_ALLOWED_IN_SWITCH_STAGE",
            None,
            "任务已进入核心切换/重启/健康检查阶段，不可中断，将等待完成验证或自动回滚",
        ),
        Err(code) if code.starts_with("TERMINAL:") => json_err(
            StatusCode::CONFLICT,
            &req_id,
            "TASK_ALREADY_FINISHED",
            None,
            "任务已进入终态，无法取消",
        ),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e),
    }
}

// ---------------------------------------------------------------------------
// Comprehensive Unit Tests (OPS-03-A, OPS-04-A/B, OPS-05-A)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{issue_session, LoginRateLimiter};
    use crate::collector::LiveTelemetry;
    use crate::db::{Inbound, User};
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use std::sync::Mutex as SyncMutex;
    use tower::ServiceExt;

    fn test_env() -> (PathBuf, AppConfig, Database) {
        let dir = std::env::temp_dir().join(format!("np-xray-test-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        let mut cfg = AppConfig::default();
        cfg.data_dir = dir.to_string_lossy().into_owned();
        cfg.db_path = dir.join("test.db").to_string_lossy().into_owned();
        cfg.xray_bin = dir.join("live-xray").to_string_lossy().into_owned();
        cfg.xray_config_path = dir.join("xray-config.json").to_string_lossy().into_owned();
        cfg.xray_api_addr = "127.0.0.1:0".into();
        cfg.hysteria_bin = dir.join("missing-hysteria").to_string_lossy().into_owned();
        cfg.hysteria_config_path = dir.join("hysteria.yaml").to_string_lossy().into_owned();
        cfg.hysteria_stats_addr = "127.0.0.1:0".into();
        cfg.cert_fullchain_path = dir.join("fullchain.pem").to_string_lossy().into_owned();
        cfg.cert_privkey_path = dir.join("privkey.pem").to_string_lossy().into_owned();
        cfg.dry_run = false;

        let db = Database::open(&cfg.db_path).unwrap();
        ensure_schema(&db).unwrap();

        let ib_id = db
            .upsert_inbound(&Inbound {
                id: 0,
                tag: "in-443-tcp".into(),
                remark: "VLESS".into(),
                protocol: "vless-reality".into(),
                listen: "0.0.0.0".into(),
                port: 443,
                enabled: true,
                settings_json: json!({
                    "dest": "127.0.0.1:45153",
                    "server_name": "node.example.com",
                    "private_key": "SUPER_SECRET_PRIVATE_KEY",
                    "public_key": "pub",
                    "short_ids": ["1234"]
                })
                .to_string(),
                total_up: 0,
                total_down: 0,
                version: 1,
            })
            .unwrap();

        let u1_id = db
            .upsert_user(&User {
                id: 0,
                name: "alice".into(),
                core_id: "alice".into(),
                sub_token: "tok_alice_123456".into(),
                vless_uuid: "11111111-2222-4333-8444-555555555555".into(),
                vless_flow: "xtls-rprx-vision".into(),
                hy2_password: "hy2_secret_alice".into(),
                enabled: true,
                up_bytes: 100,
                down_bytes: 200,
                quota_bytes: 100_000,
                expire_at: 0,
                note: "".into(),
                created_at: 1,
                version: 1,
                total_up_lifetime: 100,
                total_down_lifetime: 200,
                last_active_at: 0,
                last_sub_at: 0,
                auto_reset_enabled: false,
                reset_day: 1,
                last_reset_period: String::new(),
                last_reset_at: 0,
            })
            .unwrap();

        let u2_id = db
            .upsert_user(&User {
                id: 0,
                name: "bob".into(),
                core_id: "bob".into(),
                sub_token: "tok_bob_12345678".into(),
                vless_uuid: "22222222-2222-4333-8444-555555555555".into(),
                vless_flow: "".into(),
                hy2_password: "hy2_secret_bob".into(),
                enabled: true,
                up_bytes: 50,
                down_bytes: 50,
                quota_bytes: 100_000,
                expire_at: 0,
                note: "".into(),
                created_at: 1,
                version: 1,
                total_up_lifetime: 50,
                total_down_lifetime: 50,
                last_active_at: 0,
                last_sub_at: 0,
                auto_reset_enabled: false,
                reset_day: 1,
                last_reset_period: String::new(),
                last_reset_at: 0,
            })
            .unwrap();

        db.set_user_inbounds(u1_id, &[ib_id]).unwrap();
        db.set_user_inbounds(u2_id, &[ib_id]).unwrap();

        (dir, cfg, db)
    }

    /// Build a minimal valid Stored (method 0) ZIP archive in memory for offline tests.
    fn build_stored_zip(entries: &[(&str, &[u8], u32)]) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut cd = Vec::new();

        for (name, data, external_attr) in entries {
            let lfh_offset = buf.len() as u32;
            let name_bytes = name.as_bytes();
            let len = data.len() as u32;

            // Local File Header
            buf.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04]);
            buf.extend_from_slice(&20u16.to_le_bytes()); // version needed
            buf.extend_from_slice(&0u16.to_le_bytes()); // flags
            buf.extend_from_slice(&0u16.to_le_bytes()); // compression: stored
            buf.extend_from_slice(&0u16.to_le_bytes()); // mod time
            buf.extend_from_slice(&0u16.to_le_bytes()); // mod date
            buf.extend_from_slice(&0u32.to_le_bytes()); // crc32 (unchecked for stored)
            buf.extend_from_slice(&len.to_le_bytes()); // compressed size
            buf.extend_from_slice(&len.to_le_bytes()); // uncompressed size
            buf.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes()); // extra len
            buf.extend_from_slice(name_bytes);
            buf.extend_from_slice(data);

            // Central Directory File Header
            cd.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02]);
            cd.extend_from_slice(&0x031eu16.to_le_bytes()); // version made by: Unix
            cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
            cd.extend_from_slice(&0u16.to_le_bytes()); // flags
            cd.extend_from_slice(&0u16.to_le_bytes()); // compression: stored
            cd.extend_from_slice(&0u16.to_le_bytes()); // time
            cd.extend_from_slice(&0u16.to_le_bytes()); // date
            cd.extend_from_slice(&0u32.to_le_bytes()); // crc
            cd.extend_from_slice(&len.to_le_bytes());
            cd.extend_from_slice(&len.to_le_bytes());
            cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // extra len
            cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
            cd.extend_from_slice(&0u16.to_le_bytes()); // disk start
            cd.extend_from_slice(&0u16.to_le_bytes()); // internal attr
            cd.extend_from_slice(&external_attr.to_le_bytes());
            cd.extend_from_slice(&lfh_offset.to_le_bytes());
            cd.extend_from_slice(name_bytes);
        }

        let cd_offset = buf.len() as u32;
        let cd_size = cd.len() as u32;
        buf.extend_from_slice(&cd);

        // EOCD
        buf.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        buf.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        buf.extend_from_slice(&cd_size.to_le_bytes());
        buf.extend_from_slice(&cd_offset.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf
    }

    /// Build a minimal ELF64 payload carrying an embedded version tag for mock runtime tests.
    fn build_fake_elf(machine: u16, tag: &str) -> Vec<u8> {
        let mut data = vec![0u8; 64];
        data[0..4].copy_from_slice(b"\x7fELF");
        data[4] = 2; // 64-bit
        data[5] = 1; // little-endian
        data[6] = 1; // ELF version
        data[18..20].copy_from_slice(&machine.to_le_bytes());
        data.extend_from_slice(format!("FAKE_XRAY_TAG:{}", tag).as_bytes());
        data
    }

    fn read_fake_elf_tag(path: &Path) -> Result<String, String> {
        let bytes = fs::read(path).map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&bytes);
        let tag = text
            .split("FAKE_XRAY_TAG:")
            .nth(1)
            .ok_or_else(|| "missing fake tag".to_string())?;
        Ok(format!(
            "Xray {} (Xray, Penetrates Everything.) Mock",
            tag.trim_start_matches('v')
        ))
    }

    struct MockGitHub {
        releases_resp: SyncMutex<Result<GitHubHttpResponse, GitHubFetchError>>,
        downloads: SyncMutex<HashMap<String, Vec<u8>>>,
    }

    impl GitHubClient for MockGitHub {
        fn fetch_releases(
            &self,
            _page: u32,
            _per_page: u32,
        ) -> BoxFuture<'_, Result<GitHubHttpResponse, GitHubFetchError>> {
            let res = self.releases_resp.lock().unwrap().clone();
            Box::pin(async move { res })
        }

        fn fetch_release_by_tag(
            &self,
            _tag: &str,
        ) -> BoxFuture<'_, Result<GitHubHttpResponse, GitHubFetchError>> {
            let res = self.releases_resp.lock().unwrap().clone();
            Box::pin(async move { res })
        }

        fn download_file(
            &self,
            url: &str,
            dest: &Path,
            _max_bytes: u64,
        ) -> BoxFuture<'_, Result<u64, String>> {
            let data_opt = self.downloads.lock().unwrap().get(url).cloned();
            let dest_owned = dest.to_path_buf();
            let url_owned = url.to_string();
            Box::pin(async move {
                let bytes = data_opt.ok_or_else(|| format!("mock 404 for {}", url_owned))?;
                if let Some(p) = dest_owned.parent() {
                    fs::create_dir_all(p).map_err(|e| e.to_string())?;
                }
                fs::write(&dest_owned, &bytes).map_err(|e| e.to_string())?;
                Ok(bytes.len() as u64)
            })
        }
    }

    struct MockRuntime {
        platform: HostPlatform,
        avail_disk: u64,
        fail_config_for_tags: HashSet<String>,
        fail_health_for_tags: HashSet<String>,
        require_geo_assets: bool,
        fail_binary_sha_for_tags: HashSet<String>,
        fail_config_sha_for_tags: HashSet<String>,
        proxy_probe_outcomes_for_tags: HashMap<String, ProxyProbeOutcome>,
        observed_probe_emails: Arc<SyncMutex<Vec<String>>>,
        observed_probe_in_live_cfg: Arc<SyncMutex<Vec<(String, bool)>>>,
        flushed: Arc<AtomicBool>,
        restarted_count: Arc<SyncMutex<usize>>,
        /// Tracks the ACTUALLY RUNNING process version independently of the on-disk binary.
        running_version: Arc<SyncMutex<Option<String>>>,
    }

    impl Default for MockRuntime {
        fn default() -> Self {
            Self {
                platform: platform_for("linux", "x86_64"),
                avail_disk: 1024 * 1024 * 1024,
                fail_config_for_tags: HashSet::new(),
                fail_health_for_tags: HashSet::new(),
                require_geo_assets: false,
                fail_binary_sha_for_tags: HashSet::new(),
                fail_config_sha_for_tags: HashSet::new(),
                proxy_probe_outcomes_for_tags: HashMap::new(),
                observed_probe_emails: Arc::new(SyncMutex::new(Vec::new())),
                observed_probe_in_live_cfg: Arc::new(SyncMutex::new(Vec::new())),
                flushed: Arc::new(AtomicBool::new(false)),
                restarted_count: Arc::new(SyncMutex::new(0)),
                running_version: Arc::new(SyncMutex::new(None)),
            }
        }
    }

    impl SystemRuntime for MockRuntime {
        fn host_platform(&self) -> HostPlatform {
            self.platform.clone()
        }

        fn available_disk_bytes(&self, _path: &Path) -> Result<u64, String> {
            Ok(self.avail_disk)
        }

        fn extract_zip_safe(
            &self,
            zip_path: &Path,
            dest_dir: &Path,
            limits: &ZipSafetyLimits,
        ) -> Result<ExtractedXrayBundle, String> {
            safe_extract_xray_zip(zip_path, dest_dir, limits)
        }

        fn verify_elf(&self, bin_path: &Path, platform: &HostPlatform) -> Result<(), String> {
            verify_elf_file(bin_path, platform)
        }

        fn xray_version(&self, bin_path: &Path) -> Result<String, String> {
            read_fake_elf_tag(bin_path)
        }

        fn running_xray_version(&self, cfg: &AppConfig) -> Result<String, String> {
            if let Some(ref v) = *self.running_version.lock().unwrap() {
                return Ok(v.clone());
            }
            read_fake_elf_tag(Path::new(&cfg.xray_bin))
        }

        fn validate_xray_config(
            &self,
            bin_path: &Path,
            config_path: &Path,
            _asset_dir: &Path,
        ) -> Result<(), String> {
            let ver = normalize_xray_version(&read_fake_elf_tag(bin_path)?);
            let cfg_text = fs::read_to_string(config_path).map_err(|e| e.to_string())?;
            if self.fail_config_for_tags.contains(&ver) {
                // Simulate older binary rejecting a new config field (`minClientVer`)
                if cfg_text.contains("minClientVer") {
                    return Err(format!("{} 不支持 minClientVer 字段", ver));
                }
            }
            if self.fail_config_for_tags.contains("ALWAYS") {
                return Err("mock config incompatible: unknown field realitySettings.foo".into());
            }
            Ok(())
        }

        fn atomic_swap_binary(&self, src_bin: &Path, target_bin: &Path) -> Result<(), String> {
            // Capture pre-swap running process version if not explicitly set yet,
            // mirroring Linux where swapping the binary on disk does NOT change the running process.
            {
                let mut rv = self.running_version.lock().unwrap();
                if rv.is_none() && target_bin.exists() {
                    if let Ok(old_v) = read_fake_elf_tag(target_bin) {
                        *rv = Some(old_v);
                    }
                }
            }
            atomic_copy_binary(src_bin, target_bin)
        }

        fn flush_stats<'a>(
            &'a self,
            _cfg: &'a AppConfig,
            _db: &'a Database,
            _coordinator: &'a ApplyCoordinator,
        ) -> BoxFuture<'a, ()> {
            self.flushed.store(true, Ordering::SeqCst);
            Box::pin(async {})
        }

        fn restart_xray<'a>(
            &'a self,
            cfg: &'a AppConfig,
            _db: &'a Database,
            _coordinator: &'a ApplyCoordinator,
        ) -> BoxFuture<'a, Result<(), String>> {
            *self.restarted_count.lock().unwrap() += 1;
            if let Ok(new_v) = read_fake_elf_tag(Path::new(&cfg.xray_bin)) {
                *self.running_version.lock().unwrap() = Some(new_v);
            }
            Box::pin(async { Ok(()) })
        }

        fn health_check<'a>(
            &'a self,
            cfg: &'a AppConfig,
            expected_tag: &'a str,
            inbounds: &'a [Inbound],
        ) -> BoxFuture<'a, Result<HealthCheckReport, String>> {
            let disk_ver = read_fake_elf_tag(Path::new(&cfg.xray_bin))
                .map(|s| normalize_xray_version(&s))
                .unwrap_or_default();
            let running_ver = self
                .running_xray_version(cfg)
                .map(|s| normalize_xray_version(&s))
                .unwrap_or_default();
            let expected = normalize_xray_version(expected_tag);
            let should_fail = self.fail_health_for_tags.contains(&expected);
            let n_ib = inbounds.len();
            Box::pin(async move {
                if should_fail {
                    return Err(format!("mock health check failed for {}", expected));
                }
                if running_ver != disk_ver {
                    return Err(format!(
                        "running process version ({}) != on-disk candidate ({})",
                        running_ver, disk_ver
                    ));
                }
                if running_ver != expected {
                    return Err(format!(
                        "running version mismatch: actual={}, expected={}",
                        running_ver, expected
                    ));
                }
                Ok(HealthCheckReport {
                    ok: true,
                    expected_tag: expected,
                    actual_version: running_ver,
                    version_matched: true,
                    exe_matches_disk: true,
                    binary_sha256_ok: true,
                    config_sha256_ok: true,
                    service_active: true,
                    pid: 4321,
                    stats_api_reachable: true,
                    sys_stats_ok: true,
                    stats_query_ok: true,
                    inbounds_checked: n_ib,
                    failed_ports: Vec::new(),
                    proxy_probe_ok: false,
                    proxy_probe_status: "pending".into(),
                    proxy_probe_detail: String::new(),
                    probe_identity_cleaned: false,
                    checked_at: Utc::now().timestamp(),
                    detail: "mock healthy".into(),
                })
            })
        }

        fn verify_running_binary_and_config_sha256(
            &self,
            cfg: &AppConfig,
            _pid: u32,
            expected_bin_sha: &str,
            expected_cfg_sha: &str,
        ) -> Result<(bool, bool, String), String> {
            if cfg.dry_run {
                return Ok((true, true, "dry-run sha256 ok".into()));
            }
            let running_ver = self
                .running_xray_version(cfg)
                .map(|s| normalize_xray_version(&s))
                .unwrap_or_default();
            let disk_bin_sha = sha256_file(Path::new(&cfg.xray_bin))?;
            let bin_ok = !self.fail_binary_sha_for_tags.contains(&running_ver)
                && (expected_bin_sha.is_empty() || disk_bin_sha == expected_bin_sha);
            let cfg_sha = sha256_file(Path::new(&cfg.xray_config_path))?;
            let cfg_ok = !self.fail_config_sha_for_tags.contains(&running_ver)
                && (expected_cfg_sha.is_empty() || cfg_sha == expected_cfg_sha);
            Ok((
                bin_ok,
                cfg_ok,
                format!("mock bin_sha_ok={}, cfg_sha_ok={}", bin_ok, cfg_ok),
            ))
        }

        fn verify_required_geo_assets(
            &self,
            cfg: &AppConfig,
            staged_asset_dir: &Path,
            config_json: &str,
        ) -> Result<BTreeMap<String, String>, String> {
            verify_geo_assets_in_dirs(
                staged_asset_dir,
                &self.live_xray_asset_dir(cfg),
                config_json,
                self.require_geo_assets,
            )
        }

        fn verify_vless_reality_proxy<'a>(
            &'a self,
            cfg: &'a AppConfig,
            req: &'a ProxyProbeRequest,
        ) -> BoxFuture<'a, ProxyProbeOutcome> {
            let tag = self
                .running_xray_version(cfg)
                .map(|s| normalize_xray_version(&s))
                .unwrap_or_default();
            let cfg_path = cfg.xray_config_path.clone();
            let dry_run = cfg.dry_run;
            let override_outcome = self
                .proxy_probe_outcomes_for_tags
                .get(&tag)
                .or_else(|| self.proxy_probe_outcomes_for_tags.get("ALWAYS"))
                .cloned();
            let observed_emails = self.observed_probe_emails.clone();
            let observed_live = self.observed_probe_in_live_cfg.clone();
            let probe_email = req.probe_email.clone();
            let probe_uuid = req.probe_uuid.clone();
            let probe_url = req.probe_url.clone();
            Box::pin(async move {
                observed_emails.lock().unwrap().push(probe_email.clone());
                let live_has_probe = if dry_run {
                    true
                } else {
                    fs::read_to_string(&cfg_path)
                        .map(|txt| txt.contains(&probe_email) && txt.contains(&probe_uuid))
                        .unwrap_or(false)
                };
                observed_live
                    .lock()
                    .unwrap()
                    .push((probe_email.clone(), live_has_probe));
                if let Some(o) = override_outcome {
                    return o;
                }
                if !dry_run && !live_has_probe {
                    return ProxyProbeOutcome {
                        ok: false,
                        status: "core_auth_failed".into(),
                        detail: "live config missing ephemeral probe identity".into(),
                        direct_target_ok: None,
                    };
                }
                ProxyProbeOutcome {
                    ok: true,
                    status: "passed".into(),
                    detail: format!("mock VLESS REALITY proxy passed {} -> {}", probe_email, probe_url),
                    direct_target_ok: Some(true),
                }
            })
        }
    }

    #[test]
    fn ops03_asset_matching_and_dgst_parsing() {
        let rel = GitHubReleaseRaw {
            id: 1001,
            tag_name: "v26.7.11".into(),
            name: Some("Xray v26.7.11".into()),
            prerelease: false,
            draft: false,
            published_at: Some("2026-07-11T10:00:00Z".into()),
            html_url: Some("https://github.com/XTLS/Xray-core/releases/tag/v26.7.11".into()),
            body: Some("Release notes".into()),
            assets: vec![
                GitHubReleaseAsset {
                    id: 501,
                    name: "Xray-linux-64.zip".into(),
                    size: 18_000_000,
                    url: "https://api.github.com/repos/XTLS/Xray-core/releases/assets/501".into(),
                    browser_download_url:
                        "https://github.com/XTLS/Xray-core/releases/download/v26.7.11/Xray-linux-64.zip"
                            .into(),
                    digest: Some(format!("sha256:{}", "a".repeat(64))),
                    state: Some("uploaded".into()),
                },
                GitHubReleaseAsset {
                    id: 502,
                    name: "Xray-linux-64.zip.dgst".into(),
                    size: 256,
                    url: "https://api.github.com/repos/XTLS/Xray-core/releases/assets/502".into(),
                    browser_download_url:
                        "https://github.com/XTLS/Xray-core/releases/download/v26.7.11/Xray-linux-64.zip.dgst"
                            .into(),
                    digest: None,
                    state: Some("uploaded".into()),
                },
            ],
        };

        let x86 = platform_for("linux", "x86_64");
        let m_x86 = match_release_asset(&rel, &x86, 1700000000);
        assert!(m_x86.deployable);
        let asset = m_x86.matched_asset.unwrap();
        assert_eq!(asset.asset_name, "Xray-linux-64.zip");
        assert_eq!(asset.dgst_asset_name.as_deref(), Some("Xray-linux-64.zip.dgst"));
        assert_eq!(asset.digest_sha256.as_deref(), Some("a".repeat(64).as_str()));

        // Missing platform asset on aarch64 -> deployable = false with explicit reason
        let arm64 = platform_for("linux", "aarch64");
        let m_arm = match_release_asset(&rel, &arm64, 1700000000);
        assert!(!m_arm.deployable);
        assert!(m_arm.undeployable_reason.contains("Xray-linux-arm64-v8a.zip"));

        // .dgst parsing & conflict check
        let dgst_sample = format!(
            "MD5= 1234567890abcdef\nSHA1= abcdef\nSHA2-256= {}\nSHA512= deadbeef\n",
            "A".repeat(64)
        );
        let parsed = parse_dgst_sha256(&dgst_sample).unwrap();
        assert_eq!(parsed, "a".repeat(64));
        assert_eq!(
            resolve_expected_sha256(Some(&"a".repeat(64)), Some(&dgst_sample)).unwrap(),
            "a".repeat(64)
        );
        // Conflicting API digest vs .dgst MUST fail
        assert!(resolve_expected_sha256(Some(&"b".repeat(64)), Some(&dgst_sample)).is_err());
        // Missing both MUST fail
        assert!(resolve_expected_sha256(None, None).is_err());
    }

    #[tokio::test]
    async fn ops03_rate_limit_fallback_serves_cached_releases() {
        let (dir, cfg, db) = test_env();
        let platform = platform_for("linux", "x86_64");
        let body = json!([
            {
                "id": 2001,
                "tag_name": "v26.8.1",
                "name": "v26.8.1",
                "prerelease": false,
                "draft": false,
                "published_at": "2026-08-01T00:00:00Z",
                "assets": [
                    {
                        "id": 601,
                        "name": "Xray-linux-64.zip",
                        "size": 1024,
                        "browser_download_url": "https://github.com/XTLS/Xray-core/releases/download/v26.8.1/Xray-linux-64.zip",
                        "digest": format!("sha256:{}", "c".repeat(64))
                    }
                ]
            },
            {
                "id": 2002,
                "tag_name": "v26.9.0-rc1",
                "name": "v26.9.0-rc1",
                "prerelease": true,
                "draft": false,
                "published_at": "2026-09-01T00:00:00Z",
                "assets": []
            }
        ])
        .to_string();

        let gh = MockGitHub {
            releases_resp: SyncMutex::new(Ok(GitHubHttpResponse {
                status_code: 200,
                body,
                rate_limit_remaining: Some(55),
                rate_limit_reset_at: 1800000000,
                has_next_page: true,
            })),
            downloads: SyncMutex::new(HashMap::new()),
        };

        // 1. Live fetch populates cache
        let page1 =
            fetch_releases_page_with_client(&cfg, &db, &gh, &platform, 1, 20, true, true, false, None)
                .await;
        assert!(!page1.from_cache);
        assert!(!page1.stale);
        assert_eq!(page1.releases.len(), 2);
        assert!(page1.releases[0].deployable);
        assert!(page1.releases[1].prerelease);
        assert!(!page1.releases[1].deployable);

        // 2. Simulate GitHub 403 rate limit on manual refresh -> falls back to cache with error + retry time
        let retry_ts = Utc::now().timestamp() + 1800;
        *gh.releases_resp.lock().unwrap() = Err(GitHubFetchError {
            message: "GitHub API 触发速率限制 (HTTP 403)".into(),
            status_code: 403,
            rate_limited: true,
            retry_after_at: retry_ts,
        });

        let fallback = fetch_releases_page_with_client(
            &cfg, &db, &gh, &platform, 1, 20, true, false, false, None,
        )
        .await;
        assert!(fallback.from_cache);
        assert!(fallback.stale);
        assert!(fallback.rate_limited);
        assert_eq!(fallback.retry_after_at, retry_ts);
        assert!(fallback.cached_at > 0);
        assert!(fallback.github_error.is_some());
        // include_prerelease=false filtered out rc1, leaving stable v26.8.1 browsable from cache
        assert_eq!(fallback.releases.len(), 1);
        assert_eq!(fallback.releases[0].tag, "v26.8.1");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ops04_zip_security_blocks_traversal_symlink_and_wrong_elf() {
        // Path traversal `../evil`
        let bad_trav = build_stored_zip(&[("../evil", b"pwn", 0o100644 << 16)]);
        let err = inspect_zip_archive(&bad_trav, &ZipSafetyLimits::default()).unwrap_err();
        assert!(err.contains("路径穿越"), "unexpected err: {}", err);

        // Absolute path `/etc/passwd`
        let bad_abs = build_stored_zip(&[("/etc/passwd", b"root", 0o100644 << 16)]);
        assert!(inspect_zip_archive(&bad_abs, &ZipSafetyLimits::default()).is_err());

        // Unix symlink (S_IFLNK = 0o120000)
        let bad_sym = build_stored_zip(&[("xray", b"/bin/sh", 0o120777 << 16)]);
        let err_sym = inspect_zip_archive(&bad_sym, &ZipSafetyLimits::default()).unwrap_err();
        assert!(err_sym.contains("符号链接"), "unexpected err: {}", err_sym);

        // Wrong ELF architecture (AArch64 binary on x86_64 host)
        let arm_elf = build_fake_elf(183, "v26.8.1");
        let x86_platform = platform_for("linux", "x86_64");
        assert!(verify_elf_bytes(&arm_elf, &x86_platform).is_err());

        // Matching x86_64 ELF passes
        let x86_elf = build_fake_elf(62, "v26.8.1");
        assert!(verify_elf_bytes(&x86_elf, &x86_platform).is_ok());
    }

    #[tokio::test]
    async fn ops04_sha256_mismatch_and_config_test_failure_do_not_switch() {
        let (dir, cfg, db) = test_env();
        let old_elf = build_fake_elf(62, "v26.7.11");
        fs::write(&cfg.xray_bin, &old_elf).unwrap();
        let old_sha = sha256_bytes(&old_elf);

        let new_elf = build_fake_elf(62, "v26.8.1");
        let good_zip = build_stored_zip(&[("xray", &new_elf, 0o100755 << 16)]);
        let good_zip_sha = sha256_bytes(&good_zip);

        // Case A: Tampered SHA-256 -> must fail in verifying without touching live binary
        let dl_url =
            "https://github.com/XTLS/Xray-core/releases/download/v26.8.1/Xray-linux-64.zip";
        let dgst_url =
            "https://github.com/XTLS/Xray-core/releases/download/v26.8.1/Xray-linux-64.zip.dgst";
        let mut downloads = HashMap::new();
        downloads.insert(dl_url.to_string(), good_zip.clone());
        downloads.insert(
            dgst_url.to_string(),
            format!("SHA2-256= {}\n", "f".repeat(64)).into_bytes(),
        );

        let gh = Arc::new(MockGitHub {
            releases_resp: SyncMutex::new(Err(GitHubFetchError {
                message: "unused".into(),
                status_code: 500,
                rate_limited: false,
                retry_after_at: 0,
            })),
            downloads: SyncMutex::new(downloads),
        });
        let rt = Arc::new(MockRuntime::default());

        let now = Utc::now().timestamp();
        let task_a = XrayUpgradeTask {
            task_id: "task-sha-fail".into(),
            kind: "upgrade".into(),
            from_version: "v26.7.11".into(),
            target_tag: "v26.8.1".into(),
            repo: XRAY_OFFICIAL_REPO.into(),
            release_id: 1,
            asset_id: 2,
            asset_name: "Xray-linux-64.zip".into(),
            download_url: dl_url.into(),
            dgst_url: dgst_url.into(),
            expected_sha256: String::new(),
            actual_sha256: String::new(),
            platform: "linux/x86_64".into(),
            status: "queued".into(),
            cancel_requested: false,
            use_saved_config: false,
            stage_timings: json!({}),
            health_check: json!({}),
            error_message: String::new(),
            rollback_result: String::new(),
            actor: "admin".into(),
            request_id: "req-1".into(),
            created_at: now,
            updated_at: now,
            finished_at: 0,
        };
        insert_task(&db, &task_a).unwrap();

        execute_deploy_task_with_deps(
            Arc::new(cfg.clone()),
            db.clone(),
            ApplyCoordinator::default(),
            "task-sha-fail".into(),
            gh.clone(),
            rt.clone(),
        )
        .await;

        let done_a = get_task(&db, "task-sha-fail").unwrap().unwrap();
        assert_eq!(done_a.status, "failed");
        assert!(done_a.error_message.contains("SHA-256"));
        assert_eq!(sha256_file(Path::new(&cfg.xray_bin)).unwrap(), old_sha);

        // Case B: Good SHA-256, but candidate binary fails `xray run -test` -> must NOT switch
        gh.downloads.lock().unwrap().insert(
            dgst_url.to_string(),
            format!("SHA2-256= {}\n", good_zip_sha).into_bytes(),
        );
        let mut rt_bad_cfg = MockRuntime::default();
        rt_bad_cfg.fail_config_for_tags.insert("ALWAYS".into());
        let mut task_b = task_a.clone();
        task_b.task_id = "task-cfg-fail".into();
        insert_task(&db, &task_b).unwrap();

        execute_deploy_task_with_deps(
            Arc::new(cfg.clone()),
            db.clone(),
            ApplyCoordinator::default(),
            "task-cfg-fail".into(),
            gh,
            Arc::new(rt_bad_cfg),
        )
        .await;

        let done_b = get_task(&db, "task-cfg-fail").unwrap().unwrap();
        assert_eq!(done_b.status, "failed");
        assert!(done_b.error_message.contains("mock config incompatible"));
        assert_eq!(sha256_file(Path::new(&cfg.xray_bin)).unwrap(), old_sha);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn ops04_and_ops05_deploy_auto_rollback_and_startup_recovery() {
        let (dir, cfg, db) = test_env();
        let v1_elf = build_fake_elf(62, "v26.7.11");
        fs::write(&cfg.xray_bin, &v1_elf).unwrap();

        let v2_elf = build_fake_elf(62, "v26.8.1");
        let v2_zip = build_stored_zip(&[
            ("xray", &v2_elf, 0o100755 << 16),
            ("geoip.dat", b"GEOIP", 0o100644 << 16),
        ]);
        let v2_zip_sha = sha256_bytes(&v2_zip);

        let dl_url =
            "https://github.com/XTLS/Xray-core/releases/download/v26.8.1/Xray-linux-64.zip";
        let dgst_url =
            "https://github.com/XTLS/Xray-core/releases/download/v26.8.1/Xray-linux-64.zip.dgst";
        let mut downloads = HashMap::new();
        downloads.insert(dl_url.to_string(), v2_zip);
        downloads.insert(
            dgst_url.to_string(),
            format!("SHA2-256= {}\n", v2_zip_sha).into_bytes(),
        );
        let gh = Arc::new(MockGitHub {
            releases_resp: SyncMutex::new(Err(GitHubFetchError {
                message: "unused".into(),
                status_code: 500,
                rate_limited: false,
                retry_after_at: 0,
            })),
            downloads: SyncMutex::new(downloads),
        });

        // 1. Health check fails on v26.8.1 -> must auto-rollback to v26.7.11!
        let mut rt_fail_hc = MockRuntime::default();
        rt_fail_hc.fail_health_for_tags.insert("v26.8.1".into());
        let now = Utc::now().timestamp();
        let task_rb = XrayUpgradeTask {
            task_id: "task-auto-rb".into(),
            kind: "upgrade".into(),
            from_version: "v26.7.11".into(),
            target_tag: "v26.8.1".into(),
            repo: XRAY_OFFICIAL_REPO.into(),
            release_id: 10,
            asset_id: 20,
            asset_name: "Xray-linux-64.zip".into(),
            download_url: dl_url.into(),
            dgst_url: dgst_url.into(),
            expected_sha256: v2_zip_sha.clone(),
            actual_sha256: String::new(),
            platform: "linux/x86_64".into(),
            status: "queued".into(),
            cancel_requested: false,
            use_saved_config: false,
            stage_timings: json!({}),
            health_check: json!({}),
            error_message: String::new(),
            rollback_result: String::new(),
            actor: "admin".into(),
            request_id: "req-rb".into(),
            created_at: now,
            updated_at: now,
            finished_at: 0,
        };
        insert_task(&db, &task_rb).unwrap();

        execute_deploy_task_with_deps(
            Arc::new(cfg.clone()),
            db.clone(),
            ApplyCoordinator::default(),
            "task-auto-rb".into(),
            gh.clone(),
            Arc::new(rt_fail_hc),
        )
        .await;

        let after_rb = get_task(&db, "task-auto-rb").unwrap().unwrap();
        assert_eq!(after_rb.status, "rolled_back");
        assert!(after_rb.error_message.contains("mock health check failed"));
        assert!(after_rb.rollback_result.contains("v26.7.11"));
        assert_eq!(
            normalize_xray_version(&read_fake_elf_tag(Path::new(&cfg.xray_bin)).unwrap()),
            "v26.7.11"
        );

        // 2. Healthy deploy to v26.8.1 succeeds & preserves v26.7.11 locally
        let rt_ok = Arc::new(MockRuntime::default());
        let mut task_ok = task_rb.clone();
        task_ok.task_id = "task-deploy-ok".into();
        insert_task(&db, &task_ok).unwrap();

        execute_deploy_task_with_deps(
            Arc::new(cfg.clone()),
            db.clone(),
            ApplyCoordinator::default(),
            "task-deploy-ok".into(),
            gh,
            rt_ok.clone(),
        )
        .await;

        let done_ok = get_task(&db, "task-deploy-ok").unwrap().unwrap();
        assert_eq!(done_ok.status, "succeeded");
        assert!(rt_ok.flushed.load(Ordering::SeqCst));
        assert_eq!(
            normalize_xray_version(&read_fake_elf_tag(Path::new(&cfg.xray_bin)).unwrap()),
            "v26.8.1"
        );
        let versions = list_installed_versions(&db).unwrap();
        assert!(versions.iter().any(|v| v.tag == "v26.8.1" && v.is_current));
        assert!(versions
            .iter()
            .any(|v| v.tag == "v26.7.11" && !v.is_current && v.offline_rollback_ready));

        // 3. Startup recovery after NodePulse restart:
        //    - pre-switch task ('downloading') -> marked 'failed'
        //    - in-switch task ('restarting') whose target v26.8.1 IS running & healthy -> marked 'succeeded'
        let mut t_pre = task_rb.clone();
        t_pre.task_id = "task-rec-pre".into();
        t_pre.status = "downloading".into();
        insert_task(&db, &t_pre).unwrap();

        let mut t_sw = task_rb.clone();
        t_sw.task_id = "task-rec-sw".into();
        t_sw.status = "restarting".into();
        insert_task(&db, &t_sw).unwrap();

        let actions = recover_pending_tasks_with_runtime(
            Arc::new(cfg.clone()),
            db.clone(),
            ApplyCoordinator::default(),
            rt_ok,
        )
        .await;
        assert_eq!(actions.len(), 2);
        assert_eq!(get_task(&db, "task-rec-pre").unwrap().unwrap().status, "failed");
        assert_eq!(get_task(&db, "task-rec-sw").unwrap().unwrap().status, "succeeded");

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn ops05_offline_rollback_reconciles_revoked_users_and_sanitizes_diff() {
        let (dir, cfg, db) = test_env();
        let v1_elf = build_fake_elf(62, "v26.7.11");
        let v2_elf = build_fake_elf(62, "v26.8.1");
        fs::write(&cfg.xray_bin, &v2_elf).unwrap();

        // Save v1 archived binary with an OLD config snapshot that included BOTH alice & bob
        // AND lacked `minClientVer` (so v1 binary rejects current config containing `minClientVer`)
        let v1_dir = dir.join("xray-versions").join("v26.7.11");
        fs::create_dir_all(&v1_dir).unwrap();
        let v1_bin = v1_dir.join("xray");
        fs::write(&v1_bin, &v1_elf).unwrap();
        let v1_sha = sha256_bytes(&v1_elf);

        let old_saved_cfg = json!({
            "inbounds": [
                {
                    "tag": "in-443-tcp",
                    "protocol": "vless",
                    "port": 443,
                    "settings": {
                        "clients": [
                            {"id": "11111111-2222-4333-8444-555555555555", "email": "alice", "level": 0},
                            {"id": "22222222-2222-4333-8444-555555555555", "email": "bob", "level": 0}
                        ],
                        "decryption": "none"
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "reality",
                        "realitySettings": {
                            "privateKey": "SUPER_SECRET_PRIVATE_KEY",
                            "serverNames": ["node.example.com"],
                            "shortIds": ["1234"]
                        }
                    }
                }
            ]
        });

        upsert_installed_version(
            &db,
            &InstalledXrayVersion {
                tag: "v26.7.11".into(),
                binary_path: v1_bin.to_string_lossy().into_owned(),
                asset_dir: v1_dir.to_string_lossy().into_owned(),
                sha256: v1_sha,
                asset_name: "Xray-linux-64.zip".into(),
                version_output: "Xray 26.7.11 Mock".into(),
                verified_at: 1700000000,
                config_version: 5,
                config_snapshot_json: old_saved_cfg.to_string(),
                is_current: false,
                status: "verified".into(),
                installed_at: 1700000000,
                binary_exists: true,
                offline_rollback_ready: true,
            },
        )
        .unwrap();

        // Now REVOKE bob (disable bob via DB API) AND rotate alice's VLESS client credentials (B13)!
        let inbounds = db.list_inbounds().unwrap();
        let ib_id = inbounds[0].id;
        let users = db.list_users().unwrap();
        let alice = users.iter().find(|u| u.name == "alice").unwrap().clone();
        let bob = users.iter().find(|u| u.name == "bob").unwrap().clone();

        db.update_user_profile(
            bob.id,
            None,
            &crate::db::UserProfileUpdate {
                name: bob.name.clone(),
                sub_token: bob.sub_token.clone(),
                vless_uuid: bob.vless_uuid.clone(),
                vless_flow: bob.vless_flow.clone(),
                hy2_password: bob.hy2_password.clone(),
                enabled: false,
                quota_bytes: bob.quota_bytes,
                expire_at: bob.expire_at,
                note: bob.note.clone(),
                auto_reset_enabled: bob.auto_reset_enabled,
                reset_day: bob.reset_day,
            },
        )
        .unwrap();

        let alice_clients = db.list_clients_for_user(alice.id, false).unwrap();
        let alice_vless = alice_clients
            .iter()
            .find(|c| c.protocol == "vless-reality")
            .expect("alice must have default VLESS client");
        let alice_rotated = db.rotate_client_credentials(alice_vless.id, None).unwrap();

        let mut rt = MockRuntime::default();
        rt.fail_config_for_tags.insert("v26.7.11".into());

        // Step 1: Without `use_saved_config`, incompatible current config returns diff with secrets redacted
        let pre1 = precheck_offline_rollback(&cfg, &db, &rt, "v26.7.11", false, None).unwrap();
        match pre1 {
            RollbackPrecheckOutcome::IncompatibleConfig {
                diff,
                saved_config_version,
                has_saved_config,
                ..
            } => {
                assert!(has_saved_config);
                assert_eq!(saved_config_version, 5);
                let diff_str = diff.to_string();
                assert!(!diff_str.contains("SUPER_SECRET_PRIVATE_KEY"));
                assert!(!diff_str.contains(&alice_rotated.vless_uuid));
            }
            _ => panic!("expected IncompatibleConfig"),
        }

        // Step 2: User confirms `use_saved_config = true` -> offline rollback succeeds AND
        //         written config MUST exclude revoked bob AND use alice's NEW rotated UUID!
        let now = Utc::now().timestamp();
        let rb_task = XrayUpgradeTask {
            task_id: "task-offline-rb".into(),
            kind: "rollback".into(),
            from_version: "v26.8.1".into(),
            target_tag: "v26.7.11".into(),
            repo: XRAY_OFFICIAL_REPO.into(),
            release_id: 0,
            asset_id: 0,
            asset_name: "Xray-linux-64.zip".into(),
            download_url: String::new(),
            dgst_url: String::new(),
            expected_sha256: String::new(),
            actual_sha256: String::new(),
            platform: "linux/x86_64".into(),
            status: "queued".into(),
            cancel_requested: false,
            use_saved_config: true,
            stage_timings: json!({}),
            health_check: json!({}),
            error_message: String::new(),
            rollback_result: String::new(),
            actor: "admin".into(),
            request_id: "req-off-rb".into(),
            created_at: now,
            updated_at: now,
            finished_at: 0,
        };
        insert_task(&db, &rb_task).unwrap();

        execute_rollback_task_with_deps(
            Arc::new(cfg.clone()),
            db.clone(),
            ApplyCoordinator::default(),
            "task-offline-rb".into(),
            true,
            None,
            Arc::new(rt),
        )
        .await;

        let done = get_task(&db, "task-offline-rb").unwrap().unwrap();
        assert_eq!(done.status, "succeeded");
        assert_eq!(
            normalize_xray_version(&read_fake_elf_tag(Path::new(&cfg.xray_bin)).unwrap()),
            "v26.7.11"
        );

        let live_cfg_text = fs::read_to_string(&cfg.xray_config_path).unwrap();
        let live_cfg: Value = serde_json::from_str(&live_cfg_text).unwrap();
        let clients = live_cfg["inbounds"][0]["settings"]["clients"]
            .as_array()
            .unwrap();
        assert_eq!(clients.len(), 1, "revoked user bob MUST NOT be re-admitted");
        assert_eq!(clients[0]["email"], alice_rotated.xray_inbound_email(ib_id));
        assert_eq!(
            clients[0]["id"], alice_rotated.vless_uuid,
            "alice must retain rotated client UUID"
        );
        assert!(
            !live_cfg_text.contains(PROBE_EMAIL_PREFIX),
            "temporary probe identity must be completely cleaned from final live config"
        );

        // Verify ZERO business backup directory/archives were created
        assert!(!dir.join("backups").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn ops04_cancel_policy_and_http_router_guards() {
        let (dir, mut cfg, db) = test_env();
        cfg.dry_run = true;
        let session_tok = issue_session(&db, "admin").unwrap();
        let cookie_hdr = format!("np_session={}", session_tok);

        let state = AdminState {
            cfg: Arc::new(cfg),
            db: db.clone(),
            telemetry: LiveTelemetry::default(),
            limiter: LoginRateLimiter::default(),
            coordinator: ApplyCoordinator::default(),
        };

        // 1. Unauthenticated request -> 401
        let app = router().with_state(state.clone());
        let resp = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/ops/xray/versions")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // 2. Authenticated GET /ops/xray/versions -> 200
        let app = router().with_state(state.clone());
        let resp = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/ops/xray/versions")
                    .header("cookie", &cookie_hdr)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // 3. Cancel policy: downloading task -> 200 OK; switching task -> 409 Conflict
        let now = Utc::now().timestamp();
        let mk_task = |id: &str, status: &str| XrayUpgradeTask {
            task_id: id.into(),
            kind: "upgrade".into(),
            from_version: "v26.7.11".into(),
            target_tag: "v26.8.1".into(),
            repo: XRAY_OFFICIAL_REPO.into(),
            release_id: 1,
            asset_id: 2,
            asset_name: "Xray-linux-64.zip".into(),
            download_url: "https://github.com/XTLS/Xray-core/releases/download/v26.8.1/Xray-linux-64.zip".into(),
            dgst_url: String::new(),
            expected_sha256: String::new(),
            actual_sha256: String::new(),
            platform: "linux/x86_64".into(),
            status: status.into(),
            cancel_requested: false,
            use_saved_config: false,
            stage_timings: json!({}),
            health_check: json!({}),
            error_message: String::new(),
            rollback_result: String::new(),
            actor: "admin".into(),
            request_id: "req".into(),
            created_at: now,
            updated_at: now,
            finished_at: 0,
        };
        insert_task(&db, &mk_task("t-dl", "downloading")).unwrap();
        insert_task(&db, &mk_task("t-sw", "switching")).unwrap();

        let app = router().with_state(state.clone());
        let resp_dl = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/ops/xray/tasks/t-dl/cancel")
                    .header("cookie", &cookie_hdr)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_dl.status(), StatusCode::OK);
        assert!(get_task(&db, "t-dl").unwrap().unwrap().cancel_requested);

        let app = router().with_state(state);
        let resp_sw = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/ops/xray/tasks/t-sw/cancel")
                    .header("cookie", &cookie_hdr)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_sw.status(), StatusCode::CONFLICT);
        let body_bytes = resp_sw.into_body().collect().await.unwrap().to_bytes();
        let body_json: Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body_json["code"], "CANCEL_NOT_ALLOWED_IN_SWITCH_STAGE");

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn ops04_health_check_and_recovery_never_mistake_disk_candidate_for_running_version() {
        let (dir, cfg, db) = test_env();
        let old_elf = build_fake_elf(62, "v26.10.31");
        let new_elf = build_fake_elf(62, "v26.11.9");
        fs::write(&cfg.xray_bin, &old_elf).unwrap();

        let rt = Arc::new(MockRuntime::default());
        // Archive running v26.10.31 cleanly before switching
        let archived = ensure_current_binary_archived(&cfg, &db, rt.as_ref())
            .unwrap()
            .expect("must archive current running binary");
        assert_eq!(archived.tag, "v26.10.31");

        // Simulate crash mid-`switching`: on-disk candidate v26.11.9 replaced `cfg.xray_bin`,
        // BEFORE systemd restarted xray (so running process is STILL v26.10.31!).
        let cand_path = dir.join("candidate-v26.11.9");
        fs::write(&cand_path, &new_elf).unwrap();
        rt.atomic_swap_binary(&cand_path, Path::new(&cfg.xray_bin))
            .unwrap();

        // Disk reports v26.11.9, while running process is STILL v26.10.31!
        assert_eq!(
            normalize_xray_version(&rt.xray_version(Path::new(&cfg.xray_bin)).unwrap()),
            "v26.11.9"
        );
        assert_eq!(
            normalize_xray_version(&rt.running_xray_version(&cfg).unwrap()),
            "v26.10.31"
        );

        // 1. Health check for v26.11.9 MUST FAIL (must not mistake disk candidate for running version!)
        let inbounds = db.list_inbounds().unwrap();
        assert!(
            rt.health_check(&cfg, "v26.11.9", &inbounds).await.is_err(),
            "health_check must reject unstarted on-disk candidate v26.11.9"
        );

        // 2. Startup recovery of an interrupted `switching` task MUST NOT falsely mark it succeeded;
        //    instead it detects running v26.10.31, restores v26.10.31 onto disk, and finishes rolled_back!
        let now = Utc::now().timestamp();
        insert_task(
            &db,
            &XrayUpgradeTask {
                task_id: "t-crash-switch".into(),
                kind: "upgrade".into(),
                from_version: "v26.10.31".into(),
                target_tag: "v26.11.9".into(),
                repo: XRAY_OFFICIAL_REPO.into(),
                release_id: 99,
                asset_id: 100,
                asset_name: "Xray-linux-64.zip".into(),
                download_url: "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip".into(),
                dgst_url: String::new(),
                expected_sha256: String::new(),
                actual_sha256: String::new(),
                platform: "linux/x86_64".into(),
                status: "switching".into(),
                cancel_requested: false,
                use_saved_config: false,
                stage_timings: json!({}),
                health_check: json!({}),
                error_message: String::new(),
                rollback_result: String::new(),
                actor: "admin".into(),
                request_id: "req-crash".into(),
                created_at: now,
                updated_at: now,
                finished_at: 0,
            },
        )
        .unwrap();

        let actions = recover_pending_tasks_with_runtime(
            Arc::new(cfg.clone()),
            db.clone(),
            ApplyCoordinator::default(),
            rt.clone(),
        )
        .await;
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0].new_status, "rolled_back");
        assert_eq!(actions[0].actual_version, "v26.10.31");
        assert_eq!(
            normalize_xray_version(&rt.xray_version(Path::new(&cfg.xray_bin)).unwrap()),
            "v26.10.31",
            "on-disk binary must be restored back to running version v26.10.31"
        );
        assert!(
            get_installed_version(&db, "v26.11.9").unwrap().is_none(),
            "unstarted disk candidate v26.11.9 must NEVER be archived as verified current version"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn b09_a_normal_upgrade_with_reality_proxy_probe_cleanup_and_non_billing() {
        let (dir, cfg, db) = test_env();
        let v1_elf = build_fake_elf(62, "v26.7.11");
        fs::write(&cfg.xray_bin, &v1_elf).unwrap();
        let (init_cfg, _) = render_current_xray_snapshot_from_db(&cfg, &db).unwrap();
        write_private_file_atomic(
            Path::new(&cfg.xray_config_path),
            serde_json::to_string_pretty(&init_cfg).unwrap().as_bytes(),
        )
        .unwrap();

        let v2_elf = build_fake_elf(62, "v26.8.1");
        let v2_zip = build_stored_zip(&[
            ("xray", &v2_elf, 0o100755 << 16),
            ("geoip.dat", b"GEOIP_DATA_V2", 0o100644 << 16),
            ("geosite.dat", b"GEOSITE_DATA_V2", 0o100644 << 16),
        ]);
        let v2_zip_sha = sha256_bytes(&v2_zip);

        let dl_url =
            "https://github.com/XTLS/Xray-core/releases/download/v26.8.1/Xray-linux-64.zip";
        let dgst_url =
            "https://github.com/XTLS/Xray-core/releases/download/v26.8.1/Xray-linux-64.zip.dgst";
        let mut downloads = HashMap::new();
        downloads.insert(dl_url.to_string(), v2_zip);
        downloads.insert(
            dgst_url.to_string(),
            format!("SHA2-256= {}\n", v2_zip_sha).into_bytes(),
        );
        let gh = Arc::new(MockGitHub {
            releases_resp: SyncMutex::new(Err(GitHubFetchError {
                message: "unused".into(),
                status_code: 500,
                rate_limited: false,
                retry_after_at: 0,
            })),
            downloads: SyncMutex::new(downloads),
        });

        let mut rt = MockRuntime::default();
        rt.require_geo_assets = true;
        let rt = Arc::new(rt);

        let now = Utc::now().timestamp();
        let task_id = "task-b09-a-ok";
        let task = XrayUpgradeTask {
            task_id: task_id.into(),
            kind: "upgrade".into(),
            from_version: "v26.7.11".into(),
            target_tag: "v26.8.1".into(),
            repo: XRAY_OFFICIAL_REPO.into(),
            release_id: 201,
            asset_id: 301,
            asset_name: "Xray-linux-64.zip".into(),
            download_url: dl_url.into(),
            dgst_url: dgst_url.into(),
            expected_sha256: v2_zip_sha.clone(),
            actual_sha256: String::new(),
            platform: "linux/x86_64".into(),
            status: "queued".into(),
            cancel_requested: false,
            use_saved_config: false,
            stage_timings: json!({}),
            health_check: json!({}),
            error_message: String::new(),
            rollback_result: String::new(),
            actor: "admin".into(),
            request_id: "req-b09-a".into(),
            created_at: now,
            updated_at: now,
            finished_at: 0,
        };
        insert_task(&db, &task).unwrap();

        execute_deploy_task_with_deps(
            Arc::new(cfg.clone()),
            db.clone(),
            ApplyCoordinator::default(),
            task_id.into(),
            gh.clone(),
            rt.clone(),
        )
        .await;

        let done = get_task(&db, task_id).unwrap().unwrap();
        assert_eq!(done.status, "succeeded");
        let hc: HealthCheckReport = serde_json::from_value(done.health_check.clone()).unwrap();
        assert!(hc.ok);
        assert!(hc.version_matched);
        assert!(hc.exe_matches_disk);
        assert!(hc.binary_sha256_ok);
        assert!(hc.config_sha256_ok);
        assert!(hc.proxy_probe_ok);
        assert_eq!(hc.proxy_probe_status, "passed");
        assert!(hc.probe_identity_cleaned);

        // Verify temporary probe identity WAS genuinely injected during probe and CLEANED afterwards
        let expected_probe_email = format!("{}{}", PROBE_EMAIL_PREFIX, task_id);
        assert_eq!(
            rt.observed_probe_emails.lock().unwrap().as_slice(),
            &[expected_probe_email.clone()]
        );
        assert_eq!(
            rt.observed_probe_in_live_cfg.lock().unwrap().as_slice(),
            &[(expected_probe_email.clone(), true)]
        );
        let live_cfg_after = fs::read_to_string(&cfg.xray_config_path).unwrap();
        assert!(
            !live_cfg_after.contains(PROBE_EMAIL_PREFIX),
            "ephemeral probe identity must be completely stripped from live config after probe"
        );
        assert!(
            !probe_marker_path(&cfg, task_id).exists(),
            "probe lifecycle marker file must be removed after cleanup"
        );

        // Verify probe identity NEVER inserted into users/clients and probe traffic NEVER billed to users
        let users_before = db.list_users().unwrap();
        assert!(!users_before.iter().any(|u| u.name.contains(PROBE_EMAIL_PREFIX)));
        let alice_before = users_before.iter().find(|u| u.name == "alice").unwrap().clone();
        let ib = db.list_inbounds().unwrap().into_iter().next().unwrap();
        let alice_vless = db
            .list_clients_for_user(alice_before.id, false)
            .unwrap()
            .into_iter()
            .find(|c| c.protocol == "vless-reality")
            .unwrap();
        let alice_metric_key = alice_vless.xray_inbound_email(ib.id);
        let probe_metric_key = format!("{}@ib{}", expected_probe_email, ib.id);

        let mut user_readings = HashMap::new();
        user_readings.insert(alice_metric_key, (1234i64, 5678i64));
        user_readings.insert(probe_metric_key, (9_999_999i64, 8_888_888i64));
        let mut inbound_readings = HashMap::new();
        inbound_readings.insert(ib.tag.clone(), (1234i64, 5678i64));

        let batch_res = db
            .commit_traffic_batch_for_epoch(
                &crate::db::TrafficBatchInput {
                    batch_id: "batch-b09-probe-nonbill".into(),
                    source: "xray".into(),
                    protocol: "vless-reality".into(),
                    core_generation: "gen-1".into(),
                    now_ts: now + 10,
                    tz_offset_secs: 0,
                    user_readings,
                    inbound_readings,
                    cumulative: false,
                    default_inbound_tag: Some(ib.tag.clone()),
                },
                None,
            )
            .unwrap();
        assert_eq!(batch_res.total_user_up, 1234);
        assert_eq!(batch_res.total_user_down, 5678);

        let alice_after = db
            .list_users()
            .unwrap()
            .into_iter()
            .find(|u| u.id == alice_before.id)
            .unwrap();
        assert_eq!(alice_after.up_bytes, alice_before.up_bytes + 1234);
        assert_eq!(alice_after.down_bytes, alice_before.down_bytes + 5678);

        // Verify `operations` synced and `xray_upgrade_failed` alert NOT active
        let op = db.get_operation(task_id).unwrap().unwrap();
        assert_eq!(op.status, "succeeded");
        assert!(db
            .list_alerts(true)
            .unwrap()
            .into_iter()
            .all(|a| a.dedup_key != XRAY_UPGRADE_ALERT_KEY));

        // Sub-check: when all VLESS REALITY inbounds are disabled, probe returns `skipped_no_vless_inbound`
        let mut disabled_ib = ib.clone();
        disabled_ib.enabled = false;
        db.upsert_inbound(&disabled_ib).unwrap();

        let v3_elf = build_fake_elf(62, "v26.9.0");
        let v3_zip = build_stored_zip(&[
            ("xray", &v3_elf, 0o100755 << 16),
            ("geoip.dat", b"GEOIP_DATA_V3", 0o100644 << 16),
            ("geosite.dat", b"GEOSITE_DATA_V3", 0o100644 << 16),
        ]);
        let v3_sha = sha256_bytes(&v3_zip);
        let dl_v3 =
            "https://github.com/XTLS/Xray-core/releases/download/v26.9.0/Xray-linux-64.zip";
        let dgst_v3 =
            "https://github.com/XTLS/Xray-core/releases/download/v26.9.0/Xray-linux-64.zip.dgst";
        gh.downloads.lock().unwrap().insert(dl_v3.into(), v3_zip);
        gh.downloads
            .lock()
            .unwrap()
            .insert(dgst_v3.into(), format!("SHA2-256= {}\n", v3_sha).into_bytes());

        let mut task_novless = task.clone();
        task_novless.task_id = "task-b09-a-novless".into();
        task_novless.from_version = "v26.8.1".into();
        task_novless.target_tag = "v26.9.0".into();
        task_novless.download_url = dl_v3.into();
        task_novless.dgst_url = dgst_v3.into();
        task_novless.expected_sha256 = v3_sha;
        insert_task(&db, &task_novless).unwrap();

        execute_deploy_task_with_deps(
            Arc::new(cfg.clone()),
            db.clone(),
            ApplyCoordinator::default(),
            "task-b09-a-novless".into(),
            gh,
            rt,
        )
        .await;
        let done_nv = get_task(&db, "task-b09-a-novless").unwrap().unwrap();
        assert_eq!(done_nv.status, "succeeded");
        let hc_nv: HealthCheckReport = serde_json::from_value(done_nv.health_check).unwrap();
        assert_eq!(hc_nv.proxy_probe_status, "skipped_no_vless_inbound");
        assert!(hc_nv.proxy_probe_ok);
        assert!(hc_nv.probe_identity_cleaned);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn b09_b_proxy_probe_auth_failure_rolls_back_and_target_unreachable_not_succeeded() {
        // Direct classification checks for B09.6
        let direct_ok = Ok((Some(0), 204u16, String::new()));
        let c_auth = classify_proxy_probe_failure(
            None,
            Some(35),
            0,
            "",
            "failed to process outbound traffic > websocket/reality handshake failed",
            Some(&direct_ok),
            DEFAULT_XRAY_PROBE_URL,
        );
        assert_eq!(c_auth.status, "core_auth_failed");
        assert!(!c_auth.ok);

        let direct_fail = Ok((Some(28), 0u16, "timeout".to_string()));
        let c_net = classify_proxy_probe_failure(
            None,
            Some(28),
            0,
            "curl: (28) Operation timed out after 8000 milliseconds",
            "",
            Some(&direct_fail),
            DEFAULT_XRAY_PROBE_URL,
        );
        assert_eq!(c_net.status, "target_unreachable");
        assert!(!c_net.ok);

        let (dir, cfg, db) = test_env();
        let v1_elf = build_fake_elf(62, "v26.7.11");
        fs::write(&cfg.xray_bin, &v1_elf).unwrap();
        let (init_cfg, _) = render_current_xray_snapshot_from_db(&cfg, &db).unwrap();
        write_private_file_atomic(
            Path::new(&cfg.xray_config_path),
            serde_json::to_string_pretty(&init_cfg).unwrap().as_bytes(),
        )
        .unwrap();

        let v2_elf = build_fake_elf(62, "v26.8.1");
        let v2_zip = build_stored_zip(&[
            ("xray", &v2_elf, 0o100755 << 16),
            ("geoip.dat", b"GEOIP_DATA", 0o100644 << 16),
            ("geosite.dat", b"GEOSITE_DATA", 0o100644 << 16),
        ]);
        let v2_sha = sha256_bytes(&v2_zip);
        let dl_url =
            "https://github.com/XTLS/Xray-core/releases/download/v26.8.1/Xray-linux-64.zip";
        let dgst_url =
            "https://github.com/XTLS/Xray-core/releases/download/v26.8.1/Xray-linux-64.zip.dgst";
        let mut downloads = HashMap::new();
        downloads.insert(dl_url.into(), v2_zip);
        downloads.insert(dgst_url.into(), format!("SHA2-256= {}\n", v2_sha).into_bytes());
        let gh = Arc::new(MockGitHub {
            releases_resp: SyncMutex::new(Err(GitHubFetchError {
                message: "unused".into(),
                status_code: 500,
                rate_limited: false,
                retry_after_at: 0,
            })),
            downloads: SyncMutex::new(downloads),
        });

        let now = Utc::now().timestamp();
        let mk_task = |tid: &str| XrayUpgradeTask {
            task_id: tid.into(),
            kind: "upgrade".into(),
            from_version: "v26.7.11".into(),
            target_tag: "v26.8.1".into(),
            repo: XRAY_OFFICIAL_REPO.into(),
            release_id: 202,
            asset_id: 302,
            asset_name: "Xray-linux-64.zip".into(),
            download_url: dl_url.into(),
            dgst_url: dgst_url.into(),
            expected_sha256: v2_sha.clone(),
            actual_sha256: String::new(),
            platform: "linux/x86_64".into(),
            status: "queued".into(),
            cancel_requested: false,
            use_saved_config: false,
            stage_timings: json!({}),
            health_check: json!({}),
            error_message: String::new(),
            rollback_result: String::new(),
            actor: "admin".into(),
            request_id: format!("req-{}", tid),
            created_at: now,
            updated_at: now,
            finished_at: 0,
        };

        // Case 1: API/port/StatsService healthy, ONLY VLESS REALITY proxy handshake fails -> REJECT & auto-rollback!
        let mut rt_auth_fail = MockRuntime::default();
        rt_auth_fail.proxy_probe_outcomes_for_tags.insert(
            "v26.8.1".into(),
            ProxyProbeOutcome {
                ok: false,
                status: "core_auth_failed".into(),
                detail: "REALITY publicKey/shortId auth rejected".into(),
                direct_target_ok: Some(true),
            },
        );
        insert_task(&db, &mk_task("task-b09-b-authfail")).unwrap();
        execute_deploy_task_with_deps(
            Arc::new(cfg.clone()),
            db.clone(),
            ApplyCoordinator::default(),
            "task-b09-b-authfail".into(),
            gh.clone(),
            Arc::new(rt_auth_fail),
        )
        .await;

        let done_auth = get_task(&db, "task-b09-b-authfail").unwrap().unwrap();
        assert_eq!(done_auth.status, "rolled_back");
        assert!(done_auth.error_message.contains("core_auth_failed"));
        assert_eq!(
            normalize_xray_version(&read_fake_elf_tag(Path::new(&cfg.xray_bin)).unwrap()),
            "v26.7.11"
        );
        assert!(
            !fs::read_to_string(&cfg.xray_config_path)
                .unwrap()
                .contains(PROBE_EMAIL_PREFIX),
            "probe identity must be cleaned even when probe fails and rolls back"
        );
        assert!(db
            .list_alerts(true)
            .unwrap()
            .iter()
            .any(|a| a.dedup_key == XRAY_UPGRADE_ALERT_KEY));

        // Case 2: Local VLESS REALITY & API healthy, ONLY external probe URL unreachable -> degraded (NEVER succeeded!)
        let mut rt_net_fail = MockRuntime::default();
        rt_net_fail.proxy_probe_outcomes_for_tags.insert(
            "v26.8.1".into(),
            ProxyProbeOutcome {
                ok: false,
                status: "target_unreachable".into(),
                detail: "external probe url timed out; direct reachability also false".into(),
                direct_target_ok: Some(false),
            },
        );
        insert_task(&db, &mk_task("task-b09-b-netfail")).unwrap();
        execute_deploy_task_with_deps(
            Arc::new(cfg.clone()),
            db.clone(),
            ApplyCoordinator::default(),
            "task-b09-b-netfail".into(),
            gh,
            Arc::new(rt_net_fail),
        )
        .await;

        let done_net = get_task(&db, "task-b09-b-netfail").unwrap().unwrap();
        assert_eq!(done_net.status, "degraded");
        assert_ne!(done_net.status, "succeeded");
        let hc_net: HealthCheckReport = serde_json::from_value(done_net.health_check).unwrap();
        assert!(!hc_net.ok);
        assert!(!hc_net.proxy_probe_ok);
        assert_eq!(hc_net.proxy_probe_status, "target_unreachable");
        assert!(hc_net.probe_identity_cleaned);
        assert!(done_net.rollback_result.contains("外部探针目标不可达"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn b09_c_config_write_failure_missing_geo_digest_mismatch_and_exe_mismatch_reject() {
        let (dir, cfg, db) = test_env();
        let v1_elf = build_fake_elf(62, "v26.7.11");
        fs::write(&cfg.xray_bin, &v1_elf).unwrap();

        let v2_elf = build_fake_elf(62, "v26.8.1");
        let v2_zip_no_geo = build_stored_zip(&[("xray", &v2_elf, 0o100755 << 16)]);
        let v2_no_geo_sha = sha256_bytes(&v2_zip_no_geo);
        let v2_zip_with_geo = build_stored_zip(&[
            ("xray", &v2_elf, 0o100755 << 16),
            ("geoip.dat", b"GEOIP_VALID", 0o100644 << 16),
            ("geosite.dat", b"GEOSITE_VALID", 0o100644 << 16),
        ]);
        let v2_with_geo_sha = sha256_bytes(&v2_zip_with_geo);

        let dl_no_geo =
            "https://github.com/XTLS/Xray-core/releases/download/v26.8.1/Xray-linux-64-nogeo.zip";
        let dgst_no_geo =
            "https://github.com/XTLS/Xray-core/releases/download/v26.8.1/Xray-linux-64-nogeo.zip.dgst";
        let dl_with_geo =
            "https://github.com/XTLS/Xray-core/releases/download/v26.8.1/Xray-linux-64.zip";
        let dgst_with_geo =
            "https://github.com/XTLS/Xray-core/releases/download/v26.8.1/Xray-linux-64.zip.dgst";

        let mut downloads = HashMap::new();
        downloads.insert(dl_no_geo.into(), v2_zip_no_geo);
        downloads.insert(dgst_no_geo.into(), format!("SHA2-256= {}\n", v2_no_geo_sha).into_bytes());
        downloads.insert(dl_with_geo.into(), v2_zip_with_geo);
        downloads.insert(dgst_with_geo.into(), format!("SHA2-256= {}\n", v2_with_geo_sha).into_bytes());
        let gh = Arc::new(MockGitHub {
            releases_resp: SyncMutex::new(Err(GitHubFetchError {
                message: "unused".into(),
                status_code: 500,
                rate_limited: false,
                retry_after_at: 0,
            })),
            downloads: SyncMutex::new(downloads),
        });

        let now = Utc::now().timestamp();
        let mk_task = |tid: &str, url: &str, dgst: &str, sha: &str| XrayUpgradeTask {
            task_id: tid.into(),
            kind: "upgrade".into(),
            from_version: "v26.7.11".into(),
            target_tag: "v26.8.1".into(),
            repo: XRAY_OFFICIAL_REPO.into(),
            release_id: 203,
            asset_id: 303,
            asset_name: "Xray-linux-64.zip".into(),
            download_url: url.into(),
            dgst_url: dgst.into(),
            expected_sha256: sha.into(),
            actual_sha256: String::new(),
            platform: "linux/x86_64".into(),
            status: "queued".into(),
            cancel_requested: false,
            use_saved_config: false,
            stage_timings: json!({}),
            health_check: json!({}),
            error_message: String::new(),
            rollback_result: String::new(),
            actor: "admin".into(),
            request_id: format!("req-{}", tid),
            created_at: now,
            updated_at: now,
            finished_at: 0,
        };

        // Case 1: Missing required geo resource (explicit geoip: rule) -> helper must REJECT,
        // while rendered config without geoip:private succeeds even without geoip.dat!
        assert!(verify_geo_assets_in_dirs(
            &dir.join("empty-stage"),
            &dir.join("empty-live"),
            r#"{"routing":{"rules":[{"ip":["geoip:private"]}]}}"#,
            true
        )
        .is_err());

        let mut rt_req_geo = MockRuntime::default();
        rt_req_geo.require_geo_assets = true;
        insert_task(&db, &mk_task("task-b09-c-nogeo", dl_no_geo, dgst_no_geo, &v2_no_geo_sha)).unwrap();
        execute_deploy_task_with_deps(
            Arc::new(cfg.clone()),
            db.clone(),
            ApplyCoordinator::default(),
            "task-b09-c-nogeo".into(),
            gh.clone(),
            Arc::new(rt_req_geo),
        )
        .await;
        let done_nogeo = get_task(&db, "task-b09-c-nogeo").unwrap().unwrap();
        assert_eq!(done_nogeo.status, "succeeded");
        assert_eq!(
            normalize_xray_version(&read_fake_elf_tag(Path::new(&cfg.xray_bin)).unwrap()),
            "v26.8.1"
        );
        // Restore v1 binary for Case 2 below
        fs::write(&cfg.xray_bin, &v1_elf).unwrap();

        // Case 2 (R09 fix): Unwritable config path -> MUST abort BEFORE binary swap/restart, NEVER restart old config & mark succeeded!
        let blocker_file = dir.join("readonly-dir-blocker");
        fs::write(&blocker_file, b"regular-file-blocking-mkdir").unwrap();
        let mut cfg_unwritable = cfg.clone();
        cfg_unwritable.xray_config_path = blocker_file.join("xray-config.json").to_string_lossy().into_owned();

        let rt_r09 = Arc::new(MockRuntime::default());
        insert_task(
            &db,
            &mk_task("task-b09-c-r09", dl_with_geo, dgst_with_geo, &v2_with_geo_sha),
        )
        .unwrap();
        execute_deploy_task_with_deps(
            Arc::new(cfg_unwritable),
            db.clone(),
            ApplyCoordinator::default(),
            "task-b09-c-r09".into(),
            gh.clone(),
            rt_r09.clone(),
        )
        .await;
        let done_r09 = get_task(&db, "task-b09-c-r09").unwrap().unwrap();
        assert_eq!(done_r09.status, "failed");
        assert!(done_r09.error_message.contains("写入新 Xray 配置文件"));
        assert_eq!(
            *rt_r09.restarted_count.lock().unwrap(),
            0,
            "R09: must NEVER restart Xray on old config when new config write fails!"
        );
        assert_eq!(
            normalize_xray_version(&read_fake_elf_tag(Path::new(&cfg.xray_bin)).unwrap()),
            "v26.7.11"
        );

        // Case 3: Running process /proc/{pid}/exe SHA-256 mismatch with disk binary -> REJECT & auto-rollback!
        let (clean_cfg, _) = render_current_xray_snapshot_from_db(&cfg, &db).unwrap();
        write_private_file_atomic(
            Path::new(&cfg.xray_config_path),
            serde_json::to_string_pretty(&clean_cfg).unwrap().as_bytes(),
        )
        .unwrap();
        let mut rt_bad_sha = MockRuntime::default();
        rt_bad_sha.fail_binary_sha_for_tags.insert("v26.8.1".into());
        insert_task(
            &db,
            &mk_task("task-b09-c-exesha", dl_with_geo, dgst_with_geo, &v2_with_geo_sha),
        )
        .unwrap();
        execute_deploy_task_with_deps(
            Arc::new(cfg.clone()),
            db.clone(),
            ApplyCoordinator::default(),
            "task-b09-c-exesha".into(),
            gh,
            Arc::new(rt_bad_sha),
        )
        .await;
        let done_exesha = get_task(&db, "task-b09-c-exesha").unwrap().unwrap();
        assert_eq!(done_exesha.status, "rolled_back");
        assert!(done_exesha.error_message.contains("SHA-256"));
        assert_eq!(
            normalize_xray_version(&read_fake_elf_tag(Path::new(&cfg.xray_bin)).unwrap()),
            "v26.7.11"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn b09_d_offline_rollback_strict_probe_crash_cleanup_reauth_idempotency_and_outbox() {
        let (dir, mut cfg, db) = test_env();
        // Ensure webhook_configs table exists with an enabled webhook so failed alerts enqueue into B10 alert_outbox
        db.with_conn(|conn| {
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS webhook_configs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL DEFAULT 'default',
                    url TEXT NOT NULL,
                    secret TEXT NOT NULL DEFAULT '',
                    enabled INTEGER NOT NULL DEFAULT 0,
                    min_severity TEXT NOT NULL DEFAULT 'warning',
                    max_retries INTEGER NOT NULL DEFAULT 3,
                    dedup_window_secs INTEGER NOT NULL DEFAULT 300,
                    timeout_secs INTEGER NOT NULL DEFAULT 5,
                    updated_at INTEGER NOT NULL DEFAULT 0
                );
                INSERT INTO webhook_configs (name, url, enabled, max_retries)
                VALUES ('default', 'https://hooks.example.test/b10', 1, 3);",
            )
            .map_err(|e| e.to_string())
        })
        .unwrap();

        let v1_elf = build_fake_elf(62, "v26.7.11");
        let v2_elf = build_fake_elf(62, "v26.8.1");
        fs::write(&cfg.xray_bin, &v2_elf).unwrap();

        let v1_dir = dir.join("xray-versions").join("v26.7.11");
        fs::create_dir_all(&v1_dir).unwrap();
        let v1_bin = v1_dir.join("xray");
        fs::write(&v1_bin, &v1_elf).unwrap();
        let v1_sha = sha256_bytes(&v1_elf);

        let ib = db.list_inbounds().unwrap().into_iter().next().unwrap();
        let users = db.list_users().unwrap();
        let alice = users.iter().find(|u| u.name == "alice").unwrap().clone();
        let bob = users.iter().find(|u| u.name == "bob").unwrap().clone();

        // Create secondary client for alice then DELETE it; rotate alice default client; revoke bob grant
        let alice_sec = db
            .create_client_with_inbounds(
                alice.id,
                "alice-temp-device",
                "vless-reality",
                None,
                None,
                None,
                None,
                true,
                0,
                "",
                &[ib.id],
            )
            .unwrap();
        db.delete_client(alice_sec.id).unwrap();

        let alice_default = db
            .list_clients_for_user(alice.id, false)
            .unwrap()
            .into_iter()
            .find(|c| c.protocol == "vless-reality")
            .unwrap();
        let alice_rotated = db.rotate_client_credentials(alice_default.id, None).unwrap();

        let bob_default = db
            .list_clients_for_user(bob.id, false)
            .unwrap()
            .into_iter()
            .find(|c| c.protocol == "vless-reality")
            .unwrap();
        db.set_client_inbounds(bob_default.id, None, &[]).unwrap();

        let stale_saved_cfg = json!({
            "inbounds": [
                {
                    "tag": "in-443-tcp",
                    "protocol": "vless",
                    "port": 443,
                    "settings": {
                        "clients": [
                            {"id": alice_default.vless_uuid, "email": alice_default.xray_inbound_email(ib.id), "level": 0},
                            {"id": alice_sec.vless_uuid, "email": alice_sec.xray_inbound_email(ib.id), "level": 0},
                            {"id": bob_default.vless_uuid, "email": bob_default.xray_inbound_email(ib.id), "level": 0}
                        ],
                        "decryption": "none"
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "reality",
                        "realitySettings": {
                            "privateKey": "SUPER_SECRET_PRIVATE_KEY",
                            "serverNames": ["node.example.com"],
                            "shortIds": ["1234"]
                        }
                    }
                }
            ]
        });

        upsert_installed_version(
            &db,
            &InstalledXrayVersion {
                tag: "v26.7.11".into(),
                binary_path: v1_bin.to_string_lossy().into_owned(),
                asset_dir: v1_dir.to_string_lossy().into_owned(),
                sha256: v1_sha,
                asset_name: "Xray-linux-64.zip".into(),
                version_output: "Xray 26.7.11 Mock".into(),
                verified_at: 1700000000,
                config_version: 5,
                config_snapshot_json: stale_saved_cfg.to_string(),
                is_current: false,
                status: "verified".into(),
                installed_at: 1700000000,
                binary_exists: true,
                offline_rollback_ready: true,
            },
        )
        .unwrap();

        let now = Utc::now().timestamp();
        let rb_base = XrayUpgradeTask {
            task_id: "task-b09-d-rb-ok".into(),
            kind: "rollback".into(),
            from_version: "v26.8.1".into(),
            target_tag: "v26.7.11".into(),
            repo: XRAY_OFFICIAL_REPO.into(),
            release_id: 0,
            asset_id: 0,
            asset_name: "Xray-linux-64.zip".into(),
            download_url: String::new(),
            dgst_url: String::new(),
            expected_sha256: String::new(),
            actual_sha256: String::new(),
            platform: "linux/x86_64".into(),
            status: "queued".into(),
            cancel_requested: false,
            use_saved_config: true,
            stage_timings: json!({}),
            health_check: json!({}),
            error_message: String::new(),
            rollback_result: String::new(),
            actor: "admin".into(),
            request_id: "req-d1".into(),
            created_at: now,
            updated_at: now,
            finished_at: 0,
        };
        insert_task(&db, &rb_base).unwrap();

        let mut rt_rb_ok = MockRuntime::default();
        rt_rb_ok.fail_config_for_tags.insert("v26.7.11".into());
        execute_rollback_task_with_deps(
            Arc::new(cfg.clone()),
            db.clone(),
            ApplyCoordinator::default(),
            "task-b09-d-rb-ok".into(),
            true,
            None,
            Arc::new(rt_rb_ok),
        )
        .await;

        let done_rb_ok = get_task(&db, "task-b09-d-rb-ok").unwrap().unwrap();
        assert_eq!(done_rb_ok.status, "succeeded");
        let live_val: Value =
            serde_json::from_str(&fs::read_to_string(&cfg.xray_config_path).unwrap()).unwrap();
        let clients = live_val["inbounds"][0]["settings"]["clients"]
            .as_array()
            .unwrap();
        assert_eq!(clients.len(), 1, "revoked/deleted/rotated stale clients MUST NOT resurrect");
        assert_eq!(clients[0]["email"], alice_rotated.xray_inbound_email(ib.id));
        assert_eq!(clients[0]["id"], alice_rotated.vless_uuid);

        // Subcase 2: Offline rollback strict proxy probe failure -> rejects `succeeded` AND pushes alert to B10 outbox!
        let mut rt_rb_fail = MockRuntime::default();
        rt_rb_fail.proxy_probe_outcomes_for_tags.insert(
            "v26.7.11".into(),
            ProxyProbeOutcome {
                ok: false,
                status: "core_auth_failed".into(),
                detail: "offline rollback VLESS REALITY handshake failed".into(),
                direct_target_ok: Some(true),
            },
        );
        let mut rb_fail_task = rb_base.clone();
        rb_fail_task.task_id = "task-b09-d-rb-fail".into();
        insert_task(&db, &rb_fail_task).unwrap();
        execute_rollback_task_with_deps(
            Arc::new(cfg.clone()),
            db.clone(),
            ApplyCoordinator::default(),
            "task-b09-d-rb-fail".into(),
            true,
            None,
            Arc::new(rt_rb_fail),
        )
        .await;

        let done_rb_fail = get_task(&db, "task-b09-d-rb-fail").unwrap().unwrap();
        assert_eq!(done_rb_fail.status, "degraded");
        let op_rb_fail = db.get_operation("task-b09-d-rb-fail").unwrap().unwrap();
        assert_eq!(op_rb_fail.status, "degraded");
        assert_eq!(op_rb_fail.error_code, "XRAY_ROLLBACK_HEALTH_FAILED");
        let hc_rb_fail: HealthCheckReport = serde_json::from_value(done_rb_fail.health_check).unwrap();
        assert!(!hc_rb_fail.proxy_probe_ok);
        assert_eq!(hc_rb_fail.proxy_probe_status, "core_auth_failed");
        assert!(hc_rb_fail.probe_identity_cleaned);
        let outbox = db.list_due_alert_outbox(now + 60, 20).unwrap();
        assert!(
            outbox.iter().any(|o| o.alert_dedup_key == XRAY_UPGRADE_ALERT_KEY),
            "failed rollback must enqueue alert into B10 alert_outbox"
        );

        // Subcase 3: Crash recovery cleans residual `__np_probe_*` identity & markers on startup
        let polluted_cfg = json!({
            "inbounds": [{
                "tag": "in-443-tcp",
                "protocol": "vless",
                "settings": {
                    "clients": [
                        {"id": alice_rotated.vless_uuid, "email": alice_rotated.xray_inbound_email(ib.id)},
                        {"id": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", "email": "__np_probe_crash99"}
                    ]
                }
            }]
        });
        write_private_file_atomic(
            Path::new(&cfg.xray_config_path),
            serde_json::to_string_pretty(&polluted_cfg).unwrap().as_bytes(),
        )
        .unwrap();
        let crash_marker = probe_marker_path(&cfg, "crash99");
        write_private_file_atomic(&crash_marker, b"{\"task_id\":\"crash99\"}").unwrap();
        assert!(fs::read_to_string(&cfg.xray_config_path)
            .unwrap()
            .contains("__np_probe_crash99"));

        let _ = recover_pending_tasks_with_runtime(
            Arc::new(cfg.clone()),
            db.clone(),
            ApplyCoordinator::default(),
            Arc::new(MockRuntime::default()),
        )
        .await;
        assert!(
            !fs::read_to_string(&cfg.xray_config_path)
                .unwrap()
                .contains(PROBE_EMAIL_PREFIX),
            "crash recovery must strip all residual __np_probe_* entries"
        );
        assert!(
            !crash_marker.exists(),
            "crash recovery must remove residual probe marker files"
        );

        // Subcase 4: HTTP Router B14 Reauth + B06 Idempotency + B05 Operations sync
        cfg.dry_run = true;
        let session_tok = issue_session(&db, "admin").unwrap();
        let cookie_hdr = format!("np_session={}", session_tok);
        let sess_hash = crate::auth::sha256_hex(&session_tok);

        let state = AdminState {
            cfg: Arc::new(cfg),
            db: db.clone(),
            telemetry: LiveTelemetry::default(),
            limiter: LoginRateLimiter::default(),
            coordinator: ApplyCoordinator::default(),
        };

        // Missing Idempotency-Key -> 400 MISSING_IDEMPOTENCY_KEY (both deploy & rollback)
        let dep_body = json!({"tag": "v26.8.1"});
        let resp_no_idem = router()
            .with_state(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/ops/xray/deploy")
                    .header("cookie", &cookie_hdr)
                    .header("content-type", "application/json")
                    .body(Body::from(dep_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_no_idem.status(), StatusCode::BAD_REQUEST);

        // Missing X-Reauth-Token with Idempotency-Key -> 403 REAUTH_REQUIRED + releases idempotency slot
        let rb_body = json!({"target_tag": "v26.7.11", "use_saved_config": false});
        let rb_req_hash = canonical_json_hash(&rb_body);
        let idem_rb = "idem-rb-b09-1";
        let resp_no_reauth = router()
            .with_state(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/ops/xray/rollback")
                    .header("cookie", &cookie_hdr)
                    .header("content-type", "application/json")
                    .header("Idempotency-Key", idem_rb)
                    .body(Body::from(rb_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_no_reauth.status(), StatusCode::FORBIDDEN);

        // Insert active rollback task so HTTP router reaches deduplication after B14 + B05 acceptance
        let mut active_rb = rb_base.clone();
        active_rb.task_id = "task-active-rb-http".into();
        active_rb.status = "validating".into();
        insert_task(&db, &active_rb).unwrap();

        let (reauth_tok, _) = db
            .create_reauth_grant_at(
                &sess_hash,
                "admin",
                "xray_rollback",
                "v26.7.11",
                &rb_req_hash,
                idem_rb,
                now + 3600,
                now,
            )
            .unwrap();

        let resp_ok = router()
            .with_state(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/ops/xray/rollback")
                    .header("cookie", &cookie_hdr)
                    .header("content-type", "application/json")
                    .header("Idempotency-Key", idem_rb)
                    .header("X-Reauth-Token", &reauth_tok)
                    .body(Body::from(rb_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_ok.status(), StatusCode::ACCEPTED);
        let resp_ok_json: Value = serde_json::from_slice(
            &resp_ok.into_body().collect().await.unwrap().to_bytes(),
        )
        .unwrap();
        assert_eq!(resp_ok_json["task_id"], "task-active-rb-http");
        assert_eq!(resp_ok_json["operation_id"], "task-active-rb-http");
        assert!(db.get_operation("task-active-rb-http").unwrap().is_some());

        // Same Idempotency-Key + identical payload -> idempotent replay (202 without fresh reauth token)
        let resp_replay = router()
            .with_state(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/ops/xray/rollback")
                    .header("cookie", &cookie_hdr)
                    .header("content-type", "application/json")
                    .header("Idempotency-Key", idem_rb)
                    .body(Body::from(rb_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_replay.status(), StatusCode::ACCEPTED);
        let replay_json: Value = serde_json::from_slice(
            &resp_replay.into_body().collect().await.unwrap().to_bytes(),
        )
        .unwrap();
        assert_eq!(replay_json["idempotent_replay"], true);
        assert_eq!(replay_json["operation_id"], "task-active-rb-http");

        // Same Idempotency-Key + DIFFERENT payload -> 409 IDEMPOTENCY_CONFLICT
        let rb_conflict_body = json!({"target_tag": "v26.7.11", "use_saved_config": true});
        let resp_conflict = router()
            .with_state(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/ops/xray/rollback")
                    .header("cookie", &cookie_hdr)
                    .header("content-type", "application/json")
                    .header("Idempotency-Key", idem_rb)
                    .body(Body::from(rb_conflict_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_conflict.status(), StatusCode::CONFLICT);

        // Verify GET /ops/xray/tasks/{id} exposes B05 operation_id + operation_status
        let resp_task = router()
            .with_state(state)
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/ops/xray/tasks/task-active-rb-http")
                    .header("cookie", &cookie_hdr)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_task.status(), StatusCode::OK);
        let task_json: Value = serde_json::from_slice(
            &resp_task.into_body().collect().await.unwrap().to_bytes(),
        )
        .unwrap();
        assert_eq!(task_json["operation_id"], "task-active-rb-http");
        assert_eq!(task_json["operation_status"], "validating");

        let _ = fs::remove_dir_all(&dir);
    }
}
