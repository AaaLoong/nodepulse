//! NodePulse v0.2 · M3-A 模块：OBS-01（永久聚合统计与访问分析）+ AUD-01（审计日志与 Webhook 告警）
//!
//! ### 集成说明（供 M3 集成窗口使用）
//! 1. 在 `src/main.rs` 声明 `mod obs_audit;`。
//! 2. 在 `src/migrations.rs` 的 V4 迁移中纳入 `crate::obs_audit::V4_OBS_AUDIT_SQL`。
//! 3. 在 `src/admin_api.rs` 的 `build_admin_router` 中将 `api` 路由 `.merge(crate::obs_audit::router())`。
//! 4. 后台定时任务可定期调用 `cleanup_expired_access_details(&db, now_ts)` 与
//!    `check_disk_pressure_alert(&db, &cfg.data_dir)`；告警触发/恢复处可调用
//!    `dispatch_webhook_notification(...)`（或别名 `dispatch_webhook_alert(...)`）。
//! 5. 本模块零新增外部 crate 依赖；HTTPS Webhook 投递通过 `tokio::process::Command::new("curl")`
//!    参数数组执行（不经由 shell，载荷走 stdin，`--max-time` 受控）。

use axum::{
    extract::{Path as AxumPath, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use bytes::Bytes;
use chrono::{NaiveDate, Utc};
use rusqlite::{params, params_from_iter, types::Value as SqlValue, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::admin_api::{
    json_err, json_ok, new_request_id, no_store_headers, require_auth, require_auth_write,
    require_auth_write_session, require_reauth, AdminState,
};
use crate::db::{AuditLogRecord, Database};
use crate::validate::business_day_key;

/// 默认访问明细保留天数（OBS-01 硬约束：默认 7 天，可配置；长期聚合统计永久保留）
pub const DEFAULT_ACCESS_DETAIL_RETENTION_DAYS: i64 = 7;
pub const MIN_ACCESS_DETAIL_RETENTION_DAYS: i64 = 1;
pub const MAX_ACCESS_DETAIL_RETENTION_DAYS: i64 = 365;

/// 管理员手动清理永久聚合统计时必须传入的显式确认口令
pub const MANUAL_PURGE_CONFIRM_TOKEN: &str = "PURGE_PERMANENT_AGGREGATES";

/// 磁盘空间压力告警默认阈值（已用百分比）
pub const DEFAULT_DISK_WARN_PCT: f64 = 85.0;
pub const DEFAULT_DISK_CRIT_PCT: f64 = 95.0;
pub const DISK_PRESSURE_DEDUP_KEY: &str = "disk:data_dir_pressure";

/// 不可用字段与未知应用分类的标准哨兵值
pub const FIELD_UNAVAILABLE: &str = "unavailable";
pub const CATEGORY_UNKNOWN: &str = "unknown";

/// V4 迁移 SQL：OBS-01 访问明细表 + AUD-01 Webhook 配置/投递记录表 + 统计/审计索引。
/// 全部语句幂等（IF NOT EXISTS），可安全拼入 `migrations.rs` V4 迁移。
pub const V4_OBS_AUDIT_SQL: &str = "
CREATE TABLE IF NOT EXISTS access_details (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    connected_at INTEGER NOT NULL,
    day_key TEXT NOT NULL,
    user_id INTEGER NOT NULL DEFAULT 0,
    user_label TEXT NOT NULL DEFAULT '',
    inbound_tag TEXT NOT NULL DEFAULT 'unavailable',
    protocol TEXT NOT NULL DEFAULT 'unavailable',
    dest_host TEXT NOT NULL DEFAULT 'unavailable',
    dest_ip TEXT NOT NULL DEFAULT 'unavailable',
    dest_port INTEGER NOT NULL DEFAULT 0,
    up_bytes INTEGER NOT NULL DEFAULT 0,
    down_bytes INTEGER NOT NULL DEFAULT 0,
    app_category TEXT NOT NULL DEFAULT 'unknown',
    classification_basis TEXT NOT NULL DEFAULT 'unavailable',
    classification_version TEXT NOT NULL DEFAULT 'unavailable',
    source_core TEXT NOT NULL DEFAULT 'unavailable',
    field_availability_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_access_details_user_time
    ON access_details(user_id, connected_at DESC);
CREATE INDEX IF NOT EXISTS idx_access_details_connected_at
    ON access_details(connected_at);
CREATE INDEX IF NOT EXISTS idx_access_details_day_key
    ON access_details(day_key);

CREATE TABLE IF NOT EXISTS webhook_configs (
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

CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    webhook_id INTEGER NOT NULL DEFAULT 1,
    dedup_key TEXT NOT NULL,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    message TEXT NOT NULL,
    status TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    http_status INTEGER NOT NULL DEFAULT 0,
    error_message TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    delivered_at INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_dedup
    ON webhook_deliveries(dedup_key, event_type, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_created
    ON webhook_deliveries(created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_ts
    ON audit_logs(ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_filters
    ON audit_logs(actor, action, object_type, result, ts DESC);
CREATE INDEX IF NOT EXISTS idx_traffic_agg_daily_user
    ON traffic_agg_daily(user_id, day_key);
CREATE INDEX IF NOT EXISTS idx_traffic_agg_monthly_user
    ON traffic_agg_monthly(user_id, month_key);
";

/// 确保 V4 OBS/Audit 相关表与索引已存在（幂等；适用于单测或独立调用）。
pub fn ensure_obs_audit_schema(db: &Database) -> Result<(), String> {
    db.with_conn(|conn| {
        conn.execute_batch(V4_OBS_AUDIT_SQL)
            .map_err(|e| format!("apply V4_OBS_AUDIT_SQL failed: {}", e))
    })
}

/// 挂载于 `/api` 下的 OBS-01 与 AUD-01 路由集合。
pub fn router() -> Router<AdminState> {
    Router::new()
        .route("/stats/summary", get(get_stats_summary))
        .route("/stats/export", get(export_stats))
        .route("/stats/access-details", get(list_access_details))
        .route("/stats/access-details/cleanup", post(cleanup_access_details_handler))
        .route("/stats/aggregates/manual-purge", post(manual_purge_aggregates_handler))
        .route("/stats/storage", get(get_storage_status))
        .route("/audit-logs", get(list_audit_logs))
        .route(
            "/alerts/webhooks",
            get(get_webhook_config_handler).put(save_webhook_config_handler),
        )
        .route("/alerts/webhooks/test", post(test_webhook_handler))
        .route("/alerts/deliveries", get(list_alert_deliveries_handler))
        .route("/alerts/deliveries/:id/retry", post(retry_alert_delivery_handler))
}

// ============================================================================
// 数据结构定义
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AggregateRow {
    pub period_key: String,
    pub user_id: i64,
    pub user_label: String,
    pub user_deleted: bool,
    #[serde(default)]
    pub client_id: i64,
    #[serde(default)]
    pub inbound_id: i64,
    #[serde(default)]
    pub attribution: String,
    pub protocol: String,
    pub inbound_tag: String,
    pub up_bytes: i64,
    pub down_bytes: i64,
    pub total_bytes: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessDetailInput {
    pub connected_at: i64,
    pub user_id: i64,
    pub user_label: String,
    pub inbound_tag: Option<String>,
    pub protocol: Option<String>,
    pub dest_host: Option<String>,
    pub dest_ip: Option<String>,
    pub dest_port: Option<u16>,
    pub up_bytes: i64,
    pub down_bytes: i64,
    pub app_category: Option<String>,
    pub classification_basis: Option<String>,
    pub classification_version: Option<String>,
    pub source_core: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessDetailRecord {
    pub id: i64,
    pub connected_at: i64,
    pub day_key: String,
    pub user_id: i64,
    pub user_label: String,
    pub user_deleted: bool,
    pub client_id: i64,
    pub client_label: String,
    pub client_deleted: bool,
    pub inbound_id: i64,
    pub inbound_tag: String,
    pub protocol: String,
    pub dest_host: String,
    pub dest_ip: String,
    pub dest_port: Option<u16>,
    pub dest_port_display: String,
    pub up_bytes: Option<i64>,
    pub down_bytes: Option<i64>,
    pub total_bytes: Option<i64>,
    pub unavailable_reason: Option<String>,
    pub field_unavailable_reasons: BTreeMap<String, String>,
    pub app_category: String,
    pub classification_basis: String,
    pub classification_version: String,
    pub source_core: String,
    pub source_instance: String,
    pub parser_version: i64,
    pub collected_at: i64,
    pub event_dedup_key: String,
    pub unavailable_fields: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessCleanupReport {
    pub retention_days: i64,
    pub cutoff_ts: i64,
    pub deleted_rows: usize,
    pub cleaned_days: Vec<String>,
    pub skipped_unaggregated_days: Vec<String>,
    pub permanent_aggregates_untouched: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskPressureStatus {
    pub data_dir: String,
    pub total_bytes: u64,
    pub avail_bytes: u64,
    pub used_bytes: u64,
    pub used_percent: f64,
    pub warn_threshold_pct: f64,
    pub crit_threshold_pct: f64,
    pub level: String, // "ok" | "warning" | "critical" | "unavailable"
    pub alert_active: bool,
    pub alert_resolved_now: bool,
    pub permanent_aggregates_untouched: bool,
    pub recommendation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookConfig {
    pub id: i64,
    pub name: String,
    pub url: String,
    pub secret: String,
    pub enabled: bool,
    pub min_severity: String,
    pub max_retries: u32,
    pub dedup_window_secs: i64,
    pub timeout_secs: u64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookConfigView {
    pub id: i64,
    pub name: String,
    pub url_masked: String,
    pub has_secret: bool,
    pub secret_masked: String,
    pub enabled: bool,
    pub min_severity: String,
    pub max_retries: u32,
    pub dedup_window_secs: i64,
    pub timeout_secs: u64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookDeliveryRecord {
    pub id: i64,
    pub webhook_id: i64,
    pub dedup_key: String,
    pub event_type: String,
    pub severity: String,
    pub message: String,
    pub status: String,
    pub attempts: u32,
    pub http_status: u16,
    pub error_message: String,
    pub created_at: i64,
    pub delivered_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookDispatchOutcome {
    pub delivered: bool,
    pub status: String, // "sent" | "failed" | "deduped" | "skipped"
    pub attempts: u32,
    pub http_status: u16,
    pub error: String,
    pub delivery_id: i64,
}

// ============================================================================
// 工具函数：校验、脱敏、HMAC-SHA256 与 CSV 转义
// ============================================================================

fn normalize_optional_field(val: Option<&str>) -> (String, bool) {
    match val.map(str::trim).filter(|s| !s.is_empty()) {
        Some(v) if !v.eq_ignore_ascii_case(FIELD_UNAVAILABLE) => (v.to_string(), true),
        _ => (FIELD_UNAVAILABLE.to_string(), false),
    }
}

fn is_valid_day_key(s: &str) -> bool {
    s.len() == 10 && NaiveDate::parse_from_str(s, "%Y-%m-%d").is_ok()
}

fn is_valid_month_key(s: &str) -> bool {
    if s.len() != 7 {
        return false;
    }
    let candidate = format!("{}-01", s);
    NaiveDate::parse_from_str(&candidate, "%Y-%m-%d").is_ok()
}

fn validate_period_bound(granularity: &str, raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    match granularity {
        "day" => {
            if is_valid_day_key(trimmed) {
                Ok(trimmed.to_string())
            } else {
                Err("day 粒度时间范围必须为 YYYY-MM-DD 格式".to_string())
            }
        }
        "month" => {
            if is_valid_month_key(trimmed) {
                Ok(trimmed.to_string())
            } else if is_valid_day_key(trimmed) {
                Ok(trimmed[..7].to_string())
            } else {
                Err("month 粒度时间范围必须为 YYYY-MM 格式".to_string())
            }
        }
        _ => Err("granularity 仅支持 day 或 month".to_string()),
    }
}

fn sanitize_filename_part(input: &str) -> String {
    let out: String = input
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(32)
        .collect();
    if out.is_empty() {
        "all".to_string()
    } else {
        out
    }
}

fn csv_escape(field: &str) -> String {
    // 防止电子表格公式注入（以 =, +, -, @ 开头时安全加引号/前导空格策略，纯数值列不经过此处）
    let mut s = field.to_string();
    if let Some(first) = s.chars().next() {
        if matches!(first, '=' | '+' | '@' | '\t' | '\r') {
            s.insert(0, '\'');
        }
    }
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

/// 标准 RFC 2104 HMAC-SHA256，纯 Rust 实现（复用已有 `sha2` crate，零新增依赖）。
pub fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        key_block[..digest.len()].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut o_key_pad = [0x5cu8; BLOCK_SIZE];
    let mut i_key_pad = [0x36u8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        o_key_pad[i] ^= key_block[i];
        i_key_pad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(i_key_pad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(o_key_pad);
    outer.update(inner_hash);
    hex::encode(outer.finalize())
}

/// 对 Webhook Secret 做安全掩码（响应中绝不泄露完整明文）。
pub fn mask_secret(secret: &str) -> String {
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 6 {
        "******".to_string()
    } else {
        let tail: String = chars[chars.len() - 4..].iter().collect();
        format!("****{}", tail)
    }
}

/// 对 Webhook URL 中的 userinfo 凭据与常见敏感 query 参数脱敏。
pub fn mask_webhook_url(url: &str) -> String {
    let trimmed = url.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return trimmed.to_string();
    };
    let (authority_and_path, query_opt) = match rest.split_once('?') {
        Some((left, q)) => (left, Some(q)),
        None => (rest, None),
    };
    let (authority, path_part) = match authority_and_path.split_once('/') {
        Some((a, p)) => (a, format!("/{}", p)),
        None => (authority_and_path, String::new()),
    };
    let masked_authority = if let Some((_userinfo, host)) = authority.rsplit_once('@') {
        format!("***@{}", host)
    } else {
        authority.to_string()
    };

    let masked_query = query_opt.map(|q| {
        q.split('&')
            .map(|pair| {
                if let Some((k, v)) = pair.split_once('=') {
                    let kl = k.to_ascii_lowercase();
                    if kl.contains("token")
                        || kl.contains("secret")
                        || kl.contains("key")
                        || kl.contains("pass")
                        || kl.contains("auth")
                        || kl.contains("sig")
                    {
                        format!("{}=***", k)
                    } else {
                        format!("{}={}", k, v)
                    }
                } else {
                    pair.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("&")
    });

    match masked_query {
        Some(q) => format!("{}://{}{}?{}", scheme, masked_authority, path_part, q),
        None => format!("{}://{}{}", scheme, masked_authority, path_part),
    }
}

/// 对日志、错误文本或 JSON 字符串中可能出现的明文凭据做彻底脱敏。
pub fn sanitize_secret_text(input: &str, secrets: &[&str]) -> String {
    let mut out = input.to_string();
    for secret in secrets {
        let s = secret.trim();
        if !s.is_empty() {
            out = out.replace(s, "[REDACTED]");
        }
    }
    // 同步清理文本内嵌的 URL userinfo 与敏感 query 参数（兼容带引号/逗号等常见标点包裹）
    if out.contains("http://") || out.contains("https://") {
        let mut tokens: Vec<String> = Vec::new();
        for part in out.split_whitespace() {
            let trimmed = part.trim_matches(|c| matches!(c, '"' | '\'' | ',' | ')' | '(' | ';' | ']'));
            if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
                let masked = mask_webhook_url(trimmed);
                tokens.push(part.replacen(trimmed, &masked, 1));
            } else {
                tokens.push(part.to_string());
            }
        }
        tokens.join(" ")
    } else {
        out
    }
}

fn sanitize_audit_detail_json(detail_json: &str) -> String {
    let Ok(mut val) = serde_json::from_str::<Value>(detail_json) else {
        return detail_json.to_string();
    };
    redact_json_value(&mut val);
    val.to_string()
}

fn redact_json_value(val: &mut Value) {
    match val {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                let kl = k.to_ascii_lowercase();
                if kl.contains("secret")
                    || kl.contains("password")
                    || kl.contains("privkey")
                    || kl.contains("private_key")
                    || kl == "token"
                    || kl == "sub_token"
                    || kl == "authorization"
                {
                    *v = Value::String("[REDACTED]".to_string());
                } else if kl == "url" || kl == "webhook_url" {
                    if let Some(s) = v.as_str() {
                        *v = Value::String(mask_webhook_url(s));
                    }
                } else {
                    redact_json_value(v);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                redact_json_value(item);
            }
        }
        _ => {}
    }
}

fn validate_webhook_url(url: &str) -> Result<String, String> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return Err("Webhook URL 长度需在 1-1024 个字符之间".to_string());
    }
    if trimmed.starts_with('-') || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("Webhook URL 不能包含空白或控制字符".to_string());
    }
    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
        return Err("Webhook URL 必须以 https:// 或 http:// 开头".to_string());
    }
    let after_scheme = trimmed
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or_default();
    let host_part = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    let host_only = host_part.rsplit_once('@').map(|(_, h)| h).unwrap_or(host_part);
    if host_only.is_empty() {
        return Err("Webhook URL 缺少有效主机名".to_string());
    }
    Ok(trimmed.to_string())
}

fn severity_rank(s: &str) -> u8 {
    match s.trim().to_ascii_lowercase().as_str() {
        "info" => 1,
        "warning" | "warn" => 2,
        "critical" | "error" => 3,
        _ => 2,
    }
}

fn normalize_severity(s: &str) -> Result<String, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "info" => Ok("info".to_string()),
        "warning" | "warn" => Ok("warning".to_string()),
        "critical" | "error" => Ok("critical".to_string()),
        _ => Err("严重级别仅支持 info、warning 或 critical".to_string()),
    }
}

// ============================================================================
// OBS-01：访问明细写入、查询、保留天数配置与安全清理
// ============================================================================

/// 获取访问明细保留天数（默认 7 天）。
pub fn get_access_detail_retention_days(db: &Database) -> i64 {
    db.get_setting("access_detail_retention_days")
        .ok()
        .flatten()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .map(|d| d.clamp(MIN_ACCESS_DETAIL_RETENTION_DAYS, MAX_ACCESS_DETAIL_RETENTION_DAYS))
        .unwrap_or(DEFAULT_ACCESS_DETAIL_RETENTION_DAYS)
}

/// 设置访问明细保留天数（范围 1..=365；绝不影响永久聚合统计）。
pub fn set_access_detail_retention_days(db: &Database, days: i64) -> Result<i64, String> {
    if !(MIN_ACCESS_DETAIL_RETENTION_DAYS..=MAX_ACCESS_DETAIL_RETENTION_DAYS).contains(&days) {
        return Err(format!(
            "访问明细保留天数必须在 {}-{} 天之间",
            MIN_ACCESS_DETAIL_RETENTION_DAYS, MAX_ACCESS_DETAIL_RETENTION_DAYS
        ));
    }
    db.set_setting("access_detail_retention_days", &days.to_string())?;
    Ok(days)
}

/// 记录一条访问明细。
/// - 协议无法提供的字段统一标准化为 `"unavailable"` 并记录在 `field_availability_json` 中；
/// - 只有存在可验证识别来源（`classification_basis` 与 `classification_version` 均有效）时才展示应用分类，
///   否则强制标为 `"unknown"`。
pub fn record_access_detail(
    db: &Database,
    input: &AccessDetailInput,
    tz_offset_secs: i32,
) -> Result<i64, String> {
    let day_key = business_day_key(input.connected_at, tz_offset_secs);
    let (inbound_tag, inbound_ok) = normalize_optional_field(input.inbound_tag.as_deref());
    let (protocol, proto_ok) = normalize_optional_field(input.protocol.as_deref());
    let (dest_host, host_ok) = normalize_optional_field(input.dest_host.as_deref());
    let (dest_ip, ip_ok) = normalize_optional_field(input.dest_ip.as_deref());
    let (source_core, core_ok) = normalize_optional_field(input.source_core.as_deref());
    let (cls_basis, basis_ok) = normalize_optional_field(input.classification_basis.as_deref());
    let (cls_ver, ver_ok) = normalize_optional_field(input.classification_version.as_deref());

    let dest_port_val = input.dest_port.unwrap_or(0);
    let port_ok = dest_port_val > 0;

    // 严格遵守 OBS-01：仅在同时存在可验证分类依据与版本时保留分类，否则为 "unknown"
    let app_category = if basis_ok && ver_ok {
        input
            .app_category
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case(FIELD_UNAVAILABLE))
            .unwrap_or(CATEGORY_UNKNOWN)
            .to_string()
    } else {
        CATEGORY_UNKNOWN.to_string()
    };

    let mut unavailable = Vec::new();
    if !inbound_ok {
        unavailable.push("inbound_tag");
    }
    if !proto_ok {
        unavailable.push("protocol");
    }
    if !host_ok {
        unavailable.push("dest_host");
    }
    if !ip_ok {
        unavailable.push("dest_ip");
    }
    if !port_ok {
        unavailable.push("dest_port");
    }
    if !basis_ok {
        unavailable.push("classification_basis");
    }
    if !ver_ok {
        unavailable.push("classification_version");
    }
    if !core_ok {
        unavailable.push("source_core");
    }
    let avail_json = json!({ "unavailable": unavailable }).to_string();

    db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO access_details (
                connected_at, day_key, user_id, user_label, inbound_tag, protocol,
                dest_host, dest_ip, dest_port, up_bytes, down_bytes,
                app_category, classification_basis, classification_version,
                source_core, field_availability_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            params![
                input.connected_at,
                day_key,
                input.user_id,
                input.user_label,
                inbound_tag,
                protocol,
                dest_host,
                dest_ip,
                dest_port_val as i64,
                input.up_bytes.max(0),
                input.down_bytes.max(0),
                app_category,
                cls_basis,
                cls_ver,
                source_core,
                avail_json,
            ],
        )
        .map_err(|e| format!("insert access_details failed: {}", e))?;
        Ok(conn.last_insert_rowid())
    })
}

/// 清理超过保留期（默认 7 天）的访问明细。
/// 硬约束保障：
/// 1. 清理每个超期 `day_key` 前，确认对应日期聚合已完整提交且无未闭合采集缺口；
/// 2. 幂等重试：重复调用返回 0 删除且无副作用；
/// 3. **严禁删除 `traffic_agg_daily` / `traffic_agg_monthly` 中的任何永久聚合数据**。
pub fn cleanup_expired_access_details(
    db: &Database,
    now_ts: i64,
) -> Result<AccessCleanupReport, String> {
    let retention_days = get_access_detail_retention_days(db);
    cleanup_expired_access_details_with_days(db, now_ts, retention_days)
}

pub fn cleanup_expired_access_details_with_days(
    db: &Database,
    now_ts: i64,
    retention_days: i64,
) -> Result<AccessCleanupReport, String> {
    let days = retention_days.clamp(MIN_ACCESS_DETAIL_RETENTION_DAYS, MAX_ACCESS_DETAIL_RETENTION_DAYS);
    let cutoff_ts = now_ts.saturating_sub(days * 86_400);

    db.with_conn(|conn| {
        let tx = conn
            .transaction()
            .map_err(|e| format!("begin cleanup tx failed: {}", e))?;

        // 找出所有早于 cutoff_ts 的候选日期及其明细流量总量
        let candidates: Vec<(String, i64, i64, i64)> = {
            let mut stmt = tx
                .prepare(
                    "SELECT day_key,
                            COALESCE(SUM(up_bytes + down_bytes), 0),
                            MIN(connected_at),
                            MAX(connected_at)
                     FROM access_details
                     WHERE connected_at < ?1
                     GROUP BY day_key
                     ORDER BY day_key ASC",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(params![cutoff_ts], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)?,
                    ))
                })
                .map_err(|e| e.to_string())?;
            let mut list = Vec::new();
            for row in rows {
                list.push(row.map_err(|e| e.to_string())?);
            }
            list
        };

        let mut deleted_rows: usize = 0;
        let mut cleaned_days: Vec<String> = Vec::new();
        let mut skipped_unaggregated_days: Vec<String> = Vec::new();

        for (day_key, detail_bytes, _min_ts, max_ts) in candidates {
            // 1. 确认该日期不存在未闭合的采集缺口（started_at <= max_ts 且 ended_at = 0）
            let open_gap: bool = tx
                .query_row(
                    "SELECT 1 FROM collector_gaps WHERE ended_at = 0 AND started_at <= ?1 LIMIT 1",
                    params![max_ts],
                    |_| Ok(true),
                )
                .optional()
                .map_err(|e| e.to_string())?
                .unwrap_or(false);
            if open_gap {
                skipped_unaggregated_days.push(day_key);
                continue;
            }

            // 2. 若明细记录包含非零流量，确认对应日期的永久日聚合与月聚合均已提交完整
            if detail_bytes > 0 {
                let daily_agg_bytes: i64 = tx
                    .query_row(
                        "SELECT COALESCE(SUM(up_bytes + down_bytes), 0)
                         FROM traffic_agg_daily WHERE day_key = ?1",
                        params![day_key],
                        |r| r.get(0),
                    )
                    .map_err(|e| e.to_string())?;

                let month_key = if day_key.len() >= 7 {
                    &day_key[..7]
                } else {
                    day_key.as_str()
                };
                let monthly_agg_bytes: i64 = tx
                    .query_row(
                        "SELECT COALESCE(SUM(up_bytes + down_bytes), 0)
                         FROM traffic_agg_monthly WHERE month_key = ?1",
                        params![month_key],
                        |r| r.get(0),
                    )
                    .map_err(|e| e.to_string())?;

                if daily_agg_bytes < detail_bytes || monthly_agg_bytes < detail_bytes {
                    skipped_unaggregated_days.push(day_key);
                    continue;
                }
            }

            // 3. 仅清理 access_details，绝不触碰 traffic_agg_daily / traffic_agg_monthly
            let n = tx
                .execute(
                    "DELETE FROM access_details WHERE connected_at < ?1 AND day_key = ?2",
                    params![cutoff_ts, day_key],
                )
                .map_err(|e| e.to_string())?;
            if n > 0 {
                deleted_rows += n;
                cleaned_days.push(day_key);
            }
        }

        tx.commit().map_err(|e| format!("commit cleanup tx failed: {}", e))?;

        Ok(AccessCleanupReport {
            retention_days: days,
            cutoff_ts,
            deleted_rows,
            cleaned_days,
            skipped_unaggregated_days,
            permanent_aggregates_untouched: true,
        })
    })
}

// ============================================================================
// OBS-01：磁盘容量压力检查（仅告警，绝不删除永久聚合）
// ============================================================================

/// 评估磁盘容量压力并更新面板告警状态。
/// **硬约束**：低空间时仅触发 `alerts` 告警（与建议导出/调小明细保留天数），绝不自动删除永久聚合统计！
pub fn evaluate_disk_pressure_alert(
    db: &Database,
    data_dir: &str,
    total_bytes: u64,
    avail_bytes: u64,
    warn_threshold_pct: f64,
    crit_threshold_pct: f64,
) -> Result<DiskPressureStatus, String> {
    if total_bytes == 0 {
        return Ok(DiskPressureStatus {
            data_dir: data_dir.to_string(),
            total_bytes: 0,
            avail_bytes: 0,
            used_bytes: 0,
            used_percent: 0.0,
            warn_threshold_pct,
            crit_threshold_pct,
            level: FIELD_UNAVAILABLE.to_string(),
            alert_active: false,
            alert_resolved_now: false,
            permanent_aggregates_untouched: true,
            recommendation: "当前平台无法读取磁盘容量信息".to_string(),
        });
    }

    let used_bytes = total_bytes.saturating_sub(avail_bytes);
    let used_percent = ((used_bytes as f64 / total_bytes as f64) * 1000.0).round() / 10.0;
    let avail_mb = avail_bytes / (1024 * 1024);

    let (level, severity_opt, recommendation) = if used_percent >= crit_threshold_pct {
        (
            "critical",
            Some("critical"),
            format!(
                "数据目录 {} 磁盘使用率已达 {:.1}%（剩余 {} MiB）。系统已保留全部永久聚合统计；请手动导出历史报表或清理旧访问明细/扩容磁盘。",
                data_dir, used_percent, avail_mb
            ),
        )
    } else if used_percent >= warn_threshold_pct {
        (
            "warning",
            Some("warning"),
            format!(
                "数据目录 {} 磁盘使用率已达 {:.1}%（剩余 {} MiB）。系统不会自动淘汰永久聚合统计；建议检查访问明细保留天数或及时导出归档。",
                data_dir, used_percent, avail_mb
            ),
        )
    } else {
        (
            "ok",
            None,
            format!(
                "数据目录 {} 磁盘空间健康（已用 {:.1}%，剩余 {} MiB）。永久聚合统计安全保留中。",
                data_dir, used_percent, avail_mb
            ),
        )
    };

    let mut alert_active = false;
    let mut alert_resolved_now = false;
    if let Some(sev) = severity_opt {
        db.raise_alert(DISK_PRESSURE_DEDUP_KEY, sev, "storage", &recommendation)?;
        alert_active = true;
    } else {
        alert_resolved_now = db.resolve_alert(DISK_PRESSURE_DEDUP_KEY)?;
    }

    Ok(DiskPressureStatus {
        data_dir: data_dir.to_string(),
        total_bytes,
        avail_bytes,
        used_bytes,
        used_percent,
        warn_threshold_pct,
        crit_threshold_pct,
        level: level.to_string(),
        alert_active,
        alert_resolved_now,
        permanent_aggregates_untouched: true,
        recommendation,
    })
}

fn read_disk_thresholds(db: &Database) -> (f64, f64) {
    let warn = db
        .get_setting("disk_alert_warn_pct")
        .ok()
        .flatten()
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|v| *v >= 50.0 && *v <= 98.0)
        .unwrap_or(DEFAULT_DISK_WARN_PCT);
    let crit = db
        .get_setting("disk_alert_crit_pct")
        .ok()
        .flatten()
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|v| *v > warn && *v <= 99.5)
        .unwrap_or(DEFAULT_DISK_CRIT_PCT.max(warn + 1.0).min(99.5));
    (warn, crit)
}

#[cfg(unix)]
fn probe_filesystem_usage(path: &str) -> Result<(u64, u64), String> {
    let p = std::path::Path::new(path);
    let target = if p.exists() {
        path
    } else {
        p.parent()
            .and_then(|parent| parent.to_str())
            .filter(|parent| !parent.is_empty() && std::path::Path::new(parent).exists())
            .unwrap_or("/")
    };
    let output = std::process::Command::new("df")
        .args(["-Pk", target])
        .output()
        .map_err(|e| format!("df failed: {}", e))?;
    if !output.status.success() {
        return Err(format!(
            "df exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    // POSIX `df -Pk`: Filesystem 1024-blocks Used Available Capacity Mounted on
    let data_line = stdout
        .lines()
        .skip(1)
        .find(|l| !l.trim().is_empty())
        .ok_or_else(|| "unexpected df output".to_string())?;
    let cols: Vec<&str> = data_line.split_whitespace().collect();
    if cols.len() < 4 {
        return Err(format!("unexpected df columns: {}", data_line));
    }
    let total_kb: u64 = cols[1]
        .parse()
        .map_err(|_| format!("invalid df total_kb: {}", cols[1]))?;
    let avail_kb: u64 = cols[3]
        .parse()
        .map_err(|_| format!("invalid df avail_kb: {}", cols[3]))?;
    Ok((total_kb.saturating_mul(1024), avail_kb.saturating_mul(1024)))
}

#[cfg(not(unix))]
fn probe_filesystem_usage(_path: &str) -> Result<(u64, u64), String> {
    Err("disk probe unavailable on non-unix platform".to_string())
}

/// 检查 `data_dir` 磁盘空间并在低空间时触发告警（绝不删除聚合数据）。
pub fn check_disk_pressure_alert(
    db: &Database,
    data_dir: &str,
) -> Result<DiskPressureStatus, String> {
    let (warn_pct, crit_pct) = read_disk_thresholds(db);
    match probe_filesystem_usage(data_dir) {
        Ok((total_bytes, avail_bytes)) => {
            evaluate_disk_pressure_alert(db, data_dir, total_bytes, avail_bytes, warn_pct, crit_pct)
        }
        Err(_) => evaluate_disk_pressure_alert(db, data_dir, 0, 0, warn_pct, crit_pct),
    }
}

// ============================================================================
// OBS-01：永久聚合统计查询与导出
// ============================================================================

#[derive(Debug, Deserialize)]
struct StatsSummaryQuery {
    user_id: Option<i64>,
    client_id: Option<i64>,
    inbound_id: Option<i64>,
    protocol: Option<String>,
    inbound_tag: Option<String>,
    granularity: Option<String>,
    from: Option<String>,
    to: Option<String>,
}

#[derive(Debug, Deserialize)]
struct StatsExportQuery {
    user_id: Option<i64>,
    client_id: Option<i64>,
    inbound_id: Option<i64>,
    protocol: Option<String>,
    inbound_tag: Option<String>,
    granularity: Option<String>,
    from: Option<String>,
    to: Option<String>,
    format: Option<String>,
}

struct ParsedStatsFilter {
    granularity: String,
    user_id: Option<i64>,
    client_id: Option<i64>,
    inbound_id: Option<i64>,
    protocol: Option<String>,
    inbound_tag: Option<String>,
    from: Option<String>,
    to: Option<String>,
}

fn parse_stats_filter(
    granularity: Option<String>,
    user_id: Option<i64>,
    client_id: Option<i64>,
    inbound_id: Option<i64>,
    protocol: Option<String>,
    inbound_tag: Option<String>,
    from: Option<String>,
    to: Option<String>,
) -> Result<ParsedStatsFilter, (String, String)> {
    let gran = granularity
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("day")
        .to_ascii_lowercase();
    if gran != "day" && gran != "month" {
        return Err(("granularity".into(), "granularity 仅支持 day 或 month".into()));
    }
    let from_norm = match from.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(f) => Some(validate_period_bound(&gran, f).map_err(|e| ("from".into(), e))?),
        None => None,
    };
    let to_norm = match to.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(t) => Some(validate_period_bound(&gran, t).map_err(|e| ("to".into(), e))?),
        None => None,
    };
    if let (Some(ref f), Some(ref t)) = (&from_norm, &to_norm) {
        if f > t {
            return Err(("from".into(), "起始时间不能晚于结束时间".into()));
        }
    }
    let protocol_norm = protocol
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let inbound_norm = inbound_tag
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    Ok(ParsedStatsFilter {
        granularity: gran,
        user_id,
        client_id,
        inbound_id,
        protocol: protocol_norm,
        inbound_tag: inbound_norm,
        from: from_norm,
        to: to_norm,
    })
}

fn query_aggregate_rows(
    conn: &Connection,
    filter: &ParsedStatsFilter,
    existing_users: &HashMap<i64, String>,
) -> Result<Vec<AggregateRow>, String> {
    let (table, key_col, select_cols) = if filter.client_id.is_some() {
        if filter.granularity == "month" {
            (
                "traffic_agg_client_monthly",
                "month_key",
                "month_key, user_id, '', protocol, inbound_tag, up_bytes, down_bytes, client_id, inbound_id, attribution",
            )
        } else {
            (
                "traffic_agg_client_daily",
                "day_key",
                "day_key, user_id, '', protocol, inbound_tag, up_bytes, down_bytes, client_id, inbound_id, attribution",
            )
        }
    } else if filter.granularity == "month" {
        (
            "traffic_agg_monthly",
            "month_key",
            "month_key, user_id, user_label, protocol, inbound_tag, up_bytes, down_bytes, client_id, inbound_id, attribution",
        )
    } else {
        (
            "traffic_agg_daily",
            "day_key",
            "day_key, user_id, user_label, protocol, inbound_tag, up_bytes, down_bytes, client_id, inbound_id, attribution",
        )
    };

    let mut sql = format!("SELECT {select_cols} FROM {table} WHERE 1=1");
    let mut args: Vec<SqlValue> = Vec::new();
    if let Some(uid) = filter.user_id {
        sql.push_str(" AND user_id = ?");
        args.push(SqlValue::Integer(uid));
    }
    if let Some(cid) = filter.client_id {
        sql.push_str(" AND client_id = ?");
        args.push(SqlValue::Integer(cid));
    }
    if let Some(iid) = filter.inbound_id {
        sql.push_str(" AND inbound_id = ?");
        args.push(SqlValue::Integer(iid));
    }
    if let Some(ref proto) = filter.protocol {
        sql.push_str(" AND protocol = ?");
        args.push(SqlValue::Text(proto.clone()));
    }
    if let Some(ref tag) = filter.inbound_tag {
        sql.push_str(" AND inbound_tag = ?");
        args.push(SqlValue::Text(tag.clone()));
    }
    if let Some(ref f) = filter.from {
        sql.push_str(&format!(" AND {key_col} >= ?"));
        args.push(SqlValue::Text(f.clone()));
    }
    if let Some(ref t) = filter.to {
        sql.push_str(&format!(" AND {key_col} <= ?"));
        args.push(SqlValue::Text(t.clone()));
    }
    sql.push_str(&format!(
        " ORDER BY {key_col} ASC, user_id ASC, client_id ASC, protocol ASC, inbound_tag ASC"
    ));

    let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params_from_iter(args.iter()), |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, i64>(7)?,
                r.get::<_, i64>(8)?,
                r.get::<_, String>(9)?,
            ))
        })
        .map_err(|e| e.to_string())?;

    let mut out = Vec::new();
    for item in rows {
        let (
            period_key,
            user_id,
            stored_label,
            protocol,
            inbound_tag,
            up_bytes,
            down_bytes,
            client_id,
            inbound_id,
            attribution,
        ) = item.map_err(|e| e.to_string())?;
        let (user_label, user_deleted) = match existing_users.get(&user_id) {
            Some(live_name) => (live_name.clone(), false),
            None => (
                if stored_label.is_empty() {
                    format!("deleted#{}", user_id)
                } else {
                    stored_label
                },
                true,
            ),
        };
        out.push(AggregateRow {
            period_key,
            user_id,
            user_label,
            user_deleted,
            client_id,
            inbound_id,
            attribution,
            protocol,
            inbound_tag,
            up_bytes,
            down_bytes,
            total_bytes: up_bytes.saturating_add(down_bytes),
        });
    }
    Ok(out)
}

#[derive(Default)]
struct AggTotals {
    up: i64,
    down: i64,
}

async fn get_stats_summary(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Query(q): Query<StatsSummaryQuery>,
) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    let filter = match parse_stats_filter(
        q.granularity,
        q.user_id,
        q.client_id,
        q.inbound_id,
        q.protocol,
        q.inbound_tag,
        q.from,
        q.to,
    ) {
        Ok(f) => f,
        Err((field, msg)) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                &req_id,
                "INVALID_STATS_QUERY",
                Some(&field),
                msg,
            );
        }
    };

    let users = match state.db.list_users() {
        Ok(u) => u,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e),
    };
    let inbounds = state.db.list_inbounds().unwrap_or_default();
    let clients_all = state.db.list_clients(true).unwrap_or_default();
    let client_grants = state.db.list_all_client_grants().unwrap_or_default();
    let user_grants = state.db.list_all_grants().unwrap_or_default();
    let tombstones = state.db.list_identity_tombstones(None).unwrap_or_default();

    let existing_user_names: HashMap<i64, String> =
        users.iter().map(|u| (u.id, u.name.clone())).collect();
    let user_map: HashMap<i64, &crate::db::User> = users.iter().map(|u| (u.id, u)).collect();
    let inbound_proto_map: HashMap<i64, (String, bool)> = inbounds
        .iter()
        .map(|ib| (ib.id, (ib.protocol.clone(), ib.enabled)))
        .collect();
    let mut clients_by_user: HashMap<i64, Vec<&crate::db::Client>> = HashMap::new();
    let mut client_info_map: HashMap<i64, (String, bool)> = HashMap::new();
    for c in &clients_all {
        client_info_map.insert(c.id, (c.name.clone(), c.deleted_at > 0));
        if c.deleted_at == 0 {
            clients_by_user.entry(c.user_id).or_default().push(c);
        }
    }
    for tb in &tombstones {
        if tb.entity_type == "client" {
            client_info_map
                .entry(tb.entity_id)
                .or_insert_with(|| (tb.label.clone(), true));
        }
    }

    let db_result = state.db.with_conn(|conn| {
        let rows = query_aggregate_rows(conn, &filter, &existing_user_names)?;

        // Per-client aggregates for the active filter (including deleted client tombstones)
        let (ctable, ckey_col) = if filter.granularity == "month" {
            ("traffic_agg_client_monthly", "month_key")
        } else {
            ("traffic_agg_client_daily", "day_key")
        };
        let mut csql = format!(
            "SELECT client_id, user_id, inbound_id, inbound_tag, protocol, attribution,
                    COALESCE(SUM(up_bytes), 0), COALESCE(SUM(down_bytes), 0)
             FROM {ctable} WHERE 1=1"
        );
        let mut cargs: Vec<SqlValue> = Vec::new();
        if let Some(uid) = filter.user_id {
            csql.push_str(" AND user_id = ?");
            cargs.push(SqlValue::Integer(uid));
        }
        if let Some(cid) = filter.client_id {
            csql.push_str(" AND client_id = ?");
            cargs.push(SqlValue::Integer(cid));
        }
        if let Some(iid) = filter.inbound_id {
            csql.push_str(" AND inbound_id = ?");
            cargs.push(SqlValue::Integer(iid));
        }
        if let Some(ref proto) = filter.protocol {
            csql.push_str(" AND protocol = ?");
            cargs.push(SqlValue::Text(proto.clone()));
        }
        if let Some(ref tag) = filter.inbound_tag {
            csql.push_str(" AND inbound_tag = ?");
            cargs.push(SqlValue::Text(tag.clone()));
        }
        if let Some(ref f) = filter.from {
            csql.push_str(&format!(" AND {ckey_col} >= ?"));
            cargs.push(SqlValue::Text(f.clone()));
        }
        if let Some(ref t) = filter.to {
            csql.push_str(&format!(" AND {ckey_col} <= ?"));
            cargs.push(SqlValue::Text(t.clone()));
        }
        csql.push_str(" GROUP BY client_id, user_id, inbound_id, inbound_tag, protocol, attribution ORDER BY client_id ASC, inbound_id ASC");
        let mut by_client_rows: Vec<(i64, i64, i64, String, String, String, i64, i64)> = Vec::new();
        {
            let mut cstmt = conn.prepare(&csql).map_err(|e| e.to_string())?;
            let crows = cstmt
                .query_map(params_from_iter(cargs.iter()), |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, i64>(6)?,
                        r.get::<_, i64>(7)?,
                    ))
                })
                .map_err(|e| e.to_string())?;
            for item in crows {
                by_client_rows.push(item.map_err(|e| e.to_string())?);
            }
        }

        // 全量永久日聚合/月聚合对账（支持任意跨月/跨年/早于90天历史）
        let (all_daily_up, all_daily_down, earliest_day, latest_day): (
            i64,
            i64,
            Option<String>,
            Option<String>,
        ) = conn
            .query_row(
                "SELECT COALESCE(SUM(up_bytes), 0), COALESCE(SUM(down_bytes), 0),
                        MIN(day_key), MAX(day_key)
                 FROM traffic_agg_daily",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .map_err(|e| e.to_string())?;

        let (all_monthly_up, all_monthly_down, earliest_month, latest_month): (
            i64,
            i64,
            Option<String>,
            Option<String>,
        ) = conn
            .query_row(
                "SELECT COALESCE(SUM(up_bytes), 0), COALESCE(SUM(down_bytes), 0),
                        MIN(month_key), MAX(month_key)
                 FROM traffic_agg_monthly",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .map_err(|e| e.to_string())?;

        // 每位用户的全量永久聚合合计（不受当前时间窗口过滤，用于与 users.total_*_lifetime 对账）
        let mut perm_by_user: HashMap<i64, (i64, i64, String)> = HashMap::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT user_id, COALESCE(SUM(up_bytes), 0), COALESCE(SUM(down_bytes), 0), MAX(user_label)
                     FROM traffic_agg_daily
                     GROUP BY user_id",
                )
                .map_err(|e| e.to_string())?;
            let urows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })
                .map_err(|e| e.to_string())?;
            for item in urows {
                let (uid, up, down, label) = item.map_err(|e| e.to_string())?;
                perm_by_user.insert(uid, (up, down, label));
            }
        }

        Ok((
            rows,
            by_client_rows,
            (all_daily_up, all_daily_down, earliest_day, latest_day),
            (all_monthly_up, all_monthly_down, earliest_month, latest_month),
            perm_by_user,
        ))
    });

    let (rows, by_client_rows, daily_meta, monthly_meta, perm_by_user) = match db_result {
        Ok(v) => v,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e),
    };

    let telemetry = state.telemetry.snapshot();
    let gaps = state.db.list_collector_gaps(10).unwrap_or_default();
    let access_collectors =
        crate::access_collector::get_access_collector_statuses(&state.db).unwrap_or_default();

    let mut total_up: i64 = 0;
    let mut total_down: i64 = 0;
    let mut timeline_map: BTreeMap<String, AggTotals> = BTreeMap::new();
    let mut by_proto_map: BTreeMap<String, AggTotals> = BTreeMap::new();
    let mut by_inbound_map: BTreeMap<(i64, String, String, String), AggTotals> = BTreeMap::new();
    let mut by_attr_map: BTreeMap<String, AggTotals> = BTreeMap::new();
    let mut window_by_user: BTreeMap<i64, (String, bool, i64, i64, HashSet<String>)> =
        BTreeMap::new();

    for row in &rows {
        total_up = total_up.saturating_add(row.up_bytes);
        total_down = total_down.saturating_add(row.down_bytes);

        let tl = timeline_map.entry(row.period_key.clone()).or_default();
        tl.up = tl.up.saturating_add(row.up_bytes);
        tl.down = tl.down.saturating_add(row.down_bytes);

        let pm = by_proto_map.entry(row.protocol.clone()).or_default();
        pm.up = pm.up.saturating_add(row.up_bytes);
        pm.down = pm.down.saturating_add(row.down_bytes);

        let attr_key = if row.attribution.is_empty() {
            "unknown".to_string()
        } else {
            row.attribution.clone()
        };
        let am = by_attr_map.entry(attr_key.clone()).or_default();
        am.up = am.up.saturating_add(row.up_bytes);
        am.down = am.down.saturating_add(row.down_bytes);

        let im = by_inbound_map
            .entry((
                row.inbound_id,
                row.inbound_tag.clone(),
                row.protocol.clone(),
                attr_key.clone(),
            ))
            .or_default();
        im.up = im.up.saturating_add(row.up_bytes);
        im.down = im.down.saturating_add(row.down_bytes);

        let ue = window_by_user
            .entry(row.user_id)
            .or_insert_with(|| (row.user_label.clone(), row.user_deleted, 0, 0, HashSet::new()));
        ue.2 = ue.2.saturating_add(row.up_bytes);
        ue.3 = ue.3.saturating_add(row.down_bytes);
        ue.4.insert(attr_key);
    }

    // 若指定了特定 user_id 且用户在 users 表中存在但窗口内无记录，也补全一条便于对账展示
    if let Some(uid) = filter.user_id {
        if let Some(u) = user_map.get(&uid) {
            window_by_user
                .entry(uid)
                .or_insert_with(|| (u.name.clone(), false, 0, 0, HashSet::new()));
        }
    }

    let by_user: Vec<Value> = window_by_user
        .into_iter()
        .map(|(uid, (label, deleted, win_up, win_down, attrs))| {
            let live_user = user_map.get(&uid);
            let user_clients = clients_by_user.get(&uid).cloned().unwrap_or_default();
            let client_ids: Vec<i64> = user_clients.iter().map(|c| c.id).collect();

            // Determine exact VLESS vs HY2 capabilities for this user (fixes S05: NEVER disguise missing Xray online as 0!)
            let mut has_vless = false;
            let mut has_hy2 = false;
            if !user_clients.is_empty() {
                for c in &user_clients {
                    let granted_iids = client_grants.get(&c.id).map(Vec::as_slice).unwrap_or(&[]);
                    let has_enabled_grant = granted_iids.iter().any(|iid| {
                        inbound_proto_map
                            .get(iid)
                            .map(|(p, en)| *en && p == &c.protocol)
                            .unwrap_or(false)
                    });
                    if has_enabled_grant {
                        if c.protocol == "vless-reality" {
                            has_vless = true;
                        } else if c.protocol == "hysteria2" {
                            has_hy2 = true;
                        }
                    }
                }
            } else if live_user.is_some() {
                let u_iids = user_grants.get(&uid).map(Vec::as_slice).unwrap_or(&[]);
                for iid in u_iids {
                    if let Some((proto, en)) = inbound_proto_map.get(iid) {
                        if *en && proto == "vless-reality" {
                            has_vless = true;
                        } else if *en && proto == "hysteria2" {
                            has_hy2 = true;
                        }
                    }
                }
            }

            let hy2_online_opt: Option<i64> = if live_user.is_some()
                && has_hy2
                && telemetry.hy2_online_available
            {
                let mut sum = 0i64;
                for c in user_clients.iter().filter(|c| c.protocol == "hysteria2") {
                    if let Some(&cnt) = telemetry.hy2_online_users.get(&c.core_identity) {
                        sum += cnt;
                    }
                }
                if sum == 0 {
                    if let Some(u) = live_user {
                        sum += telemetry
                            .hy2_online_users
                            .get(u.effective_core_id())
                            .or_else(|| telemetry.hy2_online_users.get(&u.name))
                            .copied()
                            .unwrap_or(0);
                    }
                }
                Some(sum)
            } else {
                None
            };

            let (online_conns_val, online_unavailable_reason): (Value, Option<&str>) = if deleted {
                (Value::Null, Some("user_deleted"))
            } else if has_vless {
                (Value::Null, Some("xray_statsquery_no_per_user_online_count"))
            } else if let Some(hy2_c) = hy2_online_opt {
                (json!(hy2_c), None)
            } else if has_hy2 {
                (Value::Null, Some("hysteria2_online_unavailable"))
            } else {
                (Value::Null, Some("no_active_inbound_grant"))
            };

            let (cur_up, cur_down, life_up, life_down, last_active_at, last_sub_at) =
                if let Some(u) = live_user {
                    (
                        u.up_bytes,
                        u.down_bytes,
                        u.total_up_lifetime,
                        u.total_down_lifetime,
                        u.last_active_at,
                        u.last_sub_at,
                    )
                } else {
                    (0, 0, 0, 0, 0, 0)
                };
            let (perm_up, perm_down, _) = perm_by_user
                .get(&uid)
                .cloned()
                .unwrap_or((win_up, win_down, label.clone()));
            let perm_total = perm_up.saturating_add(perm_down);
            let life_total = life_up.saturating_add(life_down);
            let delta_vs_lifetime = if deleted { 0 } else { perm_total - life_total };
            let reconciled = deleted || delta_vs_lifetime == 0;

            let attribution_summary = if attrs.is_empty() {
                "none".to_string()
            } else if attrs.len() == 1 {
                attrs.into_iter().next().unwrap()
            } else {
                "mixed".to_string()
            };

            json!({
                "user_id": uid,
                "user_label": label,
                "deleted": deleted,
                "client_ids": client_ids,
                "attribution": attribution_summary,
                "window_up_bytes": win_up,
                "window_down_bytes": win_down,
                "window_total_bytes": win_up.saturating_add(win_down),
                "current_cycle_up_bytes": cur_up,
                "current_cycle_down_bytes": cur_down,
                "current_cycle_total_bytes": cur_up.saturating_add(cur_down),
                "lifetime_up_bytes": life_up,
                "lifetime_down_bytes": life_down,
                "lifetime_total_bytes": life_total,
                "permanent_agg_up_bytes": perm_up,
                "permanent_agg_down_bytes": perm_down,
                "permanent_agg_total_bytes": perm_total,
                "reconciled": reconciled,
                "delta_vs_lifetime": delta_vs_lifetime,
                "online_connections": online_conns_val,
                "hy2_online_connections": hy2_online_opt,
                "xray_online_connections": Value::Null,
                "online_unavailable_reason": online_unavailable_reason,
                "last_active_at": last_active_at,
                "last_sub_at": last_sub_at
            })
        })
        .collect();

    let by_client: Vec<Value> = by_client_rows
        .into_iter()
        .map(
            |(cid, uid, iid, ib_tag, proto, attribution, up, down)| {
                let (clabel, cdeleted) = client_info_map
                    .get(&cid)
                    .cloned()
                    .unwrap_or_else(|| (format!("deleted_client#{}", cid), true));
                json!({
                    "client_id": cid,
                    "client_label": clabel,
                    "deleted": cdeleted,
                    "user_id": uid,
                    "inbound_id": iid,
                    "inbound_tag": ib_tag,
                    "protocol": proto,
                    "attribution": attribution,
                    "up_bytes": up,
                    "down_bytes": down,
                    "total_bytes": up.saturating_add(down)
                })
            },
        )
        .collect();

    let timeline: Vec<Value> = timeline_map
        .into_iter()
        .map(|(period_key, t)| {
            json!({
                "period_key": period_key,
                "up_bytes": t.up,
                "down_bytes": t.down,
                "total_bytes": t.up.saturating_add(t.down)
            })
        })
        .collect();

    let by_protocol: Vec<Value> = by_proto_map
        .into_iter()
        .map(|(protocol, t)| {
            json!({
                "protocol": protocol,
                "up_bytes": t.up,
                "down_bytes": t.down,
                "total_bytes": t.up.saturating_add(t.down)
            })
        })
        .collect();

    let by_inbound: Vec<Value> = by_inbound_map
        .into_iter()
        .map(|((inbound_id, inbound_tag, protocol, attribution), t)| {
            json!({
                "inbound_id": inbound_id,
                "inbound_tag": inbound_tag,
                "protocol": protocol,
                "attribution": attribution,
                "up_bytes": t.up,
                "down_bytes": t.down,
                "total_bytes": t.up.saturating_add(t.down)
            })
        })
        .collect();

    let by_attribution: Vec<Value> = by_attr_map
        .into_iter()
        .map(|(attribution, t)| {
            json!({
                "attribution": attribution,
                "up_bytes": t.up,
                "down_bytes": t.down,
                "total_bytes": t.up.saturating_add(t.down)
            })
        })
        .collect();

    let last_success_at = telemetry
        .sources
        .iter()
        .map(|s| s.last_success_at)
        .max()
        .unwrap_or(0);
    let hy2_online_total: i64 = telemetry.hy2_online_users.values().copied().sum();
    let has_any_enabled_vless = inbounds
        .iter()
        .any(|ib| ib.enabled && ib.protocol == "vless-reality");
    let summary_online_val = if telemetry.hy2_online_available && !has_any_enabled_vless {
        json!(hy2_online_total)
    } else {
        Value::Null
    };

    let all_daily_total = daily_meta.0.saturating_add(daily_meta.1);
    let all_monthly_total = monthly_meta.0.saturating_add(monthly_meta.1);
    let retention_days = get_access_detail_retention_days(&state.db);

    json_ok(
        StatusCode::OK,
        &req_id,
        json!({
            "granularity": filter.granularity,
            "filters": {
                "user_id": filter.user_id,
                "client_id": filter.client_id,
                "inbound_id": filter.inbound_id,
                "protocol": filter.protocol,
                "inbound_tag": filter.inbound_tag,
                "from": filter.from,
                "to": filter.to
            },
            "retention_policy": "permanent",
            "access_detail_retention_days": retention_days,
            "totals": {
                "up_bytes": total_up,
                "down_bytes": total_down,
                "total_bytes": total_up.saturating_add(total_down)
            },
            "reconciliation": {
                "window_up_bytes": total_up,
                "window_down_bytes": total_down,
                "window_total_bytes": total_up.saturating_add(total_down),
                "all_time_daily_up_bytes": daily_meta.0,
                "all_time_daily_down_bytes": daily_meta.1,
                "all_time_daily_total_bytes": all_daily_total,
                "all_time_monthly_up_bytes": monthly_meta.0,
                "all_time_monthly_down_bytes": monthly_meta.1,
                "all_time_monthly_total_bytes": all_monthly_total,
                "daily_monthly_consistent": all_daily_total == all_monthly_total,
                "earliest_day_key": daily_meta.2,
                "latest_day_key": daily_meta.3,
                "earliest_month_key": monthly_meta.2,
                "latest_month_key": monthly_meta.3
            },
            "timeline": timeline,
            "by_user": by_user,
            "by_client": by_client,
            "by_protocol": by_protocol,
            "by_inbound": by_inbound,
            "by_attribution": by_attribution,
            "series": rows,
            "collector_status": {
                "poll_interval_secs": telemetry.poll_interval_secs,
                "degraded": telemetry.collector_degraded,
                "last_success_at": last_success_at,
                "online_connections": summary_online_val,
                "hy2_online_connections": if telemetry.hy2_online_available { json!(hy2_online_total) } else { Value::Null },
                "xray_online_connections": Value::Null,
                "xray_online_supported": false,
                "xray_online_unavailable_reason": "xray_statsquery_no_per_user_online_count",
                "sources": telemetry.sources,
                "access_collectors": access_collectors,
                "recent_gaps": gaps
            },
            "request_id": req_id
        }),
    )
}

async fn export_stats(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Query(q): Query<StatsExportQuery>,
) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    let fmt = q
        .format
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("json")
        .to_ascii_lowercase();
    if fmt != "json" && fmt != "csv" {
        return json_err(
            StatusCode::BAD_REQUEST,
            &req_id,
            "INVALID_EXPORT_FORMAT",
            Some("format"),
            "导出格式仅支持 csv 或 json",
        );
    }

    let filter = match parse_stats_filter(
        q.granularity,
        q.user_id,
        q.client_id,
        q.inbound_id,
        q.protocol,
        q.inbound_tag,
        q.from,
        q.to,
    ) {
        Ok(f) => f,
        Err((field, msg)) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                &req_id,
                "INVALID_STATS_QUERY",
                Some(&field),
                msg,
            );
        }
    };

    let users = match state.db.list_users() {
        Ok(u) => u,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e),
    };
    let existing_user_names: HashMap<i64, String> =
        users.iter().map(|u| (u.id, u.name.clone())).collect();

    let rows = match state
        .db
        .with_conn(|conn| query_aggregate_rows(conn, &filter, &existing_user_names))
    {
        Ok(r) => r,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e),
    };

    let from_part = sanitize_filename_part(filter.from.as_deref().unwrap_or("all"));
    let to_part = sanitize_filename_part(filter.to.as_deref().unwrap_or("all"));
    let filename = format!(
        "nodepulse-stats-{}-{}_{}.{}",
        filter.granularity, from_part, to_part, fmt
    );

    let mut resp_headers = no_store_headers(&req_id);
    if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename=\"{}\"", filename)) {
        resp_headers.insert("content-disposition", cd);
    }

    if fmt == "csv" {
        let mut csv = String::from(
            "period_key,user_id,user_label,user_deleted,client_id,inbound_id,attribution,protocol,inbound_tag,up_bytes,down_bytes,total_bytes\n",
        );
        for r in &rows {
            csv.push_str(&format!(
                "{},{},{},{},{},{},{},{},{},{},{},{}\n",
                csv_escape(&r.period_key),
                r.user_id,
                csv_escape(&r.user_label),
                if r.user_deleted { "true" } else { "false" },
                r.client_id,
                r.inbound_id,
                csv_escape(&r.attribution),
                csv_escape(&r.protocol),
                csv_escape(&r.inbound_tag),
                r.up_bytes,
                r.down_bytes,
                r.total_bytes
            ));
        }
        resp_headers.insert(
            "content-type",
            HeaderValue::from_static("text/csv; charset=utf-8"),
        );
        (StatusCode::OK, resp_headers, csv).into_response()
    } else {
        let total_up: i64 = rows.iter().map(|r| r.up_bytes).sum();
        let total_down: i64 = rows.iter().map(|r| r.down_bytes).sum();
        let payload = json!({
            "exported_at": Utc::now().to_rfc3339(),
            "retention_policy": "permanent",
            "granularity": filter.granularity,
            "filters": {
                "user_id": filter.user_id,
                "client_id": filter.client_id,
                "inbound_id": filter.inbound_id,
                "protocol": filter.protocol,
                "inbound_tag": filter.inbound_tag,
                "from": filter.from,
                "to": filter.to
            },
            "totals": {
                "up_bytes": total_up,
                "down_bytes": total_down,
                "total_bytes": total_up.saturating_add(total_down)
            },
            "row_count": rows.len(),
            "rows": rows,
            "request_id": req_id
        });
        resp_headers.insert(
            "content-type",
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        (
            StatusCode::OK,
            resp_headers,
            serde_json::to_string_pretty(&payload).unwrap_or_default(),
        )
            .into_response()
    }
}

// ============================================================================
// OBS-01：访问明细精确查询、手动清理与永久聚合显式清理接口
// ============================================================================

#[derive(Debug, Deserialize)]
struct AccessDetailsQuery {
    user_id: Option<i64>,
    client_id: Option<i64>,
    inbound_id: Option<i64>,
    protocol: Option<String>,
    inbound_tag: Option<String>,
    dest_host: Option<String>,
    app_category: Option<String>,
    from: Option<i64>,
    from_ts: Option<i64>,
    to: Option<i64>,
    to_ts: Option<i64>,
    cursor: Option<i64>,
    limit: Option<usize>,
    page: Option<usize>,
    page_size: Option<usize>,
}

async fn list_access_details(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Query(q): Query<AccessDetailsQuery>,
) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    let page = q.page.unwrap_or(1).max(1);
    let limit = q.limit.or(q.page_size).unwrap_or(20).clamp(1, 200);
    let offset = (page - 1) * limit;
    let effective_from = q.from.or(q.from_ts);
    let effective_to = q.to.or(q.to_ts);

    if let (Some(f), Some(t)) = (effective_from, effective_to) {
        if f > t {
            return json_err(
                StatusCode::BAD_REQUEST,
                &req_id,
                "INVALID_TIME_RANGE",
                Some("from"),
                "from 不能大于 to",
            );
        }
    }

    let users_live: HashMap<i64, String> = state
        .db
        .list_users()
        .unwrap_or_default()
        .into_iter()
        .map(|u| (u.id, u.name))
        .collect();
    let clients_all = state.db.list_clients(true).unwrap_or_default();
    let mut client_meta: HashMap<i64, (String, bool)> = clients_all
        .into_iter()
        .map(|c| (c.id, (c.name, c.deleted_at > 0)))
        .collect();
    let mut user_tombstones: HashMap<i64, String> = HashMap::new();
    for tb in state.db.list_identity_tombstones(None).unwrap_or_default() {
        if tb.entity_type == "client" {
            client_meta
                .entry(tb.entity_id)
                .or_insert_with(|| (tb.label, true));
        } else if tb.entity_type == "user" {
            user_tombstones.entry(tb.entity_id).or_insert(tb.label);
        }
    }

    let query_res = state.db.with_conn(|conn| {
        let mut where_sql = String::from(" WHERE 1=1");
        let mut args: Vec<SqlValue> = Vec::new();
        // 严格按稳定 ID / 精确字段过滤，绝不模糊匹配（防相似用户名串号）
        if let Some(uid) = q.user_id {
            where_sql.push_str(" AND user_id = ?");
            args.push(SqlValue::Integer(uid));
        }
        if let Some(cid) = q.client_id {
            where_sql.push_str(" AND client_id = ?");
            args.push(SqlValue::Integer(cid));
        }
        if let Some(iid) = q.inbound_id {
            where_sql.push_str(" AND inbound_id = ?");
            args.push(SqlValue::Integer(iid));
        }
        if let Some(ref proto) = q.protocol.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            where_sql.push_str(" AND protocol = ?");
            args.push(SqlValue::Text((*proto).to_string()));
        }
        if let Some(ref tag) = q
            .inbound_tag
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            where_sql.push_str(" AND inbound_tag = ?");
            args.push(SqlValue::Text((*tag).to_string()));
        }
        if let Some(ref host) = q
            .dest_host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            where_sql.push_str(" AND (dest_host = ? OR dest_ip = ?)");
            args.push(SqlValue::Text((*host).to_string()));
            args.push(SqlValue::Text((*host).to_string()));
        }
        if let Some(ref cat) = q
            .app_category
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            where_sql.push_str(" AND app_category = ?");
            args.push(SqlValue::Text((*cat).to_string()));
        }
        if let Some(from_ts) = effective_from {
            where_sql.push_str(" AND connected_at >= ?");
            args.push(SqlValue::Integer(from_ts));
        }
        if let Some(to_ts) = effective_to {
            where_sql.push_str(" AND connected_at <= ?");
            args.push(SqlValue::Integer(to_ts));
        }

        let count_sql = format!("SELECT COUNT(*) FROM access_details{}", where_sql);
        let total: i64 = conn
            .query_row(&count_sql, params_from_iter(args.iter()), |r| r.get(0))
            .map_err(|e| e.to_string())?;

        let mut list_where = where_sql.clone();
        let mut list_args = args.clone();
        let using_cursor = q.cursor.is_some();
        let data_sql = if let Some(cursor_id) = q.cursor {
            list_where.push_str(" AND id < ?");
            list_args.push(SqlValue::Integer(cursor_id));
            list_args.push(SqlValue::Integer((limit + 1) as i64));
            format!(
                "SELECT id, connected_at, day_key, user_id, user_label, inbound_tag, protocol,
                        dest_host, dest_ip, dest_port, up_bytes, down_bytes,
                        app_category, classification_basis, classification_version,
                        source_core, field_availability_json,
                        client_id, inbound_id, source_instance, parser_version, collected_at,
                        event_dedup_key, bytes_unavailable_reason
                 FROM access_details{}
                 ORDER BY id DESC
                 LIMIT ?",
                list_where
            )
        } else {
            list_args.push(SqlValue::Integer(limit as i64));
            list_args.push(SqlValue::Integer(offset as i64));
            format!(
                "SELECT id, connected_at, day_key, user_id, user_label, inbound_tag, protocol,
                        dest_host, dest_ip, dest_port, up_bytes, down_bytes,
                        app_category, classification_basis, classification_version,
                        source_core, field_availability_json,
                        client_id, inbound_id, source_instance, parser_version, collected_at,
                        event_dedup_key, bytes_unavailable_reason
                 FROM access_details{}
                 ORDER BY connected_at DESC, id DESC
                 LIMIT ? OFFSET ?",
                list_where
            )
        };

        let mut stmt = conn.prepare(&data_sql).map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params_from_iter(list_args.iter()), |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, i64>(9)?,
                    r.get::<_, i64>(10)?,
                    r.get::<_, i64>(11)?,
                    r.get::<_, String>(12)?,
                    r.get::<_, String>(13)?,
                    r.get::<_, String>(14)?,
                    r.get::<_, String>(15)?,
                    r.get::<_, String>(16)?,
                    r.get::<_, i64>(17)?,
                    r.get::<_, i64>(18)?,
                    r.get::<_, String>(19)?,
                    r.get::<_, i64>(20)?,
                    r.get::<_, i64>(21)?,
                    r.get::<_, String>(22)?,
                    r.get::<_, String>(23)?,
                ))
            })
            .map_err(|e| e.to_string())?;

        let mut items = Vec::new();
        for row in rows {
            let (
                id,
                connected_at,
                day_key,
                user_id,
                stored_user_label,
                inbound_tag,
                protocol,
                dest_host,
                dest_ip,
                dest_port_raw,
                up_bytes_raw,
                down_bytes_raw,
                app_category,
                classification_basis,
                classification_version,
                source_core,
                avail_json,
                client_id,
                inbound_id,
                source_instance,
                parser_version,
                collected_at,
                event_dedup_key,
                bytes_unavailable_reason,
            ) = row.map_err(|e| e.to_string())?;

            let (user_label, user_deleted) = if user_id <= 0 {
                (stored_user_label, false)
            } else if let Some(live_name) = users_live.get(&user_id) {
                (live_name.clone(), false)
            } else if let Some(tb_name) = user_tombstones.get(&user_id) {
                (tb_name.clone(), true)
            } else if !stored_user_label.is_empty() {
                (stored_user_label, true)
            } else {
                (format!("deleted#{}", user_id), true)
            };

            let (client_label, client_deleted) = if client_id <= 0 {
                (String::new(), false)
            } else if let Some((clbl, cdel)) = client_meta.get(&client_id) {
                (clbl.clone(), *cdel)
            } else {
                (format!("deleted_client#{}", client_id), true)
            };

            let (dest_port, dest_port_display) = if dest_port_raw > 0 && dest_port_raw <= 65535 {
                (Some(dest_port_raw as u16), dest_port_raw.to_string())
            } else {
                (None, FIELD_UNAVAILABLE.to_string())
            };

            let mut unavailable_fields: Vec<String> = serde_json::from_str::<Value>(&avail_json)
                .ok()
                .and_then(|v| v.get("unavailable").cloned())
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default();

            let normalize_out = |val: String, name: &str, unavail: &mut Vec<String>| -> String {
                let t = val.trim();
                if t.is_empty() || t.eq_ignore_ascii_case(FIELD_UNAVAILABLE) {
                    if !unavail.iter().any(|x| x == name) {
                        unavail.push(name.to_string());
                    }
                    FIELD_UNAVAILABLE.to_string()
                } else {
                    t.to_string()
                }
            };
            let inbound_tag = normalize_out(inbound_tag, "inbound_tag", &mut unavailable_fields);
            let protocol = normalize_out(protocol, "protocol", &mut unavailable_fields);
            let dest_host = normalize_out(dest_host, "dest_host", &mut unavailable_fields);
            let dest_ip = normalize_out(dest_ip, "dest_ip", &mut unavailable_fields);
            let classification_basis = normalize_out(
                classification_basis,
                "classification_basis",
                &mut unavailable_fields,
            );
            let classification_version = normalize_out(
                classification_version,
                "classification_version",
                &mut unavailable_fields,
            );
            let source_core = normalize_out(source_core, "source_core", &mut unavailable_fields);
            if dest_port.is_none() && !unavailable_fields.iter().any(|x| x == "dest_port") {
                unavailable_fields.push("dest_port".to_string());
            }

            let mut field_unavailable_reasons = BTreeMap::new();
            let bytes_reason_t = bytes_unavailable_reason.trim();
            let (up_bytes, down_bytes, total_bytes, unavailable_reason) =
                if !bytes_reason_t.is_empty() {
                    if !unavailable_fields.iter().any(|x| x == "up_bytes") {
                        unavailable_fields.push("up_bytes".to_string());
                    }
                    if !unavailable_fields.iter().any(|x| x == "down_bytes") {
                        unavailable_fields.push("down_bytes".to_string());
                    }
                    field_unavailable_reasons
                        .insert("up_bytes".to_string(), bytes_reason_t.to_string());
                    field_unavailable_reasons
                        .insert("down_bytes".to_string(), bytes_reason_t.to_string());
                    (None, None, None, Some(bytes_reason_t.to_string()))
                } else {
                    (
                        Some(up_bytes_raw),
                        Some(down_bytes_raw),
                        Some(up_bytes_raw.saturating_add(down_bytes_raw)),
                        None,
                    )
                };

            let effective_category = if classification_basis == FIELD_UNAVAILABLE
                || classification_version == FIELD_UNAVAILABLE
                || app_category.trim().is_empty()
                || app_category.trim().eq_ignore_ascii_case(FIELD_UNAVAILABLE)
            {
                CATEGORY_UNKNOWN.to_string()
            } else {
                app_category.trim().to_string()
            };

            items.push(AccessDetailRecord {
                id,
                connected_at,
                day_key,
                user_id,
                user_label,
                user_deleted,
                client_id,
                client_label,
                client_deleted,
                inbound_id,
                inbound_tag,
                protocol,
                dest_host,
                dest_ip,
                dest_port,
                dest_port_display,
                up_bytes,
                down_bytes,
                total_bytes,
                unavailable_reason,
                field_unavailable_reasons,
                app_category: effective_category,
                classification_basis,
                classification_version,
                source_core,
                source_instance,
                parser_version,
                collected_at,
                event_dedup_key,
                unavailable_fields,
            });
        }

        let next_cursor = if using_cursor {
            if items.len() > limit {
                items.truncate(limit);
                items.last().map(|r| r.id)
            } else {
                None
            }
        } else if (offset + items.len()) < (total as usize) {
            items.last().map(|r| r.id)
        } else {
            None
        };

        Ok((total as usize, items, next_cursor))
    });

    let (total, items, next_cursor) = match query_res {
        Ok(v) => v,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e),
    };

    let total_pages = if total == 0 {
        0
    } else {
        total.div_ceil(limit)
    };
    let telemetry = state.telemetry.snapshot();
    let collector_errors: Vec<Value> = telemetry
        .sources
        .iter()
        .filter(|s| s.degraded || !s.last_error.is_empty())
        .map(|s| {
            json!({
                "source": s.source,
                "degraded": s.degraded,
                "status": s.status,
                "error_code": s.error_code,
                "consecutive_failures": s.consecutive_failures,
                "last_error": s.last_error,
                "last_success_at": s.last_success_at
            })
        })
        .collect();
    let recent_gaps = state.db.list_collector_gaps(10).unwrap_or_default();
    let access_collectors =
        crate::access_collector::get_access_collector_statuses(&state.db).unwrap_or_default();

    json_ok(
        StatusCode::OK,
        &req_id,
        json!({
            "items": items,
            "next_cursor": next_cursor,
            "limit": limit,
            "page": page,
            "page_size": limit,
            "total": total,
            "total_pages": total_pages,
            "retention_days": get_access_detail_retention_days(&state.db),
            "capabilities": crate::access_collector::field_capabilities_manifest(),
            "collector_status": {
                "poll_interval_secs": telemetry.poll_interval_secs,
                "degraded": telemetry.collector_degraded,
                "sources": telemetry.sources,
                "access_collectors": access_collectors,
                "recent_gaps": recent_gaps
            },
            "collector_errors": collector_errors,
            "collector_gaps": recent_gaps,
            "request_id": req_id
        }),
    )
}

#[derive(Debug, Default, Deserialize)]
struct CleanupAccessDetailsReq {
    retention_days: Option<i64>,
    #[serde(default)]
    save_retention_setting: bool,
}

async fn cleanup_access_details_handler(
    State(state): State<AdminState>,
    headers: HeaderMap,
    body: Option<Json<CleanupAccessDetailsReq>>,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let req = body.map(|b| b.0).unwrap_or_default();

    let retention_days = if let Some(days) = req.retention_days {
        if !(MIN_ACCESS_DETAIL_RETENTION_DAYS..=MAX_ACCESS_DETAIL_RETENTION_DAYS).contains(&days) {
            return json_err(
                StatusCode::BAD_REQUEST,
                &req_id,
                "INVALID_RETENTION_DAYS",
                Some("retention_days"),
                format!(
                    "访问明细保留天数必须在 {}-{} 天之间",
                    MIN_ACCESS_DETAIL_RETENTION_DAYS, MAX_ACCESS_DETAIL_RETENTION_DAYS
                ),
            );
        }
        if req.save_retention_setting {
            if let Err(e) = set_access_detail_retention_days(&state.db, days) {
                return json_err(StatusCode::BAD_REQUEST, &req_id, "INVALID_RETENTION_DAYS", Some("retention_days"), e);
            }
        }
        days
    } else {
        get_access_detail_retention_days(&state.db)
    };

    let now_ts = Utc::now().timestamp();
    match cleanup_expired_access_details_with_days(&state.db, now_ts, retention_days) {
        Ok(report) => {
            let _ = state.db.append_audit_log(
                &actor,
                "cleanup_access_details",
                "access_details",
                &format!("retention_{}d", report.retention_days),
                "ok",
                &req_id,
                0,
                &json!({
                    "retention_days": report.retention_days,
                    "cutoff_ts": report.cutoff_ts,
                    "deleted_rows": report.deleted_rows,
                    "cleaned_days": report.cleaned_days,
                    "skipped_unaggregated_days": report.skipped_unaggregated_days,
                    "permanent_aggregates_untouched": true
                })
                .to_string(),
            );
            json_ok(
                StatusCode::OK,
                &req_id,
                json!({
                    "ok": true,
                    "report": report,
                    "request_id": req_id
                }),
            )
        }
        Err(e) => {
            let _ = state.db.append_audit_log(
                &actor,
                "cleanup_access_details",
                "access_details",
                "cleanup",
                "failed",
                &req_id,
                0,
                &json!({"error": e}).to_string(),
            );
            json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "CLEANUP_FAILED", None, e)
        }
    }
}

#[derive(Debug, Deserialize)]
struct ManualPurgeAggregatesReq {
    confirm: String,
    granularity: Option<String>,
    from: String,
    to: String,
    user_id: Option<i64>,
    reason: Option<String>,
}

async fn manual_purge_aggregates_handler(
    State(state): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let req_id = new_request_id();
    let session = match require_auth_write_session(&state, &headers, &req_id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let actor = session.username.clone();

    let idem_key = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let Some(idem_key) = idem_key else {
        return json_err(
            StatusCode::BAD_REQUEST,
            &req_id,
            "MISSING_IDEMPOTENCY_KEY",
            Some("idempotency_key"),
            "永久聚合统计手动清理必须提供 Idempotency-Key",
        );
    };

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
    let req_hash = crate::auth::canonical_json_hash(&raw_val);
    let req: ManualPurgeAggregatesReq = match serde_json::from_value(raw_val) {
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

    if let Err(r) = require_reauth(
        &state,
        &headers,
        &session,
        "purge_permanent_aggregates",
        "aggregates",
        &req_hash,
        &idem_key,
        &req_id,
    ) {
        return r;
    }

    let now_ts = Utc::now().timestamp();
    let op_id = format!("op_purge_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    match state.db.claim_idempotency(
        &actor,
        "purge_permanent_aggregates",
        "aggregates",
        &idem_key,
        &req_hash,
        &op_id,
        now_ts,
        7 * 86_400,
    ) {
        Ok(crate::db::IdempotencyClaim::Claimed) => {}
        Ok(crate::db::IdempotencyClaim::ReplayCompleted {
            status_code,
            response_json,
            ..
        }) => {
            let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::OK);
            let val: Value = serde_json::from_str(&response_json).unwrap_or_else(|_| json!({}));
            return json_ok(status, &req_id, val);
        }
        Ok(crate::db::IdempotencyClaim::PayloadMismatch) => {
            return json_err(
                StatusCode::CONFLICT,
                &req_id,
                "IDEMPOTENCY_PAYLOAD_MISMATCH",
                Some("idempotency_key"),
                "相同 Idempotency-Key 不能用于不同的清理请求参数",
            );
        }
        Ok(crate::db::IdempotencyClaim::Expired) => {
            return json_err(
                StatusCode::CONFLICT,
                &req_id,
                "IDEMPOTENCY_KEY_EXPIRED",
                Some("idempotency_key"),
                "Idempotency-Key 已过期，请使用新的幂等键重新确认操作",
            );
        }
        Ok(crate::db::IdempotencyClaim::InProgress { operation_id })
        | Ok(crate::db::IdempotencyClaim::PendingApply { operation_id, .. }) => {
            return json_err(
                StatusCode::CONFLICT,
                &req_id,
                "IDEMPOTENCY_IN_PROGRESS",
                Some("idempotency_key"),
                format!("相同清理请求正在处理中 (operation_id={})", operation_id),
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

    if req.confirm.trim() != MANUAL_PURGE_CONFIRM_TOKEN {
        let _ = state
            .db
            .release_failed_idempotency(&actor, "purge_permanent_aggregates", "aggregates", &idem_key);
        return json_err(
            StatusCode::BAD_REQUEST,
            &req_id,
            "CONFIRMATION_REQUIRED",
            Some("confirm"),
            format!(
                "永久聚合统计默认永久保留，手动清理必须显式传入 confirm=\"{}\"",
                MANUAL_PURGE_CONFIRM_TOKEN
            ),
        );
    }

    let granularity = req
        .granularity
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("both")
        .to_ascii_lowercase();
    if !matches!(granularity.as_str(), "day" | "month" | "both") {
        let _ = state
            .db
            .release_failed_idempotency(&actor, "purge_permanent_aggregates", "aggregates", &idem_key);
        return json_err(
            StatusCode::BAD_REQUEST,
            &req_id,
            "INVALID_GRANULARITY",
            Some("granularity"),
            "granularity 仅支持 day、month 或 both",
        );
    }

    let from_trimmed = req.from.trim().to_string();
    let to_trimmed = req.to.trim().to_string();

    let (day_range, month_range): (Option<(String, String)>, Option<(String, String)>) =
        match granularity.as_str() {
            "day" => {
                if !is_valid_day_key(&from_trimmed) || !is_valid_day_key(&to_trimmed) {
                    let _ = state.db.release_failed_idempotency(
                        &actor,
                        "purge_permanent_aggregates",
                        "aggregates",
                        &idem_key,
                    );
                    return json_err(
                        StatusCode::BAD_REQUEST,
                        &req_id,
                        "INVALID_TIME_RANGE",
                        Some("from"),
                        "day 粒度清理需提供 YYYY-MM-DD 格式的 from 和 to",
                    );
                }
                if from_trimmed > to_trimmed {
                    let _ = state.db.release_failed_idempotency(
                        &actor,
                        "purge_permanent_aggregates",
                        "aggregates",
                        &idem_key,
                    );
                    return json_err(
                        StatusCode::BAD_REQUEST,
                        &req_id,
                        "INVALID_TIME_RANGE",
                        Some("from"),
                        "from 不能晚于 to",
                    );
                }
                (Some((from_trimmed.clone(), to_trimmed.clone())), None)
            }
            "month" => {
                if !is_valid_month_key(&from_trimmed) || !is_valid_month_key(&to_trimmed) {
                    let _ = state.db.release_failed_idempotency(
                        &actor,
                        "purge_permanent_aggregates",
                        "aggregates",
                        &idem_key,
                    );
                    return json_err(
                        StatusCode::BAD_REQUEST,
                        &req_id,
                        "INVALID_TIME_RANGE",
                        Some("from"),
                        "month 粒度清理需提供 YYYY-MM 格式的 from 和 to",
                    );
                }
                if from_trimmed > to_trimmed {
                    let _ = state.db.release_failed_idempotency(
                        &actor,
                        "purge_permanent_aggregates",
                        "aggregates",
                        &idem_key,
                    );
                    return json_err(
                        StatusCode::BAD_REQUEST,
                        &req_id,
                        "INVALID_TIME_RANGE",
                        Some("from"),
                        "from 不能晚于 to",
                    );
                }
                (None, Some((from_trimmed.clone(), to_trimmed.clone())))
            }
            "both" => {
                if is_valid_month_key(&from_trimmed) && is_valid_month_key(&to_trimmed) {
                    if from_trimmed > to_trimmed {
                        let _ = state.db.release_failed_idempotency(
                            &actor,
                            "purge_permanent_aggregates",
                            "aggregates",
                            &idem_key,
                        );
                        return json_err(
                            StatusCode::BAD_REQUEST,
                            &req_id,
                            "INVALID_TIME_RANGE",
                            Some("from"),
                            "from 不能晚于 to",
                        );
                    }
                    let day_from = format!("{}-01", from_trimmed);
                    let day_to = format!("{}-31", to_trimmed);
                    (
                        Some((day_from, day_to)),
                        Some((from_trimmed.clone(), to_trimmed.clone())),
                    )
                } else if is_valid_day_key(&from_trimmed) && is_valid_day_key(&to_trimmed) {
                    if from_trimmed > to_trimmed {
                        let _ = state.db.release_failed_idempotency(
                            &actor,
                            "purge_permanent_aggregates",
                            "aggregates",
                            &idem_key,
                        );
                        return json_err(
                            StatusCode::BAD_REQUEST,
                            &req_id,
                            "INVALID_TIME_RANGE",
                            Some("from"),
                            "from 不能晚于 to",
                        );
                    }
                    let m_from = from_trimmed[..7].to_string();
                    let m_to = to_trimmed[..7].to_string();
                    (
                        Some((from_trimmed.clone(), to_trimmed.clone())),
                        Some((m_from, m_to)),
                    )
                } else {
                    let _ = state.db.release_failed_idempotency(
                        &actor,
                        "purge_permanent_aggregates",
                        "aggregates",
                        &idem_key,
                    );
                    return json_err(
                        StatusCode::BAD_REQUEST,
                        &req_id,
                        "INVALID_TIME_RANGE",
                        Some("from"),
                        "both 粒度清理需提供一致的 YYYY-MM 或 YYYY-MM-DD 格式的 from 和 to",
                    );
                }
            }
            _ => unreachable!(),
        };

    let reason = req.reason.as_deref().map(str::trim).unwrap_or("").to_string();
    let mut_guard = state.coordinator.enter_mutation().await;
    let purge_res = state.db.with_conn(|conn| {
        let tx = conn
            .transaction()
            .map_err(|e| format!("begin purge tx failed: {}", e))?;
        let mut deleted_daily = 0usize;
        let mut deleted_monthly = 0usize;

        if let Some((ref df, ref dt)) = day_range {
            if let Some(uid) = req.user_id {
                deleted_daily = tx
                    .execute(
                        "DELETE FROM traffic_agg_daily WHERE day_key >= ?1 AND day_key <= ?2 AND user_id = ?3",
                        params![df, dt, uid],
                    )
                    .map_err(|e| e.to_string())?;
                tx.execute(
                    "DELETE FROM traffic_agg_client_daily WHERE day_key >= ?1 AND day_key <= ?2 AND user_id = ?3",
                    params![df, dt, uid],
                )
                .map_err(|e| e.to_string())?;
            } else {
                deleted_daily = tx
                    .execute(
                        "DELETE FROM traffic_agg_daily WHERE day_key >= ?1 AND day_key <= ?2",
                        params![df, dt],
                    )
                    .map_err(|e| e.to_string())?;
                tx.execute(
                    "DELETE FROM traffic_agg_client_daily WHERE day_key >= ?1 AND day_key <= ?2",
                    params![df, dt],
                )
                .map_err(|e| e.to_string())?;
            }
        }

        if let Some((ref mf, ref mt)) = month_range {
            if let Some(uid) = req.user_id {
                deleted_monthly = tx
                    .execute(
                        "DELETE FROM traffic_agg_monthly WHERE month_key >= ?1 AND month_key <= ?2 AND user_id = ?3",
                        params![mf, mt, uid],
                    )
                    .map_err(|e| e.to_string())?;
                tx.execute(
                    "DELETE FROM traffic_agg_client_monthly WHERE month_key >= ?1 AND month_key <= ?2 AND user_id = ?3",
                    params![mf, mt, uid],
                )
                .map_err(|e| e.to_string())?;
            } else {
                deleted_monthly = tx
                    .execute(
                        "DELETE FROM traffic_agg_monthly WHERE month_key >= ?1 AND month_key <= ?2",
                        params![mf, mt],
                    )
                    .map_err(|e| e.to_string())?;
                tx.execute(
                    "DELETE FROM traffic_agg_client_monthly WHERE month_key >= ?1 AND month_key <= ?2",
                    params![mf, mt],
                )
                .map_err(|e| e.to_string())?;
            }
        }

        tx.commit().map_err(|e| format!("commit purge tx failed: {}", e))?;
        Ok((deleted_daily, deleted_monthly))
    });
    drop(mut_guard);

    match purge_res {
        Ok((deleted_daily_rows, deleted_monthly_rows)) => {
            let _ = state.db.append_audit_log(
                &actor,
                "manual_purge_aggregates",
                "traffic_agg",
                &format!("{}:{}..{}", granularity, from_trimmed, to_trimmed),
                "ok",
                &req_id,
                0,
                &json!({
                    "operation_id": op_id,
                    "granularity": granularity,
                    "from": from_trimmed,
                    "to": to_trimmed,
                    "user_id": req.user_id,
                    "deleted_daily_rows": deleted_daily_rows,
                    "deleted_monthly_rows": deleted_monthly_rows,
                    "reason": reason
                })
                .to_string(),
            );
            let resp_body = json!({
                "ok": true,
                "operation_id": op_id,
                "granularity": granularity,
                "from": from_trimmed,
                "to": to_trimmed,
                "user_id": req.user_id,
                "deleted_daily_rows": deleted_daily_rows,
                "deleted_monthly_rows": deleted_monthly_rows,
                "request_id": req_id
            });
            let _ = state.db.complete_idempotency(
                &actor,
                "purge_permanent_aggregates",
                "aggregates",
                &idem_key,
                &op_id,
                StatusCode::OK.as_u16(),
                &resp_body.to_string(),
            );
            json_ok(StatusCode::OK, &req_id, resp_body)
        }
        Err(e) => {
            let _ = state
                .db
                .release_failed_idempotency(&actor, "purge_permanent_aggregates", "aggregates", &idem_key);
            let _ = state.db.append_audit_log(
                &actor,
                "manual_purge_aggregates",
                "traffic_agg",
                &format!("{}:{}..{}", granularity, from_trimmed, to_trimmed),
                "failed",
                &req_id,
                0,
                &json!({"error": e}).to_string(),
            );
            json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "PURGE_FAILED", None, e)
        }
    }
}

async fn get_storage_status(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    let disk = check_disk_pressure_alert(&state.db, &state.cfg.data_dir).unwrap_or_else(|e| {
        DiskPressureStatus {
            data_dir: state.cfg.data_dir.clone(),
            total_bytes: 0,
            avail_bytes: 0,
            used_bytes: 0,
            used_percent: 0.0,
            warn_threshold_pct: DEFAULT_DISK_WARN_PCT,
            crit_threshold_pct: DEFAULT_DISK_CRIT_PCT,
            level: FIELD_UNAVAILABLE.to_string(),
            alert_active: false,
            alert_resolved_now: false,
            permanent_aggregates_untouched: true,
            recommendation: e,
        }
    });

    let counts = state
        .db
        .with_conn(|conn| {
            let daily_rows: i64 = conn
                .query_row("SELECT COUNT(*) FROM traffic_agg_daily", [], |r| r.get(0))
                .unwrap_or(0);
            let monthly_rows: i64 = conn
                .query_row("SELECT COUNT(*) FROM traffic_agg_monthly", [], |r| r.get(0))
                .unwrap_or(0);
            let access_detail_rows: i64 = conn
                .query_row("SELECT COUNT(*) FROM access_details", [], |r| r.get(0))
                .unwrap_or(0);
            let audit_log_rows: i64 = conn
                .query_row("SELECT COUNT(*) FROM audit_logs", [], |r| r.get(0))
                .unwrap_or(0);
            Ok((daily_rows, monthly_rows, access_detail_rows, audit_log_rows))
        })
        .unwrap_or((0, 0, 0, 0));

    let db_file_bytes = std::fs::metadata(&state.cfg.db_path)
        .map(|m| m.len())
        .unwrap_or(0);

    json_ok(
        StatusCode::OK,
        &req_id,
        json!({
            "disk": disk,
            "db_file_bytes": db_file_bytes,
            "retention_policy": {
                "permanent_aggregates": "permanent",
                "access_detail_retention_days": get_access_detail_retention_days(&state.db),
                "raw_5m_chart_hours": 48
            },
            "table_counts": {
                "traffic_agg_daily": counts.0,
                "traffic_agg_monthly": counts.1,
                "access_details": counts.2,
                "audit_logs": counts.3
            },
            "request_id": req_id
        }),
    )
}

// ============================================================================
// AUD-01：审计日志分页查询
// ============================================================================

#[derive(Debug, Deserialize)]
struct AuditLogsQuery {
    actor: Option<String>,
    action: Option<String>,
    object_type: Option<String>,
    object_id: Option<String>,
    result: Option<String>,
    request_id: Option<String>,
    from: Option<i64>,
    to: Option<i64>,
    page: Option<usize>,
    page_size: Option<usize>,
}

async fn list_audit_logs(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Query(q): Query<AuditLogsQuery>,
) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    let page = q.page.unwrap_or(1).max(1);
    let page_size = q.page_size.unwrap_or(50).clamp(1, 200);
    let offset = (page - 1) * page_size;

    if let (Some(f), Some(t)) = (q.from, q.to) {
        if f > t {
            return json_err(
                StatusCode::BAD_REQUEST,
                &req_id,
                "INVALID_TIME_RANGE",
                Some("from"),
                "from 不能大于 to",
            );
        }
    }

    let query_res = state.db.with_conn(|conn| {
        let mut where_sql = String::from(" WHERE 1=1");
        let mut args: Vec<SqlValue> = Vec::new();
        if let Some(ref v) = q.actor.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            where_sql.push_str(" AND actor = ?");
            args.push(SqlValue::Text((*v).to_string()));
        }
        if let Some(ref v) = q.action.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            where_sql.push_str(" AND action = ?");
            args.push(SqlValue::Text((*v).to_string()));
        }
        if let Some(ref v) = q
            .object_type
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            where_sql.push_str(" AND object_type = ?");
            args.push(SqlValue::Text((*v).to_string()));
        }
        if let Some(ref v) = q
            .object_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            where_sql.push_str(" AND object_id = ?");
            args.push(SqlValue::Text((*v).to_string()));
        }
        if let Some(ref v) = q.result.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            where_sql.push_str(" AND result = ?");
            args.push(SqlValue::Text((*v).to_string()));
        }
        if let Some(ref v) = q
            .request_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            where_sql.push_str(" AND request_id = ?");
            args.push(SqlValue::Text((*v).to_string()));
        }
        if let Some(from_ts) = q.from {
            where_sql.push_str(" AND ts >= ?");
            args.push(SqlValue::Integer(from_ts));
        }
        if let Some(to_ts) = q.to {
            where_sql.push_str(" AND ts <= ?");
            args.push(SqlValue::Integer(to_ts));
        }

        let count_sql = format!("SELECT COUNT(*) FROM audit_logs{}", where_sql);
        let total: i64 = conn
            .query_row(&count_sql, params_from_iter(args.iter()), |r| r.get(0))
            .map_err(|e| e.to_string())?;

        let mut list_args = args.clone();
        list_args.push(SqlValue::Integer(page_size as i64));
        list_args.push(SqlValue::Integer(offset as i64));

        let data_sql = format!(
            "SELECT id, ts, actor, action, object_type, object_id, result, request_id, config_version, detail_json
             FROM audit_logs{}
             ORDER BY ts DESC, id DESC
             LIMIT ? OFFSET ?",
            where_sql
        );
        let mut stmt = conn.prepare(&data_sql).map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params_from_iter(list_args.iter()), |r| {
                let raw_detail: String = r.get(9)?;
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
                    detail_json: sanitize_audit_detail_json(&raw_detail),
                })
            })
            .map_err(|e| e.to_string())?;

        let mut items = Vec::new();
        for item in rows {
            items.push(item.map_err(|e| e.to_string())?);
        }
        Ok((total as usize, items))
    });

    match query_res {
        Ok((total, items)) => {
            let total_pages = if total == 0 {
                0
            } else {
                total.div_ceil(page_size)
            };
            json_ok(
                StatusCode::OK,
                &req_id,
                json!({
                    "items": items,
                    "page": page,
                    "page_size": page_size,
                    "total": total,
                    "total_pages": total_pages,
                    "request_id": req_id
                }),
            )
        }
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e),
    }
}

// ============================================================================
// AUD-01：Webhook 配置存取与异步告警派发（去重 / 恢复通知 / 有限重试 / 脱敏）
// ============================================================================

pub fn get_primary_webhook_config(db: &Database) -> Result<Option<WebhookConfig>, String> {
    db.with_conn(|conn| {
        conn.query_row(
            "SELECT id, name, url, secret, enabled, min_severity, max_retries, dedup_window_secs, timeout_secs, updated_at
             FROM webhook_configs
             ORDER BY id ASC
             LIMIT 1",
            [],
            |r| {
                Ok(WebhookConfig {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    url: r.get(2)?,
                    secret: r.get(3)?,
                    enabled: r.get::<_, i64>(4)? != 0,
                    min_severity: r.get(5)?,
                    max_retries: r.get::<_, i64>(6)?.clamp(1, 10) as u32,
                    dedup_window_secs: r.get::<_, i64>(7)?.clamp(0, 86_400),
                    timeout_secs: r.get::<_, i64>(8)?.clamp(1, 15) as u64,
                    updated_at: r.get(9)?,
                })
            },
        )
        .optional()
        .map_err(|e| e.to_string())
    })
}

fn webhook_to_view(cfg: &WebhookConfig) -> WebhookConfigView {
    WebhookConfigView {
        id: cfg.id,
        name: cfg.name.clone(),
        url_masked: mask_webhook_url(&cfg.url),
        has_secret: !cfg.secret.trim().is_empty(),
        secret_masked: mask_secret(&cfg.secret),
        enabled: cfg.enabled,
        min_severity: cfg.min_severity.clone(),
        max_retries: cfg.max_retries,
        dedup_window_secs: cfg.dedup_window_secs,
        timeout_secs: cfg.timeout_secs,
        updated_at: cfg.updated_at,
    }
}

pub fn list_recent_webhook_deliveries(
    db: &Database,
    limit: usize,
) -> Result<Vec<WebhookDeliveryRecord>, String> {
    db.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT id, webhook_id, dedup_key, event_type, severity, message, status,
                        attempts, http_status, error_message, created_at, delivered_at
                 FROM webhook_deliveries
                 ORDER BY id DESC
                 LIMIT ?1",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![limit.clamp(1, 200) as i64], |r| {
                Ok(WebhookDeliveryRecord {
                    id: r.get(0)?,
                    webhook_id: r.get(1)?,
                    dedup_key: r.get(2)?,
                    event_type: r.get(3)?,
                    severity: r.get(4)?,
                    message: r.get(5)?,
                    status: r.get(6)?,
                    attempts: r.get::<_, i64>(7)?.max(0) as u32,
                    http_status: r.get::<_, i64>(8)?.clamp(0, 999) as u16,
                    error_message: r.get(9)?,
                    created_at: r.get(10)?,
                    delivered_at: r.get(11)?,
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
struct SaveWebhookConfigReq {
    name: Option<String>,
    url: String,
    /// None = 保留已有 secret；Some("") = 清空 secret；Some(v) = 更新为新 secret
    secret: Option<String>,
    enabled: bool,
    min_severity: Option<String>,
    max_retries: Option<u32>,
    dedup_window_secs: Option<i64>,
    timeout_secs: Option<u64>,
}

async fn get_webhook_config_handler(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    let cfg = match get_primary_webhook_config(&state.db) {
        Ok(c) => c.map(|w| webhook_to_view(&w)),
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e),
    };
    let deliveries = list_recent_webhook_deliveries(&state.db, 30).unwrap_or_default();
    json_ok(
        StatusCode::OK,
        &req_id,
        json!({
            "webhook": cfg,
            "deliveries": deliveries,
            "request_id": req_id
        }),
    )
}

async fn save_webhook_config_handler(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Json(req): Json<SaveWebhookConfigReq>,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };

    let url = match validate_webhook_url(&req.url) {
        Ok(u) => u,
        Err(msg) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                &req_id,
                "INVALID_WEBHOOK_URL",
                Some("url"),
                msg,
            );
        }
    };
    let min_severity = match normalize_severity(req.min_severity.as_deref().unwrap_or("warning")) {
        Ok(s) => s,
        Err(msg) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                &req_id,
                "INVALID_SEVERITY",
                Some("min_severity"),
                msg,
            );
        }
    };
    let max_retries = req.max_retries.unwrap_or(5).clamp(1, 10);
    let dedup_window_secs = req.dedup_window_secs.unwrap_or(300).clamp(0, 86_400);
    let timeout_secs = req.timeout_secs.unwrap_or(5).clamp(1, 15);
    let name = req
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default")
        .chars()
        .take(64)
        .collect::<String>();

    let existing = get_primary_webhook_config(&state.db).ok().flatten();
    let secret = match req.secret {
        Some(s) => {
            let trimmed = s.trim();
            if trimmed.len() > 256 {
                return json_err(
                    StatusCode::BAD_REQUEST,
                    &req_id,
                    "INVALID_WEBHOOK_SECRET",
                    Some("secret"),
                    "Webhook Secret 长度不能超过 256 字符",
                );
            }
            trimmed.to_string()
        }
        None => existing.as_ref().map(|e| e.secret.clone()).unwrap_or_default(),
    };
    let now_ts = Utc::now().timestamp();

    let saved_res = state.db.with_conn(|conn| {
        if let Some(ref ex) = existing {
            conn.execute(
                "UPDATE webhook_configs
                 SET name=?1, url=?2, secret=?3, enabled=?4, min_severity=?5,
                     max_retries=?6, dedup_window_secs=?7, timeout_secs=?8, updated_at=?9
                 WHERE id=?10",
                params![
                    name,
                    url,
                    secret,
                    if req.enabled { 1 } else { 0 },
                    min_severity,
                    max_retries as i64,
                    dedup_window_secs,
                    timeout_secs as i64,
                    now_ts,
                    ex.id
                ],
            )
            .map_err(|e| e.to_string())?;
            Ok(ex.id)
        } else {
            conn.execute(
                "INSERT INTO webhook_configs (
                    id, name, url, secret, enabled, min_severity, max_retries,
                    dedup_window_secs, timeout_secs, updated_at
                 ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    name,
                    url,
                    secret,
                    if req.enabled { 1 } else { 0 },
                    min_severity,
                    max_retries as i64,
                    dedup_window_secs,
                    timeout_secs as i64,
                    now_ts
                ],
            )
            .map_err(|e| e.to_string())?;
            Ok(1i64)
        }
    });

    match saved_res {
        Ok(id) => {
            let cfg = WebhookConfig {
                id,
                name,
                url,
                secret,
                enabled: req.enabled,
                min_severity,
                max_retries,
                dedup_window_secs,
                timeout_secs,
                updated_at: now_ts,
            };
            let view = webhook_to_view(&cfg);
            let _ = state.db.append_audit_log(
                &actor,
                "save_webhook_config",
                "webhook",
                &id.to_string(),
                "ok",
                &req_id,
                0,
                &json!({
                    "name": view.name,
                    "url_masked": view.url_masked,
                    "enabled": view.enabled,
                    "has_secret": view.has_secret,
                    "min_severity": view.min_severity,
                    "max_retries": view.max_retries,
                    "dedup_window_secs": view.dedup_window_secs,
                    "timeout_secs": view.timeout_secs
                })
                .to_string(),
            );
            json_ok(
                StatusCode::OK,
                &req_id,
                json!({
                    "ok": true,
                    "webhook": view,
                    "request_id": req_id
                }),
            )
        }
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e),
    }
}

#[derive(Debug, Default, Deserialize)]
struct TestWebhookReq {
    message: Option<String>,
}

async fn test_webhook_handler(
    State(state): State<AdminState>,
    headers: HeaderMap,
    body: Option<Json<TestWebhookReq>>,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let msg = body
        .and_then(|b| b.0.message)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "NodePulse 告警 Webhook 连通性测试消息".to_string());

    let dedup_key = format!("webhook:test:{}", req_id);
    match dispatch_webhook_notification(&state.db, &dedup_key, "test", "info", &msg).await {
        Ok(outcome) => {
            let _ = state.db.append_audit_log(
                &actor,
                "test_webhook",
                "webhook",
                "1",
                if outcome.delivered { "ok" } else { "failed" },
                &req_id,
                0,
                &json!({
                    "status": outcome.status,
                    "attempts": outcome.attempts,
                    "http_status": outcome.http_status,
                    "error": outcome.error
                })
                .to_string(),
            );
            let status_code = if outcome.delivered {
                StatusCode::OK
            } else if outcome.status == "skipped" {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::BAD_GATEWAY
            };
            json_ok(
                status_code,
                &req_id,
                json!({
                    "ok": outcome.delivered,
                    "outcome": outcome,
                    "request_id": req_id
                }),
            )
        }
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "WEBHOOK_ERROR", None, e),
    }
}

/// Webhook HTTP 发送抽象，便于生产走 `curl`、单测注入模拟响应。
pub(crate) struct WebhookHttpRequest {
    pub url: String,
    pub body: String,
    pub signature: Option<String>,
    pub event_id: Option<String>,
    pub timeout_secs: u64,
}

pub(crate) type WebhookSendFuture =
    Pin<Box<dyn Future<Output = Result<u16, String>> + Send>>;

const OUTBOX_BACKOFF_SECS: [i64; 5] = [5, 15, 45, 120, 300];

static OUTBOX_WAKE_NOTIFY: std::sync::OnceLock<tokio::sync::Notify> = std::sync::OnceLock::new();

fn outbox_wake_notify() -> &'static tokio::sync::Notify {
    OUTBOX_WAKE_NOTIFY.get_or_init(tokio::sync::Notify::new)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OutboxProcessReport {
    pub scanned: usize,
    pub sent: usize,
    pub retrying: usize,
    pub failed: usize,
    pub skipped: usize,
    pub retry_delays_secs: Vec<i64>,
}

pub(crate) fn compute_outbox_retry_delay_secs(
    next_attempt: u32,
    event_id: &str,
    now_ts: i64,
) -> i64 {
    let idx = (next_attempt.saturating_sub(1) as usize).min(OUTBOX_BACKOFF_SECS.len() - 1);
    let base = OUTBOX_BACKOFF_SECS[idx];
    let max_jitter = (base / 4).max(1);
    let mut hasher = Sha256::new();
    hasher.update(event_id.as_bytes());
    hasher.update(next_attempt.to_le_bytes());
    hasher.update(now_ts.to_le_bytes());
    let digest = hasher.finalize();
    let raw = u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    let jitter = (raw % (max_jitter as u64 + 1)) as i64;
    base.saturating_add(jitter)
}

async fn send_via_curl(req: WebhookHttpRequest) -> Result<u16, String> {
    let mut cmd = Command::new("curl");
    cmd.kill_on_drop(true);
    cmd.arg("-sS")
        .arg("--max-time")
        .arg(req.timeout_secs.clamp(1, 15).to_string())
        .arg("-X")
        .arg("POST")
        .arg("-H")
        .arg("Content-Type: application/json")
        .arg("-H")
        .arg("User-Agent: NodePulse-Alert/0.3")
        .arg("-w")
        .arg("\n%{http_code}")
        .arg("--data-binary")
        .arg("@-");
    if let Some(ref sig) = req.signature {
        cmd.arg("-H")
            .arg(format!("X-NodePulse-Signature: sha256={}", sig));
    }
    if let Some(ref eid) = req.event_id {
        cmd.arg("-H")
            .arg(format!("X-NodePulse-Event-Id: {}", eid));
    }
    cmd.arg("--").arg(&req.url);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn curl: {}", e))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(req.body.as_bytes())
            .await
            .map_err(|e| format!("failed to write webhook body to curl stdin: {}", e))?;
        let _ = stdin.shutdown().await;
    }

    let output = child
        .wait_with_output()
        .await
        .map_err(|e| format!("curl wait failed: {}", e))?;

    let stdout_str = String::from_utf8_lossy(&output.stdout);
    let stderr_str = String::from_utf8_lossy(&output.stderr);
    let http_code: u16 = stdout_str
        .lines()
        .last()
        .and_then(|l| l.trim().parse::<u16>().ok())
        .unwrap_or(0);

    if !output.status.success() {
        let reason = stderr_str.trim();
        return Err(if reason.is_empty() {
            format!("curl exited with status {}, http={}", output.status, http_code)
        } else {
            format!("curl error: {} (http={})", reason, http_code)
        });
    }
    if (200..300).contains(&http_code) {
        Ok(http_code)
    } else {
        Err(format!("webhook returned HTTP {}", http_code))
    }
}

/// B10 持久告警 Outbox 队列单轮投递（支持注入自定义 HTTP sender 用于集成/单元测试）。
pub(crate) async fn process_alert_outbox_once_with_sender<F>(
    db: &Database,
    now_ts: i64,
    batch_limit: usize,
    mut sender: F,
) -> Result<OutboxProcessReport, String>
where
    F: FnMut(WebhookHttpRequest) -> WebhookSendFuture,
{
    let due = db.list_due_alert_outbox(now_ts, batch_limit.clamp(1, 200))?;
    let mut report = OutboxProcessReport {
        scanned: due.len(),
        ..OutboxProcessReport::default()
    };
    if due.is_empty() {
        return Ok(report);
    }

    let cfg_opt = get_primary_webhook_config(db)?;

    for item in due {
        let Some(ref cfg) = cfg_opt else {
            db.update_alert_outbox_attempt(
                item.id,
                "skipped",
                item.attempts,
                0,
                0,
                "webhook unconfigured",
                0,
            )?;
            report.skipped += 1;
            continue;
        };
        if !cfg.enabled {
            db.update_alert_outbox_attempt(
                item.id,
                "skipped",
                item.attempts,
                0,
                0,
                "webhook disabled",
                0,
            )?;
            report.skipped += 1;
            continue;
        }
        if item.event_type == "firing"
            && severity_rank(&item.severity) < severity_rank(&cfg.min_severity)
        {
            db.update_alert_outbox_attempt(
                item.id,
                "skipped",
                item.attempts,
                0,
                0,
                "below min_severity threshold",
                0,
            )?;
            report.skipped += 1;
            continue;
        }

        let secret_refs: Vec<&str> = if cfg.secret.trim().is_empty() {
            vec![]
        } else {
            vec![cfg.secret.as_str()]
        };
        let safe_message = sanitize_secret_text(&item.message, &secret_refs);
        let payload = json!({
            "source": "nodepulse",
            "event_id": item.event_id,
            "event_type": item.event_type,
            "dedup_key": item.alert_dedup_key,
            "state_version": item.alert_state_version,
            "severity": item.severity,
            "category": item.category,
            "message": safe_message,
            "created_at": item.created_at,
            "timestamp": now_ts,
        });
        let body_str = payload.to_string();
        let signature = if cfg.secret.trim().is_empty() {
            None
        } else {
            Some(hmac_sha256_hex(cfg.secret.as_bytes(), body_str.as_bytes()))
        };

        let req = WebhookHttpRequest {
            url: cfg.url.clone(),
            body: body_str,
            signature,
            event_id: Some(item.event_id.clone()),
            timeout_secs: cfg.timeout_secs.clamp(1, 15),
        };

        let next_attempts = item.attempts.saturating_add(1);
        let effective_max = item.max_retries.max(1).clamp(1, 10);

        match sender(req).await {
            Ok(code) if (200..300).contains(&code) => {
                db.update_alert_outbox_attempt(
                    item.id,
                    "sent",
                    next_attempts,
                    0,
                    code,
                    "",
                    now_ts,
                )?;
                let _ = insert_webhook_delivery(
                    db,
                    cfg.id,
                    &item.alert_dedup_key,
                    &item.event_type,
                    &item.severity,
                    &safe_message,
                    "sent",
                    next_attempts,
                    code,
                    "",
                    now_ts,
                    now_ts,
                );
                report.sent += 1;
            }
            Ok(code) => {
                let safe_err =
                    sanitize_secret_text(&format!("webhook returned HTTP {}", code), &secret_refs);
                if next_attempts >= effective_max {
                    db.update_alert_outbox_attempt(
                        item.id,
                        "failed",
                        next_attempts,
                        0,
                        code,
                        &safe_err,
                        0,
                    )?;
                    let _ = insert_webhook_delivery(
                        db,
                        cfg.id,
                        &item.alert_dedup_key,
                        &item.event_type,
                        &item.severity,
                        &safe_message,
                        "failed",
                        next_attempts,
                        code,
                        &safe_err,
                        now_ts,
                        0,
                    );
                    report.failed += 1;
                } else {
                    let delay =
                        compute_outbox_retry_delay_secs(next_attempts, &item.event_id, now_ts);
                    let next_retry_at = now_ts.saturating_add(delay);
                    db.update_alert_outbox_attempt(
                        item.id,
                        "retrying",
                        next_attempts,
                        next_retry_at,
                        code,
                        &safe_err,
                        0,
                    )?;
                    report.retrying += 1;
                    report.retry_delays_secs.push(delay);
                }
            }
            Err(e) => {
                let safe_err = sanitize_secret_text(&e, &secret_refs);
                if next_attempts >= effective_max {
                    db.update_alert_outbox_attempt(
                        item.id,
                        "failed",
                        next_attempts,
                        0,
                        0,
                        &safe_err,
                        0,
                    )?;
                    let _ = insert_webhook_delivery(
                        db,
                        cfg.id,
                        &item.alert_dedup_key,
                        &item.event_type,
                        &item.severity,
                        &safe_message,
                        "failed",
                        next_attempts,
                        0,
                        &safe_err,
                        now_ts,
                        0,
                    );
                    report.failed += 1;
                } else {
                    let delay =
                        compute_outbox_retry_delay_secs(next_attempts, &item.event_id, now_ts);
                    let next_retry_at = now_ts.saturating_add(delay);
                    db.update_alert_outbox_attempt(
                        item.id,
                        "retrying",
                        next_attempts,
                        next_retry_at,
                        0,
                        &safe_err,
                        0,
                    )?;
                    report.retrying += 1;
                    report.retry_delays_secs.push(delay);
                }
            }
        }
    }

    Ok(report)
}

/// B10 独立持久化 Webhook Outbox 投递后台 worker（每 3 秒检查到期事件，绝不阻塞 3 秒采集循环）。
#[allow(dead_code)]
pub fn spawn_alert_outbox_worker(db: Database) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let notify = outbox_wake_notify();
        loop {
            let now_ts = Utc::now().timestamp();
            if let Err(err) =
                process_alert_outbox_once_with_sender(&db, now_ts, 20, |req| {
                    Box::pin(send_via_curl(req))
                })
                .await
            {
                eprintln!("[outbox-worker] process error: {}", err);
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(3)) => {}
                _ = notify.notified() => {}
            }
        }
    })
}

#[derive(Debug, Default, Deserialize)]
struct AlertDeliveriesQuery {
    status: Option<String>,
    cursor: Option<i64>,
    limit: Option<usize>,
}

async fn list_alert_deliveries_handler(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Query(q): Query<AlertDeliveriesQuery>,
) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }

    let status_filter = q
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());
    if let Some(ref st) = status_filter {
        if !matches!(
            st.as_str(),
            "pending" | "retrying" | "sent" | "failed" | "skipped"
        ) {
            return json_err(
                StatusCode::BAD_REQUEST,
                &req_id,
                "INVALID_STATUS",
                Some("status"),
                "status 仅支持 pending、retrying、sent、failed 或 skipped",
            );
        }
    }

    let limit = q.limit.unwrap_or(50).clamp(1, 100);
    let mut rows = match state
        .db
        .list_alert_outbox(status_filter.as_deref(), q.cursor, limit + 1)
    {
        Ok(r) => r,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e),
    };

    let has_more = rows.len() > limit;
    if has_more {
        rows.truncate(limit);
    }
    let next_cursor = if has_more {
        rows.last().map(|r| r.id)
    } else {
        None
    };

    let secret_opt = get_primary_webhook_config(&state.db)
        .ok()
        .flatten()
        .map(|c| c.secret)
        .filter(|s| !s.trim().is_empty());
    let secret_refs: Vec<&str> = secret_opt.iter().map(|s| s.as_str()).collect();
    for r in &mut rows {
        r.message = sanitize_secret_text(&r.message, &secret_refs);
        r.last_error = sanitize_secret_text(&r.last_error, &secret_refs);
    }

    let summary = state
        .db
        .with_conn(|conn| {
            let pending: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM alert_outbox WHERE status = 'pending'",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let retrying: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM alert_outbox WHERE status = 'retrying'",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let failed: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM alert_outbox WHERE status = 'failed'",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let sent: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM alert_outbox WHERE status = 'sent'",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            Ok(json!({
                "pending": pending,
                "retrying": retrying,
                "failed": failed,
                "sent": sent,
                "backlog": pending + retrying
            }))
        })
        .unwrap_or_else(|_| json!({}));

    json_ok(
        StatusCode::OK,
        &req_id,
        json!({
            "items": rows,
            "next_cursor": next_cursor,
            "limit": limit,
            "summary": summary,
            "request_id": req_id
        }),
    )
}

async fn retry_alert_delivery_handler(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };

    if id <= 0 {
        return json_err(
            StatusCode::BAD_REQUEST,
            &req_id,
            "INVALID_ID",
            Some("id"),
            "投递记录 ID 必须为正整数",
        );
    }

    let Some(idem_key) = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
    else {
        return json_err(
            StatusCode::BAD_REQUEST,
            &req_id,
            "MISSING_IDEMPOTENCY_KEY",
            Some("idempotency_key"),
            "手工重投告警必须提供 Idempotency-Key",
        );
    };

    let now_ts = Utc::now().timestamp();
    let req_hash = crate::auth::canonical_json_hash(&json!({ "delivery_id": id }));
    let op_id = format!(
        "op_retry_outbox_{}",
        &uuid::Uuid::new_v4().simple().to_string()[..12]
    );
    let obj_id = id.to_string();

    match state.db.claim_idempotency(
        &actor,
        "retry_alert_delivery",
        &obj_id,
        &idem_key,
        &req_hash,
        &op_id,
        now_ts,
        7 * 86_400,
    ) {
        Ok(crate::db::IdempotencyClaim::Claimed) => {}
        Ok(crate::db::IdempotencyClaim::ReplayCompleted {
            status_code,
            response_json,
            ..
        }) => {
            let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::OK);
            let val: Value = serde_json::from_str(&response_json).unwrap_or_else(|_| json!({}));
            return json_ok(status, &req_id, val);
        }
        Ok(crate::db::IdempotencyClaim::PayloadMismatch) => {
            return json_err(
                StatusCode::CONFLICT,
                &req_id,
                "IDEMPOTENCY_PAYLOAD_MISMATCH",
                Some("idempotency_key"),
                "相同 Idempotency-Key 不能用于不同的告警重投目标",
            );
        }
        Ok(crate::db::IdempotencyClaim::Expired) => {
            return json_err(
                StatusCode::CONFLICT,
                &req_id,
                "IDEMPOTENCY_KEY_EXPIRED",
                Some("idempotency_key"),
                "Idempotency-Key 已过期，请重新发起请求",
            );
        }
        Ok(crate::db::IdempotencyClaim::InProgress { .. })
        | Ok(crate::db::IdempotencyClaim::PendingApply { .. }) => {
            return json_err(
                StatusCode::CONFLICT,
                &req_id,
                "REQUEST_IN_PROGRESS",
                None,
                "相同重投请求正在执行中",
            );
        }
        Err(e) => {
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e);
        }
    }

    let existing: Option<(String, String)> = match state.db.with_conn(|conn| {
        conn.query_row(
            "SELECT event_id, status FROM alert_outbox WHERE id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| e.to_string())
    }) {
        Ok(row) => row,
        Err(e) => {
            let _ = state
                .db
                .release_failed_idempotency(&actor, "retry_alert_delivery", &obj_id, &idem_key);
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e);
        }
    };

    let Some((event_id, prev_status)) = existing else {
        let _ = state
            .db
            .release_failed_idempotency(&actor, "retry_alert_delivery", &obj_id, &idem_key);
        return json_err(
            StatusCode::NOT_FOUND,
            &req_id,
            "OUTBOX_NOT_FOUND",
            Some("id"),
            "指定的告警投递记录不存在",
        );
    };

    match state.db.requeue_alert_outbox(id) {
        Ok(true) => {
            outbox_wake_notify().notify_one();
            let _ = state.db.append_audit_log(
                &actor,
                "retry_alert_delivery",
                "alert_outbox",
                &obj_id,
                "ok",
                &req_id,
                0,
                &json!({
                    "delivery_id": id,
                    "event_id": event_id,
                    "previous_status": prev_status,
                    "new_status": "pending",
                    "idempotency_key": idem_key,
                })
                .to_string(),
            );
            let resp_val = json!({
                "ok": true,
                "requeued": true,
                "delivery_id": id,
                "event_id": event_id,
                "previous_status": prev_status,
                "status": "pending",
                "request_id": req_id
            });
            let _ = state.db.complete_idempotency(
                &actor,
                "retry_alert_delivery",
                &obj_id,
                &idem_key,
                &op_id,
                StatusCode::OK.as_u16(),
                &resp_val.to_string(),
            );
            json_ok(StatusCode::OK, &req_id, resp_val)
        }
        Ok(false) => {
            let _ = state
                .db
                .release_failed_idempotency(&actor, "retry_alert_delivery", &obj_id, &idem_key);
            json_err(
                StatusCode::CONFLICT,
                &req_id,
                "OUTBOX_NOT_RETRYABLE",
                Some("status"),
                format!("状态 {} 不支持手工重投（仅 failed/retrying/pending 可重投）", prev_status),
            )
        }
        Err(e) => {
            let _ = state
                .db
                .release_failed_idempotency(&actor, "retry_alert_delivery", &obj_id, &idem_key);
            json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e)
        }
    }
}

/// 异步派发 Webhook 告警/恢复通知（支持去重、恢复通知、有限退避重试、凭据脱敏）。
/// - `event_type`: `"firing"` | `"resolved"` | `"test"`
pub async fn dispatch_webhook_notification(
    db: &Database,
    dedup_key: &str,
    event_type: &str,
    severity: &str,
    message: &str,
) -> Result<WebhookDispatchOutcome, String> {
    dispatch_webhook_notification_with_sender(
        db,
        dedup_key,
        event_type,
        severity,
        message,
        Utc::now().timestamp(),
        500,
        |req| Box::pin(send_via_curl(req)),
    )
    .await
}

/// 兼容 `M3_M4_HANDOFF.md` 约定的导出别名，直接转发至 `dispatch_webhook_notification`。
#[allow(dead_code)]
pub async fn dispatch_webhook_alert(
    db: &Database,
    dedup_key: &str,
    event_type: &str,
    severity: &str,
    message: &str,
) -> Result<WebhookDispatchOutcome, String> {
    dispatch_webhook_notification(db, dedup_key, event_type, severity, message).await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_webhook_notification_with_sender<F>(
    db: &Database,
    dedup_key: &str,
    event_type: &str,
    severity: &str,
    message: &str,
    now_ts: i64,
    backoff_base_ms: u64,
    mut sender: F,
) -> Result<WebhookDispatchOutcome, String>
where
    F: FnMut(WebhookHttpRequest) -> WebhookSendFuture,
{
    let ev = event_type.trim().to_ascii_lowercase();
    if !matches!(ev.as_str(), "firing" | "resolved" | "test") {
        return Err("event_type 仅支持 firing、resolved 或 test".to_string());
    }
    let sev = normalize_severity(severity).unwrap_or_else(|_| "warning".to_string());

    let Some(cfg) = get_primary_webhook_config(db)? else {
        return Ok(WebhookDispatchOutcome {
            delivered: false,
            status: "skipped".to_string(),
            attempts: 0,
            http_status: 0,
            error: "未配置告警 Webhook".to_string(),
            delivery_id: 0,
        });
    };

    // test 事件即使未开启 enabled 也可在配置了 URL 时测试；firing/resolved 要求 enabled == true
    if ev != "test" && !cfg.enabled {
        return Ok(WebhookDispatchOutcome {
            delivered: false,
            status: "skipped".to_string(),
            attempts: 0,
            http_status: 0,
            error: "Webhook 告警未启用".to_string(),
            delivery_id: 0,
        });
    }

    let secret_refs: Vec<&str> = if cfg.secret.is_empty() {
        vec![]
    } else {
        vec![cfg.secret.as_str()]
    };
    let safe_message = sanitize_secret_text(message, &secret_refs);

    // 严重级别过滤（仅对 firing 生效；resolved 只要此前发过 firing 必须送达）
    if ev == "firing" && severity_rank(&sev) < severity_rank(&cfg.min_severity) {
        let id = insert_webhook_delivery(
            db,
            cfg.id,
            dedup_key,
            &ev,
            &sev,
            &safe_message,
            "skipped",
            0,
            0,
            "below min_severity threshold",
            now_ts,
            0,
        )?;
        return Ok(WebhookDispatchOutcome {
            delivered: false,
            status: "skipped".to_string(),
            attempts: 0,
            http_status: 0,
            error: "低于最低告警级别阈值".to_string(),
            delivery_id: id,
        });
    }

    // 去重与恢复状态检查（基于最近一次成功送达的同 dedup_key 事件）
    let last_sent: Option<(String, i64)> = db.with_conn(|conn| {
        conn.query_row(
            "SELECT event_type, delivered_at
             FROM webhook_deliveries
             WHERE webhook_id = ?1 AND dedup_key = ?2 AND status = 'sent'
               AND event_type IN ('firing', 'resolved')
             ORDER BY id DESC
             LIMIT 1",
            params![cfg.id, dedup_key],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
        )
        .optional()
        .map_err(|e| e.to_string())
    })?;

    if ev == "firing" {
        if let Some((ref prev_ev, prev_ts)) = last_sent {
            if prev_ev == "firing" && cfg.dedup_window_secs > 0 {
                let elapsed = now_ts.saturating_sub(prev_ts);
                if elapsed >= 0 && elapsed < cfg.dedup_window_secs {
                    let id = insert_webhook_delivery(
                        db,
                        cfg.id,
                        dedup_key,
                        &ev,
                        &sev,
                        &safe_message,
                        "deduped",
                        0,
                        0,
                        "suppressed within dedup window",
                        now_ts,
                        0,
                    )?;
                    return Ok(WebhookDispatchOutcome {
                        delivered: false,
                        status: "deduped".to_string(),
                        attempts: 0,
                        http_status: 0,
                        error: String::new(),
                        delivery_id: id,
                    });
                }
            }
        }
    } else if ev == "resolved" {
        let had_active_firing = matches!(last_sent, Some((ref prev_ev, _)) if prev_ev == "firing");
        if !had_active_firing {
            let id = insert_webhook_delivery(
                db,
                cfg.id,
                dedup_key,
                &ev,
                &sev,
                &safe_message,
                "skipped",
                0,
                0,
                "no prior active firing notification to resolve",
                now_ts,
                0,
            )?;
            return Ok(WebhookDispatchOutcome {
                delivered: false,
                status: "skipped".to_string(),
                attempts: 0,
                http_status: 0,
                error: "无对应未恢复的告警发送记录".to_string(),
                delivery_id: id,
            });
        }
    }

    let event_id = format!("evt:{}:{}:{}", dedup_key, ev, now_ts);
    let payload = json!({
        "source": "nodepulse",
        "event_id": event_id,
        "event_type": ev,
        "dedup_key": dedup_key,
        "severity": sev,
        "message": safe_message,
        "timestamp": now_ts
    });
    let body_str = payload.to_string();
    let signature = if cfg.secret.trim().is_empty() {
        None
    } else {
        Some(hmac_sha256_hex(cfg.secret.as_bytes(), body_str.as_bytes()))
    };

    let max_attempts = cfg.max_retries.clamp(1, 10);
    let mut attempts: u32 = 0;
    let mut last_http_status: u16 = 0;
    let mut last_err = String::new();
    let mut delivered = false;

    for attempt in 1..=max_attempts {
        attempts = attempt;
        let req = WebhookHttpRequest {
            url: cfg.url.clone(),
            body: body_str.clone(),
            signature: signature.clone(),
            event_id: Some(event_id.clone()),
            timeout_secs: cfg.timeout_secs.clamp(1, 15),
        };
        match sender(req).await {
            Ok(code) if (200..300).contains(&code) => {
                last_http_status = code;
                last_err.clear();
                delivered = true;
                break;
            }
            Ok(code) => {
                last_http_status = code;
                last_err = format!("webhook returned HTTP {}", code);
            }
            Err(e) => {
                last_err = sanitize_secret_text(&e, &secret_refs);
            }
        }
        if attempt < max_attempts && backoff_base_ms > 0 {
            let delay = backoff_base_ms.saturating_mul(1u64 << (attempt - 1).min(4));
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
    }

    let final_status = if delivered { "sent" } else { "failed" };
    let delivered_at = if delivered { now_ts } else { 0 };
    let safe_err = sanitize_secret_text(&last_err, &secret_refs);
    let delivery_id = insert_webhook_delivery(
        db,
        cfg.id,
        dedup_key,
        &ev,
        &sev,
        &safe_message,
        final_status,
        attempts,
        last_http_status,
        &safe_err,
        now_ts,
        delivered_at,
    )?;

    Ok(WebhookDispatchOutcome {
        delivered,
        status: final_status.to_string(),
        attempts,
        http_status: last_http_status,
        error: safe_err,
        delivery_id,
    })
}

#[allow(clippy::too_many_arguments)]
fn insert_webhook_delivery(
    db: &Database,
    webhook_id: i64,
    dedup_key: &str,
    event_type: &str,
    severity: &str,
    message: &str,
    status: &str,
    attempts: u32,
    http_status: u16,
    error_message: &str,
    created_at: i64,
    delivered_at: i64,
) -> Result<i64, String> {
    db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO webhook_deliveries (
                webhook_id, dedup_key, event_type, severity, message, status,
                attempts, http_status, error_message, created_at, delivered_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                webhook_id,
                dedup_key,
                event_type,
                severity,
                message,
                status,
                attempts as i64,
                http_status as i64,
                error_message,
                created_at,
                delivered_at
            ],
        )
        .map_err(|e| format!("insert webhook_deliveries failed: {}", e))?;
        Ok(conn.last_insert_rowid())
    })
}

// ============================================================================
// 单元测试：覆盖 OBS-01-A、OBS-01-B、AUD-01-A 及鉴权/CSRF 守卫
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use std::sync::{Arc, Mutex};
    use tower::ServiceExt;

    use crate::auth::{issue_session_with_meta, LoginRateLimiter, SESSION_COOKIE};
    use crate::collector::LiveTelemetry;
    use crate::config::AppConfig;
    use crate::cores::ApplyCoordinator;
    use crate::db::{Inbound, TrafficBatchInput, User};

    fn make_test_state(db_path: &str) -> (AdminState, Router, String) {
        let mut cfg = AppConfig::default();
        cfg.dry_run = true;
        cfg.public_host = "node.example.com".to_string();
        let db = Database::open(db_path).unwrap();
        ensure_obs_audit_schema(&db).unwrap();
        let (raw_token, _) = issue_session_with_meta(&db, "admin", "127.0.0.1", "test").unwrap();
        let cookie = format!("{}={}", SESSION_COOKIE, raw_token);

        let state = AdminState {
            cfg: Arc::new(cfg),
            db,
            telemetry: LiveTelemetry::default(),
            limiter: LoginRateLimiter::default(),
            coordinator: ApplyCoordinator::default(),
        };
        let app = Router::new()
            .nest("/api", router())
            .with_state(state.clone());
        (state, app, cookie)
    }

    fn seed_user(db: &Database, name: &str, token: &str, uuid: &str) -> i64 {
        db.create_user(&User {
            id: 0,
            name: name.to_string(),
            core_id: name.to_string(),
            sub_token: token.to_string(),
            vless_uuid: uuid.to_string(),
            vless_flow: "xtls-rprx-vision".to_string(),
            hy2_password: format!("pw_{}", name),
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
        .unwrap()
    }

    fn seed_inbounds(db: &Database) {
        db.create_inbound(&Inbound {
            id: 0,
            tag: "in-443-tcp".to_string(),
            remark: "VLESS".to_string(),
            protocol: "vless-reality".to_string(),
            listen: "0.0.0.0".to_string(),
            port: 443,
            enabled: true,
            settings_json: "{}".to_string(),
            total_up: 0,
            total_down: 0,
            version: 1,
        })
        .unwrap();
        db.create_inbound(&Inbound {
            id: 0,
            tag: "in-8443-hy2".to_string(),
            remark: "HY2".to_string(),
            protocol: "hysteria2".to_string(),
            listen: "0.0.0.0".to_string(),
            port: 8443,
            enabled: true,
            settings_json: "{}".to_string(),
            total_up: 0,
            total_down: 0,
            version: 1,
        })
        .unwrap();
    }

    async fn read_json(res: Response) -> Value {
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    /// 验收 OBS-01-A：两个相似用户名 + 两个协议，验证精确筛选、聚合对账、分页、缺失字段标记与导出。
    #[tokio::test]
    async fn obs_01_a_similar_usernames_reconciliation_pagination_and_unavailable_fields() {
        let (state, app, cookie) = make_test_state(":memory:");
        seed_inbounds(&state.db);
        let uid_alice = seed_user(
            &state.db,
            "alice",
            "tok_alice_12345678",
            "11111111-1111-4111-8111-111111111111",
        );
        let uid_alice_pro = seed_user(
            &state.db,
            "alice_pro",
            "tok_alice_pro_1234",
            "22222222-2222-4222-8222-222222222222",
        );
        let ts = 1_760_000_000i64; // 2025-10-09 UTC+8

        // 提交 VLESS 与 HY2 两个协议的真实流量批次
        state
            .db
            .commit_traffic_batch(&TrafficBatchInput {
                batch_id: "b-vless-1".to_string(),
                source: "xray".to_string(),
                protocol: "vless-reality".to_string(),
                core_generation: "gen1".to_string(),
                now_ts: ts,
                tz_offset_secs: 8 * 3600,
                user_readings: HashMap::from([
                    ("alice".to_string(), (1000, 4000)),
                    ("alice_pro".to_string(), (5000, 9000)),
                ]),
                inbound_readings: HashMap::from([("in-443-tcp".to_string(), (6000, 13000))]),
                cumulative: false,
                default_inbound_tag: Some("in-443-tcp".to_string()),
            })
            .unwrap();

        state
            .db
            .commit_traffic_batch(&TrafficBatchInput {
                batch_id: "b-hy2-1".to_string(),
                source: "hysteria2".to_string(),
                protocol: "hysteria2".to_string(),
                core_generation: "gen1".to_string(),
                now_ts: ts + 60,
                tz_offset_secs: 8 * 3600,
                user_readings: HashMap::from([
                    ("alice".to_string(), (200, 800)),
                    ("alice_pro".to_string(), (3000, 7000)),
                ]),
                inbound_readings: HashMap::new(),
                cumulative: false,
                default_inbound_tag: Some("in-8443-hy2".to_string()),
            })
            .unwrap();

        // 写入访问明细：含可验证分类、无依据分类（必须归为 unknown）、以及 HY2 缺失目的字段（必须标 unavailable）
        record_access_detail(
            &state.db,
            &AccessDetailInput {
                connected_at: ts,
                user_id: uid_alice,
                user_label: "alice".into(),
                inbound_tag: Some("in-443-tcp".into()),
                protocol: Some("vless-reality".into()),
                dest_host: Some("github.com".into()),
                dest_ip: Some("198.51.100.14".into()),
                dest_port: Some(443),
                up_bytes: 500,
                down_bytes: 2000,
                app_category: Some("developer".into()),
                classification_basis: Some("geosite_domain".into()),
                classification_version: Some("v2026.1".into()),
                source_core: Some("xray".into()),
            },
            8 * 3600,
        )
        .unwrap();

        // 缺失分类依据 -> 强制归为 "unknown"
        record_access_detail(
            &state.db,
            &AccessDetailInput {
                connected_at: ts + 10,
                user_id: uid_alice,
                user_label: "alice".into(),
                inbound_tag: Some("in-443-tcp".into()),
                protocol: Some("vless-reality".into()),
                dest_host: Some("example.org".into()),
                dest_ip: None,
                dest_port: Some(443),
                up_bytes: 500,
                down_bytes: 2000,
                app_category: Some("guessed_video".into()),
                classification_basis: None,
                classification_version: None,
                source_core: Some("xray".into()),
            },
            8 * 3600,
        )
        .unwrap();

        // HY2 协议无法提供目的域名与端口 -> 显式标 "unavailable"
        record_access_detail(
            &state.db,
            &AccessDetailInput {
                connected_at: ts + 20,
                user_id: uid_alice,
                user_label: "alice".into(),
                inbound_tag: Some("in-8443-hy2".into()),
                protocol: Some("hysteria2".into()),
                dest_host: None,
                dest_ip: None,
                dest_port: None,
                up_bytes: 200,
                down_bytes: 800,
                app_category: None,
                classification_basis: None,
                classification_version: None,
                source_core: Some("hysteria2".into()),
            },
            8 * 3600,
        )
        .unwrap();

        // 相似用户名 alice_pro 的记录（绝不能混入 alice 查询结果）
        record_access_detail(
            &state.db,
            &AccessDetailInput {
                connected_at: ts + 30,
                user_id: uid_alice_pro,
                user_label: "alice_pro".into(),
                inbound_tag: Some("in-443-tcp".into()),
                protocol: Some("vless-reality".into()),
                dest_host: Some("secret.alicepro.net".into()),
                dest_ip: Some("1.1.1.1".into()),
                dest_port: Some(443),
                up_bytes: 5000,
                down_bytes: 9000,
                app_category: Some("web".into()),
                classification_basis: Some("geosite_domain".into()),
                classification_version: Some("v2026.1".into()),
                source_core: Some("xray".into()),
            },
            8 * 3600,
        )
        .unwrap();

        // 1. GET /api/stats/summary 精确筛选 user_id=uid_alice，确认不含 alice_pro 且与实时周期/累计历史完全对账
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/stats/summary?user_id={}&granularity=day", uid_alice))
                    .header("cookie", &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.headers().get("cache-control").unwrap(), "no-store");
        let body = read_json(res).await;
        assert_eq!(body["totals"]["up_bytes"], 1200);
        assert_eq!(body["totals"]["down_bytes"], 4800);
        assert_eq!(body["totals"]["total_bytes"], 6000);
        assert_eq!(body["by_user"].as_array().unwrap().len(), 1);
        assert_eq!(body["by_user"][0]["user_label"], "alice");
        assert_eq!(body["by_user"][0]["current_cycle_total_bytes"], 6000);
        assert_eq!(body["by_user"][0]["lifetime_total_bytes"], 6000);
        assert_eq!(body["by_user"][0]["reconciled"], true);
        assert_eq!(body["reconciliation"]["daily_monthly_consistent"], true);
        assert_eq!(body["retention_policy"], "permanent");

        // 2. 按协议精确过滤 hysteria2
        let res_hy2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/stats/summary?protocol=hysteria2&granularity=month")
                    .header("cookie", &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res_hy2.status(), StatusCode::OK);
        let body_hy2 = read_json(res_hy2).await;
        assert_eq!(body_hy2["totals"]["up_bytes"], 3200);
        assert_eq!(body_hy2["totals"]["down_bytes"], 7800);

        // 3. 访问明细精确按 user_id 过滤 + 分页 + unavailable/unknown 检查
        let res_p1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/stats/access-details?user_id={}&page=1&page_size=2",
                        uid_alice
                    ))
                    .header("cookie", &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res_p1.status(), StatusCode::OK);
        let p1 = read_json(res_p1).await;
        assert_eq!(p1["total"], 3);
        assert_eq!(p1["total_pages"], 2);
        let items1 = p1["items"].as_array().unwrap();
        assert_eq!(items1.len(), 2);
        // 最新一条是 HY2 记录：dest_host/dest_ip/dest_port_display 均为 unavailable，app_category 为 unknown
        assert_eq!(items1[0]["user_id"], uid_alice);
        assert_eq!(items1[0]["protocol"], "hysteria2");
        assert_eq!(items1[0]["dest_host"], "unavailable");
        assert_eq!(items1[0]["dest_ip"], "unavailable");
        assert_eq!(items1[0]["dest_port_display"], "unavailable");
        assert_eq!(items1[0]["app_category"], "unknown");
        // 第二条无分类依据 -> 即便写入 guessed_video 也强制返回 unknown
        assert_eq!(items1[1]["dest_host"], "example.org");
        assert_eq!(items1[1]["dest_ip"], "unavailable");
        assert_eq!(items1[1]["app_category"], "unknown");

        // 第 2 页只有 1 条，且有可验证分类
        let res_p2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/stats/access-details?user_id={}&page=2&page_size=2",
                        uid_alice
                    ))
                    .header("cookie", &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let p2 = read_json(res_p2).await;
        let items2 = p2["items"].as_array().unwrap();
        assert_eq!(items2.len(), 1);
        assert_eq!(items2[0]["app_category"], "developer");
        assert_eq!(items2[0]["classification_basis"], "geosite_domain");
        assert_eq!(items2[0]["classification_version"], "v2026.1");

        // 4. 导出 CSV 与 JSON（均含 Cache-Control: no-store）
        let res_csv = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/stats/export?format=csv&user_id={}", uid_alice))
                    .header("cookie", &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res_csv.status(), StatusCode::OK);
        assert_eq!(res_csv.headers().get("cache-control").unwrap(), "no-store");
        let csv_text = String::from_utf8(
            res_csv.into_body().collect().await.unwrap().to_bytes().to_vec(),
        )
        .unwrap();
        assert!(csv_text.starts_with("period_key,user_id,user_label,"));
        assert!(csv_text.contains("alice"));
        assert!(!csv_text.contains("alice_pro"));
    }

    /// 验收 OBS-01-B：跨月、跨年、早于 90 天及已删除用户的永久聚合在明细清理、服务重启、磁盘压力告警后总量 100% 一致；
    /// 且只有管理员显式携带确认口令的手动清理才能删除聚合。
    #[tokio::test]
    async fn obs_01_b_permanent_aggregates_survive_cleanup_restart_and_disk_pressure() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "nodepulse_obs01b_{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let db_file = tmp_dir.join("test.db");
        let db_path = db_file.to_string_lossy().to_string();

        let (state, app, _cookie) = make_test_state(&db_path);
        let uid_active = seed_user(
            &state.db,
            "keeper",
            "tok_keeper_1234567",
            "33333333-3333-4333-8333-333333333333",
        );
        let uid_deleted = seed_user(
            &state.db,
            "former_user",
            "tok_former_1234567",
            "44444444-4444-4444-8444-444444444444",
        );

        // 注入早于 90 天（2024-06）、跨月（2025-11、2025-12）、跨年（2026-01）的永久日/月聚合
        let fixtures = [
            ("2024-06-15", "2024-06", uid_deleted, "former_user", "vless-reality", "in-443-tcp", 10_000i64, 40_000i64),
            ("2025-11-28", "2025-11", uid_active, "keeper", "vless-reality", "in-443-tcp", 20_000, 80_000),
            ("2025-12-31", "2025-12", uid_active, "keeper", "hysteria2", "in-8443-hy2", 30_000, 70_000),
            ("2026-01-02", "2026-01", uid_active, "keeper", "vless-reality", "in-443-tcp", 15_000, 35_000),
        ];
        state
            .db
            .with_conn(|conn| {
                for (dk, mk, uid, label, proto, tag, up, down) in fixtures {
                    conn.execute(
                        "INSERT INTO traffic_agg_daily (day_key, user_id, user_label, protocol, inbound_tag, up_bytes, down_bytes)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                        params![dk, uid, label, proto, tag, up, down],
                    )
                    .map_err(|e| e.to_string())?;
                    conn.execute(
                        "INSERT INTO traffic_agg_monthly (month_key, user_id, user_label, protocol, inbound_tag, up_bytes, down_bytes)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                        params![mk, uid, label, proto, tag, up, down],
                    )
                    .map_err(|e| e.to_string())?;
                }
                Ok(())
            })
            .unwrap();

        // 删除 former_user，验证历史聚合仍按 user_id + user_label 保留
        state.db.delete_user(uid_deleted).unwrap();

        // 注入访问明细：
        // 1) 超期且聚合完整的 2025-12-31 明细 -> 应被清理
        // 2) 超期但故意无聚合数据的 2025-10-01 明细 -> 清理前检测到聚合不完整，应跳过保护
        // 3) 7 天内的近期 2026-01-12 明细 -> 应保留
        let now_ts = chrono::DateTime::parse_from_rfc3339("2026-01-15T12:00:00+08:00")
            .unwrap()
            .timestamp();
        let old_aggregated_ts = chrono::DateTime::parse_from_rfc3339("2025-12-31T10:00:00+08:00")
            .unwrap()
            .timestamp();
        let old_unaggregated_ts = chrono::DateTime::parse_from_rfc3339("2025-10-01T10:00:00+08:00")
            .unwrap()
            .timestamp();
        let recent_ts = chrono::DateTime::parse_from_rfc3339("2026-01-12T10:00:00+08:00")
            .unwrap()
            .timestamp();

        for (ts, bytes) in [
            (old_aggregated_ts, 1_000),
            (old_unaggregated_ts, 2_000),
            (recent_ts, 500),
        ] {
            record_access_detail(
                &state.db,
                &AccessDetailInput {
                    connected_at: ts,
                    user_id: uid_active,
                    user_label: "keeper".into(),
                    inbound_tag: Some("in-443-tcp".into()),
                    protocol: Some("vless-reality".into()),
                    dest_host: Some("test.example".into()),
                    dest_ip: Some("203.0.113.34".into()),
                    dest_port: Some(443),
                    up_bytes: bytes,
                    down_bytes: bytes,
                    app_category: None,
                    classification_basis: None,
                    classification_version: None,
                    source_core: Some("xray".into()),
                },
                8 * 3600,
            )
            .unwrap();
        }

        // 执行明细清理（首次）
        let rep1 = cleanup_expired_access_details(&state.db, now_ts).unwrap();
        assert_eq!(rep1.retention_days, 7);
        assert_eq!(rep1.deleted_rows, 1);
        assert_eq!(rep1.cleaned_days, vec!["2025-12-31"]);
        assert_eq!(rep1.skipped_unaggregated_days, vec!["2025-10-01"]);
        assert!(rep1.permanent_aggregates_untouched);

        // 幂等重试（第二次）
        let rep2 = cleanup_expired_access_details(&state.db, now_ts).unwrap();
        assert_eq!(rep2.deleted_rows, 0);

        // 模拟磁盘严重告警（96% 已用）-> 只触发告警，绝不删聚合
        let disk_crit = evaluate_disk_pressure_alert(
            &state.db,
            &tmp_dir.to_string_lossy(),
            100_000_000_000,
            4_000_000_000,
            85.0,
            95.0,
        )
        .unwrap();
        assert_eq!(disk_crit.level, "critical");
        assert!(disk_crit.alert_active);
        assert!(disk_crit.permanent_aggregates_untouched);
        let active_alerts = state.db.list_alerts(true).unwrap();
        assert!(active_alerts
            .iter()
            .any(|a| a.dedup_key == DISK_PRESSURE_DEDUP_KEY && a.severity == "critical"));

        // 模拟磁盘恢复正常 -> 告警自动关闭
        let disk_ok = evaluate_disk_pressure_alert(
            &state.db,
            &tmp_dir.to_string_lossy(),
            100_000_000_000,
            50_000_000_000,
            85.0,
            95.0,
        )
        .unwrap();
        assert_eq!(disk_ok.level, "ok");
        assert!(disk_ok.alert_resolved_now);

        // 模拟服务重启：重新打开 SQLite 文件数据库
        drop(state);
        drop(app);
        let (restarted_state, restarted_app, restarted_cookie) = make_test_state(&db_path);

        // 核对跨月/跨年/早于 90 天及已删除用户的全部历史聚合总量 100% 一致
        let res = restarted_app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/stats/summary?granularity=day")
                    .header("cookie", &restarted_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let sum = read_json(res).await;
        assert_eq!(sum["totals"]["up_bytes"], 75_000);
        assert_eq!(sum["totals"]["down_bytes"], 225_000);
        assert_eq!(sum["totals"]["total_bytes"], 300_000);
        assert_eq!(sum["reconciliation"]["earliest_day_key"], "2024-06-15");
        assert_eq!(sum["reconciliation"]["latest_day_key"], "2026-01-02");
        assert_eq!(sum["reconciliation"]["daily_monthly_consistent"], true);
        // 已删除用户 former_user 仍在历史统计中可查且标记 deleted=true
        let deleted_entry = sum["by_user"]
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["user_id"] == uid_deleted)
            .expect("deleted user must remain in permanent aggregates");
        assert_eq!(deleted_entry["deleted"], true);
        assert_eq!(deleted_entry["user_label"], "former_user");
        assert_eq!(deleted_entry["window_total_bytes"], 50_000);

        let mint_purge_reauth = |body_str: &str, idem_key: &str| -> String {
            let sess_hash = crate::auth::current_session_hash(Some(&restarted_cookie)).unwrap();
            let val: Value = serde_json::from_str(body_str).unwrap();
            let req_hash = crate::auth::canonical_json_hash(&val);
            let now_ts = Utc::now().timestamp();
            let (grant, _) = restarted_state
                .db
                .create_reauth_grant_at(
                    &sess_hash,
                    "admin",
                    "purge_permanent_aggregates",
                    "aggregates",
                    &req_hash,
                    idem_key,
                    now_ts + 3600,
                    now_ts,
                )
                .unwrap();
            grant
        };

        // 未携带 X-Reauth-Token 时必须被 B14 拒绝（403）
        let no_reauth_body =
            r#"{"confirm":"PURGE_PERMANENT_AGGREGATES","granularity":"both","from":"2024-06","to":"2024-06"}"#;
        let no_reauth = restarted_app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/stats/aggregates/manual-purge")
                    .header("cookie", &restarted_cookie)
                    .header("idempotency-key", "idem-purge-no-reauth")
                    .header("content-type", "application/json")
                    .body(Body::from(no_reauth_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_reauth.status(), StatusCode::FORBIDDEN);

        // 验证手动清理永久聚合即使完成再认证也必须携带准确确认口令
        let bad_body = r#"{"confirm":"WRONG","granularity":"month","from":"2024-06","to":"2024-06"}"#;
        let bad_grant = mint_purge_reauth(bad_body, "idem-purge-bad");
        let bad_purge = restarted_app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/stats/aggregates/manual-purge")
                    .header("cookie", &restarted_cookie)
                    .header("idempotency-key", "idem-purge-bad")
                    .header("x-reauth-token", &bad_grant)
                    .header("content-type", "application/json")
                    .body(Body::from(bad_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_purge.status(), StatusCode::BAD_REQUEST);

        // 正确口令与再认证授权仅清理 2024-06 范围，其他跨年数据完好无损，并写审计日志
        let ok_body = r#"{"confirm":"PURGE_PERMANENT_AGGREGATES","granularity":"both","from":"2024-06","to":"2024-06","reason":"annual archive"}"#;
        let ok_grant = mint_purge_reauth(ok_body, "idem-purge-ok");
        let ok_purge = restarted_app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/stats/aggregates/manual-purge")
                    .header("cookie", &restarted_cookie)
                    .header("idempotency-key", "idem-purge-ok")
                    .header("x-reauth-token", &ok_grant)
                    .header("content-type", "application/json")
                    .body(Body::from(ok_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_purge.status(), StatusCode::OK);
        let purge_body = read_json(ok_purge).await;
        assert_eq!(purge_body["deleted_daily_rows"], 1);
        assert_eq!(purge_body["deleted_monthly_rows"], 1);

        let after_res = restarted_app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/stats/summary?granularity=day")
                    .header("cookie", &restarted_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let after_sum = read_json(after_res).await;
        assert_eq!(after_sum["totals"]["total_bytes"], 250_000);

        let audit_res = restarted_app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/audit-logs?action=manual_purge_aggregates")
                    .header("cookie", &restarted_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let audit_body = read_json(audit_res).await;
        assert_eq!(audit_body["total"], 1);

        drop(restarted_app);
        drop(restarted_state);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    /// 验收 AUD-01-A：审计分页/组合过滤、Webhook 配置脱敏、去重、恢复通知、有限重试与错误脱敏。
    #[tokio::test]
    async fn aud_01_a_audit_query_webhook_dedup_recovery_retry_and_redaction() {
        let (state, app, cookie) = make_test_state(":memory:");

        // 1. 写入多条审计日志，验证按 actor/action/object_type/result/from/to 组合过滤与分页
        state
            .db
            .append_audit_log(
                "admin",
                "create_user",
                "user",
                "10",
                "ok",
                "req-aaa",
                2,
                r#"{"name":"u1","sub_token":"super_secret_tok"}"#,
            )
            .unwrap();
        state
            .db
            .append_audit_log(
                "admin",
                "apply_configs",
                "config",
                "3",
                "failed",
                "req-bbb",
                3,
                r#"{"error":"syntax error"}"#,
            )
            .unwrap();
        state
            .db
            .append_audit_log(
                "cli",
                "reset_password",
                "auth",
                "admin",
                "ok",
                "req-ccc",
                0,
                r#"{"password":"should_be_redacted"}"#,
            )
            .unwrap();

        let res_aud = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/audit-logs?actor=admin&result=ok&page=1&page_size=10")
                    .header("cookie", &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res_aud.status(), StatusCode::OK);
        let aud_body = read_json(res_aud).await;
        assert_eq!(aud_body["total"], 1);
        assert_eq!(aud_body["items"][0]["action"], "create_user");
        // detail_json 中的敏感字段在输出时已被脱敏
        let detail_str = aud_body["items"][0]["detail_json"].as_str().unwrap();
        assert!(!detail_str.contains("super_secret_tok"));
        assert!(detail_str.contains("[REDACTED]"));

        // 2. 配置带凭据与 Secret 的 Webhook，确认响应和审计日志均彻底脱敏
        let secret_plain = "whsec_MyUltraSecret9876";
        let save_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/alerts/webhooks")
                    .header("cookie", &cookie)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "name": "ops-hook",
                            "url": "https://bot:topsecretpass@hooks.example.com/notify?token=abc999&env=prod",
                            "secret": secret_plain,
                            "enabled": true,
                            "min_severity": "warning",
                            "max_retries": 3,
                            "dedup_window_secs": 300,
                            "timeout_secs": 5
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(save_res.status(), StatusCode::OK);
        let save_body = read_json(save_res).await;
        let save_text = save_body.to_string();
        assert!(!save_text.contains(secret_plain));
        assert!(!save_text.contains("topsecretpass"));
        assert!(!save_text.contains("abc999"));
        assert_eq!(save_body["webhook"]["has_secret"], true);
        assert_eq!(save_body["webhook"]["secret_masked"], "****9876");
        assert_eq!(
            save_body["webhook"]["url_masked"],
            "https://***@hooks.example.com/notify?token=***&env=prod"
        );

        // GET /api/alerts/webhooks 同样脱敏
        let get_wh = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/alerts/webhooks")
                    .header("cookie", &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let get_wh_text = read_json(get_wh).await.to_string();
        assert!(!get_wh_text.contains(secret_plain));
        assert!(!get_wh_text.contains("topsecretpass"));

        // 3. 测试 Webhook 派发：首次 firing 成功 + HMAC 签名校验
        let seen_sigs: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_sigs_c = seen_sigs.clone();
        let out1 = dispatch_webhook_notification_with_sender(
            &state.db,
            "core:xray:down",
            "firing",
            "critical",
            "xray service stopped",
            1_760_001_000,
            0,
            move |req| {
                let expected = hmac_sha256_hex(secret_plain.as_bytes(), req.body.as_bytes());
                assert_eq!(req.signature.as_deref(), Some(expected.as_str()));
                seen_sigs_c.lock().unwrap().push(req.signature);
                Box::pin(async { Ok(200) })
            },
        )
        .await
        .unwrap();
        assert!(out1.delivered);
        assert_eq!(out1.status, "sent");
        assert_eq!(out1.attempts, 1);

        // 4. 去重窗口内（+60s < 300s）重复 firing -> deduped，不触发 sender
        let call_count = Arc::new(Mutex::new(0usize));
        let cc = call_count.clone();
        let out2 = dispatch_webhook_notification_with_sender(
            &state.db,
            "core:xray:down",
            "firing",
            "critical",
            "xray still stopped",
            1_760_001_060,
            0,
            move |_| {
                *cc.lock().unwrap() += 1;
                Box::pin(async { Ok(200) })
            },
        )
        .await
        .unwrap();
        assert!(!out2.delivered);
        assert_eq!(out2.status, "deduped");
        assert_eq!(*call_count.lock().unwrap(), 0);

        // 5. 恢复通知（resolved）绕过去重窗口立即送达
        let out_res = dispatch_webhook_notification_with_sender(
            &state.db,
            "core:xray:down",
            "resolved",
            "info",
            "xray service recovered",
            1_760_001_090,
            0,
            |_| Box::pin(async { Ok(204) }),
        )
        .await
        .unwrap();
        assert!(out_res.delivered);
        assert_eq!(out_res.status, "sent");
        assert_eq!(out_res.http_status, 204);

        // 6. 重复恢复通知不轰炸（skipped）
        let out_res2 = dispatch_webhook_notification_with_sender(
            &state.db,
            "core:xray:down",
            "resolved",
            "info",
            "duplicate recovery",
            1_760_001_100,
            0,
            |_| Box::pin(async { Ok(200) }),
        )
        .await
        .unwrap();
        assert_eq!(out_res2.status, "skipped");

        // 7. 模拟前 2 次 500 失败、第 3 次 200 成功 -> 有限重试成功
        let attempt_num = Arc::new(Mutex::new(0u32));
        let an = attempt_num.clone();
        let out_retry_ok = dispatch_webhook_notification_with_sender(
            &state.db,
            "collector:xray:degraded",
            "firing",
            "warning",
            "collector timeout",
            1_760_002_000,
            0,
            move |_| {
                let mut n = an.lock().unwrap();
                *n += 1;
                let cur = *n;
                Box::pin(async move {
                    if cur < 3 {
                        Ok(500)
                    } else {
                        Ok(200)
                    }
                })
            },
        )
        .await
        .unwrap();
        assert!(out_retry_ok.delivered);
        assert_eq!(out_retry_ok.attempts, 3);
        assert_eq!(out_retry_ok.status, "sent");

        // 8. 模拟持续失败且错误文本泄露 secret 和带密码 URL -> 达到 max_retries=3 即停，且错误记录彻底脱敏
        let fail_calls = Arc::new(Mutex::new(0u32));
        let fc = fail_calls.clone();
        let out_fail = dispatch_webhook_notification_with_sender(
            &state.db,
            "cert:expiring",
            "firing",
            "critical",
            "cert expires in 5 days",
            1_760_003_000,
            0,
            move |_| {
                *fc.lock().unwrap() += 1;
                Box::pin(async move {
                    Err(format!(
                        "connect failed to https://bot:topsecretpass@hooks.example.com/notify?token=abc999 with {}",
                        secret_plain
                    ))
                })
            },
        )
        .await
        .unwrap();
        assert!(!out_fail.delivered);
        assert_eq!(out_fail.status, "failed");
        assert_eq!(out_fail.attempts, 3);
        assert_eq!(*fail_calls.lock().unwrap(), 3);
        assert!(!out_fail.error.contains(secret_plain));
        assert!(!out_fail.error.contains("topsecretpass"));
        assert!(!out_fail.error.contains("abc999"));
        assert!(out_fail.error.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn auth_and_csrf_guards_on_obs_audit_routes() {
        let (_state, app, cookie) = make_test_state(":memory:");

        // 未登录访问读接口 -> 401 + no-store
        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/stats/summary")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(unauth.headers().get("cache-control").unwrap(), "no-store");

        // 跨站 Origin 访问写接口 -> 403
        let bad_origin = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/stats/access-details/cleanup")
                    .header("cookie", &cookie)
                    .header("origin", "https://evil.attacker.example")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);

        // 合法登录 + 同源写请求 -> 200
        let ok_cleanup = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/stats/access-details/cleanup")
                    .header("cookie", &cookie)
                    .header("origin", "https://node.example.com")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"retention_days":7,"save_retention_setting":true}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_cleanup.status(), StatusCode::OK);
        assert_eq!(ok_cleanup.headers().get("cache-control").unwrap(), "no-store");
    }

    #[tokio::test]
    async fn b07_access_details_filter_cursor_tombstone_null_bytes_and_summary_online() {
        let (state, app, cookie) = make_test_state(":memory:");
        let uid_alice = seed_user(
            &state.db,
            "alice",
            "tok_b07_alice",
            "11111111-1111-4111-8111-111111111111",
        );
        let uid_bob = seed_user(
            &state.db,
            "bob",
            "tok_b07_bob",
            "22222222-2222-4222-8222-222222222222",
        );
        let uid_carol = seed_user(
            &state.db,
            "carol",
            "tok_b07_carol",
            "33333333-3333-4333-8333-333333333333",
        );

        let ib_vless = state
            .db
            .create_inbound(&Inbound {
                id: 0,
                tag: "in-443-tcp".to_string(),
                remark: "vless-in".to_string(),
                protocol: "vless-reality".to_string(),
                listen: "0.0.0.0".to_string(),
                port: 443,
                enabled: true,
                settings_json: "{}".to_string(),
                total_up: 0,
                total_down: 0,
                version: 1,
            })
            .unwrap();
        let ib_hy2 = state
            .db
            .create_inbound(&Inbound {
                id: 0,
                tag: "hy2-main".to_string(),
                remark: "hy2-in".to_string(),
                protocol: "hysteria2".to_string(),
                listen: "0.0.0.0".to_string(),
                port: 8443,
                enabled: true,
                settings_json: "{}".to_string(),
                total_up: 0,
                total_down: 0,
                version: 1,
            })
            .unwrap();

        let client_alice = state
            .db
            .create_client_with_inbounds(
                uid_alice,
                "alice-laptop",
                "vless-reality",
                Some("aaaa1111-1111-4111-8111-111111111111"),
                Some("xtls-rprx-vision"),
                None,
                None,
                true,
                0,
                "",
                &[ib_vless],
            )
            .unwrap();
        let client_bob = state
            .db
            .create_client_with_inbounds(
                uid_bob,
                "bob-phone",
                "hysteria2",
                None,
                None,
                Some("pw_bob_h2_c"),
                None,
                true,
                0,
                "",
                &[ib_hy2],
            )
            .unwrap();
        let client_carol = state
            .db
            .create_client_with_inbounds(
                uid_carol,
                "carol-tablet",
                "hysteria2",
                None,
                None,
                Some("pw_carol_h2_c"),
                None,
                true,
                0,
                "",
                &[ib_hy2],
            )
            .unwrap();

        let cid_alice = client_alice.id;
        let cid_bob = client_bob.id;
        let alice_email = client_alice.xray_inbound_email(ib_vless);
        let bob_hy2_id = client_bob.core_identity.clone();
        let now_ts = Utc::now().timestamp();

        let xray_line_alice = format!(
            "2026/11/26 03:28:28.566678 from 198.51.100.10:52556 accepted tcp:fonts.gstatic.com:443 [in-443-tcp >> direct] email: {}",
            alice_email
        );
        let xray_rep = crate::access_collector::ingest_xray_lines(
            &state.db,
            &[
                xray_line_alice.as_str(),
                "2026/11/26 03:28:29.000001 from tcp:198.51.100.11:44444 accepted udp:1.1.1.1:443 [in-443-tcp >> direct] email: unknown_guest",
            ],
            "test-xray",
            28_800,
            now_ts,
        )
        .unwrap();
        assert_eq!(xray_rep.inserted, 2);

        let hy2_line_bob = format!(
            r#"2026-11-26T03:29:00+0000 host hysteria[1]: 2026-11-26T03:29:00Z INFO TCP request {{"addr": "198.51.100.20:51000", "id": "{}", "reqAddr": "example.org:443"}}"#,
            bob_hy2_id
        );
        let hy2_rep = crate::access_collector::ingest_hysteria_lines(
            &state.db,
            &[hy2_line_bob.as_str()],
            "test-hy2",
            28_800,
            now_ts,
        )
        .unwrap();
        assert_eq!(hy2_rep.inserted, 1);

        // 删除 bob 的客户端后，验证仍可通过 client_id 墓碑过滤查询历史访问明细
        state.db.delete_client(cid_bob).unwrap();

        let tomb_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/stats/access-details?client_id={}", cid_bob))
                    .header("cookie", &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tomb_res.status(), StatusCode::OK);
        let tomb_body = read_json(tomb_res).await;
        assert_eq!(tomb_body["items"].as_array().unwrap().len(), 1);
        let bob_item = &tomb_body["items"][0];
        assert_eq!(bob_item["client_id"], cid_bob);
        assert_eq!(bob_item["client_deleted"], true);
        assert_eq!(bob_item["inbound_id"], ib_hy2);
        assert_eq!(bob_item["dest_host"], "example.org");
        assert!(bob_item["up_bytes"].is_null(), "unavailable bytes must be JSON null, not 0");
        assert!(bob_item["down_bytes"].is_null());
        assert!(bob_item["total_bytes"].is_null());
        assert_eq!(
            bob_item["unavailable_reason"],
            "hysteria2_access_log_no_per_conn_bytes"
        );
        assert!(tomb_body["capabilities"].is_object());
        assert!(tomb_body["collector_status"].is_object());
        assert!(tomb_body["collector_status"]["access_collectors"].is_array());

        // 游标分页 limit=1 走完全部 3 条明细无遗漏无重复
        let mut collected_ids = Vec::new();
        let mut cursor_q: Option<i64> = None;
        for _ in 0..5 {
            let uri = match cursor_q {
                Some(c) => format!("/api/stats/access-details?limit=1&cursor={}", c),
                None => "/api/stats/access-details?limit=1".to_string(),
            };
            let page_res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(uri)
                        .header("cookie", &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(page_res.status(), StatusCode::OK);
            let page_json = read_json(page_res).await;
            let arr = page_json["items"].as_array().unwrap();
            assert!(arr.len() <= 1);
            for it in arr {
                collected_ids.push(it["id"].as_i64().unwrap());
            }
            cursor_q = page_json["next_cursor"].as_i64();
            if cursor_q.is_none() {
                break;
            }
        }
        assert_eq!(collected_ids.len(), 3);
        let uniq: HashSet<i64> = collected_ids.iter().copied().collect();
        assert_eq!(uniq.len(), 3);

        // 按 dest_host / client_id / inbound_id 精确过滤
        let alice_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/stats/access-details?client_id={}&inbound_id={}&dest_host=fonts.gstatic.com",
                        cid_alice, ib_vless
                    ))
                    .header("cookie", &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let alice_body = read_json(alice_res).await;
        assert_eq!(alice_body["items"].as_array().unwrap().len(), 1);
        assert!(alice_body["items"][0]["up_bytes"].is_null());

        // 写入流量聚合（含 exact 与 unknown 归属）+ 设置 HY2 在线连接 7（Xray 不支持在线统计）
        state
            .db
            .commit_traffic_batch(&TrafficBatchInput {
                batch_id: "b07-vless-batch".to_string(),
                source: "xray".to_string(),
                protocol: "vless-reality".to_string(),
                core_generation: "gen-b07-1".to_string(),
                now_ts,
                tz_offset_secs: 28_800,
                user_readings: HashMap::from([(alice_email, (1200, 3400))]),
                inbound_readings: HashMap::from([("in-443-tcp".to_string(), (1200, 3400))]),
                cumulative: false,
                default_inbound_tag: Some("in-443-tcp".to_string()),
            })
            .unwrap();
        state
            .db
            .commit_traffic_batch(&TrafficBatchInput {
                batch_id: "b07-unknown-batch".to_string(),
                source: "xray".to_string(),
                protocol: "vless-reality".to_string(),
                core_generation: "gen-b07-1".to_string(),
                now_ts,
                tz_offset_secs: 28_800,
                user_readings: HashMap::from([("ghost_unknown".to_string(), (500, 900))]),
                inbound_readings: HashMap::new(),
                cumulative: false,
                default_inbound_tag: None,
            })
            .unwrap();
        state
            .db
            .commit_traffic_batch(&TrafficBatchInput {
                batch_id: "b07-hy2-batch".to_string(),
                source: "hysteria2".to_string(),
                protocol: "hysteria2".to_string(),
                core_generation: "gen-b07-hy2".to_string(),
                now_ts,
                tz_offset_secs: 28_800,
                user_readings: HashMap::from([(client_carol.core_identity.clone(), (300, 700))]),
                inbound_readings: HashMap::new(),
                cumulative: false,
                default_inbound_tag: Some("hy2-main".to_string()),
            })
            .unwrap();

        let mut online_map = HashMap::new();
        online_map.insert(client_carol.core_identity.clone(), 7i64);
        state.telemetry.update(crate::collector::SystemMetrics {
            hy2_online_users: online_map.clone(),
            hy2_online_available: true,
            xray_online_supported: false,
            xray_online_unavailable_reason:
                "xray_stats_api_does_not_expose_online_connections".to_string(),
            online_users: online_map,
            ..Default::default()
        });

        let sum_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/stats/summary?granularity=day")
                    .header("cookie", &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sum_res.status(), StatusCode::OK);
        let sum = read_json(sum_res).await;
        // S05 修复验证：carol 有 HY2 在线数(7)，alice 为 VLESS-only 故必须返回 null 而非 0
        let alice_sum = sum["by_user"]
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["user_id"] == uid_alice)
            .unwrap();
        assert!(
            alice_sum["online_connections"].is_null(),
            "S05 violation: VLESS-only online_connections must be JSON null, got {:?}",
            alice_sum["online_connections"]
        );
        let carol_sum = sum["by_user"]
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["user_id"] == uid_carol)
            .unwrap();
        assert_eq!(carol_sum["online_connections"], 7);
        assert!(sum["by_attribution"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["attribution"] == "exact"));
        assert!(sum["by_attribution"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["attribution"] == "unknown"));
        assert!(sum["by_client"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["client_id"] == cid_alice));
    }

    #[tokio::test]
    async fn b10_outbox_tx_backoff_restart_resume_stable_event_id_and_manual_retry() {
        let tmp_dir = std::env::temp_dir().join(format!("np_b10_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let db_path = tmp_dir.join("outbox.db").to_string_lossy().to_string();

        let (state, _app, _cookie) = make_test_state(&db_path);
        let secret_plain = "whsec_b10_super_secret";
        state
            .db
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO webhook_configs (id, name, url, secret, enabled, min_severity, max_retries, dedup_window_secs, timeout_secs, updated_at)
                     VALUES (1, 'ops', 'https://bot:toppass123@hooks.example.com/in?token=secret999', ?1, 1, 'warning', 3, 300, 5, 1760000000)",
                    params![secret_plain],
                )
                .map_err(|e| e.to_string())?;
                Ok(())
            })
            .unwrap();

        // 1. 同事务入队 + 同状态告警去重 + 恢复事件入队
        state
            .db
            .raise_alert("core:xray:down", "critical", "core", "xray exited unexpectedly")
            .unwrap();
        // 相同严重度重复 raise_alert 不重复入队 outbox
        state
            .db
            .raise_alert("core:xray:down", "critical", "core", "xray still down")
            .unwrap();
        // 恢复通知进入同一持久化 outbox 队列
        assert!(state.db.resolve_alert("core:xray:down").unwrap());

        let initial = state.db.list_alert_outbox(None, None, 20).unwrap();
        assert_eq!(initial.len(), 2);
        let firing_row = initial.iter().find(|r| r.event_type == "firing").unwrap();
        let resolved_row = initial.iter().find(|r| r.event_type == "resolved").unwrap();
        assert_eq!(firing_row.event_id, "evt:core:xray:down:v1:firing");
        assert_eq!(resolved_row.event_id, "evt:core:xray:down:v2:resolved");

        // 2. 第 1 次投递 500 -> retrying + 指数退避带抖动 + 错误脱敏 + 记录稳定 event_id
        let seen_events = Arc::new(Mutex::new(Vec::<(Option<String>, String)>::new()));
        let se1 = seen_events.clone();
        let now1 = Utc::now().timestamp() + 10;
        let rep1 = process_alert_outbox_once_with_sender(&state.db, now1, 20, move |req| {
            let body_val: Value = serde_json::from_str(&req.body).unwrap();
            let ev_body = body_val["event_id"].as_str().unwrap().to_string();
            assert_eq!(req.event_id.as_deref(), Some(ev_body.as_str()));
            se1.lock().unwrap().push((req.event_id, ev_body));
            Box::pin(async move {
                Err(format!(
                    "500 from https://bot:toppass123@hooks.example.com/in?token=secret999 with {}",
                    secret_plain
                ))
            })
        })
        .await
        .unwrap();
        assert_eq!(rep1.retrying, 2);
        assert_eq!(rep1.retry_delays_secs.len(), 2);
        for d in &rep1.retry_delays_secs {
            assert!((5..=7).contains(d), "attempt 1 delay {} should be 5s + small jitter", d);
        }
        let after1 = state.db.list_alert_outbox(None, None, 20).unwrap();
        for row in &after1 {
            assert_eq!(row.status, "retrying");
            assert_eq!(row.attempts, 1);
            assert!(!row.last_error.contains(secret_plain));
            assert!(!row.last_error.contains("toppass123"));
            assert!(!row.last_error.contains("secret999"));
        }

        // 3. 模拟服务重启：重新打开文件 DB 后继续重试第 2 次（500）与第 3 次（500 -> failed）
        drop(state);
        let (restarted_state, restarted_app, restarted_cookie) = make_test_state(&db_path);
        let max_next_1 = after1.iter().map(|r| r.next_retry_at).max().unwrap();
        let rep2 =
            process_alert_outbox_once_with_sender(&restarted_state.db, max_next_1 + 1, 20, |_req| {
                Box::pin(async { Ok(500) })
            })
            .await
            .unwrap();
        assert_eq!(rep2.retrying, 2);
        for d in &rep2.retry_delays_secs {
            assert!((15..=19).contains(d), "attempt 2 delay {} should be 15s + small jitter", d);
        }
        let after2 = restarted_state.db.list_alert_outbox(None, None, 20).unwrap();
        let max_next_2 = after2.iter().map(|r| r.next_retry_at).max().unwrap();

        let rep3 =
            process_alert_outbox_once_with_sender(&restarted_state.db, max_next_2 + 1, 20, |_req| {
                Box::pin(async { Ok(502) })
            })
            .await
            .unwrap();
        assert_eq!(rep3.failed, 2);

        // 4. GET /api/alerts/deliveries 查询与游标分页
        let list_res = restarted_app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/alerts/deliveries?status=failed&limit=1")
                    .header("cookie", &restarted_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_res.status(), StatusCode::OK);
        let list_json = read_json(list_res).await;
        assert_eq!(list_json["items"].as_array().unwrap().len(), 1);
        assert!(list_json["next_cursor"].as_i64().is_some());
        assert_eq!(list_json["summary"]["failed"], 2);
        let target_id = list_json["items"][0]["id"].as_i64().unwrap();
        let expected_event_id = list_json["items"][0]["event_id"].as_str().unwrap().to_string();

        // 5. POST /api/alerts/deliveries/:id/retry 缺少 Idempotency-Key 报 400；携带时立即 requeue 并幂等可重放
        let missing_idem = restarted_app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/alerts/deliveries/{}/retry", target_id))
                    .header("cookie", &restarted_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing_idem.status(), StatusCode::BAD_REQUEST);

        let retry_res = restarted_app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/alerts/deliveries/{}/retry", target_id))
                    .header("cookie", &restarted_cookie)
                    .header("idempotency-key", "idem-retry-outbox-1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(retry_res.status(), StatusCode::OK);
        let retry_json = read_json(retry_res).await;
        assert_eq!(retry_json["requeued"], true);
        assert_eq!(retry_json["status"], "pending");

        // 同 Idempotency-Key 重放幂等返回相同结果
        let replay_res = restarted_app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/alerts/deliveries/{}/retry", target_id))
                    .header("cookie", &restarted_cookie)
                    .header("idempotency-key", "idem-retry-outbox-1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(replay_res.status(), StatusCode::OK);

        // 6. 重投成功后 status=sent 且携带与首次完全相同的稳定 event_id
        let delivered_events = Arc::new(Mutex::new(Vec::<String>::new()));
        let de = delivered_events.clone();
        let rep4 = process_alert_outbox_once_with_sender(
            &restarted_state.db,
            Utc::now().timestamp() + 5,
            20,
            move |req| {
                de.lock().unwrap().push(req.event_id.clone().unwrap());
                Box::pin(async { Ok(200) })
            },
        )
        .await
        .unwrap();
        assert_eq!(rep4.sent, 1);
        assert_eq!(delivered_events.lock().unwrap().as_slice(), &[expected_event_id]);

        drop(restarted_app);
        drop(restarted_state);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn b14_manual_purge_reauth_payload_action_session_and_single_use_guards() {
        let (state, app, cookie) = make_test_state(":memory:");
        let body_a = r#"{"confirm":"PURGE_PERMANENT_AGGREGATES","granularity":"month","from":"2024-06","to":"2024-06"}"#;
        let body_b = r#"{"confirm":"PURGE_PERMANENT_AGGREGATES","granularity":"month","from":"2024-07","to":"2024-07"}"#;
        let sess_hash = crate::auth::current_session_hash(Some(&cookie)).unwrap();
        let req_hash_a =
            crate::auth::canonical_json_hash(&serde_json::from_str::<Value>(body_a).unwrap());
        let now_ts = Utc::now().timestamp();

        // 错误 action 的 grant 被拒绝
        let (wrong_action_grant, _) = state
            .db
            .create_reauth_grant_at(
                &sess_hash,
                "admin",
                "restore_backup",
                "aggregates",
                &req_hash_a,
                "idem-b14-1",
                now_ts + 3600,
                now_ts,
            )
            .unwrap();
        let res_wrong_action = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/stats/aggregates/manual-purge")
                    .header("cookie", &cookie)
                    .header("idempotency-key", "idem-b14-1")
                    .header("x-reauth-token", &wrong_action_grant)
                    .header("content-type", "application/json")
                    .body(Body::from(body_a))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res_wrong_action.status(), StatusCode::FORBIDDEN);

        // 正确 action 但参数被篡改（body_b != req_hash_a）-> 403 且 grant 未被错误放行
        let (valid_grant, _) = state
            .db
            .create_reauth_grant_at(
                &sess_hash,
                "admin",
                "purge_permanent_aggregates",
                "aggregates",
                &req_hash_a,
                "idem-b14-2",
                now_ts + 3600,
                now_ts,
            )
            .unwrap();
        let res_tampered = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/stats/aggregates/manual-purge")
                    .header("cookie", &cookie)
                    .header("idempotency-key", "idem-b14-2")
                    .header("x-reauth-token", &valid_grant)
                    .header("content-type", "application/json")
                    .body(Body::from(body_b))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res_tampered.status(), StatusCode::FORBIDDEN);

        // 合法 payload A 成功消费 grant，随后重放同一 X-Reauth-Token（即使换新 Idempotency-Key）必须拒绝
        let res_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/stats/aggregates/manual-purge")
                    .header("cookie", &cookie)
                    .header("idempotency-key", "idem-b14-2")
                    .header("x-reauth-token", &valid_grant)
                    .header("content-type", "application/json")
                    .body(Body::from(body_a))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res_ok.status(), StatusCode::OK);

        let res_replay = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/stats/aggregates/manual-purge")
                    .header("cookie", &cookie)
                    .header("idempotency-key", "idem-b14-3")
                    .header("x-reauth-token", &valid_grant)
                    .header("content-type", "application/json")
                    .body(Body::from(body_a))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res_replay.status(), StatusCode::FORBIDDEN);
    }
}
