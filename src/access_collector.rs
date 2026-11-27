//! B07: Real Xray & Hysteria2 access log collector with cursor persistence,
//! deduplication, gap tracking, exact identity attribution, and field capability declaration.

use chrono::{DateTime, FixedOffset, NaiveDateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::future::Future;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::net::IpAddr;
use std::path::Path;
use std::pin::Pin;
use std::time::{Duration, Instant};
use tokio::process::Command;

use crate::collector::run_command_with_reap_timeout;
use crate::config::AppConfig;
use crate::db::Database;
use crate::validate::business_day_key;

pub const ACCESS_COLLECTION_INTERVAL_SECS: u64 = 5;
pub const ACCESS_PARSER_VERSION: i64 = 1;
pub const XRAY_ACCESS_SOURCE: &str = "xray_access";
pub const HY2_ACCESS_SOURCE: &str = "hysteria2_access";
pub const XRAY_BYTES_UNAVAILABLE_REASON: &str = "xray_access_log_no_per_conn_bytes";
pub const HY2_BYTES_UNAVAILABLE_REASON: &str = "hysteria2_access_log_no_per_conn_bytes";
const JOURNALCTL_TIMEOUT_MS: u64 = 4000;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AccessIngestReport {
    pub source: String,
    pub inserted: usize,
    pub duplicates_ignored: usize,
    pub ignored_internal: usize,
    pub parse_errors: usize,
    pub unknown_identity_events: usize,
    pub gap_recorded: bool,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AccessCollectorStatus {
    pub source: String,
    pub source_instance: String,
    pub cursor_value: String,
    pub parser_version: i64,
    pub last_started_at: i64,
    pub last_success_at: i64,
    pub latency_ms: u64,
    pub status: String,
    pub gap_since: i64,
    pub error_code: String,
    pub error_message: String,
    pub events_ingested: i64,
    pub parse_errors: i64,
}

#[derive(Debug, Clone)]
struct ParsedAccessEvent {
    connected_at: i64,
    raw_identity: String,
    inbound_tag: Option<String>,
    protocol: String,
    dest_host: Option<String>,
    dest_ip: Option<String>,
    dest_port: Option<u16>,
    source_core: String,
    event_dedup_key: String,
    bytes_unavailable_reason: String,
    transport: Option<String>,
    event_kind: String,
    client_addr: Option<String>,
}

enum LineParseOutcome {
    Event(ParsedAccessEvent),
    Cursor(String),
    IgnoredInternal,
    IgnoredMeta,
    Error(String),
}

pub fn field_capabilities_manifest() -> Value {
    json!({
        "version": ACCESS_PARSER_VERSION,
        "billing_semantic": "access_details_never_billed_to_user_quota_or_aggregates",
        "cores": {
            "xray": {
                "protocol": "vless-reality",
                "data_source": "systemd_journald:xray",
                "stats_source": "xray_grpc:StatsService",
                "fields": {
                    "user_id": { "supported": true, "semantic": "exact_stable_id_via_core_identity_aliases" },
                    "client_id": { "supported": true, "semantic": "exact_stable_id_via_core_identity_aliases" },
                    "inbound_id": { "supported": true, "semantic": "exact_inbound_id_via_alias_or_tag" },
                    "dest_host": { "supported": true, "semantic": "sniffed_domain_when_logged_else_null_or_unavailable" },
                    "dest_ip": { "supported": true, "semantic": "target_ip_when_logged_else_null_or_unavailable" },
                    "dest_port": { "supported": true, "semantic": "target_port_when_logged" },
                    "connected_at": { "supported": true, "semantic": "connection_accepted_timestamp_utc_secs" },
                    "up_bytes": {
                        "supported": false,
                        "unavailable_reason": XRAY_BYTES_UNAVAILABLE_REASON,
                        "semantic": "xray_access_log_only_records_connection_accept_not_per_conn_bytes"
                    },
                    "down_bytes": {
                        "supported": false,
                        "unavailable_reason": XRAY_BYTES_UNAVAILABLE_REASON,
                        "semantic": "xray_access_log_only_records_connection_accept_not_per_conn_bytes"
                    },
                    "online_connections": {
                        "supported": false,
                        "unavailable_reason": "xray_statsquery_no_per_user_online_count",
                        "semantic": "not_exposed_by_xray_statsquery"
                    },
                    "app_category": {
                        "supported": false,
                        "default": "unknown",
                        "semantic": "only_populated_when_verifiable_basis_and_version_exist"
                    }
                }
            },
            "hysteria2": {
                "protocol": "hysteria2",
                "data_source": "systemd_journald:hysteria-server",
                "stats_source": "hysteria_http_api:/traffic,/online",
                "fields": {
                    "user_id": { "supported": true, "semantic": "exact_stable_id_via_core_identity_aliases" },
                    "client_id": { "supported": true, "semantic": "exact_stable_id_via_core_identity_aliases" },
                    "inbound_id": { "supported": true, "semantic": "exact_inbound_id_when_single_hy2_inbound_or_alias" },
                    "dest_host": { "supported": true, "semantic": "present_on_tcp_udp_request_domain_unavailable_on_connect_disconnect" },
                    "dest_ip": { "supported": true, "semantic": "present_on_tcp_udp_request_ip_unavailable_on_connect_disconnect" },
                    "dest_port": { "supported": true, "semantic": "present_on_tcp_udp_request" },
                    "connected_at": { "supported": true, "semantic": "event_timestamp_utc_secs" },
                    "up_bytes": {
                        "supported": false,
                        "unavailable_reason": HY2_BYTES_UNAVAILABLE_REASON,
                        "semantic": "hysteria2_journald_events_do_not_report_per_connection_bytes"
                    },
                    "down_bytes": {
                        "supported": false,
                        "unavailable_reason": HY2_BYTES_UNAVAILABLE_REASON,
                        "semantic": "hysteria2_journald_events_do_not_report_per_connection_bytes"
                    },
                    "online_connections": {
                        "supported": true,
                        "data_source": "hysteria_http_api:/online",
                        "semantic": "live_active_quic_connections_per_client_identity"
                    },
                    "app_category": {
                        "supported": false,
                        "default": "unknown",
                        "semantic": "only_populated_when_verifiable_basis_and_version_exist"
                    }
                }
            }
        }
    })
}

fn sha256_hex(input: &str) -> String {
    let mut h = Sha256::new();
    h.update(input.as_bytes());
    hex::encode(h.finalize())
}

fn parse_iso_timestamp_secs(s: &str) -> Option<i64> {
    let t = s.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(t) {
        return Some(dt.timestamp());
    }
    if let Ok(dt) = DateTime::parse_from_str(t, "%Y-%m-%dT%H:%M:%S%z") {
        return Some(dt.timestamp());
    }
    if let Ok(dt) = DateTime::parse_from_str(t, "%Y-%m-%dT%H:%M:%S%.f%z") {
        return Some(dt.timestamp());
    }
    None
}

/// Strip optional `journalctl -o short-iso` prefix (`<ISO> <host> <proc>: <payload>`).
/// Returns `(journal_ts_opt, proc_opt, payload)`.
fn split_journald_prefix(line: &str) -> (Option<i64>, Option<&str>, &str) {
    let trimmed = line.trim();
    let Some((ts_tok, rest)) = trimmed.split_once(' ') else {
        return (None, None, trimmed);
    };
    if let Some(jts) = parse_iso_timestamp_secs(ts_tok) {
        let rest_t = rest.trim_start();
        // `<host> <proc>: <payload>`
        if let Some((_host, after_host)) = rest_t.split_once(' ') {
            let after_host = after_host.trim_start();
            if let Some((proc_part, payload)) = after_host.split_once(": ") {
                if !proc_part.contains(' ') {
                    return (Some(jts), Some(proc_part), payload.trim());
                }
            }
        }
        return (Some(jts), None, rest_t);
    }
    (None, None, trimmed)
}

fn parse_target_host_ip_port(raw_target: &str) -> Option<(Option<String>, Option<String>, Option<String>, Option<u16>)> {
    let t = raw_target.trim();
    if t.is_empty() {
        return None;
    }
    let (transport, addr_part) = if let Some(rest) = t.strip_prefix("tcp:") {
        (Some("tcp".to_string()), rest)
    } else if let Some(rest) = t.strip_prefix("udp:") {
        (Some("udp".to_string()), rest)
    } else {
        (None, t)
    };

    let (host_raw, port_raw) = addr_part.rsplit_once(':')?;
    let port: u16 = port_raw.trim().parse().ok()?;
    if port == 0 {
        return None;
    }
    let host_clean = host_raw
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim();
    if host_clean.is_empty() || host_clean.chars().any(|c| c.is_whitespace()) {
        return None;
    }
    if host_clean.parse::<IpAddr>().is_ok() {
        Some((transport, None, Some(host_clean.to_string()), Some(port)))
    } else {
        Some((transport, Some(host_clean.to_string()), None, Some(port)))
    }
}

fn parse_xray_timestamp_token(date_tok: &str, time_tok: &str, tz_offset_secs: i32) -> Option<(i64, String)> {
    let raw_ts = format!("{} {}", date_tok.trim(), time_tok.trim());
    let base_time = time_tok.split('.').next().unwrap_or(time_tok).trim();
    let base_str = format!("{} {}", date_tok.trim(), base_time);
    let ndt = NaiveDateTime::parse_from_str(&base_str, "%Y/%m/%d %H:%M:%S").ok()?;
    let offset = FixedOffset::east_opt(tz_offset_secs).unwrap_or_else(|| FixedOffset::east_opt(0).unwrap());
    let ts = offset.from_local_datetime(&ndt).single()?.timestamp();
    Some((ts, raw_ts))
}

use chrono::TimeZone;

fn parse_xray_line(line: &str, tz_offset_secs: i32) -> LineParseOutcome {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return LineParseOutcome::IgnoredMeta;
    }
    if let Some(cur) = trimmed.strip_prefix("-- cursor:") {
        let c = cur.trim();
        if !c.is_empty() {
            return LineParseOutcome::Cursor(c.to_string());
        }
        return LineParseOutcome::IgnoredMeta;
    }
    if trimmed.starts_with("-- ") {
        return LineParseOutcome::IgnoredMeta;
    }

    let (journal_ts, proc_part, payload) = split_journald_prefix(trimmed);
    if let Some(proc) = proc_part {
        if proc.starts_with("systemd[") {
            return LineParseOutcome::IgnoredMeta;
        }
    }

    // Internal API call MUST be ignored cleanly
    if payload.contains("[api -> api]") || payload.contains("[api >> api]") {
        return LineParseOutcome::IgnoredInternal;
    }

    // Non-access Xray startup / warning / info lines without `accepted`
    if !payload.contains(" accepted ") {
        if payload.contains("[Warning]")
            || payload.contains("[Info]")
            || payload.contains("[Error]")
            || payload.contains("[Debug]")
            || payload.starts_with("Xray ")
            || payload.starts_with("A unified platform")
            || payload.starts_with("Reading config")
            || payload.starts_with("Using ")
        {
            return LineParseOutcome::IgnoredMeta;
        }
        return LineParseOutcome::Error(format!("unrecognized xray log line: {}", truncate_err(trimmed)));
    }

    // Format: `<YYYY/MM/DD> <HH:MM:SS[.us]> from <src> accepted <target> [<in> >> <out>]( email: <id>)?`
    let Some((before_from, after_from)) = payload.split_once(" from ") else {
        return LineParseOutcome::Error(format!("xray line missing 'from': {}", truncate_err(trimmed)));
    };
    let ts_parts: Vec<&str> = before_from.split_whitespace().collect();
    if ts_parts.len() < 2 {
        return LineParseOutcome::Error(format!("xray line missing timestamp: {}", truncate_err(trimmed)));
    }
    // Use Xray's own timestamp token (date + time with microseconds) for deterministic dedup key;
    // prefer journald ISO timestamp (with explicit timezone) if present, else parse Xray timestamp as UTC/tz.
    let (parsed_xray_ts, raw_ts_str) =
        match parse_xray_timestamp_token(ts_parts[ts_parts.len() - 2], ts_parts[ts_parts.len() - 1], 0) {
            Some(v) => v,
            None => {
                // Also try business tz if UTC failed (shouldn't happen for NaiveDateTime, only invalid format)
                match parse_xray_timestamp_token(
                    ts_parts[ts_parts.len() - 2],
                    ts_parts[ts_parts.len() - 1],
                    tz_offset_secs,
                ) {
                    Some(v) => v,
                    None => {
                        return LineParseOutcome::Error(format!(
                            "xray line invalid timestamp '{}': {}",
                            before_from,
                            truncate_err(trimmed)
                        ));
                    }
                }
            }
        };
    let connected_at = journal_ts.unwrap_or(parsed_xray_ts);

    let Some((from_part, after_accepted)) = after_from.split_once(" accepted ") else {
        return LineParseOutcome::Error(format!("xray line missing 'accepted': {}", truncate_err(trimmed)));
    };
    let from_addr = from_part.trim();
    if from_addr.is_empty() {
        return LineParseOutcome::Error(format!("xray line empty source address: {}", truncate_err(trimmed)));
    }

    let after_acc_trim = after_accepted.trim();
    let Some((target_part, rest_brackets)) = after_acc_trim.split_once(" [") else {
        return LineParseOutcome::Error(format!("xray line missing route bracket: {}", truncate_err(trimmed)));
    };
    let Some((transport, dest_host, dest_ip, dest_port)) = parse_target_host_ip_port(target_part) else {
        return LineParseOutcome::Error(format!(
            "xray line invalid target '{}': {}",
            target_part.trim(),
            truncate_err(trimmed)
        ));
    };

    let Some((bracket_inner, after_bracket)) = rest_brackets.split_once(']') else {
        return LineParseOutcome::Error(format!("xray line unclosed bracket: {}", truncate_err(trimmed)));
    };
    let inbound_tag = bracket_inner
        .split_once(">>")
        .or_else(|| bracket_inner.split_once("->"))
        .map(|(l, _)| l.trim().to_string())
        .filter(|s| !s.is_empty());

    let raw_email = if let Some((_, em)) = after_bracket.split_once("email:") {
        em.trim().to_string()
    } else {
        String::new()
    };

    let dedup_src = format!(
        "xray|{}|{}|{}|{}|{}",
        raw_ts_str,
        from_addr,
        target_part.trim(),
        inbound_tag.as_deref().unwrap_or(""),
        raw_email
    );
    let event_dedup_key = sha256_hex(&dedup_src);

    LineParseOutcome::Event(ParsedAccessEvent {
        connected_at,
        raw_identity: raw_email,
        inbound_tag,
        protocol: "vless-reality".to_string(),
        dest_host,
        dest_ip,
        dest_port,
        source_core: "xray".to_string(),
        event_dedup_key,
        bytes_unavailable_reason: XRAY_BYTES_UNAVAILABLE_REASON.to_string(),
        transport,
        event_kind: "accepted".to_string(),
        client_addr: Some(from_addr.to_string()),
    })
}

fn parse_hysteria_line(line: &str) -> LineParseOutcome {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return LineParseOutcome::IgnoredMeta;
    }
    if let Some(cur) = trimmed.strip_prefix("-- cursor:") {
        let c = cur.trim();
        if !c.is_empty() {
            return LineParseOutcome::Cursor(c.to_string());
        }
        return LineParseOutcome::IgnoredMeta;
    }
    if trimmed.starts_with("-- ") {
        return LineParseOutcome::IgnoredMeta;
    }

    let (journal_ts, proc_part, payload) = split_journald_prefix(trimmed);
    if let Some(proc) = proc_part {
        if proc.starts_with("systemd[") {
            return LineParseOutcome::IgnoredMeta;
        }
    }

    // Case 1: Pure JSON zap format
    if payload.starts_with('{') {
        let Ok(v) = serde_json::from_str::<Value>(payload) else {
            return LineParseOutcome::Error(format!("invalid hy2 json line: {}", truncate_err(trimmed)));
        };
        let msg = v.get("msg").and_then(|x| x.as_str()).unwrap_or("");
        return parse_hy2_event_fields(msg, &v, None, journal_ts, trimmed);
    }

    // Case 2: Standard zap console format:
    // `[<ts> ]<LEVEL>\t<msg>\t<json>` or `client connected {"addr":...}`
    let event_markers = [
        "client connected",
        "client disconnected",
        "TCP request",
        "UDP request",
    ];
    let matched_marker = event_markers.iter().find(|&&m| payload.contains(m)).copied();
    let Some(marker) = matched_marker else {
        if payload.contains("server up and running")
            || payload.contains("traffic stats server")
            || payload.contains("listening")
            || payload.contains("\tINFO\t")
            || payload.contains("\tWARN\t")
            || payload.contains(" INFO ")
            || payload.contains(" WARN ")
        {
            return LineParseOutcome::IgnoredMeta;
        }
        return LineParseOutcome::Error(format!("unrecognized hysteria2 log line: {}", truncate_err(trimmed)));
    };

    let Some((before_marker, after_marker)) = payload.split_once(marker) else {
        return LineParseOutcome::Error(format!("hy2 missing marker: {}", truncate_err(trimmed)));
    };
    let json_start = after_marker.find('{');
    let Some(idx) = json_start else {
        return LineParseOutcome::Error(format!("hy2 {} missing JSON fields: {}", marker, truncate_err(trimmed)));
    };
    let json_str = after_marker[idx..].trim();
    let Ok(v) = serde_json::from_str::<Value>(json_str) else {
        return LineParseOutcome::Error(format!("hy2 {} invalid JSON fields: {}", marker, truncate_err(trimmed)));
    };

    // Extract optional timestamp from before_marker
    let first_tok = before_marker.split_whitespace().next().unwrap_or("");
    let inner_ts = parse_iso_timestamp_secs(first_tok);
    let raw_ts_hint = if inner_ts.is_some() {
        Some(first_tok)
    } else {
        None
    };

    parse_hy2_event_fields(marker, &v, raw_ts_hint, inner_ts.or(journal_ts), trimmed)
}

fn parse_hy2_event_fields(
    msg: &str,
    v: &Value,
    raw_ts_hint: Option<&str>,
    fallback_ts: Option<i64>,
    raw_line: &str,
) -> LineParseOutcome {
    let event_kind = match msg {
        "client connected" => "client_connected",
        "client disconnected" => "client_disconnected",
        "TCP request" => "tcp_request",
        "UDP request" => "udp_request",
        _ => return LineParseOutcome::IgnoredMeta,
    };

    let raw_id = match v.get("id").and_then(|x| x.as_str()) {
        Some(id) => id.trim().to_string(),
        None => {
            return LineParseOutcome::Error(format!(
                "hy2 {} missing 'id': {}",
                msg,
                truncate_err(raw_line)
            ));
        }
    };
    let addr = v
        .get("addr")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .unwrap_or("");
    let req_addr = v
        .get("reqAddr")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .unwrap_or("");

    let ts_from_json = v.get("ts").and_then(|x| {
        x.as_str()
            .and_then(parse_iso_timestamp_secs)
            .or_else(|| x.as_f64().map(|f| f as i64))
            .or_else(|| x.as_i64())
    });
    let connected_at = ts_from_json.or(fallback_ts).unwrap_or_else(|| Utc::now().timestamp());
    let raw_ts_key = raw_ts_hint
        .map(String::from)
        .or_else(|| v.get("ts").map(|x| x.to_string()))
        .unwrap_or_else(|| connected_at.to_string());

    let (transport, dest_host, dest_ip, dest_port) = if !req_addr.is_empty() {
        match parse_target_host_ip_port(req_addr) {
            Some((_, h, ip, p)) => (
                Some(if msg == "UDP request" { "udp" } else { "tcp" }.to_string()),
                h,
                ip,
                p,
            ),
            None => {
                return LineParseOutcome::Error(format!(
                    "hy2 {} invalid reqAddr '{}': {}",
                    msg,
                    req_addr,
                    truncate_err(raw_line)
                ));
            }
        }
    } else {
        (None, None, None, None)
    };

    let dedup_src = format!(
        "hysteria2|{}|{}|{}|{}|{}",
        raw_ts_key, event_kind, addr, req_addr, raw_id
    );
    let event_dedup_key = sha256_hex(&dedup_src);

    LineParseOutcome::Event(ParsedAccessEvent {
        connected_at,
        raw_identity: raw_id,
        inbound_tag: None,
        protocol: "hysteria2".to_string(),
        dest_host,
        dest_ip,
        dest_port,
        source_core: "hysteria2".to_string(),
        event_dedup_key,
        bytes_unavailable_reason: HY2_BYTES_UNAVAILABLE_REASON.to_string(),
        transport,
        event_kind: event_kind.to_string(),
        client_addr: if addr.is_empty() {
            None
        } else {
            Some(addr.to_string())
        },
    })
}

fn truncate_err(s: &str) -> String {
    s.chars().take(120).collect()
}

struct IdentityResolution {
    client_id: i64,
    user_id: i64,
    user_label: String,
    inbound_id: i64,
    inbound_tag: String,
    unknown: bool,
}

fn resolve_access_identity(
    conn: &Connection,
    protocol: &str,
    raw_id: &str,
    log_inbound_tag: Option<&str>,
) -> Result<IdentityResolution, String> {
    let trimmed_id = raw_id.trim();

    let (mut client_id, mut user_id, mut resolved_ib_id) = (0i64, 0i64, 0i64);
    let mut unknown = false;

    if trimmed_id.is_empty() {
        unknown = true;
    } else {
        // 1. Exact lookup in core_identity_aliases (never fuzzy!)
        let alias_row: Option<(i64, i64, i64, i64)> = conn
            .query_row(
                "SELECT client_id, user_id, inbound_id, conflict_flagged
                 FROM core_identity_aliases
                 WHERE protocol = ?1 AND alias = ?2",
                params![protocol, trimmed_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;

        if let Some((cid, uid, iid, conflict)) = alias_row {
            if conflict != 0 {
                // B01.2 / B07.3: Conflicting legacy alias MUST NOT be guessed!
                unknown = true;
            } else {
                client_id = cid;
                user_id = uid;
                resolved_ib_id = iid;
            }
        } else if protocol == "vless-reality" && trimmed_id.contains("@ib") {
            let (base_core, ib_part) = trimmed_id.rsplit_once("@ib").unwrap();
            let parsed_iid = ib_part.parse::<i64>().unwrap_or(0);
            let client_row: Option<(i64, i64)> = conn
                .query_row(
                    "SELECT id, user_id FROM clients WHERE protocol = 'vless-reality' AND core_identity = ?1",
                    params![base_core],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| e.to_string())?;
            if let Some((cid, uid)) = client_row {
                client_id = cid;
                user_id = uid;
                resolved_ib_id = parsed_iid;
            } else {
                let tomb_row: Option<(i64, i64)> = conn
                    .query_row(
                        "SELECT entity_id, user_id FROM identity_tombstones
                         WHERE entity_type = 'client' AND protocol = 'vless-reality' AND core_identity = ?1",
                        params![base_core],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()
                    .map_err(|e| e.to_string())?;
                if let Some((cid, uid)) = tomb_row {
                    client_id = cid;
                    user_id = uid;
                    resolved_ib_id = parsed_iid;
                } else {
                    unknown = true;
                }
            }
        } else {
            // 2. Exact lookup in clients.core_identity (includes tombstoned deleted clients)
            let client_row: Option<(i64, i64)> = conn
                .query_row(
                    "SELECT id, user_id FROM clients WHERE protocol = ?1 AND core_identity = ?2",
                    params![protocol, trimmed_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| e.to_string())?;
            if let Some((cid, uid)) = client_row {
                client_id = cid;
                user_id = uid;
            } else {
                // 3. Tombstone exact lookup
                let tomb_row: Option<(i64, i64)> = conn
                    .query_row(
                        "SELECT entity_id, user_id FROM identity_tombstones
                         WHERE entity_type = 'client' AND protocol = ?1 AND core_identity = ?2",
                        params![protocol, trimmed_id],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()
                    .map_err(|e| e.to_string())?;
                if let Some((cid, uid)) = tomb_row {
                    client_id = cid;
                    user_id = uid;
                } else {
                    // 4. Legacy users.core_id exact lookup (NEVER users.name or LIKE!)
                    let legacy_uid: Option<i64> = conn
                        .query_row(
                            "SELECT id FROM users WHERE core_id = ?1",
                            params![trimmed_id],
                            |r| r.get(0),
                        )
                        .optional()
                        .map_err(|e| e.to_string())?;
                    if let Some(uid) = legacy_uid {
                        user_id = uid;
                    } else {
                        unknown = true;
                    }
                }
            }
        }
    }

    let user_label = if unknown {
        client_id = 0;
        user_id = 0;
        format!("unknown:{}", trimmed_id)
    } else if user_id > 0 {
        let live_name: Option<String> = conn
            .query_row("SELECT name FROM users WHERE id = ?1", params![user_id], |r| {
                r.get(0)
            })
            .optional()
            .map_err(|e| e.to_string())?;
        if let Some(n) = live_name {
            n
        } else {
            let tomb_name: Option<String> = conn
                .query_row(
                    "SELECT label FROM identity_tombstones WHERE entity_type = 'user' AND entity_id = ?1",
                    params![user_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| e.to_string())?;
            tomb_name.unwrap_or_else(|| format!("deleted#{}", user_id))
        }
    } else {
        trimmed_id.to_string()
    };

    // Resolve inbound_id and inbound_tag
    let (inbound_id, inbound_tag) = if resolved_ib_id > 0 {
        let tag_opt: Option<String> = conn
            .query_row(
                "SELECT tag FROM inbounds WHERE id = ?1",
                params![resolved_ib_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let tag = match tag_opt {
            Some(t) => t,
            None => log_inbound_tag
                .map(String::from)
                .or_else(|| {
                    conn.query_row(
                        "SELECT label FROM identity_tombstones WHERE entity_type = 'inbound' AND entity_id = ?1",
                        params![resolved_ib_id],
                        |r| r.get(0),
                    )
                    .optional()
                    .ok()
                    .flatten()
                })
                .unwrap_or_else(|| format!("inbound-{}", resolved_ib_id)),
        };
        (resolved_ib_id, tag)
    } else if let Some(tag) = log_inbound_tag.filter(|s| !s.is_empty()) {
        let iid: i64 = conn
            .query_row("SELECT id FROM inbounds WHERE tag = ?1", params![tag], |r| {
                r.get(0)
            })
            .optional()
            .map_err(|e| e.to_string())?
            .unwrap_or(0);
        (iid, tag.to_string())
    } else if protocol == "hysteria2" {
        let mut stmt = conn
            .prepare("SELECT id, tag FROM inbounds WHERE protocol = 'hysteria2' ORDER BY id ASC")
            .map_err(|e| e.to_string())?;
        let rows: Vec<(i64, String)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(|e| e.to_string())?
            .filter_map(Result::ok)
            .collect();
        if rows.len() == 1 {
            (rows[0].0, rows[0].1.clone())
        } else {
            (0, "unavailable".to_string())
        }
    } else {
        (0, "unavailable".to_string())
    };

    Ok(IdentityResolution {
        client_id,
        user_id,
        user_label,
        inbound_id,
        inbound_tag,
        unknown,
    })
}

fn ingest_parsed_lines_in_db(
    db: &Database,
    cursor_source: &str,
    source_instance: &str,
    lines: &[&str],
    is_xray: bool,
    tz_offset_secs: i32,
    now_ts: i64,
    latency_ms: u64,
    preserve_existing_cursor_if_none: bool,
) -> Result<AccessIngestReport, String> {
    let mut events = Vec::new();
    let mut ignored_internal = 0usize;
    let mut parse_errors = 0usize;
    let mut first_parse_err: Option<String> = None;
    let mut next_cursor: Option<String> = None;

    for &line in lines {
        let outcome = if is_xray {
            parse_xray_line(line, tz_offset_secs)
        } else {
            parse_hysteria_line(line)
        };
        match outcome {
            LineParseOutcome::Event(ev) => events.push(ev),
            LineParseOutcome::Cursor(c) => next_cursor = Some(c),
            LineParseOutcome::IgnoredInternal => ignored_internal += 1,
            LineParseOutcome::IgnoredMeta => {}
            LineParseOutcome::Error(err) => {
                parse_errors += 1;
                if first_parse_err.is_none() {
                    first_parse_err = Some(err);
                }
            }
        }
    }

    let mut inserted = 0usize;
    let mut duplicates_ignored = 0usize;
    let mut unknown_identity_events = 0usize;

    db.with_conn(|conn| {
        let tx = conn
            .transaction()
            .map_err(|e| format!("begin access ingest tx failed: {}", e))?;

        for ev in &events {
            let res = resolve_access_identity(
                &tx,
                &ev.protocol,
                &ev.raw_identity,
                ev.inbound_tag.as_deref(),
            )?;
            if res.unknown {
                unknown_identity_events += 1;
            }

            let day_key = business_day_key(ev.connected_at, tz_offset_secs);
            let dest_host_str = ev.dest_host.as_deref().unwrap_or("unavailable");
            let dest_ip_str = ev.dest_ip.as_deref().unwrap_or("unavailable");
            let dest_port_val = ev.dest_port.unwrap_or(0) as i64;

            let mut unavailable = vec![
                "up_bytes".to_string(),
                "down_bytes".to_string(),
                "classification_basis".to_string(),
                "classification_version".to_string(),
            ];
            if res.inbound_tag == "unavailable" {
                unavailable.push("inbound_tag".to_string());
            }
            if ev.dest_host.is_none() {
                unavailable.push("dest_host".to_string());
            }
            if ev.dest_ip.is_none() {
                unavailable.push("dest_ip".to_string());
            }
            if ev.dest_port.is_none() {
                unavailable.push("dest_port".to_string());
            }

            let avail_json = json!({
                "unavailable": unavailable,
                "event": ev.event_kind,
                "transport": ev.transport,
                "client_addr": ev.client_addr
            })
            .to_string();

            let changed = tx
                .execute(
                    "INSERT OR IGNORE INTO access_details (
                        connected_at, day_key, user_id, user_label, inbound_tag, protocol,
                        dest_host, dest_ip, dest_port, up_bytes, down_bytes,
                        app_category, classification_basis, classification_version,
                        source_core, field_availability_json,
                        client_id, inbound_id, source_instance, event_dedup_key,
                        parser_version, collected_at, bytes_unavailable_reason
                     ) VALUES (
                        ?1, ?2, ?3, ?4, ?5, ?6,
                        ?7, ?8, ?9, 0, 0,
                        'unknown', 'unavailable', 'unavailable',
                        ?10, ?11,
                        ?12, ?13, ?14, ?15,
                        ?16, ?17, ?18
                     )",
                    params![
                        ev.connected_at,
                        day_key,
                        res.user_id,
                        res.user_label,
                        res.inbound_tag,
                        ev.protocol,
                        dest_host_str,
                        dest_ip_str,
                        dest_port_val,
                        ev.source_core,
                        avail_json,
                        res.client_id,
                        res.inbound_id,
                        source_instance,
                        ev.event_dedup_key,
                        ACCESS_PARSER_VERSION,
                        now_ts,
                        ev.bytes_unavailable_reason,
                    ],
                )
                .map_err(|e| format!("insert access_details failed: {}", e))?;

            if changed > 0 {
                inserted += 1;
            } else {
                duplicates_ignored += 1;
            }
        }

        // Update cursor & gap tracking atomically in same tx
        let prev_cursor: Option<(String, i64, i64)> = tx
            .query_row(
                "SELECT cursor_value, gap_since, last_success_at FROM access_collector_cursors WHERE source = ?1",
                params![cursor_source],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;

        let final_cursor = match (&next_cursor, &prev_cursor) {
            (Some(nc), _) => nc.clone(),
            (None, Some((old, _, _))) if preserve_existing_cursor_if_none => old.clone(),
            _ => String::new(),
        };

        let mut gap_recorded = false;
        if parse_errors > 0 {
            let gap_since = prev_cursor
                .as_ref()
                .map(|(_, gs, _)| if *gs > 0 { *gs } else { now_ts })
                .unwrap_or(now_ts);
            let last_ckpt = prev_cursor.as_ref().map(|(_, _, ls)| *ls).unwrap_or(0);
            let err_msg = first_parse_err
                .clone()
                .unwrap_or_else(|| "parse error in access log".to_string());
            let has_open_gap: bool = tx
                .query_row(
                    "SELECT 1 FROM collector_gaps WHERE source = ?1 AND ended_at = 0 LIMIT 1",
                    params![cursor_source],
                    |_| Ok(true),
                )
                .optional()
                .map_err(|e| e.to_string())?
                .unwrap_or(false);
            if !has_open_gap {
                tx.execute(
                    "INSERT INTO collector_gaps (source, started_at, ended_at, reason, last_checkpoint_at)
                     VALUES (?1, ?2, 0, ?3, ?4)",
                    params![
                        cursor_source,
                        now_ts,
                        format!("PARSE_ERROR ({} lines): {}", parse_errors, err_msg),
                        last_ckpt
                    ],
                )
                .map_err(|e| e.to_string())?;
            }
            gap_recorded = true;
            tx.execute(
                "INSERT INTO access_collector_cursors
                    (source, source_instance, cursor_value, parser_version, last_started_at, last_success_at,
                     latency_ms, status, gap_since, error_code, error_message, events_ingested, parse_errors)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'degraded', ?8, 'PARSE_ERROR', ?9, ?10, ?11)
                 ON CONFLICT(source) DO UPDATE SET
                    source_instance = excluded.source_instance,
                    cursor_value = excluded.cursor_value,
                    parser_version = excluded.parser_version,
                    last_started_at = excluded.last_started_at,
                    last_success_at = CASE WHEN ?12 > 0 THEN excluded.last_success_at ELSE access_collector_cursors.last_success_at END,
                    latency_ms = excluded.latency_ms,
                    status = 'degraded',
                    gap_since = CASE WHEN access_collector_cursors.gap_since > 0 THEN access_collector_cursors.gap_since ELSE excluded.gap_since END,
                    error_code = 'PARSE_ERROR',
                    error_message = excluded.error_message,
                    events_ingested = access_collector_cursors.events_ingested + excluded.events_ingested,
                    parse_errors = access_collector_cursors.parse_errors + excluded.parse_errors",
                params![
                    cursor_source,
                    source_instance,
                    final_cursor,
                    ACCESS_PARSER_VERSION,
                    now_ts,
                    if inserted > 0 { now_ts } else { last_ckpt },
                    latency_ms as i64,
                    gap_since,
                    err_msg,
                    inserted as i64,
                    parse_errors as i64,
                    inserted as i64,
                ],
            )
            .map_err(|e| e.to_string())?;
        } else {
            tx.execute(
                "UPDATE collector_gaps SET ended_at = ?1 WHERE source = ?2 AND ended_at = 0",
                params![now_ts, cursor_source],
            )
            .map_err(|e| e.to_string())?;
            tx.execute(
                "INSERT INTO access_collector_cursors
                    (source, source_instance, cursor_value, parser_version, last_started_at, last_success_at,
                     latency_ms, status, gap_since, error_code, error_message, events_ingested, parse_errors)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?5, ?6, 'ok', 0, '', '', ?7, 0)
                 ON CONFLICT(source) DO UPDATE SET
                    source_instance = excluded.source_instance,
                    cursor_value = excluded.cursor_value,
                    parser_version = excluded.parser_version,
                    last_started_at = excluded.last_started_at,
                    last_success_at = excluded.last_success_at,
                    latency_ms = excluded.latency_ms,
                    status = 'ok',
                    gap_since = 0,
                    error_code = '',
                    error_message = '',
                    events_ingested = access_collector_cursors.events_ingested + excluded.events_ingested",
                params![
                    cursor_source,
                    source_instance,
                    final_cursor,
                    ACCESS_PARSER_VERSION,
                    now_ts,
                    latency_ms as i64,
                    inserted as i64,
                ],
            )
            .map_err(|e| e.to_string())?;
            let _ = tx.execute(
                "UPDATE collector_gaps SET ended_at = ?1 WHERE source = ?2 AND ended_at = 0",
                params![now_ts, cursor_source],
            );
        }

        tx.commit().map_err(|e| format!("commit access ingest tx failed: {}", e))?;
        Ok(AccessIngestReport {
            source: cursor_source.to_string(),
            inserted,
            duplicates_ignored,
            ignored_internal,
            parse_errors,
            unknown_identity_events,
            gap_recorded,
            next_cursor,
        })
    })
}

fn record_access_source_gap(
    db: &Database,
    cursor_source: &str,
    source_instance: &str,
    status: &str,
    error_code: &str,
    reason: &str,
    clear_cursor: bool,
    now_ts: i64,
    latency_ms: u64,
) -> Result<(), String> {
    db.with_conn(|conn| {
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        let prev: Option<(String, i64, i64)> = tx
            .query_row(
                "SELECT cursor_value, gap_since, last_success_at FROM access_collector_cursors WHERE source = ?1",
                params![cursor_source],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;

        let next_cursor = if clear_cursor {
            String::new()
        } else {
            prev.as_ref().map(|(c, _, _)| c.clone()).unwrap_or_default()
        };
        let gap_since = prev
            .as_ref()
            .map(|(_, gs, _)| if *gs > 0 { *gs } else { now_ts })
            .unwrap_or(now_ts);
        let last_ok = prev.as_ref().map(|(_, _, ls)| *ls).unwrap_or(0);

        let has_open_gap: bool = tx
            .query_row(
                "SELECT 1 FROM collector_gaps WHERE source = ?1 AND ended_at = 0 AND reason = ?2 LIMIT 1",
                params![cursor_source, reason],
                |_| Ok(true),
            )
            .optional()
            .map_err(|e| e.to_string())?
            .unwrap_or(false);
        if !has_open_gap {
            tx.execute(
                "INSERT INTO collector_gaps (source, started_at, ended_at, reason, last_checkpoint_at)
                 VALUES (?1, ?2, 0, ?3, ?4)",
                params![cursor_source, now_ts, reason, last_ok],
            )
            .map_err(|e| e.to_string())?;
        }

        tx.execute(
            "INSERT INTO access_collector_cursors
                (source, source_instance, cursor_value, parser_version, last_started_at, last_success_at,
                 latency_ms, status, gap_since, error_code, error_message, events_ingested, parse_errors)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?7, ?8, ?9, ?10, 0, 0)
             ON CONFLICT(source) DO UPDATE SET
                source_instance = excluded.source_instance,
                cursor_value = excluded.cursor_value,
                last_started_at = excluded.last_started_at,
                latency_ms = excluded.latency_ms,
                status = excluded.status,
                gap_since = CASE WHEN access_collector_cursors.gap_since > 0 THEN access_collector_cursors.gap_since ELSE excluded.gap_since END,
                error_code = excluded.error_code,
                error_message = excluded.error_message",
            params![
                cursor_source,
                source_instance,
                next_cursor,
                ACCESS_PARSER_VERSION,
                now_ts,
                latency_ms as i64,
                status,
                gap_since,
                error_code,
                reason,
            ],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(())
    })
}

pub fn ingest_xray_lines(
    db: &Database,
    lines: &[&str],
    source_instance: &str,
    tz_offset_secs: i32,
    now_ts: i64,
) -> Result<AccessIngestReport, String> {
    ingest_parsed_lines_in_db(
        db,
        XRAY_ACCESS_SOURCE,
        source_instance,
        lines,
        true,
        tz_offset_secs,
        now_ts,
        0,
        true,
    )
}

pub fn ingest_hysteria_lines(
    db: &Database,
    lines: &[&str],
    source_instance: &str,
    tz_offset_secs: i32,
    now_ts: i64,
) -> Result<AccessIngestReport, String> {
    ingest_parsed_lines_in_db(
        db,
        HY2_ACCESS_SOURCE,
        source_instance,
        lines,
        false,
        tz_offset_secs,
        now_ts,
        0,
        true,
    )
}

fn file_identity_key(meta: &std::fs::Metadata) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        format!("{}:{}", meta.dev(), meta.ino())
    }
    #[cfg(not(unix))]
    {
        let created = meta
            .created()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        format!("win:{}", created)
    }
}

/// File-based incremental collector supporting rotation and truncation gap detection (B07.2/B07.3).
/// Stores `<file_id>@<byte_offset>` in `access_collector_cursors`.
pub fn collect_from_log_file(
    db: &Database,
    is_xray: bool,
    path: &Path,
    tz_offset_secs: i32,
    now_ts: i64,
) -> Result<AccessIngestReport, String> {
    let cursor_source = if is_xray {
        XRAY_ACCESS_SOURCE
    } else {
        HY2_ACCESS_SOURCE
    };
    let source_instance = format!("file:{}", path.display());
    let t0 = Instant::now();

    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) => {
            let reason = format!("LOG_FILE_UNREACHABLE: {} ({})", path.display(), e);
            record_access_source_gap(
                db,
                cursor_source,
                &source_instance,
                "degraded",
                "SOURCE_UNREACHABLE",
                &reason,
                false,
                now_ts,
                t0.elapsed().as_millis() as u64,
            )?;
            return Err(reason);
        }
    };

    let cur_fid = file_identity_key(&meta);
    let file_len = meta.len();

    let stored_cursor: String = db
        .with_conn(|conn| {
            Ok(conn
                .query_row(
                    "SELECT cursor_value FROM access_collector_cursors WHERE source = ?1",
                    params![cursor_source],
                    |r| r.get::<_, String>(0),
                )
                .optional()
                .map_err(|e| e.to_string())?
                .unwrap_or_default())
        })?;

    let mut start_offset: u64 = 0;
    let mut rotation_or_truncation_reason: Option<(&'static str, String)> = None;

    if let Some((prev_fid, prev_off_str)) = stored_cursor.rsplit_once('@') {
        if let Ok(prev_off) = prev_off_str.parse::<u64>() {
            if prev_fid != cur_fid {
                rotation_or_truncation_reason = Some((
                    "LOG_ROTATED",
                    format!(
                        "LOG_ROTATED: file identity changed from {} to {} (prev_offset={})",
                        prev_fid, cur_fid, prev_off
                    ),
                ));
                start_offset = 0;
            } else if file_len < prev_off {
                rotation_or_truncation_reason = Some((
                    "LOG_TRUNCATED",
                    format!(
                        "LOG_TRUNCATED: file size {} < stored offset {}",
                        file_len, prev_off
                    ),
                ));
                start_offset = 0;
            } else {
                start_offset = prev_off;
            }
        }
    }

    if let Some((code, ref reason)) = rotation_or_truncation_reason {
        let _ = record_access_source_gap(
            db,
            cursor_source,
            &source_instance,
            "gap",
            code,
            reason,
            false,
            now_ts,
            t0.elapsed().as_millis() as u64,
        );
    }

    let mut f = File::open(path).map_err(|e| format!("open {} failed: {}", path.display(), e))?;
    f.seek(SeekFrom::Start(start_offset))
        .map_err(|e| format!("seek {} failed: {}", path.display(), e))?;
    let mut reader = BufReader::new(f);
    let mut raw_lines = Vec::new();
    let mut line_buf = String::new();
    let mut new_offset = start_offset;
    loop {
        line_buf.clear();
        let n = reader
            .read_line(&mut line_buf)
            .map_err(|e| format!("read {} failed: {}", path.display(), e))?;
        if n == 0 {
            break;
        }
        // Only advance offset past complete newline-terminated lines (prevents partial line corruption)
        if line_buf.ends_with('\n') {
            new_offset += n as u64;
            raw_lines.push(line_buf.trim_end_matches(['\r', '\n']).to_string());
        } else {
            break;
        }
    }

    let refs: Vec<&str> = raw_lines.iter().map(String::as_str).collect();
    let mut report = ingest_parsed_lines_in_db(
        db,
        cursor_source,
        &source_instance,
        &refs,
        is_xray,
        tz_offset_secs,
        now_ts,
        t0.elapsed().as_millis() as u64,
        false,
    )?;

    let next_file_cursor = format!("{}@{}", cur_fid, new_offset);
    db.with_conn(|conn| {
        conn.execute(
            "UPDATE access_collector_cursors SET cursor_value = ?1 WHERE source = ?2",
            params![next_file_cursor, cursor_source],
        )
        .map_err(|e| e.to_string())?;
        // Preserve rotation/truncation gap history as closed if ingest succeeded cleanly without parse errors
        if rotation_or_truncation_reason.is_some() && report.parse_errors == 0 {
            report.gap_recorded = true;
        }
        Ok(())
    })?;
    report.next_cursor = Some(next_file_cursor);
    Ok(report)
}

pub(crate) type JournalOutputFuture =
    Pin<Box<dyn Future<Output = Result<(bool, String, String), String>> + Send>>;

async fn run_real_journalctl(unit: &str, cursor: Option<String>) -> Result<(bool, String, String), String> {
    let mut cmd = Command::new("journalctl");
    cmd.args(["-u", unit, "--show-cursor", "-o", "short-iso", "--no-pager"]);
    if let Some(ref c) = cursor {
        if !c.is_empty() {
            cmd.arg(format!("--after-cursor={}", c));
        } else {
            cmd.args(["-n", "200"]);
        }
    } else {
        cmd.args(["-n", "200"]);
    }
    let out = run_command_with_reap_timeout(
        cmd,
        Duration::from_millis(JOURNALCTL_TIMEOUT_MS),
        &format!("journalctl {}", unit),
    )
    .await?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

pub(crate) async fn collect_journald_source_once_with_runner<F>(
    db: &Database,
    is_xray: bool,
    unit: &str,
    tz_offset_secs: i32,
    now_ts: i64,
    mut runner: F,
) -> Result<AccessIngestReport, String>
where
    F: FnMut(Option<String>) -> JournalOutputFuture,
{
    let cursor_source = if is_xray {
        XRAY_ACCESS_SOURCE
    } else {
        HY2_ACCESS_SOURCE
    };
    let source_instance = format!("systemd:{}", unit);
    let t0 = Instant::now();

    let prev_cursor: Option<String> = db.with_conn(|conn| {
        Ok(conn
            .query_row(
                "SELECT cursor_value FROM access_collector_cursors WHERE source = ?1",
                params![cursor_source],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| e.to_string())?
            .filter(|s| !s.trim().is_empty()))
    })?;

    match runner(prev_cursor.clone()).await {
        Ok((true, stdout, _stderr)) => {
            let line_vec: Vec<&str> = stdout.lines().collect();
            ingest_parsed_lines_in_db(
                db,
                cursor_source,
                &source_instance,
                &line_vec,
                is_xray,
                tz_offset_secs,
                now_ts,
                t0.elapsed().as_millis() as u64,
                true,
            )
        }
        Ok((false, _stdout, stderr)) => {
            let err_trim = stderr.trim();
            let cursor_invalid = prev_cursor.is_some()
                && (err_trim.to_ascii_lowercase().contains("cursor")
                    || err_trim.to_ascii_lowercase().contains("failed to seek")
                    || err_trim.to_ascii_lowercase().contains("cannot assign"));
            let (code, msg) = if cursor_invalid {
                (
                    "CURSOR_INVALIDATED",
                    format!("journalctl cursor invalidated (will reset to -n 200): {}", err_trim),
                )
            } else {
                (
                    "JOURNALCTL_FAILED",
                    format!("journalctl -u {} exited non-zero: {}", unit, err_trim),
                )
            };
            record_access_source_gap(
                db,
                cursor_source,
                &source_instance,
                if cursor_invalid { "gap" } else { "degraded" },
                code,
                &msg,
                cursor_invalid,
                now_ts,
                t0.elapsed().as_millis() as u64,
            )?;
            Err(msg)
        }
        Err(err) => {
            let code = if err.contains("timed out") {
                "JOURNALCTL_TIMEOUT"
            } else {
                "JOURNALCTL_EXEC_ERROR"
            };
            record_access_source_gap(
                db,
                cursor_source,
                &source_instance,
                "degraded",
                code,
                &err,
                false,
                now_ts,
                t0.elapsed().as_millis() as u64,
            )?;
            Err(err)
        }
    }
}

pub fn get_access_collector_statuses(db: &Database) -> Result<Vec<AccessCollectorStatus>, String> {
    db.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT source, source_instance, cursor_value, parser_version,
                        last_started_at, last_success_at, latency_ms, status,
                        gap_since, error_code, error_message, events_ingested, parse_errors
                 FROM access_collector_cursors
                 ORDER BY source ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok(AccessCollectorStatus {
                    source: r.get(0)?,
                    source_instance: r.get(1)?,
                    cursor_value: r.get(2)?,
                    parser_version: r.get(3)?,
                    last_started_at: r.get(4)?,
                    last_success_at: r.get(5)?,
                    latency_ms: r.get::<_, i64>(6)?.max(0) as u64,
                    status: r.get(7)?,
                    gap_since: r.get(8)?,
                    error_code: r.get(9)?,
                    error_message: r.get(10)?,
                    events_ingested: r.get(11)?,
                    parse_errors: r.get(12)?,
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

/// Independent background access collector (default 5s interval, never blocks 3s stats loop).
#[allow(dead_code)]
pub fn spawn_access_collector(cfg: AppConfig, db: Database) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(ACCESS_COLLECTION_INTERVAL_SECS));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            if cfg.dry_run {
                continue;
            }
            let now = Utc::now().timestamp();
            let tz = cfg.business_tz_offset_secs;
            let db_x = db.clone();
            let db_h = db.clone();
            let (_, _) = tokio::join!(
                collect_journald_source_once_with_runner(
                    &db_x,
                    true,
                    "xray",
                    tz,
                    now,
                    |cursor| Box::pin(run_real_journalctl("xray", cursor)),
                ),
                collect_journald_source_once_with_runner(
                    &db_h,
                    false,
                    "hysteria-server",
                    tz,
                    now,
                    |cursor| Box::pin(run_real_journalctl("hysteria-server", cursor)),
                ),
            );
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{Inbound, User};
    use std::io::Write;
    use uuid::Uuid;

    fn seed_two_similar_users_and_clients(db: &Database) -> (i64, i64, i64, i64, i64, i64) {
        let ib_vless = db
            .create_inbound(&Inbound {
                id: 0,
                tag: "in-443-tcp".into(),
                remark: "VLESS".into(),
                protocol: "vless-reality".into(),
                listen: "0.0.0.0".into(),
                port: 443,
                enabled: true,
                settings_json: "{}".into(),
                total_up: 0,
                total_down: 0,
                version: 1,
            })
            .unwrap();
        let ib_hy2 = db
            .create_inbound(&Inbound {
                id: 0,
                tag: "in-443-udp".into(),
                remark: "HY2".into(),
                protocol: "hysteria2".into(),
                listen: "0.0.0.0".into(),
                port: 443,
                enabled: true,
                settings_json: "{}".into(),
                total_up: 0,
                total_down: 0,
                version: 1,
            })
            .unwrap();

        let uid_vless = db
            .create_user_with_inbounds_atomic(
                &User {
                    id: 0,
                    name: "vless".into(),
                    core_id: String::new(),
                    sub_token: "tok_vless_123456".into(),
                    vless_uuid: "11111111-1111-4111-8111-111111111111".into(),
                    vless_flow: "xtls-rprx-vision".into(),
                    hy2_password: "pw_vless".into(),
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
                },
                Some(&[ib_vless, ib_hy2]),
            )
            .unwrap();

        let uid_vless_vip = db
            .create_user_with_inbounds_atomic(
                &User {
                    id: 0,
                    name: "vless_vip".into(),
                    core_id: String::new(),
                    sub_token: "tok_vless_vip_12".into(),
                    vless_uuid: "22222222-2222-4222-8222-222222222222".into(),
                    vless_flow: "xtls-rprx-vision".into(),
                    hy2_password: "pw_vless_vip".into(),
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
                },
                Some(&[ib_vless, ib_hy2]),
            )
            .unwrap();

        let clients_v = db.list_clients_for_user(uid_vless, false).unwrap();
        let cid_vless = clients_v
            .iter()
            .find(|c| c.protocol == "vless-reality")
            .unwrap()
            .id;
        let cid_hy2 = clients_v
            .iter()
            .find(|c| c.protocol == "hysteria2")
            .unwrap()
            .id;
        (uid_vless, uid_vless_vip, ib_vless, ib_hy2, cid_vless, cid_hy2)
    }

    #[test]
    fn b07_xray_and_hy2_real_log_parsing_dedup_unknown_and_no_billing() {
        let db = Database::open(":memory:").unwrap();
        let (uid_vless, _uid_vip, ib_vless, ib_hy2, cid_vless, cid_hy2) =
            seed_two_similar_users_and_clients(&db);
        let c_vless = db.find_client_by_id(cid_vless).unwrap().unwrap();
        let c_hy2 = db.find_client_by_id(cid_hy2).unwrap().unwrap();

        // Register legacy alias "vless" so format `email: vless` maps cleanly while `vless_2` stays unknown
        db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO core_identity_aliases (protocol, alias, client_id, user_id, inbound_id, is_legacy, conflict_flagged, created_at)
                 VALUES ('vless-reality', 'vless', ?1, ?2, 0, 1, 0, 1)",
                params![cid_vless, uid_vless],
            ).map_err(|e| e.to_string())?;
            Ok(())
        }).unwrap();

        let xray_lines = [
            // Internal API call MUST be ignored
            "2026/11/26 03:28:27.100000 from 127.0.0.1:43210 accepted tcp:127.0.0.1:10085 [api -> api]",
            // Sample format 1: legacy email
            "2026/11/26 03:28:28.566678 from 198.51.100.24:52556 accepted tcp:fonts.gstatic.com:443 [in-443-tcp >> direct] email: vless",
            // Sample format 2: per-inbound core_identity@ibN with journald prefix
            &format!(
                "2026-11-26T03:28:29+0000 edge xray[123]: 2026/11/26 03:28:29.111222 from tcp:198.51.100.24:52557 accepted udp:203.0.113.44:443 [in-443-tcp >> direct] email: {}",
                c_vless.xray_inbound_email(ib_vless)
            ),
            // Unknown similar-looking identity MUST NOT fuzzy-match to `vless` or `vless_vip`!
            "2026/11/26 03:28:30.000001 from 198.51.100.77:55555 accepted tcp:evil.example:443 [in-443-tcp >> direct] email: vless_unknown_typo",
            "-- cursor: s=xraycur1",
        ];

        let rep1 = ingest_xray_lines(&db, &xray_lines, "systemd:xray", 8 * 3600, 1_764_127_710).unwrap();
        assert_eq!(rep1.ignored_internal, 1);
        assert_eq!(rep1.inserted, 3);
        assert_eq!(rep1.unknown_identity_events, 1);
        assert_eq!(rep1.parse_errors, 0);
        assert_eq!(rep1.next_cursor.as_deref(), Some("s=xraycur1"));

        // Replay exact same lines -> 0 duplicates inserted!
        let rep2 = ingest_xray_lines(&db, &xray_lines, "systemd:xray", 8 * 3600, 1_764_127_720).unwrap();
        assert_eq!(rep2.inserted, 0);
        assert_eq!(rep2.duplicates_ignored, 3);

        // HY2 real journald formats
        let hy2_lines = [
            &format!(
                "2026-11-26T03:28:31+0000 edge hysteria[555]: 2026-11-26T03:28:31Z\tINFO\tclient connected\t{{\"addr\": \"198.51.100.24:52556\", \"id\": \"{}\", \"tx\": 0}}",
                c_hy2.core_identity
            ),
            &format!(
                "2026-11-26T03:28:32Z INFO TCP request {{\"addr\": \"198.51.100.24:52556\", \"id\": \"{}\", \"reqAddr\": \"github.com:443\"}}",
                c_hy2.core_identity
            ),
            &format!(
                "2026-11-26T03:28:33Z INFO UDP request {{\"addr\": \"198.51.100.24:52556\", \"id\": \"{}\", \"reqAddr\": \"198.51.100.53:53\"}}",
                c_hy2.core_identity
            ),
            "2026-11-26T03:28:34Z INFO client disconnected {\"addr\": \"198.51.100.24:52556\", \"id\": \"unknown_hy2_user\", \"error\": \"EOF\"}",
            "-- cursor: s=hy2cur1",
        ];

        let hrep1 = ingest_hysteria_lines(&db, &hy2_lines, "systemd:hysteria-server", 8 * 3600, 1_764_127_730).unwrap();
        assert_eq!(hrep1.inserted, 4);
        assert_eq!(hrep1.unknown_identity_events, 1);
        assert_eq!(hrep1.next_cursor.as_deref(), Some("s=hy2cur1"));

        // Verify exact attribution + bytes_unavailable_reason + unknown row + zero billing impact
        db.with_conn(|conn| {
            let count: i64 = conn
                .query_row("SELECT COUNT(*) FROM access_details", [], |r| r.get(0))
                .unwrap();
            assert_eq!(count, 7);

            let (uid, cid, iid, host, reason): (i64, i64, i64, String, String) = conn
                .query_row(
                    "SELECT user_id, client_id, inbound_id, dest_host, bytes_unavailable_reason
                     FROM access_details WHERE dest_host = 'fonts.gstatic.com'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .unwrap();
            assert_eq!(uid, uid_vless);
            assert_eq!(cid, cid_vless);
            assert_eq!(iid, ib_vless);
            assert_eq!(host, "fonts.gstatic.com");
            assert_eq!(reason, XRAY_BYTES_UNAVAILABLE_REASON);

            let (u_unk, c_unk, lbl_unk): (i64, i64, String) = conn
                .query_row(
                    "SELECT user_id, client_id, user_label FROM access_details WHERE dest_host = 'evil.example'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .unwrap();
            assert_eq!(u_unk, 0);
            assert_eq!(c_unk, 0);
            assert_eq!(lbl_unk, "unknown:vless_unknown_typo");

            let (hy_uid, hy_cid, hy_iid, hy_reason): (i64, i64, i64, String) = conn
                .query_row(
                    "SELECT user_id, client_id, inbound_id, bytes_unavailable_reason
                     FROM access_details WHERE protocol = 'hysteria2' AND dest_host = 'github.com'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .unwrap();
            assert_eq!(hy_uid, uid_vless);
            assert_eq!(hy_cid, cid_hy2);
            assert_eq!(hy_iid, ib_hy2);
            assert_eq!(hy_reason, HY2_BYTES_UNAVAILABLE_REASON);
            Ok(())
        })
        .unwrap();

        // B07.5: Access events NEVER act as a second billing source!
        let u = db.find_user_by_id(uid_vless).unwrap().unwrap();
        assert_eq!(u.up_bytes, 0);
        assert_eq!(u.down_bytes, 0);
        let agg_cnt: i64 = db
            .with_conn(|c| Ok(c.query_row("SELECT COUNT(*) FROM traffic_agg_daily", [], |r| r.get(0)).unwrap()))
            .unwrap();
        assert_eq!(agg_cnt, 0);
    }

    #[tokio::test]
    async fn b07_bad_lines_rotation_truncation_and_cursor_invalidation_record_gaps() {
        let db = Database::open(":memory:").unwrap();
        let (_uid, _, ib_vless, _, cid_vless, _) = seed_two_similar_users_and_clients(&db);
        let c_vless = db.find_client_by_id(cid_vless).unwrap().unwrap();

        // 1. Bad lines mixed with valid lines -> valid lines ingested, parse_errors + collector_gaps recorded!
        let bad_and_good = [
            "CORRUPT GARBAGE LINE",
            "2026/11/26 03:28:28 from 198.51.100.77 accepted invalid_target [in-443-tcp >> direct]",
            &format!(
                "2026/11/26 03:28:28.566678 from 198.51.100.77:1111 accepted tcp:ok.example:443 [in-443-tcp >> direct] email: {}",
                c_vless.xray_inbound_email(ib_vless)
            ),
        ];
        let rep = ingest_xray_lines(&db, &bad_and_good, "file:test.log", 8 * 3600, 1_764_128_000).unwrap();
        assert_eq!(rep.inserted, 1);
        assert_eq!(rep.parse_errors, 2);
        assert!(rep.gap_recorded);
        let statuses = get_access_collector_statuses(&db).unwrap();
        let xs = statuses.iter().find(|s| s.source == XRAY_ACCESS_SOURCE).unwrap();
        assert_eq!(xs.status, "degraded");
        assert_eq!(xs.error_code, "PARSE_ERROR");
        assert_eq!(xs.parse_errors, 2);
        assert!(db.list_collector_gaps(10).unwrap().iter().any(|g| g.source == XRAY_ACCESS_SOURCE));

        // 2. Establish a valid journald cursor, then simulate cursor invalidation clearing stale cursor + gap, then recover on -n 200
        let _seed_res = collect_journald_source_once_with_runner(
            &db,
            true,
            "xray",
            8 * 3600,
            1_764_128_005,
            |_cur| {
                Box::pin(async {
                    Ok((true, "-- cursor: s=stale999\n".to_string(), String::new()))
                })
            },
        )
        .await
        .unwrap();
        let err_res = collect_journald_source_once_with_runner(
            &db,
            true,
            "xray",
            8 * 3600,
            1_764_128_010,
            |cur| {
                assert_eq!(cur.as_deref(), Some("s=stale999"));
                Box::pin(async {
                    Ok((false, String::new(), "Failed to seek to cursor: invalid".to_string()))
                })
            },
        )
        .await;
        assert!(err_res.is_err());
        let statuses2 = get_access_collector_statuses(&db).unwrap();
        let xs2 = statuses2.iter().find(|s| s.source == XRAY_ACCESS_SOURCE).unwrap();
        assert_eq!(xs2.error_code, "CURSOR_INVALIDATED");
        assert_eq!(xs2.cursor_value, "");

        // Recover with -n 200 (cursor=None) & replay old event + new event -> no duplicate!
        let rec_res = collect_journald_source_once_with_runner(
            &db,
            true,
            "xray",
            8 * 3600,
            1_764_128_020,
            |cur| {
                assert!(cur.is_none());
                let email = c_vless.xray_inbound_email(ib_vless);
                Box::pin(async move {
                    Ok((
                        true,
                        format!(
                            "2026/11/26 03:28:28.566678 from 1.2.3.4:1111 accepted tcp:ok.example:443 [in-443-tcp >> direct] email: {}\n2026/11/26 03:28:29.566678 from 1.2.3.4:2222 accepted tcp:new.example:443 [in-443-tcp >> direct] email: {}\n-- cursor: s=recovered1\n",
                            email, email
                        ),
                        String::new(),
                    ))
                })
            },
        )
        .await
        .unwrap();
        assert_eq!(rec_res.inserted, 1);
        assert_eq!(rec_res.duplicates_ignored, 1);
        assert_eq!(rec_res.next_cursor.as_deref(), Some("s=recovered1"));

        // 3. Log file truncation detection
        let dir = std::env::temp_dir().join(format!("np-ac-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let log_file = dir.join("xray_access.log");
        {
            let mut f = File::create(&log_file).unwrap();
            writeln!(
                f,
                "2026/11/26 04:00:00.100000 from 192.0.2.9:1001 accepted tcp:a.example:443 [in-443-tcp >> direct] email: {}",
                c_vless.xray_inbound_email(ib_vless)
            ).unwrap();
            writeln!(
                f,
                "2026/11/26 04:00:01.100000 from 192.0.2.9:1002 accepted tcp:b.example:443 [in-443-tcp >> direct] email: {}",
                c_vless.xray_inbound_email(ib_vless)
            ).unwrap();
        }
        let r_file1 = collect_from_log_file(&db, true, &log_file, 8 * 3600, 1_764_128_100).unwrap();
        assert_eq!(r_file1.inserted, 2);

        // Truncate file to smaller size -> detects LOG_TRUNCATED gap & ingests new shorter line!
        {
            let mut f = File::create(&log_file).unwrap();
            writeln!(
                f,
                "2026/11/26 04:05:00.100000 from 192.0.2.9:1003 accepted tcp:c.example:443 [in-443-tcp >> direct] email: {}",
                c_vless.xray_inbound_email(ib_vless)
            ).unwrap();
        }
        let r_file2 = collect_from_log_file(&db, true, &log_file, 8 * 3600, 1_764_128_200).unwrap();
        assert_eq!(r_file2.inserted, 1);
        assert!(r_file2.gap_recorded);
        assert!(db
            .list_collector_gaps(20)
            .unwrap()
            .iter()
            .any(|g| g.reason.contains("LOG_TRUNCATED")));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
