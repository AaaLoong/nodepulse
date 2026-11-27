use chrono::{FixedOffset, NaiveDate, TimeZone};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::IpAddr;
use std::path::Path;
use std::process::Command;
use uuid::Uuid;

use crate::config::AppConfig;
use crate::db::Inbound;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationError {
    pub code: String,
    pub field: String,
    pub message: String,
    pub conflict: bool,
}

impl ValidationError {
    pub fn bad_request(code: &str, field: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            field: field.to_string(),
            message: message.into(),
            conflict: false,
        }
    }

    pub fn conflict(code: &str, field: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            field: field.to_string(),
            message: message.into(),
            conflict: true,
        }
    }
}

pub fn is_valid_sub_token(token: &str) -> bool {
    let len = token.len();
    (8..=256).contains(&len)
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub fn validate_user_fields(
    name: &str,
    sub_token: &str,
    vless_uuid: &str,
    vless_flow: &str,
    hy2_password: &str,
    quota_bytes: i64,
    expire_at: i64,
    note: &str,
) -> Result<(), ValidationError> {
    let name_trimmed = name.trim();
    if name_trimmed.is_empty() {
        return Err(ValidationError::bad_request(
            "INVALID_USER_NAME",
            "name",
            "用户名不能为空",
        ));
    }
    if name_trimmed.chars().count() > 64 {
        return Err(ValidationError::bad_request(
            "INVALID_USER_NAME",
            "name",
            "用户名长度不能超过 64 个字符",
        ));
    }
    if name_trimmed.chars().any(|c| c.is_control()) {
        return Err(ValidationError::bad_request(
            "INVALID_USER_NAME",
            "name",
            "用户名不能包含控制字符",
        ));
    }

    if !is_valid_sub_token(sub_token) {
        return Err(ValidationError::bad_request(
            "INVALID_SUB_TOKEN",
            "sub_token",
            "订阅 Token 仅允许 8-256 位字母、数字、下划线或连字符",
        ));
    }

    if Uuid::parse_str(vless_uuid).is_err() {
        return Err(ValidationError::bad_request(
            "INVALID_VLESS_UUID",
            "vless_uuid",
            "VLESS UUID 格式无效",
        ));
    }

    if !matches!(
        vless_flow,
        "" | "xtls-rprx-vision" | "xtls-rprx-vision-udp443"
    ) {
        return Err(ValidationError::bad_request(
            "INVALID_VLESS_FLOW",
            "vless_flow",
            "VLESS Flow 仅支持空值、xtls-rprx-vision 或 xtls-rprx-vision-udp443",
        ));
    }

    if hy2_password.is_empty()
        || hy2_password.len() > 128
        || hy2_password.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ValidationError::bad_request(
            "INVALID_HY2_PASSWORD",
            "hy2_password",
            "Hysteria2 密码需为 1-128 位非空白字符",
        ));
    }

    if quota_bytes < 0 {
        return Err(ValidationError::bad_request(
            "INVALID_QUOTA",
            "quota_bytes",
            "流量配额不能为负数",
        ));
    }

    if expire_at < 0 {
        return Err(ValidationError::bad_request(
            "INVALID_EXPIRE_AT",
            "expire_at",
            "到期时间戳不能为负数",
        ));
    }

    if note.chars().count() > 256 {
        return Err(ValidationError::bad_request(
            "INVALID_NOTE",
            "note",
            "备注长度不能超过 256 个字符",
        ));
    }

    Ok(())
}

/// Validate fields for an independent B13 client entity.
#[allow(clippy::too_many_arguments)]
pub fn validate_client_fields(
    name: &str,
    protocol: &str,
    vless_uuid: Option<&str>,
    vless_flow: Option<&str>,
    hy2_password: Option<&str>,
    sub_token: Option<&str>,
    expire_at: i64,
    note: &str,
) -> Result<(), ValidationError> {
    let name_trimmed = name.trim();
    if name_trimmed.is_empty()
        || name_trimmed.chars().count() > 64
        || name_trimmed.chars().any(|c| c.is_control())
    {
        return Err(ValidationError::bad_request(
            "INVALID_CLIENT_NAME",
            "name",
            "客户端名称需为 1-64 个有效字符且不含控制字符",
        ));
    }

    if !matches!(protocol, "vless-reality" | "hysteria2") {
        return Err(ValidationError::bad_request(
            "UNSUPPORTED_PROTOCOL",
            "protocol",
            "客户端协议仅支持 vless-reality 或 hysteria2",
        ));
    }

    if let Some(tok) = sub_token.map(str::trim).filter(|s| !s.is_empty()) {
        if !is_valid_sub_token(tok) {
            return Err(ValidationError::bad_request(
                "INVALID_SUB_TOKEN",
                "sub_token",
                "客户端订阅 Token 仅允许 8-256 位字母、数字、下划线或连字符",
            ));
        }
    }

    if protocol == "vless-reality" {
        if let Some(u) = vless_uuid.map(str::trim).filter(|s| !s.is_empty()) {
            if Uuid::parse_str(u).is_err() {
                return Err(ValidationError::bad_request(
                    "INVALID_VLESS_UUID",
                    "vless_uuid",
                    "VLESS UUID 格式无效",
                ));
            }
        }
        if let Some(flow) = vless_flow.map(str::trim) {
            if !matches!(
                flow,
                "" | "xtls-rprx-vision" | "xtls-rprx-vision-udp443"
            ) {
                return Err(ValidationError::bad_request(
                    "INVALID_VLESS_FLOW",
                    "vless_flow",
                    "VLESS Flow 仅支持空值、xtls-rprx-vision 或 xtls-rprx-vision-udp443",
                ));
            }
        }
    } else if let Some(pw) = hy2_password.map(str::trim).filter(|s| !s.is_empty()) {
        if pw.len() > 128 || pw.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(ValidationError::bad_request(
                "INVALID_HY2_PASSWORD",
                "hy2_password",
                "Hysteria2 密码需为 1-128 位非空白字符",
            ));
        }
    }

    if expire_at < 0 {
        return Err(ValidationError::bad_request(
            "INVALID_EXPIRE_AT",
            "expire_at",
            "客户端到期时间戳不能为负数",
        ));
    }

    if note.chars().count() > 256 {
        return Err(ValidationError::bad_request(
            "INVALID_NOTE",
            "note",
            "备注长度不能超过 256 个字符",
        ));
    }

    Ok(())
}

/// Validate inbound ID lists for B01 / B13 authorization requests: positive and unique.
pub fn validate_inbound_id_list(ids: &[i64]) -> Result<(), ValidationError> {
    let mut seen = std::collections::HashSet::with_capacity(ids.len());
    for &iid in ids {
        if iid <= 0 {
            return Err(ValidationError::bad_request(
                "INVALID_INBOUND_ID",
                "inbound_ids",
                format!("入站 ID {} 无效，必须为正整数", iid),
            ));
        }
        if !seen.insert(iid) {
            return Err(ValidationError::bad_request(
                "DUPLICATE_INBOUND_ID",
                "inbound_ids",
                format!("入站 ID {} 重复", iid),
            ));
        }
    }
    Ok(())
}

/// Normalize pagination query parameters with bounded defaults (B12.3).
pub fn normalize_pagination(
    limit: Option<usize>,
    offset: Option<usize>,
    default_limit: usize,
    max_limit: usize,
) -> (usize, usize) {
    let lim = limit.unwrap_or(default_limit).clamp(1, max_limit.max(1));
    let off = offset.unwrap_or(0);
    (lim, off)
}

/// Convert inclusive business date "YYYY-MM-DD" in Asia/Shanghai (UTC+8)
/// to cutoff timestamp = next day 00:00:00+08:00 in UTC seconds (SPEC USR-04).
pub fn parse_business_expire_date(date_str: &str, tz_offset_secs: i32) -> Result<i64, ValidationError> {
    let trimmed = date_str.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    let date = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d").map_err(|_| {
        ValidationError::bad_request(
            "INVALID_EXPIRE_DATE",
            "expire_date",
            "到期日期格式应为 YYYY-MM-DD",
        )
    })?;
    let next_day = date.succ_opt().ok_or_else(|| {
        ValidationError::bad_request("INVALID_EXPIRE_DATE", "expire_date", "到期日期超出范围")
    })?;
    let offset = FixedOffset::east_opt(tz_offset_secs).unwrap_or_else(|| FixedOffset::east_opt(8 * 3600).unwrap());
    let dt = offset
        .from_local_datetime(&next_day.and_hms_opt(0, 0, 0).unwrap())
        .single()
        .ok_or_else(|| {
            ValidationError::bad_request("INVALID_EXPIRE_DATE", "expire_date", "日期转换失败")
        })?;
    Ok(dt.timestamp())
}

pub fn business_day_key(ts: i64, tz_offset_secs: i32) -> String {
    let offset = FixedOffset::east_opt(tz_offset_secs)
        .unwrap_or_else(|| FixedOffset::east_opt(8 * 3600).unwrap());
    let dt = offset.timestamp_opt(ts, 0).single().unwrap_or_else(|| {
        offset.timestamp_opt(0, 0).unwrap()
    });
    dt.format("%Y-%m-%d").to_string()
}

pub fn business_month_key(ts: i64, tz_offset_secs: i32) -> String {
    let offset = FixedOffset::east_opt(tz_offset_secs)
        .unwrap_or_else(|| FixedOffset::east_opt(8 * 3600).unwrap());
    let dt = offset.timestamp_opt(ts, 0).single().unwrap_or_else(|| {
        offset.timestamp_opt(0, 0).unwrap()
    });
    dt.format("%Y-%m").to_string()
}

pub fn protocol_transport(protocol: &str) -> Option<&'static str> {
    match protocol {
        "vless-reality" => Some("tcp"),
        "hysteria2" => Some("udp"),
        _ => None,
    }
}

fn listens_overlap(a: &str, b: &str) -> bool {
    let na = a.trim();
    let nb = b.trim();
    if na == nb {
        return true;
    }
    let wildcard = |s: &str| s.is_empty() || s == "0.0.0.0" || s == "::";
    wildcard(na) || wildcard(nb)
}

pub fn validate_inbound(
    ib: &Inbound,
    existing: &[Inbound],
    cfg: &AppConfig,
    verify_system_deps: bool,
) -> Result<(), ValidationError> {
    let tag = ib.tag.trim();
    if tag.is_empty()
        || tag.len() > 64
        || !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(ValidationError::bad_request(
            "INVALID_INBOUND_TAG",
            "tag",
            "入站标签需为 1-64 位字母、数字、点、下划线或连字符",
        ));
    }

    if tag == "api" {
        return Err(ValidationError::bad_request(
            "RESERVED_INBOUND_TAG",
            "tag",
            "标签 'api' 为系统保留标签",
        ));
    }

    let remark = ib.remark.trim();
    if remark.is_empty() || remark.chars().count() > 64 || remark.chars().any(|c| c.is_control()) {
        return Err(ValidationError::bad_request(
            "INVALID_INBOUND_REMARK",
            "remark",
            "入站备注需为 1-64 个有效字符",
        ));
    }

    let Some(transport) = protocol_transport(&ib.protocol) else {
        return Err(ValidationError::bad_request(
            "UNSUPPORTED_PROTOCOL",
            "protocol",
            "仅支持 vless-reality 与 hysteria2 协议",
        ));
    };

    if ib.port == 0 {
        return Err(ValidationError::bad_request(
            "INVALID_PORT",
            "port",
            "端口必须在 1-65535 之间",
        ));
    }

    let listen = ib.listen.trim();
    if !listen.is_empty() && listen.parse::<IpAddr>().is_err() {
        return Err(ValidationError::bad_request(
            "INVALID_LISTEN",
            "listen",
            "监听地址必须为合法 IPv4 或 IPv6 地址",
        ));
    }

    // Check duplicate tag, HY2 single-instance cap, and transport port conflict
    for other in existing {
        if ib.id > 0 && other.id == ib.id {
            continue;
        }
        if other.tag == tag {
            return Err(ValidationError::conflict(
                "INBOUND_TAG_EXISTS",
                "tag",
                format!("入站标签 '{}' 已存在", tag),
            ));
        }
        if ib.protocol == "hysteria2" && other.protocol == "hysteria2" {
            return Err(ValidationError::conflict(
                "HY2_LIMIT_REACHED",
                "protocol",
                "首期单机最多支持 1 个 Hysteria2 入站，请编辑现有 Hysteria2 入站",
            ));
        }
        if ib.enabled
            && other.enabled
            && protocol_transport(&other.protocol) == Some(transport)
            && other.port == ib.port
            && listens_overlap(listen, &other.listen)
        {
            return Err(ValidationError::conflict(
                "PORT_CONFLICT",
                "port",
                format!(
                    "{}/{} 端口与现有入站 '{}' ({}) 冲突",
                    ib.port, transport, other.remark, other.tag
                ),
            ));
        }
    }

    let settings: Value = serde_json::from_str(&ib.settings_json).map_err(|_| {
        ValidationError::bad_request("INVALID_SETTINGS", "settings", "入站协议参数 JSON 无效")
    })?;

    if ib.protocol == "vless-reality" {
        let dest = settings.get("dest").and_then(|v| v.as_str()).unwrap_or("").trim();
        if dest.is_empty() || !dest.contains(':') {
            return Err(ValidationError::bad_request(
                "INVALID_REALITY_DEST",
                "settings.dest",
                "REALITY 回落目标 (dest) 不能为空且需包含 host:port",
            ));
        }
        let sni = settings
            .get("server_name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        if sni.is_empty() || sni.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(ValidationError::bad_request(
                "INVALID_SERVER_NAME",
                "settings.server_name",
                "REALITY SNI (server_name) 不能为空且不能包含空白字符",
            ));
        }
        let priv_key = settings
            .get("private_key")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        let pub_key = settings
            .get("public_key")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        if priv_key.is_empty() || pub_key.is_empty() {
            return Err(ValidationError::bad_request(
                "INVALID_REALITY_KEY",
                "settings.private_key",
                "REALITY 私钥和公钥均不能为空",
            ));
        }

        if let Some(sids) = settings.get("short_ids").and_then(|v| v.as_array()) {
            for sid_val in sids {
                let sid = sid_val.as_str().unwrap_or("");
                if sid.len() > 16
                    || sid.len() % 2 != 0
                    || !sid.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return Err(ValidationError::bad_request(
                        "INVALID_SHORT_ID",
                        "settings.short_ids",
                        format!("Short ID '{}' 必须为 0-16 位偶数长度十六进制字符串", sid),
                    ));
                }
            }
        }

        if verify_system_deps && !cfg.dry_run && Path::new(&cfg.xray_bin).exists() {
            verify_reality_keypair(&cfg.xray_bin, priv_key, pub_key)?;
        }
    } else if ib.protocol == "hysteria2" {
        crate::hy2_congestion::Hy2Congestion::parse(&settings)?;
        let cert_path = settings
            .get("cert_path")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&cfg.cert_fullchain_path);
        let key_path = settings
            .get("key_path")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&cfg.cert_privkey_path);

        if verify_system_deps && !cfg.dry_run {
            verify_tls_cert_and_key(cert_path, key_path)?;
        }
    }

    Ok(())
}

pub fn derive_reality_public_key(xray_bin: &str, private_key: &str) -> Result<String, String> {
    let out = Command::new(xray_bin)
        .args(["x25519", "-i", private_key])
        .output()
        .map_err(|e| format!("failed to execute xray x25519: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "xray x25519 failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed
            .strip_prefix("Password (PublicKey):")
            .or_else(|| trimmed.strip_prefix("Password:"))
            .or_else(|| trimmed.strip_prefix("Public key:"))
            .or_else(|| trimmed.strip_prefix("PublicKey:"))
        {
            let key = rest.trim();
            if !key.is_empty() {
                return Ok(key.to_string());
            }
        }
    }
    Err("unable to parse derived public key from xray x25519 output".to_string())
}

pub fn generate_reality_keypair(xray_bin: &str) -> Result<(String, String), String> {
    let out = Command::new(xray_bin)
        .args(["x25519"])
        .output()
        .map_err(|e| format!("failed to execute xray x25519: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "xray x25519 failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut priv_k = String::new();
    let mut pub_k = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed
            .strip_prefix("PrivateKey:")
            .or_else(|| trimmed.strip_prefix("Private key:"))
        {
            priv_k = rest.trim().to_string();
        } else if let Some(rest) = trimmed
            .strip_prefix("Password (PublicKey):")
            .or_else(|| trimmed.strip_prefix("Password:"))
            .or_else(|| trimmed.strip_prefix("Public key:"))
            .or_else(|| trimmed.strip_prefix("PublicKey:"))
        {
            pub_k = rest.trim().to_string();
        }
    }
    if priv_k.is_empty() || pub_k.is_empty() {
        return Err("unable to parse xray x25519 keypair output".to_string());
    }
    Ok((priv_k, pub_k))
}

fn verify_reality_keypair(xray_bin: &str, priv_key: &str, pub_key: &str) -> Result<(), ValidationError> {
    let derived = derive_reality_public_key(xray_bin, priv_key).map_err(|e| {
        ValidationError::bad_request(
            "INVALID_REALITY_KEY",
            "settings.private_key",
            format!("REALITY 私钥无效: {}", e),
        )
    })?;
    if derived != pub_key {
        return Err(ValidationError::bad_request(
            "REALITY_KEYPAIR_MISMATCH",
            "settings.public_key",
            "REALITY 公钥与私钥派生结果不一致",
        ));
    }
    Ok(())
}

pub fn verify_tls_cert_and_key(cert_path: &str, key_path: &str) -> Result<(), ValidationError> {
    let cert_bytes = std::fs::read_to_string(cert_path).map_err(|e| {
        ValidationError::bad_request(
            "INVALID_CERT_PATH",
            "settings.cert_path",
            format!("无法读取 TLS 证书 {}: {}", cert_path, e),
        )
    })?;
    if !cert_bytes.contains("BEGIN CERTIFICATE") {
        return Err(ValidationError::bad_request(
            "INVALID_CERT_FORMAT",
            "settings.cert_path",
            "TLS 证书不是有效的 PEM 格式",
        ));
    }
    let key_bytes = std::fs::read_to_string(key_path).map_err(|e| {
        ValidationError::bad_request(
            "INVALID_KEY_PATH",
            "settings.key_path",
            format!("无法读取 TLS 私钥 {}: {}", key_path, e),
        )
    })?;
    if !key_bytes.contains("PRIVATE KEY") {
        return Err(ValidationError::bad_request(
            "INVALID_KEY_FORMAT",
            "settings.key_path",
            "TLS 私钥不是有效的 PEM 格式",
        ));
    }

    // Verify public key extracted from cert matches public key extracted from private key via openssl
    if let (Ok(cert_pub), Ok(key_pub)) = (
        Command::new("openssl")
            .args(["x509", "-in", cert_path, "-pubkey", "-noout"])
            .output(),
        Command::new("openssl")
            .args(["pkey", "-in", key_path, "-pubout"])
            .output(),
    ) {
        if !cert_pub.status.success() {
            return Err(ValidationError::bad_request(
                "INVALID_CERT_FORMAT",
                "settings.cert_path",
                format!(
                    "OpenSSL 校验证书失败: {}",
                    String::from_utf8_lossy(&cert_pub.stderr).trim()
                ),
            ));
        }
        if !key_pub.status.success() {
            return Err(ValidationError::bad_request(
                "INVALID_KEY_FORMAT",
                "settings.key_path",
                format!(
                    "OpenSSL 校验私钥失败: {}",
                    String::from_utf8_lossy(&key_pub.stderr).trim()
                ),
            ));
        }
        if cert_pub.stdout != key_pub.stdout {
            return Err(ValidationError::bad_request(
                "TLS_KEYPAIR_MISMATCH",
                "settings.key_path",
                "TLS 证书与私钥不匹配",
            ));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_shanghai_expire_date_semantics() {
        // 2026-11-25 inclusive -> cutoff at 2026-11-26 00:00:00+08:00 == 2026-11-25 16:00:00Z
        let ts = parse_business_expire_date("2026-11-25", 8 * 3600).unwrap();
        let expected = chrono::DateTime::parse_from_rfc3339("2026-11-26T00:00:00+08:00")
            .unwrap()
            .timestamp();
        assert_eq!(ts, expected);
        assert_eq!(business_day_key(ts - 1, 8 * 3600), "2026-11-25");
        assert_eq!(business_day_key(ts, 8 * 3600), "2026-11-26");
    }

    #[test]
    fn test_sub_token_validation() {
        assert!(is_valid_sub_token("sample_sub_tok_12345"));
        assert!(is_valid_sub_token("aB12_cd-34"));
        assert!(!is_valid_sub_token("unusable/token"));
        assert!(!is_valid_sub_token("short"));
        assert!(!is_valid_sub_token("has space 12345"));
    }

    #[test]
    fn test_validate_client_fields_and_inbound_ids() {
        assert!(validate_client_fields(
            "MacBook-VLESS",
            "vless-reality",
            Some("11111111-2222-4333-8444-555555555555"),
            Some("xtls-rprx-vision"),
            None,
            Some("client_tok_123456"),
            0,
            "primary laptop"
        )
        .is_ok());

        let bad_proto = validate_client_fields("c1", "trojan", None, None, None, None, 0, "");
        assert_eq!(bad_proto.unwrap_err().code, "UNSUPPORTED_PROTOCOL");

        let bad_uuid = validate_client_fields(
            "c1",
            "vless-reality",
            Some("not-a-uuid"),
            None,
            None,
            None,
            0,
            "",
        );
        assert_eq!(bad_uuid.unwrap_err().code, "INVALID_VLESS_UUID");

        let bad_hy2 = validate_client_fields(
            "c2",
            "hysteria2",
            None,
            None,
            Some("has space"),
            None,
            0,
            "",
        );
        assert_eq!(bad_hy2.unwrap_err().code, "INVALID_HY2_PASSWORD");

        assert!(validate_inbound_id_list(&[1, 2, 5]).is_ok());
        assert_eq!(
            validate_inbound_id_list(&[1, 0]).unwrap_err().code,
            "INVALID_INBOUND_ID"
        );
        assert_eq!(
            validate_inbound_id_list(&[1, -3]).unwrap_err().code,
            "INVALID_INBOUND_ID"
        );
        assert_eq!(
            validate_inbound_id_list(&[2, 2]).unwrap_err().code,
            "DUPLICATE_INBOUND_ID"
        );

        assert_eq!(normalize_pagination(None, None, 50, 200), (50, 0));
        assert_eq!(normalize_pagination(Some(0), Some(10), 50, 200), (1, 10));
        assert_eq!(normalize_pagination(Some(999), Some(5), 50, 200), (200, 5));
    }
}
