use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use axum::http::{HeaderMap, StatusCode};
use chrono::Utc;
use rand::{distributions::Alphanumeric, rngs::OsRng, Rng};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use crate::db::Database;

pub const SESSION_COOKIE: &str = "np_session";
/// B14 confirmed session policy: 15 minutes idle timeout, 8 hours absolute lifetime.
pub const SESSION_IDLE_TIMEOUT_SECS: i64 = 900;
pub const SESSION_ABSOLUTE_TTL_SECS: i64 = 28800;
/// Short-lived single-use reauthentication grant TTL (capped at remaining session lifetime).
pub const REAUTH_GRANT_TTL_SECS: i64 = 300;
/// Session policy version 2 = 900s idle / 28800s absolute (replaces legacy v1 7-day fixed).
pub const SESSION_POLICY_VERSION: i64 = 2;

pub fn hash_password(password: &str) -> Result<String, String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| format!("argon2 hash failed: {}", e))
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    let parsed = match PasswordHash::new(hash) {
        Ok(h) => h,
        Err(_) => return false,
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Cryptographically secure alphanumeric token via OsRng.
/// 24 chars of base62 gives ~142.9 bits of entropy (>= 128 bits per SPEC USR-01).
pub fn random_token(len: usize) -> String {
    OsRng
        .sample_iter(&Alphanumeric)
        .take(len)
        .map(char::from)
        .collect()
}

pub fn generate_sub_token() -> String {
    random_token(24)
}

pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

#[derive(Clone, Default)]
pub struct LoginRateLimiter {
    attempts: Arc<Mutex<HashMap<String, Vec<i64>>>>,
}

impl LoginRateLimiter {
    /// Allow max 8 failed attempts per IP within 10 minutes
    pub fn check_blocked(&self, ip: &str) -> bool {
        let mut map = self.attempts.lock().unwrap();
        let now = Utc::now().timestamp();
        let entry = map.entry(ip.to_string()).or_default();
        entry.retain(|&ts| now - ts < 600);
        entry.len() >= 8
    }

    pub fn record_failure(&self, ip: &str) {
        let mut map = self.attempts.lock().unwrap();
        let now = Utc::now().timestamp();
        let entry = map.entry(ip.to_string()).or_default();
        entry.retain(|&ts| now - ts < 600);
        entry.push(now);
    }

    pub fn clear(&self, ip: &str) {
        let mut map = self.attempts.lock().unwrap();
        map.remove(ip);
    }
}

pub fn issue_session(db: &Database, username: &str) -> Result<String, String> {
    issue_session_with_meta(db, username, "", "").map(|(raw, _)| raw)
}

pub fn issue_session_with_meta(
    db: &Database,
    username: &str,
    client_ip: &str,
    user_agent: &str,
) -> Result<(String, String), String> {
    issue_session_at(db, username, client_ip, user_agent, Utc::now().timestamp())
}

pub fn issue_session_at(
    db: &Database,
    username: &str,
    client_ip: &str,
    user_agent: &str,
    now_ts: i64,
) -> Result<(String, String), String> {
    let raw = random_token(48);
    let hash = sha256_hex(&raw);
    let session_id = hash[..16].to_string();
    let absolute_expires = now_ts + SESSION_ABSOLUTE_TTL_SECS;
    db.create_session_v2_at(
        &hash,
        &session_id,
        username,
        now_ts,
        absolute_expires,
        client_ip,
        user_agent,
    )?;
    Ok((raw, session_id))
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ValidatedSession {
    pub session_id: String,
    pub token_hash: String,
    pub username: String,
    pub issued_at: i64,
    pub absolute_expires_at: i64,
    pub last_user_activity_at: i64,
    pub idle_expires_at: i64,
    pub effective_expires_at: i64,
    pub policy_version: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionAuthError {
    Missing,
    Revoked,
    IdleExpired,
    AbsoluteExpired,
    ClockAnomaly,
    DbError(String),
}

impl SessionAuthError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Missing => "UNAUTHORIZED",
            Self::Revoked => "SESSION_REVOKED",
            Self::IdleExpired => "SESSION_IDLE_EXPIRED",
            Self::AbsoluteExpired => "SESSION_ABSOLUTE_EXPIRED",
            Self::ClockAnomaly => "SESSION_CLOCK_ANOMALY",
            Self::DbError(_) => "SESSION_ERROR",
        }
    }

    pub fn message(&self) -> &'static str {
        match self {
            Self::Missing => "未登录或会话无效，请重新登录",
            Self::Revoked => "会话已退出或已撤销，请重新登录",
            Self::IdleExpired => "会话空闲超过 15 分钟已自动退出，请重新登录",
            Self::AbsoluteExpired => "会话已超过 8 小时绝对有效期，请重新登录",
            Self::ClockAnomaly => "检测到服务器时钟异常，请重新登录",
            Self::DbError(_) => "会话校验失败",
        }
    }
}

pub fn extract_cookie(cookie_header: Option<&str>, name: &str) -> Option<String> {
    let header = cookie_header?;
    for part in header.split(';') {
        let kv = part.trim();
        if let Some((k, v)) = kv.split_once('=') {
            if k.trim() == name {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

pub fn verify_session_cookie_detailed_at(
    db: &Database,
    cookie_header: Option<&str>,
    now_ts: i64,
    update_last_seen: bool,
) -> Result<ValidatedSession, SessionAuthError> {
    let raw = extract_cookie(cookie_header, SESSION_COOKIE).ok_or(SessionAuthError::Missing)?;
    if raw.len() < 16 {
        return Err(SessionAuthError::Missing);
    }
    let hash = sha256_hex(&raw);
    db.validate_session_detailed_at(&hash, now_ts, update_last_seen)
}

pub fn verify_session_cookie_at(
    db: &Database,
    cookie_header: Option<&str>,
    now_ts: i64,
) -> Option<String> {
    verify_session_cookie_detailed_at(db, cookie_header, now_ts, true)
        .ok()
        .map(|s| s.username)
}

pub fn verify_session_cookie(db: &Database, cookie_header: Option<&str>) -> Option<String> {
    verify_session_cookie_at(db, cookie_header, Utc::now().timestamp())
}

pub fn current_session_hash(cookie_header: Option<&str>) -> Option<String> {
    let raw = extract_cookie(cookie_header, SESSION_COOKIE)?;
    if raw.len() < 16 {
        return None;
    }
    Some(sha256_hex(&raw))
}

/// Canonicalize a JSON value recursively (sorted object keys) for deterministic request digesting
/// used by B06 idempotency and B14 reauthentication grants.
pub fn canonical_json_hash(val: &serde_json::Value) -> String {
    fn write_canonical(v: &serde_json::Value, out: &mut String) {
        match v {
            serde_json::Value::Null => out.push_str("null"),
            serde_json::Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            serde_json::Value::Number(n) => out.push_str(&n.to_string()),
            serde_json::Value::String(s) => {
                out.push_str(&serde_json::to_string(s).unwrap_or_default());
            }
            serde_json::Value::Array(arr) => {
                out.push('[');
                for (i, item) in arr.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_canonical(item, out);
                }
                out.push(']');
            }
            serde_json::Value::Object(map) => {
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                out.push('{');
                for (i, k) in keys.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&serde_json::to_string(k).unwrap_or_default());
                    out.push(':');
                    write_canonical(&map[*k], out);
                }
                out.push('}');
            }
        }
    }
    let mut buf = String::new();
    write_canonical(val, &mut buf);
    sha256_hex(&buf)
}

/// Resolve client IP for login rate limiting (SPEC AUTH-01):
/// Forwarded headers are ONLY trusted when the direct TCP peer is in trusted_proxies.
pub fn resolve_client_ip(
    peer_ip: Option<IpAddr>,
    headers: &HeaderMap,
    trusted_proxies: &[String],
) -> String {
    let is_trusted_peer = match peer_ip {
        Some(ip) => {
            let ip_str = ip.to_string();
            ip.is_loopback() || trusted_proxies.iter().any(|p| p == &ip_str)
        }
        // In unit tests without ConnectInfo, default to trusting only if no peer was provided AND trusted_proxies includes loopback
        None => false,
    };

    if is_trusted_peer {
        if let Some(real) = headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return real.to_string();
        }
        if let Some(xff) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return xff.to_string();
        }
    }

    peer_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "direct-local".to_string())
}

fn extract_url_host_port(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let host_port = rest.split('/').next()?.trim();
    if host_port.is_empty() {
        None
    } else {
        Some(host_port.to_ascii_lowercase())
    }
}

fn strip_port(host_port: &str) -> &str {
    if host_port.starts_with('[') {
        host_port
            .split(']')
            .next()
            .map(|s| s.trim_start_matches('['))
            .unwrap_or(host_port)
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    }
}

/// Verify CSRF / Origin constraints on state-changing admin requests (SPEC AUTH-01).
pub fn verify_csrf_origin(
    headers: &HeaderMap,
    public_host: &str,
) -> Result<(), (StatusCode, &'static str, &'static str)> {
    if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        let sfs_low = sfs.trim().to_ascii_lowercase();
        if sfs_low == "cross-site" {
            return Err((
                StatusCode::FORBIDDEN,
                "CSRF_CROSS_SITE",
                "拒绝跨站写请求 (Sec-Fetch-Site: cross-site)",
            ));
        }
    }

    let req_host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase());

    let origin_matches = |candidate: &str| -> bool {
        let Some(cand_hp) = extract_url_host_port(candidate) else {
            return false;
        };
        if let Some(ref h) = req_host {
            if cand_hp == *h {
                return true;
            }
        }
        let cand_host = strip_port(&cand_hp);
        !public_host.is_empty() && cand_host.eq_ignore_ascii_case(public_host)
    };

    if let Some(origin) = headers.get("origin").and_then(|v| v.to_str().ok()) {
        if origin.trim() == "null" || !origin_matches(origin.trim()) {
            return Err((
                StatusCode::FORBIDDEN,
                "CSRF_ORIGIN_MISMATCH",
                "请求 Origin 与当前管理面板域名不匹配",
            ));
        }
    } else if let Some(referer) = headers.get("referer").and_then(|v| v.to_str().ok()) {
        if !origin_matches(referer.trim()) {
            return Err((
                StatusCode::FORBIDDEN,
                "CSRF_REFERER_MISMATCH",
                "请求 Referer 与当前管理面板域名不匹配",
            ));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn test_argon2_roundtrip() {
        let h = hash_password("SuperSecret!2026").unwrap();
        assert!(verify_password("SuperSecret!2026", &h));
        assert!(!verify_password("wrong-pass", &h));
    }

    #[test]
    fn test_rate_limiter() {
        let rl = LoginRateLimiter::default();
        assert!(!rl.check_blocked("192.0.2.1"));
        for _ in 0..8 {
            rl.record_failure("192.0.2.1");
        }
        assert!(rl.check_blocked("192.0.2.1"));
        assert!(!rl.check_blocked("192.0.2.2"));
        rl.clear("192.0.2.1");
        assert!(!rl.check_blocked("192.0.2.1"));
    }

    #[test]
    fn test_cookie_extract() {
        let hdr = Some("foo=bar; np_session=abc123xyz; theme=light");
        assert_eq!(extract_cookie(hdr, SESSION_COOKIE).as_deref(), Some("abc123xyz"));
    }

    #[test]
    fn test_untrusted_peer_cannot_spoof_forwarded_ip() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.9"));
        headers.insert("x-real-ip", HeaderValue::from_static("198.51.100.8"));
        let trusted = vec!["127.0.0.1".to_string()];

        // Untrusted remote peer -> ignores spoofed headers
        let remote: IpAddr = "203.0.113.5".parse().unwrap();
        assert_eq!(resolve_client_ip(Some(remote), &headers, &trusted), "203.0.113.5");

        // Trusted loopback proxy -> honors X-Real-IP
        let local: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(resolve_client_ip(Some(local), &headers, &trusted), "198.51.100.8");
    }

    #[test]
    fn test_csrf_origin_verification() {
        let mut h = HeaderMap::new();
        h.insert("host", HeaderValue::from_static("node.example.com:8443"));
        h.insert("origin", HeaderValue::from_static("https://evil.example.com"));
        assert!(verify_csrf_origin(&h, "node.example.com").is_err());

        h.insert("origin", HeaderValue::from_static("https://node.example.com:8443"));
        assert!(verify_csrf_origin(&h, "node.example.com").is_ok());

        let mut h2 = HeaderMap::new();
        h2.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert!(verify_csrf_origin(&h2, "node.example.com").is_err());
    }
}
