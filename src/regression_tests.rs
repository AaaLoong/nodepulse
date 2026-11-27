// Managed regression test suite verifying all F01-F15 fixes and M1 Spec v0.2 requirements.

use crate::{
    admin_api::{build_admin_router, AdminState},
    auth,
    collector::LiveTelemetry,
    config::AppConfig,
    cores::{self, ApplyCoordinator, MockServiceController},
    db::{Database, Inbound, TrafficBatchInput, TrafficPoint, User},
    policy::{self, Platform},
    sub_server::{build_sub_router, SubState},
};
use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use tower::ServiceExt;

fn sample_user() -> User {
    User {
        id: 0,
        name: "review-user".into(),
        core_id: "review-user".into(),
        sub_token: "review-token-123456".into(),
        vless_uuid: "11111111-2222-4333-8444-555555555555".into(),
        vless_flow: "xtls-rprx-vision".into(),
        hy2_password: "old-password".into(),
        enabled: true,
        up_bytes: 100,
        down_bytes: 200,
        quota_bytes: 10000,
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
    }
}

fn sample_inbound(protocol: &str, port: u16) -> Inbound {
    Inbound {
        id: 0,
        tag: format!("review-{protocol}-{port}"),
        remark: format!("review-{port}"),
        protocol: protocol.into(),
        listen: "127.0.0.1".into(),
        port,
        enabled: true,
        settings_json: json!({
            "dest": "127.0.0.1:45153",
            "server_name": "example.com",
            "private_key": "review-priv",
            "public_key": "review-pub",
            "short_ids": ["1234"],
            "stats_secret": "review"
        })
        .to_string(),
        total_up: 0,
        total_down: 0,
        version: 1,
    }
}

#[cfg(unix)]
fn make_mock_xray_bin(dir: &std::path::Path) -> String {
    use std::os::unix::fs::PermissionsExt;
    let p = dir.join("mock-xray.sh");
    std::fs::write(
        &p,
        "#!/bin/sh\nif [ \"$1\" = \"api\" ]; then\n  echo '{\"stat\":[]}'\nfi\nexit 0\n",
    )
    .unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p.to_string_lossy().into_owned()
}

fn isolated_test_config(dir: &std::path::Path) -> AppConfig {
    let mut cfg = AppConfig::default();
    cfg.data_dir = dir.to_string_lossy().into_owned();
    cfg.db_path = dir.join("test.db").to_string_lossy().into_owned();
    cfg.xray_config_path = dir.join("xray.json").to_string_lossy().into_owned();
    cfg.hysteria_config_path = dir.join("hy2.yaml").to_string_lossy().into_owned();
    cfg.xray_api_addr = "127.0.0.1:0".into();
    cfg.hysteria_stats_addr = "127.0.0.1:0".into();
    cfg.xray_bin = dir.join("missing-xray").to_string_lossy().into_owned();
    cfg.hysteria_bin = dir.join("missing-hy2").to_string_lossy().into_owned();
    cfg.cert_fullchain_path = dir.join("fullchain.pem").to_string_lossy().into_owned();
    cfg.cert_privkey_path = dir.join("privkey.pem").to_string_lossy().into_owned();
    cfg.raw_prefix = "/raw/".into();
    cfg.clash_prefix = "/clash/".into();
    cfg
}

fn router(cfg: AppConfig, db: Database) -> Router {
    build_admin_router(AdminState {
        cfg: Arc::new(cfg),
        db,
        telemetry: LiveTelemetry::default(),
        limiter: auth::LoginRateLimiter::default(),
        coordinator: ApplyCoordinator::with_controller(Arc::new(MockServiceController::new())),
    })
}

async fn request(
    app: Router,
    method: &str,
    path: &str,
    cookie: &str,
    body: Value,
) -> (StatusCode, Value) {
    let response = app
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header("content-type", "application/json")
                .header("cookie", cookie)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn cookie(db: &Database) -> String {
    format!("np_session={}", auth::issue_session(db, "admin").unwrap())
}

#[test]
fn hy2_congestion_renderer_and_stopped_semantics() {
    let mut cfg = AppConfig::default();
    cfg.self_ips = vec!["127.0.0.1".into()];
    let mut ib = sample_inbound("hysteria2", 24443);
    let mut user = sample_user();
    user.quota_bytes = 0;
    let legacy = cores::render_hysteria_config(&cfg, &[ib.clone()], &[user.clone()]).unwrap().unwrap();
    let legacy: serde_yaml::Value = serde_yaml::from_str(&legacy).unwrap();
    assert!(legacy["congestion"].is_null());
    assert!(cores::render_hysteria_config(&cfg, &[ib.clone()], &[]).unwrap().is_none());
    ib.settings_json = json!({"congestion_control":"brutal","brutal_up_mbps":5.4,"brutal_down_mbps":12.345678}).to_string();
    let yaml = cores::render_hysteria_config(&cfg, &[ib.clone()], &[user]).unwrap().unwrap();
    let doc: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap();
    assert_eq!(doc["bandwidth"]["up"], "12345678 bps");
    assert_eq!(doc["bandwidth"]["down"], "5400000 bps");
    assert_eq!(doc["auth"]["userpass"]["review-user"], "old-password");
    ib.settings_json = json!({"congestion_control":"invalid"}).to_string();
    assert!(cores::render_hysteria_config(&cfg, &[ib.clone()], &[]).is_err());
    ib.settings_json = "{".into();
    assert!(cores::render_hysteria_config(&cfg, &[ib], &[]).is_err());
}

#[tokio::test]
async fn hy2_congestion_api_roundtrip_validation_and_secret_preservation() {
    let dir = std::env::temp_dir().join(format!("np-hy2-congestion-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = isolated_test_config(&dir);
    cfg.dry_run = true;
    let db = Database::open(&cfg.db_path).unwrap();
    let app = router(cfg, db.clone());
    let auth_cookie = cookie(&db);
    let mut payload = json!({"tag":"test-hy2","remark":"test HY2","protocol":"hysteria2","listen":"127.0.0.1","port":24443,"enabled":true,
        "settings":{"stats_secret":"preserved-secret","custom_option":"preserved","congestion_control":"brutal","brutal_up_mbps":5.4,"brutal_down_mbps":12.345678}});
    let (status, body) = request(app.clone(), "POST", "/api/inbounds", &auth_cookie, payload.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let ib = db.list_inbounds().unwrap().remove(0);
    let path = format!("/api/inbounds/{}", ib.id);
    payload["version"] = json!(ib.version);
    payload["settings"]["stats_secret"] = json!("[REDACTED]");
    payload["settings"]["brutal_up_mbps"] = json!(0.5);
    let (status, body) = request(app.clone(), "PUT", &path, &auth_cookie, payload.clone()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "INVALID_HY2_BANDWIDTH");
    assert_eq!(db.list_inbounds().unwrap()[0].version, ib.version);
    payload["settings"]["brutal_up_mbps"] = json!(0);
    let (status, body) = request(app, "PUT", &path, &auth_cookie, payload).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let saved: Value = serde_json::from_str(&db.list_inbounds().unwrap()[0].settings_json).unwrap();
    assert_eq!(saved["stats_secret"], "preserved-secret");
    assert_eq!(saved["custom_option"], "preserved");
    assert_eq!(saved["brutal_up_mbps"], 0);
    assert_eq!(saved["brutal_down_mbps"], 12.345678);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// F04 FIXED: Duplicate POST /api/users returns 409 Conflict and preserves existing credentials & traffic.
#[tokio::test]
async fn fixed_f04_duplicate_create_returns_409_and_preserves_user() {
    let db = Database::open(":memory:").unwrap();
    db.create_user(&sample_user()).unwrap();
    let mut cfg = AppConfig::default();
    cfg.dry_run = true;
    let (status, body) = request(
        router(cfg, db.clone()),
        "POST",
        "/api/users",
        &cookie(&db),
        json!({"name":"review-user","quota_bytes":10000,"expire_at":0}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "USER_NAME_EXISTS");
    let users = db.list_users().unwrap();
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].used_bytes(), 300);
    assert_eq!(users[0].sub_token, "review-token-123456");
    assert_eq!(users[0].hy2_password, "old-password");
}

/// F11 FIXED: Changing password revokes all other sessions and issues a new cookie for caller.
#[tokio::test]
async fn fixed_f11_change_password_revokes_other_sessions() {
    let db = Database::open(":memory:").unwrap();
    db.set_setting(
        "admin_password_hash",
        &auth::hash_password("OldPassword123").unwrap(),
    )
    .unwrap();
    let current = cookie(&db);
    let other = cookie(&db);
    let mut cfg = AppConfig::default();
    cfg.dry_run = true;
    let app = router(cfg, db.clone());
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/password")
                .header("content-type", "application/json")
                .header("cookie", &current)
                .body(Body::from(
                    json!({"current_password":"OldPassword123","new_password":"NewPassword456"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    // Both old sessions revoked
    assert!(auth::verify_session_cookie(&db, Some(&other)).is_none());
    assert!(auth::verify_session_cookie(&db, Some(&current)).is_none());
    // Re-issued cookie in Set-Cookie is valid
    let set_cookie = resp
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap();
    let new_kv = set_cookie.split(';').next().unwrap();
    assert!(auth::verify_session_cookie(&db, Some(new_kv)).is_some());
}

/// F07 FIXED: Server explicitly rejects creating a second HY2 inbound with 409 Conflict.
#[tokio::test]
async fn fixed_f07_second_hy2_inbound_rejected_with_409() {
    let db = Database::open(":memory:").unwrap();
    db.create_inbound(&sample_inbound("hysteria2", 24443))
        .unwrap();
    let mut cfg = AppConfig::default();
    cfg.dry_run = true;
    let (status, body) = request(
        router(cfg, db.clone()),
        "POST",
        "/api/inbounds",
        &cookie(&db),
        json!({
            "tag": "review-hy2-2",
            "remark": "HY2-2",
            "protocol": "hysteria2",
            "listen": "0.0.0.0",
            "port": 24444,
            "enabled": true,
            "settings": {"server_name": "example.com", "stats_secret": "sec2"}
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "HY2_LIMIT_REACHED");
    assert_eq!(db.list_inbounds().unwrap().len(), 1);
}

/// F08 FIXED: Traffic attribution uses exact inbound tag, never duplicating across same-protocol inbounds.
#[test]
fn fixed_f08_inbound_traffic_attributed_strictly_by_tag() {
    let db = Database::open(":memory:").unwrap();
    db.create_inbound(&sample_inbound("vless-reality", 24443))
        .unwrap();
    db.create_inbound(&sample_inbound("vless-reality", 24444))
        .unwrap();
    db.add_inbound_traffic_by_tag("review-vless-reality-24443", 100, 200)
        .unwrap();
    let rows = db.list_inbounds().unwrap();
    assert_eq!(rows[0].total_up + rows[0].total_down, 300);
    assert_eq!(rows[1].total_up + rows[1].total_down, 0);
    assert_eq!(
        rows.iter().map(|i| i.total_up + i.total_down).sum::<i64>(),
        300
    );
}

/// F05 FIXED: Profile edits NEVER overwrite concurrent traffic increments, and optimistic locking detects stale edits.
#[test]
fn fixed_f05_user_profile_edit_preserves_interleaved_traffic() {
    let db = Database::open(":memory:").unwrap();
    db.create_user(&sample_user()).unwrap();
    let mut stale = db.list_users().unwrap().remove(0);
    db.add_user_traffic(stale.effective_core_id(), 50, 70).unwrap();
    stale.note = "metadata edit".into();
    db.upsert_user(&stale).unwrap();
    let fresh = db.list_users().unwrap().remove(0);
    assert_eq!(fresh.used_bytes(), 420);
    assert_eq!(fresh.note, "metadata edit");
}

/// F02 FIXED (Part 1): Failed config apply does NOT expose unapplied user in published subscriptions,
/// and returns explicit target_version vs applied_version status.
#[tokio::test]
async fn fixed_f02_failed_apply_records_pending_version_and_hides_from_subscription() {
    let dir = std::env::temp_dir().join(format!("np-fixed-f02-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let blocked = dir.join("blocked");
    std::fs::write(&blocked, "file prevents directory creation").unwrap();
    let mut cfg = isolated_test_config(&dir);
    cfg.xray_config_path = blocked.join("xray.json").to_string_lossy().into_owned();
    let db = Database::open(":memory:").unwrap();
    // Seed an already-applied baseline snapshot
    let applied_snap = json!({"version": 1, "inbounds": [], "users": []}).to_string();
    let v1 = db
        .create_config_version(&applied_snap, "h1", "", "applied", "init", "req-0")
        .unwrap();
    db.update_config_version_status(v1, "applied", "", true).unwrap();

    let (status, body) = request(
        router(cfg.clone(), db.clone()),
        "POST",
        "/api/users",
        &cookie(&db),
        json!({"name":"failed-change","sub_token":"failed_tok_12345","quota_bytes":100,"expire_at":0}),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body["code"], "CONFIG_APPLY_FAILED");
    assert!(body["target_version"].as_i64().unwrap() > body["applied_version"].as_i64().unwrap());

    // Subscription gateway serves ONLY applied snapshot -> unapplied user is NOT published (404)
    let sub_app = build_sub_router(SubState {
        cfg: Arc::new(cfg),
        db,
    });
    let sub_res = sub_app
        .oneshot(
            Request::builder()
                .uri("/raw/failed_tok_12345")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sub_res.status(), StatusCode::NOT_FOUND);
    std::fs::remove_dir_all(dir).unwrap();
}

/// F02 FIXED (Part 2): Second core write failure leaves first core's live config completely untouched!
#[cfg(unix)]
#[test]
fn fixed_f02_second_core_write_failure_preserves_first_config() {
    let dir = std::env::temp_dir().join(format!("np-fixed-f02b-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let old = dir.join("xray.json");
    std::fs::write(&old, "original config").unwrap();
    let blocked = dir.join("blocked");
    std::fs::write(&blocked, "file prevents directory creation").unwrap();
    let mut cfg = isolated_test_config(&dir);
    cfg.xray_bin = make_mock_xray_bin(&dir);
    cfg.xray_config_path = old.to_string_lossy().into_owned();
    cfg.hysteria_config_path = blocked.join("hy2.yaml").to_string_lossy().into_owned();
    let result = cores::apply_configs(
        &cfg,
        &[sample_inbound("hysteria2", 24443)],
        &[sample_user()],
        false,
    );
    assert!(result.is_err());
    assert_eq!(std::fs::read_to_string(&old).unwrap(), "original config");
    std::fs::remove_dir_all(dir).unwrap();
}

/// SUB-01 / D02 FIXED: Disabled user never receives credentials in subscription.
#[test]
fn fixed_disabled_user_denied_subscription_credentials() {
    let mut user = sample_user();
    user.enabled = false;
    let res = policy::render_subscription(
        Platform::Mihomo,
        &user,
        &[sample_inbound("vless-reality", 24443)],
        "example.com",
        false,
    );
    assert!(res.is_err());
}

/// F12 FIXED: Invalid subscription token with '/' is rejected with 400 Bad Request + field name.
#[tokio::test]
async fn fixed_f12_invalid_subscription_token_rejected_with_400() {
    let db = Database::open(":memory:").unwrap();
    let mut cfg = AppConfig::default();
    cfg.dry_run = true;
    let (status, body) = request(
        router(cfg, db.clone()),
        "POST",
        "/api/users",
        &cookie(&db),
        json!({"name":"bad-token","sub_token":"unusable/token","quota_bytes":0,"expire_at":0}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "INVALID_SUB_TOKEN");
    assert_eq!(body["field"], "sub_token");
    assert!(db.list_users().unwrap().is_empty());
}

/// F03 FIXED (Part 1): Collector retries failed revocation after failure clears (within 3s cadence!)
/// using an isolated MockServiceController so production systemd services are NEVER touched.
#[cfg(unix)]
#[tokio::test]
async fn fixed_f03_collector_retries_failed_revocation_after_recovery() {
    let dir = std::env::temp_dir().join(format!("np-fixed-f03a-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let blocked = dir.join("blocked");
    std::fs::write(&blocked, "blocked").unwrap();
    let config_file = blocked.join("xray.json");
    let mut cfg = isolated_test_config(&dir);
    cfg.xray_config_path = config_file.to_string_lossy().into_owned();
    cfg.xray_bin = make_mock_xray_bin(&dir);
    let db = Database::open(":memory:").unwrap();
    db.create_user(&sample_user()).unwrap();
    let mock_ctl = Arc::new(MockServiceController::new());
    let coord = ApplyCoordinator::with_controller(mock_ctl.clone());
    crate::collector::spawn_collector(cfg.clone(), db.clone(), LiveTelemetry::default(), coord.clone());
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;

    // Disable user while config dir is still blocked
    let mut user = db.list_users().unwrap().remove(0);
    user.enabled = false;
    db.upsert_user(&user).unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(3600)).await;
    assert!(!config_file.exists());
    assert_eq!(mock_ctl.restart_count("xray"), 0);

    // Unblock config dir -> collector retries automatically on next cycle!
    std::fs::remove_file(&blocked).unwrap();
    std::fs::create_dir(&blocked).unwrap();
    // Wait up to 9s for backoff retry
    let mut written = false;
    for _ in 0..18 {
        if config_file.exists() {
            written = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    assert!(written, "collector must retry and write updated config after recovery");
    let content = std::fs::read_to_string(&config_file).unwrap();
    assert!(!content.contains("review-user"));
    assert!(
        mock_ctl.restart_count("xray") >= 1,
        "isolated MockServiceController must receive xray restart instead of host systemd"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

/// F03 FIXED (Part 2): Collector startup immediately reconciles stale active config with expired user
/// using an isolated MockServiceController (zero production systemd calls).
#[cfg(unix)]
#[tokio::test]
async fn fixed_f03_collector_startup_reconciles_stale_expired_configuration() {
    let dir = std::env::temp_dir().join(format!("np-fixed-f03b-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let config_file = dir.join("xray.json");
    std::fs::write(&config_file, "stale active credentials").unwrap();
    let mut cfg = isolated_test_config(&dir);
    cfg.xray_config_path = config_file.to_string_lossy().into_owned();
    cfg.xray_bin = make_mock_xray_bin(&dir);
    let db = Database::open(":memory:").unwrap();
    let mut user = sample_user();
    user.expire_at = 1; // already expired during downtime
    db.create_user(&user).unwrap();
    let mock_ctl = Arc::new(MockServiceController::new());
    crate::collector::spawn_collector(
        cfg,
        db,
        LiveTelemetry::default(),
        ApplyCoordinator::with_controller(mock_ctl.clone()),
    );
    tokio::time::sleep(std::time::Duration::from_millis(800)).await;
    let updated = std::fs::read_to_string(&config_file).unwrap();
    assert_ne!(updated, "stale active credentials");
    assert!(!updated.contains("review-user"));
    assert!(mock_ctl.restart_count("xray") >= 1);
    std::fs::remove_dir_all(dir).unwrap();
}

/// F06 FIXED: Atomic config replace strictly maintains 0600 permissions even under default umask!
#[cfg(unix)]
#[test]
fn fixed_f06_atomic_config_replace_preserves_0600_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("np-fixed-f06-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let config_file = dir.join("xray.json");
    std::fs::write(&config_file, "old").unwrap();
    std::fs::set_permissions(&config_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut cfg = isolated_test_config(&dir);
    cfg.xray_config_path = config_file.to_string_lossy().into_owned();
    cfg.xray_bin = make_mock_xray_bin(&dir);
    cores::apply_configs(&cfg, &[], &[], false).unwrap();
    let mode = std::fs::metadata(config_file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    std::fs::remove_dir_all(dir).unwrap();
}

/// F14 / CFG-03 FIXED: Editing non-core metadata (note / sub_token) does NOT restart cores!
#[cfg(unix)]
#[tokio::test]
async fn fixed_f14_metadata_edit_does_not_restart_cores() {
    let dir = std::env::temp_dir().join(format!("np-fixed-f14-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = isolated_test_config(&dir);
    cfg.xray_bin = make_mock_xray_bin(&dir);

    let db = Database::open(":memory:").unwrap();
    db.create_inbound(&sample_inbound("vless-reality", 24443)).unwrap();
    let uid = db.create_user(&sample_user()).unwrap();

    let mock_ctl = Arc::new(MockServiceController::new());
    let coord = ApplyCoordinator::with_controller(mock_ctl.clone());
    let first = coord
        .apply_from_db(&cfg, &db, "init", "r1", false, true)
        .await;
    assert!(first.ok);

    // Now edit note & sub_token (no core config fields changed)
    let mut u = db.find_user_by_id(uid).unwrap().unwrap();
    u.note = "updated note".into();
    u.sub_token = "new_sub_token_98765432".into();
    db.upsert_user(&u).unwrap();

    let second = coord
        .apply_from_db(&cfg, &db, "meta-edit", "r2", true, false)
        .await;
    assert!(second.ok);
    assert!(!second.xray_changed);
    assert!(!second.hy2_changed);
    assert!(!second.xray_restarted);
    assert!(!second.hy2_restarted);
    assert_eq!(mock_ctl.total_restarts(), 0);
    std::fs::remove_dir_all(dir).unwrap();
}

/// F15 / TRA-02 FIXED: Time bucket accumulates across boundary and continues after restart without overwriting!
#[test]
fn fixed_f15_time_bucket_accumulates_across_restarts_and_boundaries() {
    let db = Database::open(":memory:").unwrap();
    let b1 = 1_795_593_600; // exact 300s boundary
    let b2 = b1 + 300;
    db.record_traffic_sample(&TrafficPoint {
        ts: b1,
        up_bps: 100.0,
        down_bps: 200.0,
        up_delta: 500,
        down_delta: 1000,
        proxy_up_bps: 80.0,
        proxy_down_bps: 160.0,
        gap: false,
    })
    .unwrap();
    // Simulate process restart writing another increment into the SAME bucket b1
    db.record_traffic_sample(&TrafficPoint {
        ts: b1,
        up_bps: 120.0,
        down_bps: 240.0,
        up_delta: 300,
        down_delta: 700,
        proxy_up_bps: 90.0,
        proxy_down_bps: 180.0,
        gap: false,
    })
    .unwrap();
    // Cross into bucket b2: first delta in b2 MUST NOT be dropped
    db.record_traffic_sample(&TrafficPoint {
        ts: b2,
        up_bps: 50.0,
        down_bps: 60.0,
        up_delta: 111,
        down_delta: 222,
        proxy_up_bps: 50.0,
        proxy_down_bps: 60.0,
        gap: false,
    })
    .unwrap();

    let pts = db.list_traffic_samples(b1).unwrap();
    assert_eq!(pts.len(), 2);
    assert_eq!(pts[0].up_delta, 800);
    assert_eq!(pts[0].down_delta, 1700);
    assert_eq!(pts[1].up_delta, 111);
    assert_eq!(pts[1].down_delta, 222);
}

/// TRA-01 FIXED: Checkpoint delta + idempotent batch commit + counter reset handling + permanent daily/monthly agg.
#[test]
fn fixed_tra01_idempotent_checkpoint_ledger_and_permanent_agg() {
    let db = Database::open(":memory:").unwrap();
    db.create_inbound(&sample_inbound("vless-reality", 24443)).unwrap();
    db.create_user(&sample_user()).unwrap();

    let mut users1 = HashMap::new();
    users1.insert("review-user".to_string(), (1000, 2000));
    let mut ibs1 = HashMap::new();
    ibs1.insert("review-vless-reality-24443".to_string(), (1000, 2000));

    let batch1 = TrafficBatchInput {
        batch_id: "b-1".into(),
        source: "xray".into(),
        protocol: "vless-reality".into(),
        core_generation: "pid1:100".into(),
        now_ts: 1_795_593_900,
        tz_offset_secs: 8 * 3600,
        user_readings: users1,
        inbound_readings: ibs1,
        cumulative: true,
        default_inbound_tag: Some("review-vless-reality-24443".into()),
    };
    let r1 = db.commit_traffic_batch(&batch1).unwrap();
    assert!(!r1.already_committed);
    assert_eq!((r1.total_user_up, r1.total_user_down), (1000, 2000));

    // Replaying identical batch_id is strictly idempotent
    let r1_dup = db.commit_traffic_batch(&batch1).unwrap();
    assert!(r1_dup.already_committed);

    // Next cumulative reading in same generation computes exact delta (1500-1000=500, 3200-2000=1200)
    let mut users2 = HashMap::new();
    users2.insert("review-user".to_string(), (1500, 3200));
    let mut ibs2 = HashMap::new();
    ibs2.insert("review-vless-reality-24443".to_string(), (1500, 3200));
    let r2 = db
        .commit_traffic_batch(&TrafficBatchInput {
            batch_id: "b-2".into(),
            user_readings: users2,
            inbound_readings: ibs2,
            ..batch1.clone()
        })
        .unwrap();
    assert_eq!((r2.total_user_up, r2.total_user_down), (500, 1200));

    // Core restart (new core_generation, counter starts from 400/600) adds 400/600 cleanly
    let mut users3 = HashMap::new();
    users3.insert("review-user".to_string(), (400, 600));
    let mut ibs3 = HashMap::new();
    ibs3.insert("review-vless-reality-24443".to_string(), (400, 600));
    let r3 = db
        .commit_traffic_batch(&TrafficBatchInput {
            batch_id: "b-3".into(),
            core_generation: "pid2:200".into(),
            user_readings: users3,
            inbound_readings: ibs3,
            ..batch1
        })
        .unwrap();
    assert_eq!((r3.total_user_up, r3.total_user_down), (400, 600));
    assert!(r3.counter_resets >= 1);

    // Final user total = initial (100,200) + (1000,2000) + (500,1200) + (400,600) = (2000, 4000)
    let u = db.list_users().unwrap().remove(0);
    assert_eq!((u.up_bytes, u.down_bytes), (2000, 4000));
    let ib = db.list_inbounds().unwrap().remove(0);
    assert_eq!((ib.total_up, ib.total_down), (1900, 3800));
}

/// F10 / UI-01 FIXED: Frontend has ZERO inline onclick attributes (all dynamic actions use delegated listeners).
#[test]
fn fixed_f10_no_inline_onclick_handlers_in_ui() {
    let html = include_str!("../web/index.html");
    assert!(
        !html.to_ascii_lowercase().contains("onclick="),
        "web/index.html must not contain any inline onclick= handlers"
    );
}

/// F13 / USR-04 FIXED: Asia/Shanghai expire_date cutoff & exact timestamp preservation on metadata edits.
#[tokio::test]
async fn fixed_f13_shanghai_expire_date_and_roundtrip_preservation() {
    let db = Database::open(":memory:").unwrap();
    let mut cfg = AppConfig::default();
    cfg.dry_run = true;
    let ck = cookie(&db);

    let (st, created) = request(
        router(cfg.clone(), db.clone()),
        "POST",
        "/api/users",
        &ck,
        json!({
            "name": "O'Brien\"<script>",
            "quota_bytes": 1000,
            "expire_date": "2026-11-25"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let uid = created["id"].as_i64().unwrap();
    let u = db.find_user_by_id(uid).unwrap().unwrap();
    let expected_cutoff = chrono::DateTime::parse_from_rfc3339("2026-11-26T00:00:00+08:00")
        .unwrap()
        .timestamp();
    assert_eq!(u.expire_at, expected_cutoff);

    // Update note only without sending expire_date -> exact expire_at preserved, version incremented
    let (st2, _) = request(
        router(cfg.clone(), db.clone()),
        "PUT",
        &format!("/api/users/{}", uid),
        &ck,
        json!({
            "name": "O'Brien\"<script>",
            "quota_bytes": 1000,
            "note": "edited",
            "version": 1
        }),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    let u2 = db.find_user_by_id(uid).unwrap().unwrap();
    assert_eq!(u2.expire_at, expected_cutoff);
    assert_eq!(u2.version, 2);

    // Stale version edit returns 409 Conflict
    let (st3, b3) = request(
        router(cfg, db.clone()),
        "PUT",
        &format!("/api/users/{}", uid),
        &ck,
        json!({
            "name": "O'Brien\"<script>",
            "quota_bytes": 2000,
            "version": 1
        }),
    )
    .await;
    assert_eq!(st3, StatusCode::CONFLICT);
    assert_eq!(b3["code"], "VERSION_CONFLICT");
}

/// AUTH-01 FIXED: Cross-origin write requests are rejected with 403 Forbidden.
#[tokio::test]
async fn fixed_auth01_csrf_cross_origin_write_rejected() {
    let db = Database::open(":memory:").unwrap();
    let mut cfg = AppConfig::default();
    cfg.dry_run = true;
    cfg.public_host = "node.example.com".into();
    let app = router(cfg, db.clone());
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/users")
                .header("content-type", "application/json")
                .header("host", "node.example.com:8443")
                .header("origin", "https://attacker.example")
                .header("cookie", cookie(&db))
                .body(Body::from(r#"{"name":"csrf-user","quota_bytes":0,"expire_at":0}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

/// USR-02-A: Separate VLESS-only, HY2-only, and dual-protocol user authorizations share same source of truth.
#[tokio::test]
async fn m2_usr02_separate_inbound_grants_and_shared_quota() {
    let db = Database::open(":memory:").unwrap();
    let mut cfg = AppConfig::default();
    cfg.dry_run = true;
    cfg.raw_prefix = "/raw/".into();
    cfg.clash_prefix = "/clash/".into();

    let vless_id = db.create_inbound(&sample_inbound("vless-reality", 24443)).unwrap();
    let hy2_id = db.create_inbound(&sample_inbound("hysteria2", 24444)).unwrap();
    let ck = cookie(&db);

    let (s1, b1) = request(
        router(cfg.clone(), db.clone()),
        "POST",
        "/api/users",
        &ck,
        json!({"name":"only-vless","sub_token":"tok_only_vless_123","quota_bytes":1000,"expire_at":0,"inbound_ids":[vless_id]}),
    )
    .await;
    assert_eq!(s1, StatusCode::CREATED);
    let u_vless_id = b1["id"].as_i64().unwrap();

    let (s2, b2) = request(
        router(cfg.clone(), db.clone()),
        "POST",
        "/api/users",
        &ck,
        json!({"name":"only-hy2","sub_token":"tok_only_hy2_12345","quota_bytes":1000,"expire_at":0,"inbound_ids":[hy2_id]}),
    )
    .await;
    assert_eq!(s2, StatusCode::CREATED);
    let u_hy2_id = b2["id"].as_i64().unwrap();

    let (s3, b3) = request(
        router(cfg.clone(), db.clone()),
        "POST",
        "/api/users",
        &ck,
        json!({"name":"both-proto","sub_token":"tok_both_proto_123","quota_bytes":1000,"expire_at":0,"inbound_ids":[vless_id, hy2_id]}),
    )
    .await;
    assert_eq!(s3, StatusCode::CREATED);
    let _u_both_id = b3["id"].as_i64().unwrap();

    let inbounds = db.list_inbounds().unwrap();
    let users = db.list_users().unwrap();
    let grants = db.list_all_grants().unwrap();

    // v0.3 B01: core_id is an immutable random identity (not mutable username)
    let u_vless_core = db.find_user_by_id(u_vless_id).unwrap().unwrap().effective_core_id().to_string();
    let u_hy2_core = db.find_user_by_id(u_hy2_id).unwrap().unwrap().effective_core_id().to_string();
    let u_both_core = db.find_user_by_id(_u_both_id).unwrap().unwrap().effective_core_id().to_string();
    assert_ne!(u_vless_core, "only-vless");
    assert_ne!(u_hy2_core, "only-hy2");

    let xray = cores::render_xray_config_with_grants(&cfg, &inbounds, &users, Some(&grants), &[]);
    let xray_emails: Vec<&str> = xray["inbounds"][1]["settings"]["clients"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["email"].as_str().unwrap())
        .collect();
    assert!(xray_emails.contains(&u_vless_core.as_str()));
    assert!(xray_emails.contains(&u_both_core.as_str()));
    assert!(!xray_emails.contains(&u_hy2_core.as_str()));
    assert_eq!(
        xray["inbounds"][1]["streamSettings"]["realitySettings"]["minClientVer"],
        "1.8.2"
    );

    let hy2 = cores::render_hysteria_config_with_grants(&cfg, &inbounds, &users, Some(&grants), &[])
        .unwrap().unwrap();
    assert!(hy2.contains(&format!("{}:", u_hy2_core)));
    assert!(hy2.contains(&format!("{}:", u_both_core)));
    assert!(!hy2.contains(&format!("{}:", u_vless_core)));

    // Subscription nodes match exact grants with stable names
    let sub_app = build_sub_router(SubState {
        cfg: Arc::new(cfg.clone()),
        db: db.clone(),
    });
    let r_v = sub_app
        .clone()
        .oneshot(Request::builder().uri("/clash/tok_only_vless_123").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r_v.status(), StatusCode::OK);
    let t_v = String::from_utf8_lossy(&r_v.into_body().collect().await.unwrap().to_bytes()).into_owned();
    assert!(t_v.contains("type: vless"));
    assert!(!t_v.contains("type: hysteria2"));

    let r_h = sub_app
        .clone()
        .oneshot(Request::builder().uri("/clash/tok_only_hy2_12345").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r_h.status(), StatusCode::OK);
    let t_h = String::from_utf8_lossy(&r_h.into_body().collect().await.unwrap().to_bytes()).into_owned();
    assert!(t_h.contains("type: hysteria2"));
    assert!(!t_h.contains("type: vless"));

    // Shared quota exhaustion revokes dual-protocol user across BOTH protocols & subscription returns 403
    db.add_user_traffic("both-proto", 600, 400).unwrap();
    let r_over = sub_app
        .oneshot(Request::builder().uri("/clash/tok_both_proto_123").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r_over.status(), StatusCode::FORBIDDEN);

    assert_eq!(db.get_user_inbound_ids(u_vless_id).unwrap(), vec![vless_id]);
    assert_eq!(db.get_user_inbound_ids(u_hy2_id).unwrap(), vec![hy2_id]);
}

/// USR-03-A: Manually disabled user renewed stays disabled; periodic reset zeroes cycle usage while keeping lifetime & idempotency.
#[tokio::test]
async fn m2_usr03_renew_disabled_stays_disabled_and_auto_reset() {
    let db = Database::open(":memory:").unwrap();
    let mut cfg = AppConfig::default();
    cfg.dry_run = true;
    let ck = cookie(&db);

    let (st, created) = request(
        router(cfg.clone(), db.clone()),
        "POST",
        "/api/users",
        &ck,
        json!({
            "name": "reset-user",
            "quota_bytes": 500,
            "expire_at": 1,
            "enabled": false,
            "auto_reset_enabled": true,
            "reset_day": 31
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let uid = created["id"].as_i64().unwrap();

    // Renewing a manually disabled user extends expiry but MUST keep enabled=false (SPEC D02)
    let (sr, br) = request(
        router(cfg.clone(), db.clone()),
        "POST",
        &format!("/api/users/{}/renew", uid),
        &ck,
        json!({"extend_days": 30}),
    )
    .await;
    assert_eq!(sr, StatusCode::OK);
    assert_eq!(br["enabled"], false);
    assert_eq!(br["active"], false);

    // Add traffic and execute periodic reset -> cycle bytes zeroed, lifetime retained, replay idempotent
    db.add_user_traffic("reset-user", 300, 400).unwrap();
    let now_ts = chrono::DateTime::parse_from_rfc3339("2026-12-31T00:05:00+08:00")
        .unwrap()
        .timestamp();
    let r1 = db.execute_periodic_reset(uid, "2026-12", 0, now_ts).unwrap();
    assert_eq!(r1, Some((300, 400)));
    let r2 = db.execute_periodic_reset(uid, "2026-12", 0, now_ts).unwrap();
    assert_eq!(r2, None);

    let u = db.find_user_by_id(uid).unwrap().unwrap();
    assert_eq!((u.up_bytes, u.down_bytes), (0, 0));
    assert_eq!((u.total_up_lifetime, u.total_down_lifetime), (300, 400));
    assert_eq!(u.last_reset_period, "2026-12");
}

/// SUB-02-A: Versioned routing & DNS templates preview, validate, save, reject invalid without breaking active, and rollback.
#[tokio::test]
async fn m2_sub02_rule_template_lifecycle_and_rollback() {
    let db = Database::open(":memory:").unwrap();
    let mut cfg = AppConfig::default();
    cfg.dry_run = true;
    let ck = cookie(&db);

    let mut tpl = policy::RoutingTemplateConfig::default();
    tpl.custom_rules.push(policy::CustomRule {
        kind: "DOMAIN-SUFFIX".into(),
        value: "openai.com".into(),
        action: "PROXY".into(),
        no_resolve: false,
        position: "before_direct".into(),
    });
    tpl.custom_rules.push(policy::CustomRule {
        kind: "PROCESS-NAME".into(),
        value: "curl".into(),
        action: "DIRECT".into(),
        no_resolve: false,
        position: "before_direct".into(),
    });
    tpl.dns.ipv6 = true;

    // Preview reports Quantumult X unsupported rule explicitly instead of silently dropping
    let (sp, bp) = request(
        router(cfg.clone(), db.clone()),
        "POST",
        "/api/rules/templates/preview",
        &ck,
        json!({"name": "v1-custom", "config": tpl}),
    )
    .await;
    assert_eq!(sp, StatusCode::OK);
    assert_eq!(bp["report"]["rule_count"], 933);
    assert!(!bp["report"]["unsupported_by_platform"]["quantumultx"]
        .as_array()
        .unwrap()
        .is_empty());

    // Save v1
    let (ss, bs) = request(
        router(cfg.clone(), db.clone()),
        "POST",
        "/api/rules/templates",
        &ck,
        json!({"name": "v1-custom", "note": "enable ipv6", "config": tpl}),
    )
    .await;
    assert_eq!(ss, StatusCode::CREATED);
    let v1 = bs["version"].as_i64().unwrap();

    // Invalid template rejected with 400; active version stays v1!
    let mut bad = tpl.clone();
    bad.final_action = "INVALID".into();
    let (sb, _) = request(
        router(cfg.clone(), db.clone()),
        "POST",
        "/api/rules/templates",
        &ck,
        json!({"name": "bad", "config": bad}),
    )
    .await;
    assert_eq!(sb, StatusCode::BAD_REQUEST);
    assert_eq!(db.get_active_rule_template().unwrap().unwrap().version, v1);

    // Reset to default creates v2, then rollback to v1 restores v1 as active
    let (sd, bd) = request(
        router(cfg.clone(), db.clone()),
        "POST",
        "/api/rules/templates/reset-default",
        &ck,
        json!({}),
    )
    .await;
    assert_eq!(sd, StatusCode::OK);
    assert!(bd["version"].as_i64().unwrap() > v1);

    let (srb, _) = request(
        router(cfg, db.clone()),
        "POST",
        &format!("/api/rules/templates/{}/rollback", v1),
        &ck,
        json!({}),
    )
    .await;
    assert_eq!(srb, StatusCode::OK);
    assert_eq!(db.get_active_rule_template().unwrap().unwrap().version, v1);
}

/// M3-Integrate: Verify obs_audit, backup_ops, xray_upgrade routers are mounted under /api,
/// V5 schema is applied, and /api/backups/import allows >512 KiB while regular routes keep 512 KiB cap.
#[tokio::test]
async fn m3_integrated_routers_mounted_and_backup_import_body_limit() {
    let db = Database::open(":memory:").unwrap();
    assert_eq!(db.schema_version().unwrap(), 5);
    let mut cfg = AppConfig::default();
    cfg.dry_run = true;
    let ck = cookie(&db);

    // Unauthenticated requests to M3 routes return 401
    for path in ["/api/stats/summary", "/api/backups", "/api/ops/xray/versions", "/api/audit-logs"] {
        let resp = router(cfg.clone(), db.clone())
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "path {} should require auth", path);
    }

    // Authenticated requests to M3 routes return 200
    for path in ["/api/stats/summary", "/api/backups", "/api/ops/xray/versions", "/api/audit-logs"] {
        let resp = router(cfg.clone(), db.clone())
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header("cookie", &ck)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "path {} should succeed with auth", path);
    }

    // 600 KiB payload rejected with 413 on regular route (/api/users)
    let big_body = "x".repeat(600 * 1024);
    let resp_regular = router(cfg.clone(), db.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/users")
                .header("content-type", "application/json")
                .header("cookie", &ck)
                .body(Body::from(big_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_regular.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 600 KiB payload NOT rejected with 413 on /api/backups/import (reaches JSON parser -> 400/422)
    let resp_import = router(cfg, db)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/backups/import")
                .header("content-type", "application/json")
                .header("cookie", &ck)
                .body(Body::from(big_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_ne!(resp_import.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

/// Regression test: Out-of-order cumulative readings in the same (or older) generation MUST NOT
/// double-bill (e.g. actual 150 bytes arriving as 150 -> 100 -> 150 MUST stay 150, NOT 300!).
#[test]
fn fixed_out_of_order_cumulative_readings_do_not_double_bill() {
    let db = Database::open(":memory:").unwrap();
    db.create_inbound(&sample_inbound("vless-reality", 24443)).unwrap();
    let mut u = sample_user();
    u.up_bytes = 0;
    u.down_bytes = 0;
    u.total_up_lifetime = 0;
    u.total_down_lifetime = 0;
    db.create_user(&u).unwrap();

    let make_batch = |id: &str, gen: &str, up: i64, down: i64| TrafficBatchInput {
        batch_id: id.into(),
        source: "xray".into(),
        protocol: "vless-reality".into(),
        core_generation: gen.into(),
        now_ts: 1_795_593_900,
        tz_offset_secs: 8 * 3600,
        user_readings: HashMap::from([("review-user".to_string(), (up, down))]),
        inbound_readings: HashMap::from([("review-vless-reality-24443".to_string(), (up, down))]),
        cumulative: true,
        default_inbound_tag: Some("review-vless-reality-24443".into()),
    };

    // 1. First reading arrives with 150 bytes (up=100, down=50)
    let r1 = db.commit_traffic_batch(&make_batch("ooo-1", "1001:5000", 100, 50)).unwrap();
    assert_eq!((r1.total_user_up, r1.total_user_down), (100, 50));
    assert_eq!(r1.counter_resets, 0);

    // 2. Stale / out-of-order reading arrives with 100 bytes (up=60, down=40) in SAME generation
    let r2 = db.commit_traffic_batch(&make_batch("ooo-2", "1001:5000", 60, 40)).unwrap();
    assert_eq!((r2.total_user_up, r2.total_user_down), (0, 0));
    assert_eq!((r2.total_inbound_up, r2.total_inbound_down), (0, 0));
    assert_eq!(r2.counter_resets, 0);

    // 3. Subsequent reading still reports 150 bytes (up=100, down=50) -> MUST add 0 (total stays 150, NOT 300!)
    let r3 = db.commit_traffic_batch(&make_batch("ooo-3", "1001:5000", 100, 50)).unwrap();
    assert_eq!((r3.total_user_up, r3.total_user_down), (0, 0));
    assert_eq!(r3.counter_resets, 0);

    // 4. Partial-direction out-of-order: up regresses (80 < 100), down advances (70 > 50) -> adds only (0, 20)
    let r4 = db.commit_traffic_batch(&make_batch("ooo-4", "1001:5000", 80, 70)).unwrap();
    assert_eq!((r4.total_user_up, r4.total_user_down), (0, 20));
    assert_eq!(r4.counter_resets, 0);

    // 5. Genuine restart to newer generation (2002:9000) with (30, 10) -> adds (30, 10)
    let r5 = db.commit_traffic_batch(&make_batch("ooo-5", "2002:9000", 30, 10)).unwrap();
    assert_eq!((r5.total_user_up, r5.total_user_down), (30, 10));
    assert!(r5.counter_resets >= 1);

    // 6. Late out-of-order reading from DEAD older generation (1001:5000) -> MUST be ignored!
    let r6 = db.commit_traffic_batch(&make_batch("ooo-6", "1001:5000", 120, 90)).unwrap();
    assert_eq!((r6.total_user_up, r6.total_user_down), (0, 0));
    assert_eq!(r6.counter_resets, 0);

    // Final totals: (100 + 0 + 0 + 0 + 30 + 0, 50 + 0 + 0 + 20 + 10 + 0) = (130, 80)
    let fresh_u = db.list_users().unwrap().remove(0);
    assert_eq!((fresh_u.up_bytes, fresh_u.down_bytes), (130, 80));
    let fresh_ib = db.list_inbounds().unwrap().remove(0);
    assert_eq!((fresh_ib.total_up, fresh_ib.total_down), (130, 80));
}

/// Regression test: Real host `systemctl restart/stop` is strictly blocked inside unit tests.
#[test]
fn fixed_unit_tests_block_real_systemctl_control() {
    assert!(cores::restart_service("xray").is_err());
    assert!(cores::stop_service("hysteria-server").is_err());
}

// ============================================================================
// v0.3 Permanent Regressions: 7 Review Counterexamples (R01–R07)
// ============================================================================

/// R01 / B03: Disabling or deleting the last enabled Hysteria2 inbound MUST stop hysteria-server.
#[test]
fn v03_r01_disable_last_hy2_stops_service() {
    struct RecordingController(std::sync::atomic::AtomicBool);
    impl cores::CoreServiceController for RecordingController {
        fn restart_service(&self, _: &str) -> Result<(), String> {
            Ok(())
        }
        fn stop_service(&self, name: &str) -> Result<(), String> {
            if name == "hysteria-server" {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            Ok(())
        }
        fn health_check_core(
            &self,
            _: &AppConfig,
            _: &str,
            _: &str,
            _: Option<&str>,
        ) -> Result<(), String> {
            Ok(())
        }
        fn service_generation(&self, _: &str) -> String {
            "boot=synthetic;start=1;pid=100;seq=1".into()
        }
    }
    let dir = std::env::temp_dir().join(format!("nodepulse-v03-r01-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = isolated_test_config(&dir);
    cfg.self_ips = vec!["203.0.113.1".into()];
    let x = cores::render_xray_config_with_grants(&cfg, &[], &[], None, &[]);
    std::fs::write(&cfg.xray_config_path, serde_json::to_string_pretty(&x).unwrap()).unwrap();
    std::fs::write(&cfg.hysteria_config_path, "existing live HY2 config").unwrap();
    let ctl = RecordingController(std::sync::atomic::AtomicBool::new(false));
    let result =
        cores::apply_configs_detailed_with_controller(&cfg, &[], &[], None, &[], true, false, &ctl);
    let stopped = ctl.0.load(std::sync::atomic::Ordering::SeqCst);
    let hy2_removed = !std::path::Path::new(&cfg.hysteria_config_path).exists();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(result.is_ok(), "apply should succeed: {:?}", result);
    assert!(stopped, "R01: disabling last HY2 inbound must stop hysteria-server");
    assert!(hy2_removed, "R01: stale hysteria config file must be removed");
}

/// R02 / B02: Newer generation with lower PID (start_ts:pid or structured format) MUST be billed.
#[test]
fn v03_r02_new_generation_with_lower_pid_is_billed() {
    let delta = crate::db::compute_cumulative_delta(
        Some(("3017494596462:346174", 1000, 2000)),
        "3017499999999:1000",
        25,
        30,
    );
    assert_eq!((delta.0, delta.1, delta.5), (25, 30, true));

    let delta_struct = crate::db::compute_cumulative_delta(
        Some(("boot=b1;mono=3017494596462;pid=346174;seq=1", 1000, 2000)),
        "boot=b1;mono=3017499999999;pid=1000;seq=2",
        40,
        60,
    );
    assert_eq!((delta_struct.0, delta_struct.1, delta_struct.5), (40, 60, true));
}

/// R03 / B01: Renaming a user and creating a new user with the old name MUST NOT collide core_identity.
#[test]
fn v03_r03_rename_then_recreate_gets_unique_core_identity() {
    let db = Database::open(":memory:").unwrap();
    let first = db.create_user(&sample_user()).unwrap();
    db.with_conn(|c| {
        c.execute("UPDATE users SET name='renamed-user' WHERE id=?1", [first])
            .map_err(|e| e.to_string())?;
        Ok(())
    })
    .unwrap();
    let mut second = sample_user();
    second.sub_token = "second-token-123456".into();
    second.vless_uuid = "22222222-2222-4333-8444-555555555555".into();
    let second_id = db.create_user(&second).unwrap();
    let first_u = db.find_user_by_id(first).unwrap().unwrap();
    let second_u = db.find_user_by_id(second_id).unwrap().unwrap();
    assert_ne!(first_u.effective_core_id(), second_u.effective_core_id());
}

/// R04 / B04: Deleting a user revokes subscription with 404 IMMEDIATELY even before apply runs.
#[tokio::test]
async fn v03_r04_deleted_user_subscription_is_404_before_apply() {
    let db = Database::open(":memory:").unwrap();
    let uid = db.create_user(&sample_user()).unwrap();
    let iid = db.create_inbound(&sample_inbound("vless-reality", 24443)).unwrap();
    db.set_user_inbounds(uid, &[iid]).unwrap();
    let mut cfg = AppConfig::default();
    cfg.dry_run = true;
    let coord = ApplyCoordinator::with_controller(Arc::new(MockServiceController::new()));
    assert!(coord.apply_from_db(&cfg, &db, "v03-r04", "v03-r04", true, false).await.ok);
    db.delete_user(uid).unwrap();
    let app = build_sub_router(SubState {
        cfg: Arc::new(cfg),
        db,
    });
    let res = app
        .oneshot(
            Request::builder()
                .uri("/sub/review-token-123456?format=raw")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

/// R05 / B05: Exclusive maintenance barrier (`acquire()`) blocks normal API mutations with 503/lock.
#[tokio::test]
async fn v03_r05_restore_lock_blocks_profile_mutation() {
    let db = Database::open(":memory:").unwrap();
    let uid = db.create_user(&sample_user()).unwrap();
    let mut cfg = AppConfig::default();
    cfg.dry_run = true;
    let coord = ApplyCoordinator::with_controller(Arc::new(MockServiceController::new()));
    let app = build_admin_router(AdminState {
        cfg: Arc::new(cfg),
        db: db.clone(),
        telemetry: LiveTelemetry::default(),
        limiter: auth::LoginRateLimiter::default(),
        coordinator: coord.clone(),
    });
    let guard = coord.acquire().await;
    let c = cookie(&db);
    let (status, _) = request(
        app,
        "PUT",
        &format!("/api/users/{}", uid),
        &c,
        json!({"name": "changed-during-restore", "quota_bytes": 10000, "version": 1}),
    )
    .await;
    let observed = db.find_user_by_id(uid).unwrap().unwrap().name;
    drop(guard);
    assert_eq!(status, StatusCode::LOCKED);
    assert_eq!(observed, "review-user");
}

/// R06 / B06: Repeated traffic reset with same Idempotency-Key MUST NOT swallow newly accrued 55 bytes.
#[tokio::test]
async fn v03_r06_repeated_reset_key_preserves_new_traffic() {
    let db = Database::open(":memory:").unwrap();
    let uid = db.create_user(&sample_user()).unwrap();
    let mut cfg = AppConfig::default();
    cfg.dry_run = true;
    let app = router(cfg, db.clone());
    let c = cookie(&db);
    for attempt in 0..2 {
        if attempt == 1 {
            db.add_user_traffic("review-user", 25, 30).unwrap();
        }
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/users/{}/reset-traffic", uid))
                    .header("cookie", &c)
                    .header("idempotency-key", "reset-once")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }
    assert_eq!(db.find_user_by_id(uid).unwrap().unwrap().used_bytes(), 55);
}

/// R07 / B01: Unknown inbound ID in user creation MUST be rejected (4xx) with zero DB side effects.
#[tokio::test]
async fn v03_r07_unknown_inbound_grant_is_rejected() {
    let db = Database::open(":memory:").unwrap();
    let mut cfg = AppConfig::default();
    cfg.dry_run = true;
    let (status, _) = request(
        router(cfg, db.clone()),
        "POST",
        "/api/users",
        &cookie(&db),
        json!({"name": "new-user", "quota_bytes": 10000, "inbound_ids": [999999]}),
    )
    .await;
    assert!(
        status.is_client_error(),
        "unknown inbound must not be accepted; got {}",
        status
    );
    assert!(db.list_users().unwrap().is_empty());
}

// ============================================================================
// v0.3 Acceptance: B14 Fixed-Clock Session & Reauth Tests + Supervisor Checks
// ============================================================================

/// B14 Fixed-Clock Acceptance:
/// - 899s idle valid, 900s idle expired
/// - 28799s absolute valid, 28800s absolute expired
/// - Background polling does NOT advance idle deadline
/// - Explicit user activity advances idle but NEVER extends absolute_expires_at
/// - V5 migration revokes legacy 7-day sessions ONCE, while preserving v2 sessions on re-run
#[test]
fn v03_b14_fixed_clock_session_deadlines_and_one_time_legacy_revocation() {
    let db = Database::open(":memory:").unwrap();
    let t0: i64 = 1_800_000_000;

    let (raw, _sid) = auth::issue_session_at(&db, "admin", "127.0.0.1", "test-ua", t0).unwrap();
    let ck = format!("{}={}", auth::SESSION_COOKIE, raw);
    let initial = auth::verify_session_cookie_detailed_at(&db, Some(&ck), t0, false).unwrap();
    assert_eq!(initial.issued_at, t0);
    assert_eq!(initial.absolute_expires_at, t0 + 28_800);
    assert_eq!(initial.idle_expires_at, t0 + 900);
    assert_eq!(initial.policy_version, auth::SESSION_POLICY_VERSION);

    // 1. Background polling at t0 + 600s succeeds WITHOUT advancing last_user_activity_at
    let s_poll = auth::verify_session_cookie_detailed_at(&db, Some(&ck), t0 + 600, true).unwrap();
    assert_eq!(s_poll.last_user_activity_at, t0);
    assert_eq!(s_poll.idle_expires_at, t0 + 900);

    // 2. At t0 + 899s still valid; at t0 + 900s idle expired!
    assert!(auth::verify_session_cookie_detailed_at(&db, Some(&ck), t0 + 899, false).is_ok());
    assert_eq!(
        auth::verify_session_cookie_detailed_at(&db, Some(&ck), t0 + 900, false).unwrap_err(),
        auth::SessionAuthError::IdleExpired
    );

    // 3. Fresh session: continuous explicit user activity every 600s keeps idle alive,
    //    NEVER extends absolute_expires_at, valid at t0 + 28799s, expired at t0 + 28800s!
    let (raw2, _sid2) = auth::issue_session_at(&db, "admin", "127.0.0.1", "test-ua", t0).unwrap();
    let ck2 = format!("{}={}", auth::SESSION_COOKIE, raw2);
    let hash2 = auth::sha256_hex(&raw2);
    for step in 1..=47 {
        let now = t0 + step * 600; // up to t0 + 28200s
        let updated = db
            .touch_user_activity_at(&hash2, now)
            .expect("session active during user activity");
        assert_eq!(updated.absolute_expires_at, t0 + 28_800);
    }
    let s_28799 = auth::verify_session_cookie_detailed_at(&db, Some(&ck2), t0 + 28_799, false).unwrap();
    assert_eq!(s_28799.absolute_expires_at, t0 + 28_800);
    assert_eq!(
        auth::verify_session_cookie_detailed_at(&db, Some(&ck2), t0 + 28_800, false).unwrap_err(),
        auth::SessionAuthError::AbsoluteExpired
    );

    // 4. Legacy 7-day session revocation is ONE-TIME on V5 migration:
    //    insert a v2 session and re-open DB -> v2 session MUST remain valid!
    let dir = std::env::temp_dir().join(format!("np_v03_b14_mig_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("sess.db");
    {
        let d1 = Database::open(db_path.to_str().unwrap()).unwrap();
        let (v2_raw, _) = auth::issue_session_at(&d1, "admin", "127.0.0.1", "ua", t0).unwrap();
        let v2_ck = format!("{}={}", auth::SESSION_COOKIE, v2_raw);
        drop(d1);
        let d2 = Database::open(db_path.to_str().unwrap()).unwrap();
        assert!(
            auth::verify_session_cookie_detailed_at(&d2, Some(&v2_ck), t0 + 100, false).is_ok(),
            "re-opening V5 DB must NOT revoke active v2 sessions"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Supervisor Check 001 & 002 Concurrency Verification:
/// - 30 concurrent mutation-barrier readers + apply_from_db + 5 exclusive maintenance barriers -> zero deadlock.
/// - Concurrent writes while calling read_apply_snapshot() -> never mixed revisions or dangling grants.
#[tokio::test]
async fn v03_supervisor_001_002_lock_hierarchy_and_snapshot_consistency() {
    let db = Database::open(":memory:").unwrap();
    let mut cfg = AppConfig::default();
    cfg.dry_run = true;
    let ib1 = db.create_inbound(&sample_inbound("vless-reality", 24443)).unwrap();
    let coord = ApplyCoordinator::with_controller(Arc::new(MockServiceController::new()));

    let mut handles = Vec::new();
    // 20 concurrent normal writers obeying Level-1-drop-then-apply contract
    for i in 0..20usize {
        let db_c = db.clone();
        let cfg_c = cfg.clone();
        let coord_c = coord.clone();
        handles.push(tokio::spawn(async move {
            let g = coord_c.enter_mutation().await;
            let mut u = sample_user();
            u.name = format!("conc-user-{}", i);
            u.sub_token = format!("conc-tok-{:08}-{}", i, uuid::Uuid::new_v4().simple());
            u.vless_uuid = uuid::Uuid::new_v4().to_string();
            let _ = db_c.create_user_with_inbounds_atomic(&u, Some(&[ib1]));
            drop(g); // MUST drop read barrier before apply_from_db!
            let _ = coord_c.apply_from_db(&cfg_c, &db_c, "conc-write", "req", true, false).await;
        }));
    }
    // 5 concurrent exclusive maintenance barriers (Level 1 write -> Level 2 apply)
    for _ in 0..5 {
        let coord_c = coord.clone();
        handles.push(tokio::spawn(async move {
            let mg = coord_c.acquire().await;
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            drop(mg);
        }));
    }
    // 10 concurrent snapshot readers verifying atomic revision consistency (Supervisor Check 002)
    for _ in 0..10 {
        let db_c = db.clone();
        handles.push(tokio::spawn(async move {
            for _ in 0..10 {
                let snap = db_c.read_apply_snapshot().unwrap();
                let user_ids: std::collections::HashSet<i64> = snap.users.iter().map(|u| u.id).collect();
                let client_ids: std::collections::HashSet<i64> = snap.clients.iter().map(|c| c.id).collect();
                let ib_ids: std::collections::HashSet<i64> = snap.inbounds.iter().map(|i| i.id).collect();
                // Every client must reference a user present in the EXACT SAME snapshot
                for c in &snap.clients {
                    assert!(user_ids.contains(&c.user_id), "orphan client in snapshot!");
                }
                // Every client grant must reference client & inbound present in the EXACT SAME snapshot
                for (cid, iids) in &snap.client_grants {
                    assert!(client_ids.contains(cid), "orphan client_grant in snapshot!");
                    for iid in iids {
                        assert!(ib_ids.contains(iid), "orphan inbound_id in client_grant!");
                    }
                }
                // desired_revision must be >= total users created in snapshot
                assert!(snap.desired_revision >= snap.users.len() as i64);
                tokio::task::yield_now().await;
            }
        }));
    }

    tokio::time::timeout(std::time::Duration::from_secs(15), async {
        for h in handles {
            h.await.unwrap();
        }
    })
    .await
    .expect("concurrency test timed out (possible deadlock!)");

    assert_eq!(db.list_users().unwrap().len(), 20);
}

/// Supervisor Check 003 Metering Verification:
/// - `unknown` generation MUST NEVER bill across compute_cumulative_delta or commit_traffic_batch_for_epoch,
///   and records a durable gap in `collector_gaps`.
/// - Cross-boot late readings with `seq=0` are deterministically discarded via persisted `boot_seq:<boot_id>`.
#[test]
fn v03_supervisor_003_unknown_generation_isolation_and_cross_boot_seq() {
    let db = Database::open(":memory:").unwrap();
    db.create_inbound(&sample_inbound("vless-reality", 24443)).unwrap();
    let mut u = sample_user();
    u.up_bytes = 0;
    u.down_bytes = 0;
    u.total_up_lifetime = 0;
    u.total_down_lifetime = 0;
    db.create_user(&u).unwrap();

    // Direct helper check: unknown MUST return 0 delta and not mark reset
    let d_unk = crate::db::compute_cumulative_delta(None, "unknown", 500, 600);
    assert_eq!((d_unk.0, d_unk.1, d_unk.5), (0, 0, false));

    let make_batch = |id: &str, gen: &str, up: i64, down: i64| TrafficBatchInput {
        batch_id: id.into(),
        source: "xray".into(),
        protocol: "vless-reality".into(),
        core_generation: gen.into(),
        now_ts: 1_800_000_100,
        tz_offset_secs: 8 * 3600,
        user_readings: HashMap::from([("review-user".to_string(), (up, down))]),
        inbound_readings: HashMap::from([("review-vless-reality-24443".to_string(), (up, down))]),
        cumulative: true,
        default_inbound_tag: Some("review-vless-reality-24443".into()),
    };

    // 1. Unknown generation batch -> rejected with Err AND durable collector_gaps entry created
    let r_unk = db.commit_traffic_batch_for_epoch(&make_batch("sc003-unk", "unknown", 500, 600), Some(1));
    assert!(r_unk.is_err(), "unknown generation batch must be rejected/isolated");
    let gaps = db.list_collector_gaps(10).unwrap();
    assert!(!gaps.is_empty(), "unknown generation must record durable collector_gaps");
    let u_after_unk = db.list_users().unwrap().remove(0);
    assert_eq!((u_after_unk.up_bytes, u_after_unk.down_bytes), (0, 0));

    // 2. Boot A with seq=0 -> bills (100, 200)
    let r_a = db
        .commit_traffic_batch_for_epoch(
            &make_batch("sc003-bootA", "boot=boot-A;mono=100;pid=500;seq=0", 100, 200),
            Some(1),
        )
        .unwrap();
    assert_eq!((r_a.total_user_up, r_a.total_user_down), (100, 200));

    // 3. Host reboot -> Boot B with seq=0 (monotonic clock restarted at 50 < 100!) -> bills (30, 40)
    let r_b = db
        .commit_traffic_batch_for_epoch(
            &make_batch("sc003-bootB", "boot=boot-B;mono=50;pid=200;seq=0", 30, 40),
            Some(1),
        )
        .unwrap();
    assert_eq!((r_b.total_user_up, r_b.total_user_down), (30, 40));

    // 4. Late out-of-order reading from OLD Boot A (seq=0) -> MUST be discarded via persisted boot_seq!
    let r_late_a = db
        .commit_traffic_batch_for_epoch(
            &make_batch("sc003-lateA", "boot=boot-A;mono=100;pid=500;seq=0", 999, 999),
            Some(1),
        )
        .unwrap();
    assert_eq!(
        (r_late_a.total_user_up, r_late_a.total_user_down),
        (0, 0),
        "stale reading from previous boot_id must be discarded even with seq=0"
    );

    let fresh = db.list_users().unwrap().remove(0);
    assert_eq!((fresh.up_bytes, fresh.down_bytes), (130, 240));
}

/// B13 Full Multi-Client Lifecycle:
/// 1 user owning 2 VLESS clients + 1 HY2 client -> distinct core_identities & subscription tokens,
/// cross-protocol grant rejected, shared quota exhaustion revokes ALL clients, deletion writes tombstones.
#[tokio::test]
async fn v03_b13_multi_client_isolation_shared_quota_and_tombstones() {
    let db = Database::open(":memory:").unwrap();
    let ib_v1 = db.create_inbound(&sample_inbound("vless-reality", 24443)).unwrap();
    let ib_v2 = db.create_inbound(&sample_inbound("vless-reality", 24444)).unwrap();
    let ib_h1 = db.create_inbound(&sample_inbound("hysteria2", 24445)).unwrap();

    let mut u = sample_user();
    u.quota_bytes = 1000;
    u.up_bytes = 0;
    u.down_bytes = 0;
    let uid = db.create_user_with_inbounds_atomic(&u, Some(&[])).unwrap();

    let c_v1 = db
        .create_client_with_inbounds(uid, "iphone-vless", "vless-reality", None, None, None, None, true, 0, "", &[ib_v1])
        .unwrap();
    let c_v2 = db
        .create_client_with_inbounds(uid, "mac-vless", "vless-reality", None, None, None, None, true, 0, "", &[ib_v2])
        .unwrap();
    let c_h1 = db
        .create_client_with_inbounds(uid, "ipad-hy2", "hysteria2", None, None, None, None, true, 0, "", &[ib_h1])
        .unwrap();

    // Cross-protocol grant MUST be rejected
    assert!(db.set_client_inbounds(c_v1.id, None, &[ib_h1]).is_err());
    assert!(db.set_client_inbounds(c_h1.id, None, &[ib_v1]).is_err());

    // Apply snapshot & verify client-scoped subscriptions only expose their own inbound
    let mut cfg = AppConfig::default();
    cfg.dry_run = true;
    let coord = ApplyCoordinator::with_controller(Arc::new(MockServiceController::new()));
    assert!(coord.apply_from_db(&cfg, &db, "b13", "b13", true, false).await.ok);

    let sub_app = build_sub_router(SubState {
        cfg: Arc::new(cfg.clone()),
        db: db.clone(),
    });
    let r1 = sub_app
        .clone()
        .oneshot(Request::builder().uri(format!("/clash/{}", c_v1.sub_token)).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    let body1 = String::from_utf8_lossy(&r1.into_body().collect().await.unwrap().to_bytes()).into_owned();
    assert!(body1.contains("24443"));
    assert!(!body1.contains("24444"));
    assert!(!body1.contains("24445"));

    // Exhaust user's shared 1000-byte quota via c_v1 -> BOTH c_v1 and c_h1 subscriptions return 403 immediately!
    let batch = TrafficBatchInput {
        batch_id: "b13-quota-1".into(),
        source: "xray".into(),
        protocol: "vless-reality".into(),
        core_generation: "boot=b1;mono=100;pid=10;seq=1".into(),
        now_ts: 1_800_000_200,
        tz_offset_secs: 8 * 3600,
        user_readings: HashMap::from([(format!("{}@ib{}", c_v1.core_identity, ib_v1), (400, 600))]),
        inbound_readings: HashMap::from([(format!("review-vless-reality-24443"), (400, 600))]),
        cumulative: true,
        default_inbound_tag: Some("review-vless-reality-24443".into()),
    };
    let res = db.commit_traffic_batch_for_epoch(&batch, Some(1)).unwrap();
    assert_eq!((res.total_user_up, res.total_user_down), (400, 600));

    let r_over_h = sub_app
        .clone()
        .oneshot(Request::builder().uri(format!("/clash/{}", c_h1.sub_token)).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r_over_h.status(), StatusCode::FORBIDDEN);

    // Delete c_v2 -> tombstone persisted and client subscription immediately returns 404
    db.delete_client(c_v2.id).unwrap();
    let r_del = sub_app
        .oneshot(Request::builder().uri(format!("/clash/{}", c_v2.sub_token)).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r_del.status(), StatusCode::NOT_FOUND);
    let tombstones = db.list_identity_tombstones(Some("client")).unwrap();
    assert!(tombstones.iter().any(|t| t.core_identity == c_v2.core_identity));
}

// ============================================================================
// Supervisor Check 005: Real Startup Recovery & Crash-Window Regressions
// ============================================================================

fn make_cross_platform_mock_xray(dir: &std::path::Path) -> String {
    #[cfg(unix)]
    {
        make_mock_xray_bin(dir)
    }
    #[cfg(windows)]
    {
        let p = dir.join("mock-xray.cmd");
        std::fs::write(&p, "@echo off\r\nexit /b 0\r\n").unwrap();
        p.to_string_lossy().into_owned()
    }
}

/// Supervisor Check 005 (1):
/// - Crash right AFTER SQLite restore commit, BEFORE `journal.json` updates from `committing` -> `db_committed`:
///   startup recovery MUST verify in-DB commit marker, NEVER misclassify as uncommitted `failed` & delete journal,
///   and MUST cleanly roll back DB + live config files + operation to `rolled_back`.
/// - Post-commit journal write failure MUST NOT be ignored; triggers immediate rollback!
#[tokio::test]
async fn v03_supervisor_005_restore_crash_after_db_commit_before_journal_update_and_journal_write_fail() {
    use crate::backup_ops::{
        create_manual_backup, execute_restore_operation, RestoreFaultInjection, RestoreScope,
    };

    let dir = std::env::temp_dir().join(format!("np_sc005_restore_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = isolated_test_config(&dir);
    cfg.dry_run = true;
    let db = Database::open(&cfg.db_path).unwrap();
    let coord = ApplyCoordinator::with_controller(Arc::new(MockServiceController::new()));

    // 1. Seed backup state ("backup-user-v1") and take manual backup
    let mut u_bak = sample_user();
    u_bak.name = "backup-user-v1".into();
    u_bak.sub_token = "bak-tok-sc005-11111111".into();
    let uid = db.create_user(&u_bak).unwrap();
    let ib = db.create_inbound(&sample_inbound("vless-reality", 24443)).unwrap();
    db.set_user_inbounds(uid, &[ib]).unwrap();

    let bak_rec = create_manual_backup(&cfg, &db, true, "sc005-bak", "admin").unwrap();

    // 2. Mutate live DB to "live-user-v2" and write pre-restore live config files
    db.with_conn(|c| {
        c.execute("UPDATE users SET name = 'live-user-v2' WHERE id = ?1", [uid])
            .map_err(|e| e.to_string())?;
        Ok(())
    })
    .unwrap();
    std::fs::write(&cfg.xray_config_path, r#"{"marker":"live-xray-before-restore"}"#).unwrap();
    std::fs::write(&cfg.hysteria_config_path, "# live-hy2-before-restore\n").unwrap();

    // Helper to create preview + accepted restore operation
    let setup_restore_op = |op_id: &str| {
        let now = chrono::Utc::now().timestamp();
        let rev = db.get_desired_revision().unwrap_or(0);
        let prev_id = format!("prev_{}", op_id);
        db.with_conn(|c| {
            c.execute(
                "INSERT INTO restore_previews (preview_id, backup_id, backup_sha256, scope, base_revision, created_at, expires_at, consumed_at)
                 VALUES (?1, ?2, ?3, 'full', ?4, ?5, ?6, 0)",
                rusqlite::params![prev_id, bak_rec.id, bak_rec.sha256, rev, now, now + 1800],
            )
            .map_err(|e| e.to_string())?;
            Ok(())
        })
        .unwrap();
        db.create_operation(&crate::db::OperationRecord {
            id: op_id.into(),
            kind: "backup_restore".into(),
            status: "queued".into(),
            phase: "queued".into(),
            actor: "admin".into(),
            request_id: format!("req-{}", op_id),
            idempotency_key: format!("idem-{}", op_id),
            desired_revision: rev,
            applied_revision: 0,
            target_summary: format!("backup={} scope=full", bak_rec.id),
            journal_path: String::new(),
            payload_json: json!({
                "backup_id": bak_rec.id,
                "preview_id": prev_id,
                "scope": RestoreScope::Full.as_str()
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
    };

    // --- Window A: Crash right AFTER DB commit, BEFORE journal.json updates from `committing` ---
    let op_a = "op_sc005_crash_window_a";
    setup_restore_op(op_a);
    let _ = execute_restore_operation(
        Arc::new(cfg.clone()),
        db.clone(),
        coord.clone(),
        op_a.into(),
        RestoreFaultInjection::CrashAfterDbCommitBeforeJournalUpdate,
    )
    .await;

    // Verify the exact crash window state:
    // - DB ALREADY switched to backup-user-v1 with in-tx commit marker!
    // - journal.json on disk STILL says `phase == "committing"`!
    assert_eq!(db.find_user_by_id(uid).unwrap().unwrap().name, "backup-user-v1");
    assert_eq!(
        db.get_setting("last_restore_committed_op_id").unwrap().as_deref(),
        Some(op_a)
    );
    let jpath = dir.join("restore-journal").join(op_a).join("journal.json");
    let jraw: Value = serde_json::from_str(&std::fs::read_to_string(&jpath).unwrap()).unwrap();
    assert_eq!(jraw["phase"], "committing");

    // Now run full startup recovery!
    let recovery_ok = crate::run_startup_recovery(Arc::new(cfg.clone()), db.clone(), coord.clone()).await;
    assert!(recovery_ok, "startup recovery must cleanly roll back committed restore");
    assert!(coord.is_recovery_scan_finished());
    assert!(coord.is_recovery_succeeded());
    // DB MUST be rolled back to "live-user-v2", NOT left on "backup-user-v1"!
    assert_eq!(
        db.find_user_by_id(uid).unwrap().unwrap().name,
        "live-user-v2",
        "DB must be rolled back to pre-restore state after crash between DB commit and journal update!"
    );
    assert_eq!(
        std::fs::read_to_string(&cfg.xray_config_path).unwrap(),
        r#"{"marker":"live-xray-before-restore"}"#
    );
    assert_eq!(
        db.get_operation(op_a).unwrap().unwrap().status,
        "rolled_back"
    );
    assert!(!jpath.exists(), "journal dir cleaned after verified rollback");

    // --- Window B: Post-commit journal write failure MUST trigger rollback (never silently ignored!) ---
    let op_b = "op_sc005_journal_fail_b";
    setup_restore_op(op_b);
    let op_b_res = execute_restore_operation(
        Arc::new(cfg.clone()),
        db.clone(),
        coord.clone(),
        op_b.into(),
        RestoreFaultInjection::FailPostCommitJournalWrite,
    )
    .await;
    assert_eq!(op_b_res.status, "rolled_back");
    assert_eq!(db.find_user_by_id(uid).unwrap().unwrap().name, "live-user-v2");

    let _ = std::fs::remove_dir_all(&dir);
}

/// Supervisor Check 005 (2):
/// - `config_apply` journal write failure aborts cleanly BEFORE modifying live files.
/// - Kill between 1st core swap (xray swapped) and 2nd core swap (hy2 untouched):
///   `run_startup_recovery` rolls back BOTH files to exact pre-apply content and converges operation to `rolled_back`.
/// - Kill right after 2nd core swap (both swapped, before verify/DB commit):
///   `run_startup_recovery` rolls back BOTH files to exact pre-apply content and converges operation to `rolled_back`.
#[tokio::test]
async fn v03_supervisor_005_config_apply_half_swap_crashes_and_journal_recovery() {
    use crate::cores::ConfigApplyFaultInjection;

    let dir = std::env::temp_dir().join(format!("np_sc005_cfg_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = isolated_test_config(&dir);
    cfg.dry_run = false;
    cfg.xray_bin = make_cross_platform_mock_xray(&dir);
    let db = Database::open(&cfg.db_path).unwrap();
    let coord = ApplyCoordinator::with_controller(Arc::new(MockServiceController::new()));

    // Seed both VLESS and HY2 inbounds + user
    let ib_v = db.create_inbound(&sample_inbound("vless-reality", 24443)).unwrap();
    let ib_h = db.create_inbound(&sample_inbound("hysteria2", 24444)).unwrap();
    let uid = db.create_user(&sample_user()).unwrap();
    db.set_user_inbounds(uid, &[ib_v, ib_h]).unwrap();

    let old_xray = r#"{"marker":"OLD_LIVE_XRAY_V0"}"#;
    let old_hy2 = "# OLD_LIVE_HY2_V0\nlisten: :24444\n";
    std::fs::write(&cfg.xray_config_path, old_xray).unwrap();
    std::fs::write(&cfg.hysteria_config_path, old_hy2).unwrap();

    // 1. Journal write failure BEFORE swap -> must fail cleanly without touching live files
    let out_jfail = coord
        .apply_from_db_unlocked_with_fault(
            &cfg,
            &db,
            "test:jfail",
            "req-jfail",
            false,
            true,
            ConfigApplyFaultInjection::FailJournalWrite,
        )
        .await;
    assert!(!out_jfail.ok);
    assert_eq!(std::fs::read_to_string(&cfg.xray_config_path).unwrap(), old_xray);
    assert_eq!(std::fs::read_to_string(&cfg.hysteria_config_path).unwrap(), old_hy2);
    assert_eq!(db.get_operation(&out_jfail.operation_id).unwrap().unwrap().status, "failed");

    // 2. Crash AFTER 1st core swap (xray swapped, hy2 STILL old) -> startup recovery rolls back BOTH!
    let out_half = coord
        .apply_from_db_unlocked_with_fault(
            &cfg,
            &db,
            "test:half",
            "req-half",
            false,
            true,
            ConfigApplyFaultInjection::CrashAfterFirstCoreSwap,
        )
        .await;
    assert!(!out_half.ok);
    assert_ne!(std::fs::read_to_string(&cfg.xray_config_path).unwrap(), old_xray, "xray should have been swapped before crash");
    assert_eq!(std::fs::read_to_string(&cfg.hysteria_config_path).unwrap(), old_hy2, "hy2 must still be old at half-swap crash");
    assert_eq!(db.get_operation(&out_half.operation_id).unwrap().unwrap().status, "applying");

    let rec1_ok = crate::run_startup_recovery(Arc::new(cfg.clone()), db.clone(), coord.clone()).await;
    assert!(rec1_ok, "half-swap startup recovery must succeed cleanly");
    assert_eq!(std::fs::read_to_string(&cfg.xray_config_path).unwrap(), old_xray);
    assert_eq!(std::fs::read_to_string(&cfg.hysteria_config_path).unwrap(), old_hy2);
    assert_eq!(db.get_operation(&out_half.operation_id).unwrap().unwrap().status, "rolled_back");

    // 3. Crash AFTER 2nd core swap (BOTH xray & hy2 swapped, before DB commit) -> startup recovery rolls back BOTH!
    let out_both = coord
        .apply_from_db_unlocked_with_fault(
            &cfg,
            &db,
            "test:both",
            "req-both",
            false,
            true,
            ConfigApplyFaultInjection::CrashAfterSecondCoreSwap,
        )
        .await;
    assert!(!out_both.ok);
    assert_ne!(std::fs::read_to_string(&cfg.xray_config_path).unwrap(), old_xray);
    assert_ne!(std::fs::read_to_string(&cfg.hysteria_config_path).unwrap(), old_hy2);
    assert_eq!(db.get_operation(&out_both.operation_id).unwrap().unwrap().status, "applying");

    let rec2_ok = crate::run_startup_recovery(Arc::new(cfg.clone()), db.clone(), coord.clone()).await;
    assert!(rec2_ok, "post-second-swap startup recovery must succeed cleanly");
    assert_eq!(std::fs::read_to_string(&cfg.xray_config_path).unwrap(), old_xray);
    assert_eq!(std::fs::read_to_string(&cfg.hysteria_config_path).unwrap(), old_hy2);
    assert_eq!(db.get_operation(&out_both.operation_id).unwrap().unwrap().status, "rolled_back");

    let _ = std::fs::remove_dir_all(&dir);
}

/// Supervisor Check 005 (3):
/// - When recovery materials are corrupted/missing, startup recovery marks the operation `degraded`,
///   sets `recovery_scan_finished = true` AND `recovery_succeeded = false` (restricted mode),
///   `/api/health/ready` returns 503 `degraded_restricted` (NEVER pretends ready!),
///   normal business writes return 503 `RECOVERY_DEGRADED_RESTRICTED`,
///   while diagnostic endpoints (`/api/health/live`, `/api/ops/diagnostics`, `/api/operations`) stay 200 OK!
#[tokio::test]
async fn v03_supervisor_005_degraded_recovery_enters_restricted_mode_and_readiness_503() {
    use crate::cores::ConfigApplyFaultInjection;

    let dir = std::env::temp_dir().join(format!("np_sc005_deg_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = isolated_test_config(&dir);
    cfg.dry_run = false;
    cfg.xray_bin = make_cross_platform_mock_xray(&dir);
    let db = Database::open(&cfg.db_path).unwrap();
    let coord = ApplyCoordinator::with_controller(Arc::new(MockServiceController::new()));

    let ib_v = db.create_inbound(&sample_inbound("vless-reality", 24443)).unwrap();
    let uid = db.create_user(&sample_user()).unwrap();
    db.set_user_inbounds(uid, &[ib_v]).unwrap();
    std::fs::write(&cfg.xray_config_path, r#"{"marker":"OLD_LIVE_XRAY"}"#).unwrap();

    // Crash after first swap, then CORRUPT the persisted prev-xray.json backup to make rollback impossible
    let out_half = coord
        .apply_from_db_unlocked_with_fault(
            &cfg,
            &db,
            "test:corrupt",
            "req-corrupt",
            false,
            true,
            ConfigApplyFaultInjection::CrashAfterFirstCoreSwap,
        )
        .await;
    let bak_file = dir.join("ops-journal").join(&out_half.operation_id).join("prev-xray.json");
    assert!(bak_file.exists());
    std::fs::write(&bak_file, b"TAMPERED_CORRUPT_BACKUP").unwrap();

    // Startup recovery MUST detect SHA-256 corruption, mark `degraded`, and enter restricted mode!
    let rec_ok = crate::run_startup_recovery(Arc::new(cfg.clone()), db.clone(), coord.clone()).await;
    assert!(!rec_ok, "corrupted recovery material must NOT report recovery_succeeded");
    assert!(coord.is_recovery_scan_finished());
    assert!(!coord.is_recovery_succeeded());
    assert!(!coord.is_recovery_completed());
    assert_eq!(db.get_operation(&out_half.operation_id).unwrap().unwrap().status, "degraded");

    let mut api_cfg = cfg.clone();
    api_cfg.dry_run = true; // isolate core/collector checks so readiness specifically reflects degraded recovery
    let app = build_admin_router(AdminState {
        cfg: Arc::new(api_cfg),
        db: db.clone(),
        telemetry: LiveTelemetry::default(),
        limiter: auth::LoginRateLimiter::default(),
        coordinator: coord.clone(),
    });
    let ck = cookie(&db);

    // 1. /api/health/ready MUST return 503 degraded_restricted
    let ready_res = app
        .clone()
        .oneshot(Request::builder().uri("/api/health/ready").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(ready_res.status(), StatusCode::SERVICE_UNAVAILABLE);
    let ready_val: Value =
        serde_json::from_slice(&ready_res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(ready_val["status"], "degraded_restricted");
    assert_eq!(ready_val["restricted_mode"], true);
    assert_eq!(ready_val["checks"]["recovery_scan_finished"], true);
    assert_eq!(ready_val["checks"]["recovery_succeeded"], false);
    assert_eq!(ready_val["checks"]["no_degraded_operations"], false);

    // 2. Normal business write MUST be rejected with 503 RECOVERY_DEGRADED_RESTRICTED
    let (wr_status, wr_body) = request(
        app.clone(),
        "POST",
        "/api/users",
        &ck,
        json!({"name": "blocked-in-restricted", "quota_bytes": 1000}),
    )
    .await;
    assert_eq!(wr_status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(wr_body["code"], "RECOVERY_DEGRADED_RESTRICTED");

    // 3. Diagnostic & live endpoints MUST remain accessible (200 OK)
    for diag_path in ["/api/health/live", "/api/ops/diagnostics", "/api/operations"] {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(diag_path)
                    .header("cookie", &ck)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK, "diagnostic endpoint {} must remain available in restricted mode", diag_path);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// Supervisor Check 006: Global sub_token Uniqueness & Empty V5 Snapshot Format
// ============================================================================

/// Supervisor Check 006 (1):
/// - Bidirectional global sub_token uniqueness across `users` U `clients` in ONE write transaction:
///   (a) User A created with token T1 -> Client B created with T1 => 409 Conflict, zero partial write.
///   (b) Client C created with token T2 -> User D created with T2 => 409 Conflict, zero partial write.
///   (c) Updating User A's sub_token to Client C's T2 => 409 Conflict, zero partial write.
#[tokio::test]
async fn v03_supervisor_006_global_sub_token_uniqueness_users_and_clients() {
    let db = Database::open(":memory:").unwrap();
    let mut cfg = AppConfig::default();
    cfg.dry_run = true;
    let ib_v = db.create_inbound(&sample_inbound("vless-reality", 24443)).unwrap();
    let app = router(cfg, db.clone());
    let ck = cookie(&db);

    // 1. Create User A with aggregate token T1
    let tok_t1 = "sc006_user_agg_token_111111";
    let (s_ua, b_ua) = request(
        app.clone(),
        "POST",
        "/api/users",
        &ck,
        json!({
            "name": "sc006-user-a",
            "sub_token": tok_t1,
            "quota_bytes": 10000,
            "inbound_ids": [ib_v]
        }),
    )
    .await;
    assert_eq!(s_ua, StatusCode::CREATED, "create user A failed: {:?}", b_ua);
    let uid_a = b_ua["id"].as_i64().unwrap();
    let clients_before = db.list_clients_for_user(uid_a, false).unwrap().len();

    // 2. Order A->B: Attempt creating Client B with User A's aggregate token T1 -> 409, zero partial write!
    let (s_cb, b_cb) = request(
        app.clone(),
        "POST",
        &format!("/api/users/{}/clients", uid_a),
        &ck,
        json!({
            "name": "client-collides-user",
            "protocol": "vless-reality",
            "sub_token": tok_t1,
            "inbound_ids": [ib_v]
        }),
    )
    .await;
    assert_eq!(s_cb, StatusCode::CONFLICT, "expected 409 for client using user token: {:?}", b_cb);
    assert_eq!(b_cb["code"], "SUB_TOKEN_EXISTS");
    assert_eq!(db.list_clients_for_user(uid_a, false).unwrap().len(), clients_before);

    // 3. Create Client C with unique token T2
    let tok_t2 = "sc006_client_token_222222";
    let (s_cc, b_cc) = request(
        app.clone(),
        "POST",
        &format!("/api/users/{}/clients", uid_a),
        &ck,
        json!({
            "name": "sc006-client-c",
            "protocol": "vless-reality",
            "sub_token": tok_t2,
            "inbound_ids": [ib_v]
        }),
    )
    .await;
    assert_eq!(s_cc, StatusCode::CREATED, "create client C failed: {:?}", b_cc);
    let users_before = db.list_users().unwrap().len();

    // 4. Order C->D: Attempt creating User D with Client C's token T2 -> 409, zero partial write!
    let (s_ud, b_ud) = request(
        app.clone(),
        "POST",
        "/api/users",
        &ck,
        json!({
            "name": "sc006-user-d",
            "sub_token": tok_t2,
            "quota_bytes": 10000,
            "inbound_ids": [ib_v]
        }),
    )
    .await;
    assert_eq!(s_ud, StatusCode::CONFLICT, "expected 409 for user using client token: {:?}", b_ud);
    assert_eq!(b_ud["code"], "SUB_TOKEN_EXISTS");
    assert_eq!(db.list_users().unwrap().len(), users_before);

    // 5. Update conflict: Attempt updating User A's sub_token to Client C's T2 -> 409, zero partial write!
    let user_a_before = db.find_user_by_id(uid_a).unwrap().unwrap();
    let (s_upd, b_upd) = request(
        app.clone(),
        "PUT",
        &format!("/api/users/{}", uid_a),
        &ck,
        json!({
            "name": "sc006-user-a-mutated",
            "sub_token": tok_t2,
            "quota_bytes": 99999,
            "version": user_a_before.version
        }),
    )
    .await;
    assert_eq!(s_upd, StatusCode::CONFLICT, "expected 409 for user update colliding with client token: {:?}", b_upd);
    assert_eq!(b_upd["code"], "SUB_TOKEN_EXISTS");
    let user_a_after = db.find_user_by_id(uid_a).unwrap().unwrap();
    assert_eq!(user_a_after.name, user_a_before.name);
    assert_eq!(user_a_after.sub_token, tok_t1);
    assert_eq!(user_a_after.version, user_a_before.version);
}

/// Supervisor Check 006 (2):
/// - Deleting ALL clients and applying an empty V5 snapshot (`model_version == 2`, `clients == []`)
///   MUST NOT cause `sub_server` to fall back to the legacy pre-V5 user-grant compatibility branch.
/// - A newly created, NOT-YET-APPLIED client MUST NOT leak credentials/nodes via either its client
///   subscription URL (404) or its parent user's aggregate subscription URL (403 / zero nodes)!
#[tokio::test]
async fn v03_supervisor_006_empty_v5_client_snapshot_never_falls_back_to_legacy_branch() {
    let db = Database::open(":memory:").unwrap();
    let mut cfg = AppConfig::default();
    cfg.dry_run = true;
    let coord = ApplyCoordinator::with_controller(Arc::new(MockServiceController::new()));

    let ib_v = db.create_inbound(&sample_inbound("vless-reality", 24443)).unwrap();
    let uid = db
        .create_user_with_inbounds_atomic(&sample_user(), Some(&[ib_v]))
        .unwrap();

    // Delete ALL clients for the user (and globally), leaving `clients == []` in DB
    // while `users` and legacy `user_inbounds` still contain the user!
    for c in db.list_clients(false).unwrap() {
        db.delete_client(c.id).unwrap();
    }
    assert!(db.list_clients(false).unwrap().is_empty());

    // Apply this valid empty-client V5 state
    let applied = coord
        .apply_from_db(&cfg, &db, "sc006-empty-clients", "req-empty", true, false)
        .await;
    assert!(applied.ok);

    // Verify persisted snapshot explicitly carries model_version == 2 with empty clients
    let latest_rec = db.get_applied_config_version().unwrap().unwrap();
    let parsed_snap: cores::AppliedSnapshot = serde_json::from_str(&latest_rec.snapshot_json).unwrap();
    assert_eq!(parsed_snap.model_version, cores::APPLIED_SNAPSHOT_MODEL_V2);
    assert!(parsed_snap.clients.is_empty());
    assert!(parsed_snap.uses_client_model());

    // Now create a brand-new VLESS client WITHOUT calling apply_from_db!
    let unapplied_uuid = "99999999-8888-4777-8666-555555555555";
    let unapplied_client = db
        .create_client_with_inbounds(
            uid,
            "unapplied-iphone",
            "vless-reality",
            Some(unapplied_uuid),
            Some("xtls-rprx-vision"),
            None,
            Some("sc006_unapplied_client_tok"),
            true,
            0,
            "",
            &[ib_v],
        )
        .unwrap();

    let sub_app = build_sub_router(SubState {
        cfg: Arc::new(cfg.clone()),
        db: db.clone(),
    });

    // 1. Client-scoped subscription for unapplied client MUST return 404 (NOT 200 via legacy fallback!)
    let r_cli = sub_app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/clash/{}", unapplied_client.sub_token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        r_cli.status(),
        StatusCode::NOT_FOUND,
        "unapplied client must return 404 when applied snapshot is empty V5 model"
    );

    // 2. Parent user's aggregate subscription MUST NOT leak the unapplied client's UUID/nodes!
    let r_usr = sub_app
        .oneshot(
            Request::builder()
                .uri("/clash/review-token-123456")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let st_usr = r_usr.status();
    let body_usr = String::from_utf8_lossy(&r_usr.into_body().collect().await.unwrap().to_bytes()).into_owned();
    assert_ne!(st_usr, StatusCode::OK, "user aggregate sub must not serve 200 with unapplied client");
    assert!(
        !body_usr.contains(unapplied_uuid),
        "user aggregate sub must NEVER leak unapplied client UUID via legacy fallback!"
    );
}

/// Supervisor Check 008: Full isolated Linux end-to-end verification using NodePulse's REAL
/// production Admin API, DB, Renderer, ApplyCoordinator, sub_server, collector, access_collector,
/// xray_upgrade deploy/probe/rollback pipeline, and backup_ops dual-protocol cert prober against
/// real `/usr/local/bin/xray` and `/usr/local/bin/hysteria` on isolated high localhost ports.
///
/// Run explicitly on Linux host (`nl`) with:
/// `cargo test --locked --offline v03_linux_nodepulse_real_core_e2e -- --ignored --nocapture`
#[cfg(target_os = "linux")]
mod linux_real_core_e2e {
    use super::*;
    use crate::access_collector;
    use crate::admin_api::{build_admin_router, AdminState};
    use crate::auth::{hash_password, LoginRateLimiter};
    use crate::backup_ops::{
        run_cert_lifecycle_check_with_prober, CertCheckOverride, ProductionCertProber,
    };
    use crate::collector::{self, LiveTelemetry};
    use crate::cores::{
        pid_owns_tcp_endpoint, probe_hysteria_http_api, probe_xray_grpc_sys_stats,
        read_running_process_version, running_exe_matches_binary, sha256_bytes,
        verify_udp_listener_absent, CoreServiceController,
    };
    use crate::db::{CoreGeneration, TrafficBatchInput};
    use crate::validate::generate_reality_keypair;
    use crate::xray_upgrade::{
        self, BoxFuture, ExtractedXrayBundle, GitHubClient, GitHubFetchError, GitHubHttpResponse,
        HealthCheckReport, HostPlatform, ProductionSystemRuntime, ProxyProbeOutcome,
        ProxyProbeRequest, SystemRuntime, XrayUpgradeTask, ZipSafetyLimits,
    };
    use axum::body::Body;
    use axum::http::{header, Request, StatusCode};
    use chrono::Utc;
    use http_body_util::BodyExt;
    use serde_json::{json, Value};
    use std::collections::BTreeMap;
    use std::fs::{self, OpenOptions};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tower::ServiceExt;

    const XRAY_API_ADDR: &str = "127.0.0.1:29085";
    const HY2_STATS_ADDR: &str = "127.0.0.1:29086";
    const VLESS_PORT: u16 = 29443;
    const HY2_PORT: u16 = 29444;
    const TLS_DEST_PORT: u16 = 29445;
    const EXTERNAL_HTTPS_TARGET: &str = "https://www.gstatic.com/generate_204";

    struct IsolatedRealCoreController {
        xray_bin: PathBuf,
        hy2_bin: PathBuf,
        xray_cfg: PathBuf,
        hy2_cfg: PathBuf,
        xray_asset_dir: PathBuf,
        xray_log: PathBuf,
        hy2_log: PathBuf,
        xray_proc: Mutex<Option<Child>>,
        hy2_proc: Mutex<Option<Child>>,
        xray_gen: Mutex<String>,
        hy2_gen: Mutex<String>,
        gen_seq: AtomicU64,
    }

    impl IsolatedRealCoreController {
        fn new(
            xray_bin: PathBuf,
            hy2_bin: PathBuf,
            xray_cfg: PathBuf,
            hy2_cfg: PathBuf,
            xray_asset_dir: PathBuf,
            xray_log: PathBuf,
            hy2_log: PathBuf,
        ) -> Self {
            Self {
                xray_bin,
                hy2_bin,
                xray_cfg,
                hy2_cfg,
                xray_asset_dir,
                xray_log,
                hy2_log,
                xray_proc: Mutex::new(None),
                hy2_proc: Mutex::new(None),
                xray_gen: Mutex::new("unknown".into()),
                hy2_gen: Mutex::new("unknown".into()),
                gen_seq: AtomicU64::new(1),
            }
        }

        fn stop_child(slot: &Mutex<Option<Child>>) {
            if let Ok(mut guard) = slot.lock() {
                if let Some(mut ch) = guard.take() {
                    let _ = ch.kill();
                    let _ = ch.wait();
                }
            }
        }

        fn current_pid(&self, service: &str) -> u32 {
            let slot = match service {
                "xray" => &self.xray_proc,
                "hysteria-server" => &self.hy2_proc,
                _ => return 0,
            };
            let Ok(mut guard) = slot.lock() else {
                return 0;
            };
            let Some(ch) = guard.as_mut() else {
                return 0;
            };
            match ch.try_wait() {
                Ok(None) => ch.id(),
                _ => 0,
            }
        }

        fn next_generation(&self, pid: u32) -> String {
            let seq = self.gen_seq.fetch_add(1, Ordering::SeqCst);
            let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "e2e-host".to_string());
            CoreGeneration {
                boot_id,
                start_monotonic_us: seq * 1_000_000,
                pid,
                seq,
            }
            .format_canonical()
        }
    }

    impl Drop for IsolatedRealCoreController {
        fn drop(&mut self) {
            Self::stop_child(&self.xray_proc);
            Self::stop_child(&self.hy2_proc);
        }
    }

    impl CoreServiceController for IsolatedRealCoreController {
        fn restart_service(&self, name: &str) -> Result<(), String> {
            match name {
                "xray" => {
                    Self::stop_child(&self.xray_proc);
                    let log_out = OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&self.xray_log)
                        .map_err(|e| format!("open xray log failed: {}", e))?;
                    let log_err = log_out
                        .try_clone()
                        .map_err(|e| format!("clone xray log fd failed: {}", e))?;
                    let child = Command::new(&self.xray_bin)
                        .env("XRAY_LOCATION_ASSET", &self.xray_asset_dir)
                        .args(["run", "-c", &self.xray_cfg.to_string_lossy()])
                        .stdin(Stdio::null())
                        .stdout(Stdio::from(log_out))
                        .stderr(Stdio::from(log_err))
                        .spawn()
                        .map_err(|e| format!("spawn isolated xray failed: {}", e))?;
                    let pid = child.id();
                    *self.xray_proc.lock().unwrap() = Some(child);
                    *self.xray_gen.lock().unwrap() = self.next_generation(pid);
                    Ok(())
                }
                "hysteria-server" => {
                    Self::stop_child(&self.hy2_proc);
                    let log_out = OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&self.hy2_log)
                        .map_err(|e| format!("open hy2 log failed: {}", e))?;
                    let log_err = log_out
                        .try_clone()
                        .map_err(|e| format!("clone hy2 log fd failed: {}", e))?;
                    let child = Command::new(&self.hy2_bin)
                        .args(["server", "-c", &self.hy2_cfg.to_string_lossy()])
                        .stdin(Stdio::null())
                        .stdout(Stdio::from(log_out))
                        .stderr(Stdio::from(log_err))
                        .spawn()
                        .map_err(|e| format!("spawn isolated hysteria failed: {}", e))?;
                    let pid = child.id();
                    *self.hy2_proc.lock().unwrap() = Some(child);
                    *self.hy2_gen.lock().unwrap() = self.next_generation(pid);
                    Ok(())
                }
                other => Err(format!("unsupported isolated service: {}", other)),
            }
        }

        fn stop_service(&self, name: &str) -> Result<(), String> {
            match name {
                "xray" => {
                    Self::stop_child(&self.xray_proc);
                    *self.xray_gen.lock().unwrap() = "unknown".into();
                    Ok(())
                }
                "hysteria-server" => {
                    Self::stop_child(&self.hy2_proc);
                    *self.hy2_gen.lock().unwrap() = "unknown".into();
                    std::thread::sleep(Duration::from_millis(300));
                    Ok(())
                }
                other => Err(format!("unsupported isolated service: {}", other)),
            }
        }

        fn health_check_core(
            &self,
            cfg: &AppConfig,
            service: &str,
            endpoint_addr: &str,
            hy2_secret: Option<&str>,
        ) -> Result<(), String> {
            let mut last_err = String::from("starting");
            for _ in 0..35 {
                let pid = self.current_pid(service);
                if pid == 0 {
                    last_err = format!("{} child process exited prematurely", service);
                    std::thread::sleep(Duration::from_millis(150));
                    continue;
                }
                let res = match service {
                    "xray" => {
                        if !running_exe_matches_binary(pid, Path::new(&cfg.xray_bin))
                            .unwrap_or(false)
                        {
                            Err("xray exe inode mismatch".into())
                        } else if !pid_owns_tcp_endpoint(pid, endpoint_addr).unwrap_or(false) {
                            Err(format!("xray pid {} does not own {}", pid, endpoint_addr))
                        } else {
                            probe_xray_grpc_sys_stats(&cfg.xray_bin, endpoint_addr).map(|_| ())
                        }
                    }
                    "hysteria-server" => {
                        if !running_exe_matches_binary(pid, Path::new(&cfg.hysteria_bin))
                            .unwrap_or(false)
                        {
                            Err("hysteria exe inode mismatch".into())
                        } else if !pid_owns_tcp_endpoint(pid, endpoint_addr).unwrap_or(false) {
                            Err(format!("hy2 pid {} does not own {}", pid, endpoint_addr))
                        } else {
                            probe_hysteria_http_api(endpoint_addr, hy2_secret)
                        }
                    }
                    _ => Err(format!("unsupported service {}", service)),
                };
                match res {
                    Ok(()) => return Ok(()),
                    Err(e) => {
                        last_err = e;
                        std::thread::sleep(Duration::from_millis(150));
                    }
                }
            }
            Err(format!(
                "isolated health_check_core failed for {} ({}): {}",
                service, endpoint_addr, last_err
            ))
        }

        fn service_generation(&self, service: &str) -> String {
            match service {
                "xray" => self.xray_gen.lock().unwrap().clone(),
                "hysteria-server" => self.hy2_gen.lock().unwrap().clone(),
                _ => "unknown".into(),
            }
        }

        fn is_service_active(&self, name: &str) -> bool {
            self.current_pid(name) > 0
        }

        fn verify_udp_port_closed(&self, port: u16) -> Result<(), String> {
            verify_udp_listener_absent(port)
        }
    }

    struct ChildGuard(Option<Child>);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if let Some(mut ch) = self.0.take() {
                let _ = ch.kill();
                let _ = ch.wait();
            }
        }
    }

    /// Local file GitHub client serving a genuine Stored ZIP containing the real Xray binary
    /// and its real `.dgst` SHA-256 checksum for isolated B09 pipeline verification.
    struct LocalBundleGitHubClient {
        zip_path: PathBuf,
        dgst_path: PathBuf,
    }

    impl GitHubClient for LocalBundleGitHubClient {
        fn fetch_releases(
            &self,
            _page: u32,
            _per_page: u32,
        ) -> BoxFuture<'_, Result<GitHubHttpResponse, GitHubFetchError>> {
            Box::pin(async {
                Ok(GitHubHttpResponse {
                    status_code: 200,
                    body: "[]".into(),
                    rate_limit_remaining: None,
                    rate_limit_reset_at: 0,
                    has_next_page: false,
                })
            })
        }

        fn fetch_release_by_tag(
            &self,
            _tag: &str,
        ) -> BoxFuture<'_, Result<GitHubHttpResponse, GitHubFetchError>> {
            Box::pin(async {
                Ok(GitHubHttpResponse {
                    status_code: 200,
                    body: "{}".into(),
                    rate_limit_remaining: None,
                    rate_limit_reset_at: 0,
                    has_next_page: false,
                })
            })
        }

        fn download_file(
            &self,
            url: &str,
            dest: &Path,
            _max_bytes: u64,
        ) -> BoxFuture<'_, Result<u64, String>> {
            let src = if url.ends_with(".dgst") {
                self.dgst_path.clone()
            } else {
                self.zip_path.clone()
            };
            let dest_owned = dest.to_path_buf();
            Box::pin(async move {
                fs::copy(&src, &dest_owned)
                    .map_err(|e| format!("copy local bundle {} failed: {}", src.display(), e))
            })
        }
    }

    /// Delegates ALL binary/ZIP/ELF/config/SHA-256/proxy-probe logic to `ProductionSystemRuntime`,
    /// overriding only systemd PID lookup to read the isolated `IsolatedRealCoreController` child PID.
    struct IsolatedXrayUpgradeRuntime {
        prod: ProductionSystemRuntime,
        ctrl: Arc<IsolatedRealCoreController>,
        fail_first_probe_as_auth_error: AtomicBool,
    }

    impl SystemRuntime for IsolatedXrayUpgradeRuntime {
        fn host_platform(&self) -> HostPlatform {
            self.prod.host_platform()
        }

        fn available_disk_bytes(&self, path: &Path) -> Result<u64, String> {
            self.prod.available_disk_bytes(path)
        }

        fn extract_zip_safe(
            &self,
            zip_path: &Path,
            dest_dir: &Path,
            limits: &ZipSafetyLimits,
        ) -> Result<ExtractedXrayBundle, String> {
            self.prod.extract_zip_safe(zip_path, dest_dir, limits)
        }

        fn verify_elf(&self, bin_path: &Path, platform: &HostPlatform) -> Result<(), String> {
            self.prod.verify_elf(bin_path, platform)
        }

        fn xray_version(&self, bin_path: &Path) -> Result<String, String> {
            self.prod.xray_version(bin_path)
        }

        fn running_xray_version(&self, _cfg: &AppConfig) -> Result<String, String> {
            let pid = self.ctrl.current_pid("xray");
            if pid == 0 {
                return Err("isolated xray is not running".into());
            }
            read_running_process_version(pid, &["version"])
        }

        fn validate_xray_config(
            &self,
            bin_path: &Path,
            config_path: &Path,
            asset_dir: &Path,
        ) -> Result<(), String> {
            self.prod.validate_xray_config(bin_path, config_path, asset_dir)
        }

        fn atomic_swap_binary(&self, src_bin: &Path, target_bin: &Path) -> Result<(), String> {
            self.prod.atomic_swap_binary(src_bin, target_bin)
        }

        fn flush_stats<'a>(
            &'a self,
            cfg: &'a AppConfig,
            db: &'a Database,
            coordinator: &'a ApplyCoordinator,
        ) -> BoxFuture<'a, ()> {
            self.prod.flush_stats(cfg, db, coordinator)
        }

        fn restart_xray<'a>(
            &'a self,
            cfg: &'a AppConfig,
            db: &'a Database,
            coordinator: &'a ApplyCoordinator,
        ) -> BoxFuture<'a, Result<(), String>> {
            self.prod.restart_xray(cfg, db, coordinator)
        }

        fn verify_running_binary_and_config_sha256(
            &self,
            cfg: &AppConfig,
            pid: u32,
            expected_bin_sha: &str,
            expected_cfg_sha: &str,
        ) -> Result<(bool, bool, String), String> {
            self.prod.verify_running_binary_and_config_sha256(
                cfg,
                pid,
                expected_bin_sha,
                expected_cfg_sha,
            )
        }

        fn verify_required_geo_assets(
            &self,
            cfg: &AppConfig,
            staged_asset_dir: &Path,
            config_json: &str,
        ) -> Result<BTreeMap<String, String>, String> {
            self.prod
                .verify_required_geo_assets(cfg, staged_asset_dir, config_json)
        }

        fn verify_vless_reality_proxy<'a>(
            &'a self,
            cfg: &'a AppConfig,
            req: &'a ProxyProbeRequest,
        ) -> BoxFuture<'a, ProxyProbeOutcome> {
            if self
                .fail_first_probe_as_auth_error
                .swap(false, Ordering::SeqCst)
            {
                return Box::pin(async {
                    ProxyProbeOutcome {
                        ok: false,
                        status: "core_auth_failed".into(),
                        detail: "injected post-switch VLESS REALITY core_auth_failed to test real rollback pipeline".into(),
                        direct_target_ok: Some(true),
                    }
                });
            }
            self.prod.verify_vless_reality_proxy(cfg, req)
        }

        fn health_check<'a>(
            &'a self,
            cfg: &'a AppConfig,
            expected_tag: &'a str,
            inbounds: &'a [Inbound],
        ) -> BoxFuture<'a, Result<HealthCheckReport, String>> {
            let cfg_clone = cfg.clone();
            let expected_norm = xray_upgrade::normalize_xray_version(expected_tag);
            let ctrl = self.ctrl.clone();
            let vless_ports: Vec<(String, String, u16)> = inbounds
                .iter()
                .filter(|i| i.enabled && i.protocol == "vless-reality")
                .map(|i| (i.tag.clone(), i.listen.clone(), i.port))
                .collect();

            Box::pin(async move {
                let mut last_err = String::new();
                for _ in 0..25 {
                    let pid = ctrl.current_pid("xray");
                    let service_active = pid > 0;
                    let raw_ver = if service_active {
                        read_running_process_version(pid, &["version"]).unwrap_or_default()
                    } else {
                        String::new()
                    };
                    let norm_ver = xray_upgrade::normalize_xray_version(&raw_ver);
                    let exe_matches_disk = service_active
                        && running_exe_matches_binary(pid, Path::new(&cfg_clone.xray_bin))
                            .unwrap_or(false);
                    let (bin_ok, cfg_ok) = match ProductionSystemRuntime
                        .verify_running_binary_and_config_sha256(&cfg_clone, pid, "", "")
                    {
                        Ok((b, c, _)) => (b && exe_matches_disk, c),
                        Err(_) => (false, false),
                    };
                    let version_matched = service_active
                        && exe_matches_disk
                        && bin_ok
                        && !expected_norm.is_empty()
                        && norm_ver.eq_ignore_ascii_case(&expected_norm);
                    let api_owned = service_active
                        && pid_owns_tcp_endpoint(pid, &cfg_clone.xray_api_addr).unwrap_or(false);
                    let sys_stats_ok = if api_owned {
                        let b = cfg_clone.xray_bin.clone();
                        let a = cfg_clone.xray_api_addr.clone();
                        tokio::task::spawn_blocking(move || probe_xray_grpc_sys_stats(&b, &a).is_ok())
                            .await
                            .unwrap_or(false)
                    } else {
                        false
                    };
                    let stats_query_ok = if api_owned && sys_stats_ok {
                        collector::poll_xray_stats(&cfg_clone).await.is_ok()
                    } else {
                        false
                    };
                    let mut failed_ports = Vec::new();
                    for (tag, listen, port) in &vless_ports {
                        let addr = format!(
                            "{}:{}",
                            if listen.is_empty() || listen == "0.0.0.0" {
                                "127.0.0.1"
                            } else {
                                listen.as_str()
                            },
                            port
                        );
                        let owned = service_active && pid_owns_tcp_endpoint(pid, &addr).unwrap_or(false);
                        let tcp_ok = addr
                            .parse::<SocketAddr>()
                            .ok()
                            .map(|sa| TcpStream::connect_timeout(&sa, Duration::from_millis(200)).is_ok())
                            .unwrap_or(false);
                        if !owned || !tcp_ok {
                            failed_ports.push(format!("{}:{}", tag, port));
                        }
                    }
                    let ok = version_matched
                        && exe_matches_disk
                        && bin_ok
                        && cfg_ok
                        && service_active
                        && api_owned
                        && sys_stats_ok
                        && stats_query_ok
                        && failed_ports.is_empty();
                    if ok {
                        return Ok(HealthCheckReport {
                            ok: true,
                            expected_tag: expected_norm,
                            actual_version: norm_ver,
                            version_matched: true,
                            exe_matches_disk: true,
                            binary_sha256_ok: true,
                            config_sha256_ok: true,
                            service_active: true,
                            pid,
                            stats_api_reachable: true,
                            sys_stats_ok: true,
                            stats_query_ok: true,
                            inbounds_checked: vless_ports.len(),
                            failed_ports: Vec::new(),
                            proxy_probe_ok: false,
                            proxy_probe_status: "not_run".into(),
                            proxy_probe_detail: String::new(),
                            probe_identity_cleaned: true,
                            checked_at: Utc::now().timestamp(),
                            detail: "isolated real xray health check passed".into(),
                        });
                    }
                    last_err = format!(
                        "pid={} ver={} expected={} exe={} bin={} cfg={} api={} sys={} query={} failed_ports={:?}",
                        pid, norm_ver, expected_norm, exe_matches_disk, bin_ok, cfg_ok, api_owned, sys_stats_ok, stats_query_ok, failed_ports
                    );
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                Err(format!("isolated xray health_check failed: {}", last_err))
            })
        }
    }

    fn alloc_ephemeral_port() -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        l.local_addr().unwrap().port()
    }

    fn extract_query_param(query: &str, key: &str) -> String {
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == key {
                    return v.to_string();
                }
            }
        }
        String::new()
    }

    struct ParsedVlessUri {
        uuid: String,
        host: String,
        port: u16,
        sni: String,
        pbk: String,
        sid: String,
        fp: String,
        flow: String,
    }

    fn parse_vless_uri(uri: &str) -> ParsedVlessUri {
        let body = uri.trim().strip_prefix("vless://").expect("vless:// prefix");
        let body = body.split('#').next().unwrap_or(body);
        let (uuid, rest) = body.split_once('@').expect("vless uuid@host");
        let (host_port, query) = rest.split_once('?').expect("vless host:port?query");
        let (host, port_str) = host_port.rsplit_once(':').expect("vless host:port");
        ParsedVlessUri {
            uuid: uuid.to_string(),
            host: host.to_string(),
            port: port_str.parse().expect("vless port"),
            sni: extract_query_param(query, "sni"),
            pbk: extract_query_param(query, "pbk"),
            sid: extract_query_param(query, "sid"),
            fp: {
                let f = extract_query_param(query, "fp");
                if f.is_empty() { "chrome".into() } else { f }
            },
            flow: extract_query_param(query, "flow"),
        }
    }

    struct ParsedHy2Uri {
        auth: String,
        host: String,
        port: u16,
        sni: String,
    }

    fn parse_hy2_uri(uri: &str) -> ParsedHy2Uri {
        let body = uri
            .trim()
            .strip_prefix("hysteria2://")
            .or_else(|| uri.trim().strip_prefix("hy2://"))
            .expect("hysteria2:// prefix");
        let body = body.split('#').next().unwrap_or(body);
        let (auth, rest) = body.split_once('@').expect("hy2 auth@host");
        let (host_port, query) = rest.split_once('?').unwrap_or((rest, ""));
        let host_port = host_port.trim_end_matches('/');
        let (host, port_str) = host_port.rsplit_once(':').expect("hy2 host:port");
        ParsedHy2Uri {
            auth: auth.to_string(),
            host: host.to_string(),
            port: port_str.parse().expect("hy2 port"),
            sni: extract_query_param(query, "sni"),
        }
    }

    async fn send_admin_json(
        app: &axum::Router,
        method: &str,
        uri: &str,
        cookie: Option<&str>,
        idem_key: Option<&str>,
        body: Value,
    ) -> (StatusCode, String, Value) {
        let mut req_b = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ORIGIN, "http://127.0.0.1:29080")
            .header(header::HOST, "127.0.0.1:29080");
        if let Some(c) = cookie {
            req_b = req_b.header(header::COOKIE, c);
        }
        if let Some(k) = idem_key {
            req_b = req_b.header("Idempotency-Key", k);
        }
        let resp = app
            .clone()
            .oneshot(req_b.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let st = resp.status();
        let set_cookie = resp
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .to_string();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let val: Value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes).to_string()}));
        (st, set_cookie, val)
    }

    async fn fetch_sub_text(sub_app: &axum::Router, path: &str) -> (StatusCode, String, String) {
        let resp = sub_app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header(header::USER_AGENT, "ClashMeta/1.18")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let st = resp.status();
        let userinfo = resp
            .headers()
            .get("subscription-userinfo")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (st, userinfo, String::from_utf8_lossy(&bytes).to_string())
    }

    fn run_vless_curl(
        xray_bin: &Path,
        asset_dir: &Path,
        tmp_dir: &Path,
        parsed: &ParsedVlessUri,
        target_url: &str,
        repeat: usize,
    ) -> Result<Vec<u16>, String> {
        let socks_port = alloc_ephemeral_port();
        let mut user_obj = json!({
            "id": parsed.uuid,
            "encryption": "none"
        });
        if !parsed.flow.is_empty() {
            user_obj["flow"] = json!(parsed.flow);
        }
        let cli_cfg = json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": false}
            }],
            "outbounds": [{
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": parsed.host,
                        "port": parsed.port,
                        "users": [user_obj]
                    }]
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "serverName": parsed.sni,
                        "fingerprint": parsed.fp,
                        "publicKey": parsed.pbk,
                        "shortId": parsed.sid,
                        "spiderX": "/"
                    }
                }
            }]
        });
        let cfg_path = tmp_dir.join(format!("e2e-vless-cli-{}.json", socks_port));
        fs::write(&cfg_path, serde_json::to_vec_pretty(&cli_cfg).unwrap()).unwrap();
        let _cli_guard = ChildGuard(Some(
            Command::new(xray_bin)
                .env("XRAY_LOCATION_ASSET", asset_dir)
                .args(["run", "-c", &cfg_path.to_string_lossy()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| format!("spawn vless client failed: {}", e))?,
        ));
        let socks_sa: SocketAddr = format!("127.0.0.1:{}", socks_port).parse().unwrap();
        let mut ready = false;
        for _ in 0..30 {
            if TcpStream::connect_timeout(&socks_sa, Duration::from_millis(80)).is_ok() {
                ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if !ready {
            return Err("vless client socks port did not become ready".into());
        }
        let mut codes = Vec::with_capacity(repeat);
        for _ in 0..repeat {
            let out = Command::new("curl")
                .args([
                    "-sS",
                    "-o",
                    "/dev/null",
                    "-w",
                    "%{http_code}",
                    "--connect-timeout",
                    "5",
                    "--max-time",
                    "10",
                    "--socks5-hostname",
                    &format!("127.0.0.1:{}", socks_port),
                    target_url,
                ])
                .output()
                .map_err(|e| format!("curl exec error: {}", e))?;
            if !out.status.success() {
                return Err(format!(
                    "curl via vless failed ({}): {}",
                    out.status,
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            let code: u16 = String::from_utf8_lossy(&out.stdout)
                .trim()
                .parse()
                .unwrap_or(0);
            codes.push(code);
        }
        let _ = fs::remove_file(&cfg_path);
        Ok(codes)
    }

    fn run_hy2_curl(
        hy2_bin: &Path,
        tmp_dir: &Path,
        parsed: &ParsedHy2Uri,
        target_url: &str,
        repeat: usize,
    ) -> Result<Vec<u16>, String> {
        let socks_port = alloc_ephemeral_port();
        let sni = if parsed.sni.is_empty() {
            "localhost"
        } else {
            parsed.sni.as_str()
        };
        let hy2_cfg = format!(
            "server: {}:{}\nauth: {}\ntls:\n  sni: {}\n  insecure: true\nsocks5:\n  listen: 127.0.0.1:{}\n",
            parsed.host, parsed.port, parsed.auth, sni, socks_port
        );
        let cfg_path = tmp_dir.join(format!("e2e-hy2-cli-{}.yaml", socks_port));
        fs::write(&cfg_path, hy2_cfg).unwrap();
        let _cli_guard = ChildGuard(Some(
            Command::new(hy2_bin)
                .args(["client", "-c", &cfg_path.to_string_lossy()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| format!("spawn hy2 client failed: {}", e))?,
        ));
        let socks_sa: SocketAddr = format!("127.0.0.1:{}", socks_port).parse().unwrap();
        let mut ready = false;
        for _ in 0..35 {
            if TcpStream::connect_timeout(&socks_sa, Duration::from_millis(80)).is_ok() {
                ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if !ready {
            return Err("hy2 client socks port did not become ready".into());
        }
        let mut codes = Vec::with_capacity(repeat);
        for _ in 0..repeat {
            let out = Command::new("curl")
                .args([
                    "-sS",
                    "-o",
                    "/dev/null",
                    "-w",
                    "%{http_code}",
                    "--connect-timeout",
                    "5",
                    "--max-time",
                    "10",
                    "--socks5-hostname",
                    &format!("127.0.0.1:{}", socks_port),
                    target_url,
                ])
                .output()
                .map_err(|e| format!("curl exec error: {}", e))?;
            if !out.status.success() {
                return Err(format!(
                    "curl via hy2 failed ({}): {}",
                    out.status,
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            let code: u16 = String::from_utf8_lossy(&out.stdout)
                .trim()
                .parse()
                .unwrap_or(0);
            codes.push(code);
        }
        let _ = fs::remove_file(&cfg_path);
        Ok(codes)
    }

    #[tokio::test]
    #[ignore]
    async fn v03_linux_nodepulse_real_core_e2e() {
        let host_xray = Path::new("/usr/local/bin/xray");
        let host_hy2 = Path::new("/usr/local/bin/hysteria");
        assert!(host_xray.exists(), "/usr/local/bin/xray required on Linux host");
        assert!(host_hy2.exists(), "/usr/local/bin/hysteria required on Linux host");

        let dir = std::env::temp_dir().join(format!("np_real_e2e_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();

        // Isolated copies of binary & geo assets so B09 swap/rollback NEVER touches /usr/local/bin/xray
        let bin_dir = dir.join("bin");
        let asset_dir = dir.join("xray-assets");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&asset_dir).unwrap();
        let iso_xray_bin = bin_dir.join("xray");
        fs::copy(host_xray, &iso_xray_bin).expect("copy xray binary");
        fs::set_permissions(&iso_xray_bin, fs::Permissions::from_mode(0o755)).unwrap();
        for dat in ["geoip.dat", "geosite.dat"] {
            let src = Path::new("/usr/local/share/xray").join(dat);
            if src.exists() {
                fs::copy(&src, asset_dir.join(dat)).expect("copy geo dat");
            }
        }

        // Isolated self-signed ECDSA P-256 cert/key valid for 60d (`CN=localhost`, SAN `DNS:localhost,IP:127.0.0.1`)
        let cert_pem = dir.join("fullchain.pem");
        let key_pem = dir.join("privkey.pem");
        let openssl_st = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-keyout",
                &key_pem.to_string_lossy(),
                "-out",
                &cert_pem.to_string_lossy(),
                "-days",
                "60",
                "-nodes",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost,IP:127.0.0.1",
            ])
            .status()
            .expect("run openssl");
        assert!(openssl_st.success(), "openssl cert generation failed");
        fs::set_permissions(&cert_pem, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&key_pem, fs::Permissions::from_mode(0o600)).unwrap();

        // Isolated executable renewal hook for B11 check
        let hook_path = dir.join("renew-hook.sh");
        fs::write(&hook_path, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755)).unwrap();

        // Isolated local TLS server on 127.0.0.1:29445 (serves REALITY fallback dest + B11 Nginx TLS probe!)
        let tls_py = format!(
            "import ssl, http.server\n\
             class H(http.server.BaseHTTPRequestHandler):\n\
                 def do_GET(self): self.send_response(204); self.end_headers()\n\
                 def log_message(self, *a): pass\n\
             srv = http.server.ThreadingHTTPServer(('127.0.0.1', {}), H)\n\
             ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\n\
             ctx.load_cert_chain(certfile='{}', keyfile='{}')\n\
             srv.socket = ctx.wrap_socket(srv.socket, server_side=True)\n\
             srv.serve_forever()\n",
            TLS_DEST_PORT,
            cert_pem.display(),
            key_pem.display()
        );
        let _tls_srv = ChildGuard(Some(
            Command::new("python3")
                .args(["-c", &tls_py])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn isolated TLS server"),
        ));
        let tls_sa: SocketAddr = format!("127.0.0.1:{}", TLS_DEST_PORT).parse().unwrap();
        let mut tls_ready = false;
        for _ in 0..30 {
            if TcpStream::connect_timeout(&tls_sa, Duration::from_millis(80)).is_ok() {
                tls_ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(tls_ready, "isolated TLS server did not bind {}", tls_sa);

        // Configure isolated AppConfig pointing strictly to isolated paths & ports
        let mut cfg = isolated_test_config(&dir);
        cfg.dry_run = false;
        cfg.public_host = "127.0.0.1".into();
        cfg.public_sub_port = TLS_DEST_PORT;
        cfg.xray_bin = iso_xray_bin.to_string_lossy().into_owned();
        cfg.hysteria_bin = host_hy2.to_string_lossy().into_owned();
        cfg.xray_api_addr = XRAY_API_ADDR.into();
        cfg.hysteria_stats_addr = HY2_STATS_ADDR.into();
        cfg.cert_fullchain_path = cert_pem.to_string_lossy().into_owned();
        cfg.cert_privkey_path = key_pem.to_string_lossy().into_owned();

        let xray_log_path = dir.join("xray-access.log");
        let hy2_log_path = dir.join("hy2-access.log");

        let controller = Arc::new(IsolatedRealCoreController::new(
            iso_xray_bin.clone(),
            host_hy2.to_path_buf(),
            PathBuf::from(&cfg.xray_config_path),
            PathBuf::from(&cfg.hysteria_config_path),
            asset_dir.clone(),
            xray_log_path.clone(),
            hy2_log_path.clone(),
        ));
        let coordinator = ApplyCoordinator::with_controller(controller.clone());
        let db = Database::open(&cfg.db_path).expect("open isolated DB");
        db.set_setting("xray_probe_url", EXTERNAL_HTTPS_TARGET).unwrap();
        let admin_pw = "E2eSuperPass!2026";
        db.set_setting("admin_username", "admin").unwrap();
        db.set_setting("admin_password_hash", &hash_password(admin_pw).unwrap())
            .unwrap();

        let admin_app = build_admin_router(AdminState {
            cfg: Arc::new(cfg.clone()),
            db: db.clone(),
            telemetry: LiveTelemetry::default(),
            limiter: LoginRateLimiter::default(),
            coordinator: coordinator.clone(),
        });
        let sub_app = build_sub_router(SubState {
            cfg: Arc::new(cfg.clone()),
            db: db.clone(),
        });

        // --- STAGE 1: Admin API login + create VLESS REALITY & Hysteria2 inbounds + 2 users ---
        let (st_login, cookie, _) = send_admin_json(
            &admin_app,
            "POST",
            "/api/auth/login",
            None,
            None,
            json!({"username": "admin", "password": admin_pw}),
        )
        .await;
        assert_eq!(st_login, StatusCode::OK, "admin login must succeed");
        assert!(cookie.starts_with("np_session="), "session cookie missing");

        // Verify active session status + expired/idle session guard (B14 basic check)
        let (st_sess, _, sess_val) = send_admin_json(
            &admin_app,
            "GET",
            "/api/auth/status",
            Some(&cookie),
            None,
            json!({}),
        )
        .await;
        assert_eq!(st_sess, StatusCode::OK, "session status must return 200");
        assert_eq!(sess_val["authenticated"], true);
        let (expired_tok, _) =
            crate::auth::issue_session_at(&db, "admin", "127.0.0.1", "e2e-test", 1_700_000_000)
                .unwrap();
        let (st_exp, _, _) = send_admin_json(
            &admin_app,
            "GET",
            "/api/users",
            Some(&format!("np_session={}", expired_tok)),
            None,
            json!({}),
        )
        .await;
        assert_eq!(
            st_exp,
            StatusCode::UNAUTHORIZED,
            "expired session MUST be rejected with 401"
        );

        let (priv_key, pub_key) =
            generate_reality_keypair(&cfg.xray_bin).expect("generate real x25519 keypair");

        let (st_vless, _, vless_resp) = send_admin_json(
            &admin_app,
            "POST",
            "/api/inbounds",
            Some(&cookie),
            None,
            json!({
                "tag": "in-vless-e2e",
                "remark": "E2E-VLESS",
                "protocol": "vless-reality",
                "listen": "127.0.0.1",
                "port": VLESS_PORT,
                "enabled": true,
                "settings": {
                    "dest": format!("127.0.0.1:{}", TLS_DEST_PORT),
                    "server_name": "localhost",
                    "private_key": priv_key,
                    "public_key": pub_key,
                    "short_ids": ["1234"],
                    "fingerprint": "chrome"
                }
            }),
        )
        .await;
        assert_eq!(st_vless, StatusCode::CREATED, "create VLESS inbound failed: {}", vless_resp);
        let vless_ib_id = vless_resp["id"].as_i64().unwrap();

        let hy2_stats_secret = "e2e_hy2_stats_secret_2026";
        let (st_hy2, _, hy2_resp) = send_admin_json(
            &admin_app,
            "POST",
            "/api/inbounds",
            Some(&cookie),
            None,
            json!({
                "tag": "in-hy2-e2e",
                "remark": "E2E-HY2",
                "protocol": "hysteria2",
                "listen": "127.0.0.1",
                "port": HY2_PORT,
                "enabled": true,
                "settings": {
                    "cert_path": cfg.cert_fullchain_path,
                    "key_path": cfg.cert_privkey_path,
                    "masquerade_url": format!("https://127.0.0.1:{}", TLS_DEST_PORT),
                    "stats_secret": hy2_stats_secret
                }
            }),
        )
        .await;
        assert_eq!(st_hy2, StatusCode::CREATED, "create HY2 inbound failed: {}", hy2_resp);
        let hy2_ib_id = hy2_resp["id"].as_i64().unwrap();

        let (st_u1, _, u1_resp) = send_admin_json(
            &admin_app,
            "POST",
            "/api/users",
            Some(&cookie),
            Some("idem-e2e-create-u1"),
            json!({
                "name": "e2e_alpha",
                "enabled": true,
                "quota_bytes": 1073741824,
                "inbound_ids": [vless_ib_id, hy2_ib_id]
            }),
        )
        .await;
        assert_eq!(st_u1, StatusCode::CREATED, "create e2e_alpha failed: {}", u1_resp);
        assert_eq!(u1_resp["apply"]["ok"], true);
        let u1_id = u1_resp["id"].as_i64().unwrap();

        let (st_u2, _, u2_resp) = send_admin_json(
            &admin_app,
            "POST",
            "/api/users",
            Some(&cookie),
            Some("idem-e2e-create-u2"),
            json!({
                "name": "e2e_beta",
                "enabled": true,
                "quota_bytes": 1073741824,
                "inbound_ids": [vless_ib_id, hy2_ib_id]
            }),
        )
        .await;
        assert_eq!(st_u2, StatusCode::CREATED, "create e2e_beta failed: {}", u2_resp);
        assert_eq!(u2_resp["apply"]["ok"], true);
        let u2_id = u2_resp["id"].as_i64().unwrap();

        assert!(controller.is_service_active("xray"), "real xray must be active");
        assert!(
            controller.is_service_active("hysteria-server"),
            "real hysteria-server must be active"
        );
        let rendered_xray_sha = sha256_bytes(&fs::read(&cfg.xray_config_path).unwrap());
        let rendered_hy2_sha = sha256_bytes(&fs::read(&cfg.hysteria_config_path).unwrap());

        // --- STAGE 2: Fetch REAL subscriptions from NodePulse sub_server & drive REAL external HTTPS traffic ---
        let u1 = db.find_user_by_id(u1_id).unwrap().unwrap();
        let u1_clients = db.list_clients_for_user(u1_id, false).unwrap();
        let u2_clients = db.list_clients_for_user(u2_id, false).unwrap();
        let alpha_vless = u1_clients
            .iter()
            .find(|c| c.protocol == "vless-reality")
            .unwrap()
            .clone();
        let alpha_hy2 = u1_clients
            .iter()
            .find(|c| c.protocol == "hysteria2")
            .unwrap()
            .clone();
        let beta_vless = u2_clients
            .iter()
            .find(|c| c.protocol == "vless-reality")
            .unwrap()
            .clone();
        let beta_hy2 = u2_clients
            .iter()
            .find(|c| c.protocol == "hysteria2")
            .unwrap()
            .clone();

        // Check Clash aggregate subscription
        let (st_clash, clash_ui, clash_body) =
            fetch_sub_text(&sub_app, &format!("/clash/{}", u1.sub_token)).await;
        assert_eq!(st_clash, StatusCode::OK, "clash aggregate sub must return 200");
        assert!(clash_ui.contains("upload="), "Subscription-Userinfo header missing");
        assert!(
            clash_body.contains("type: vless") && clash_body.contains("type: hysteria2"),
            "clash yaml must contain both vless and hysteria2"
        );

        // Fetch individual client raw subscriptions and parse credentials directly from NodePulse output!
        let (st_av, _, raw_av) =
            fetch_sub_text(&sub_app, &format!("/raw/{}", alpha_vless.sub_token)).await;
        assert_eq!(st_av, StatusCode::OK);
        let parsed_av = parse_vless_uri(raw_av.lines().next().unwrap());

        let (st_bv, _, raw_bv) =
            fetch_sub_text(&sub_app, &format!("/raw/{}", beta_vless.sub_token)).await;
        assert_eq!(st_bv, StatusCode::OK);
        let parsed_bv = parse_vless_uri(raw_bv.lines().next().unwrap());

        let (st_ah, _, raw_ah) =
            fetch_sub_text(&sub_app, &format!("/raw/{}", alpha_hy2.sub_token)).await;
        assert_eq!(st_ah, StatusCode::OK);
        let parsed_ah = parse_hy2_uri(raw_ah.lines().next().unwrap());

        let (st_bh, _, raw_bh) =
            fetch_sub_text(&sub_app, &format!("/raw/{}", beta_hy2.sub_token)).await;
        assert_eq!(st_bh, StatusCode::OK);
        let parsed_bh = parse_hy2_uri(raw_bh.lines().next().unwrap());

        // Drive REAL external HTTPS 204 over both protocols for both users using credentials from sub_server!
        let codes_av = run_vless_curl(
            &iso_xray_bin,
            &asset_dir,
            &dir,
            &parsed_av,
            EXTERNAL_HTTPS_TARGET,
            2,
        )
        .expect("e2e_alpha VLESS REALITY external HTTPS 204 failed");
        assert!(codes_av.iter().all(|&c| c == 204), "expected 204, got {:?}", codes_av);

        let codes_bv = run_vless_curl(
            &iso_xray_bin,
            &asset_dir,
            &dir,
            &parsed_bv,
            EXTERNAL_HTTPS_TARGET,
            2,
        )
        .expect("e2e_beta VLESS REALITY external HTTPS 204 failed");
        assert!(codes_bv.iter().all(|&c| c == 204), "expected 204, got {:?}", codes_bv);

        let codes_ah = run_hy2_curl(host_hy2, &dir, &parsed_ah, EXTERNAL_HTTPS_TARGET, 2)
            .expect("e2e_alpha HY2 external HTTPS 204 failed");
        assert!(codes_ah.iter().all(|&c| c == 204), "expected 204, got {:?}", codes_ah);

        let codes_bh = run_hy2_curl(host_hy2, &dir, &parsed_bh, EXTERNAL_HTTPS_TARGET, 2)
            .expect("e2e_beta HY2 external HTTPS 204 failed");
        assert!(codes_bh.iter().all(|&c| c == 204), "expected 204, got {:?}", codes_bh);

        // Verify SEC-01 server-side ACL: private loopback stats port MUST be blocked via NodePulse proxy!
        let sec01_res = run_vless_curl(
            &iso_xray_bin,
            &asset_dir,
            &dir,
            &parsed_av,
            &format!("http://{}/traffic", HY2_STATS_ADDR),
            1,
        );
        let sec01_blocked = match &sec01_res {
            Err(_) => true,
            Ok(codes) => codes.iter().all(|&c| c != 200),
        };
        assert!(
            sec01_blocked,
            "SEC-01 violation: loopback stats endpoint should be blocked via VLESS proxy, got {:?}",
            sec01_res
        );

        // --- STAGE 3: Run NodePulse REAL collector -> commit_traffic_batch_for_epoch ---
        let now_ts = Utc::now().timestamp();
        let xray_reading = collector::poll_xray_stats(&cfg)
            .await
            .expect("poll_xray_stats failed");
        let xray_commit = db
            .commit_traffic_batch_for_epoch(
                &TrafficBatchInput {
                    batch_id: "e2e-xray-batch-1".into(),
                    source: "xray".into(),
                    protocol: "vless-reality".into(),
                    core_generation: controller.service_generation("xray"),
                    now_ts,
                    tz_offset_secs: cfg.business_tz_offset_secs,
                    user_readings: xray_reading.users,
                    inbound_readings: xray_reading.inbounds,
                    cumulative: true,
                    default_inbound_tag: None,
                },
                None,
            )
            .expect("commit xray traffic batch");
        assert!(
            xray_commit.total_user_up > 0 && xray_commit.total_user_down > 0,
            "expected positive xray billed bytes: {:?}",
            xray_commit
        );

        let hy2_reading = collector::poll_hysteria_stats(&cfg.hysteria_stats_addr, hy2_stats_secret)
            .await
            .expect("poll_hysteria_stats failed");
        let hy2_commit = db
            .commit_traffic_batch_for_epoch(
                &TrafficBatchInput {
                    batch_id: "e2e-hy2-batch-1".into(),
                    source: "hysteria2".into(),
                    protocol: "hysteria2".into(),
                    core_generation: controller.service_generation("hysteria-server"),
                    now_ts,
                    tz_offset_secs: cfg.business_tz_offset_secs,
                    user_readings: hy2_reading,
                    inbound_readings: HashMap::new(),
                    cumulative: true,
                    default_inbound_tag: Some("in-hy2-e2e".into()),
                },
                None,
            )
            .expect("commit hy2 traffic batch");
        assert!(
            hy2_commit.total_user_up > 0 && hy2_commit.total_user_down > 0,
            "expected positive hy2 billed bytes: {:?}",
            hy2_commit
        );

        let u1_after = db.find_user_by_id(u1_id).unwrap().unwrap();
        let u2_after = db.find_user_by_id(u2_id).unwrap().unwrap();
        assert!(u1_after.up_bytes > 0 && u1_after.down_bytes > 0);
        assert!(u2_after.up_bytes > 0 && u2_after.down_bytes > 0);
        for cid in [alpha_vless.id, alpha_hy2.id, beta_vless.id, beta_hy2.id] {
            let c = db.find_client_by_id(cid).unwrap().unwrap();
            assert!(
                c.up_bytes > 0 && c.down_bytes > 0,
                "client {} expected positive traffic, got up={} down={}",
                c.core_identity,
                c.up_bytes,
                c.down_bytes
            );
        }
        let (agg_daily_cnt, agg_client_daily_cnt): (i64, i64) = db
            .with_conn(|conn| {
                let d: i64 = conn
                    .query_row("SELECT COUNT(*) FROM traffic_agg_daily WHERE up_bytes + down_bytes > 0", [], |r| r.get(0))
                    .unwrap();
                let cd: i64 = conn
                    .query_row("SELECT COUNT(*) FROM traffic_agg_client_daily WHERE up_bytes + down_bytes > 0", [], |r| r.get(0))
                    .unwrap();
                Ok((d, cd))
            })
            .unwrap();
        assert!(agg_daily_cnt >= 2 && agg_client_daily_cnt >= 4);

        // --- STAGE 4: Run NodePulse REAL access_collector on real core logs (zero double-billing) ---
        tokio::time::sleep(Duration::from_millis(400)).await;
        let pre_access_u1 = (u1_after.up_bytes, u1_after.down_bytes);
        let xray_access_rep = access_collector::collect_from_log_file(
            &db,
            true,
            &xray_log_path,
            cfg.business_tz_offset_secs,
            Utc::now().timestamp(),
        )
        .expect("collect xray access log");
        let hy2_access_rep = access_collector::collect_from_log_file(
            &db,
            false,
            &hy2_log_path,
            cfg.business_tz_offset_secs,
            Utc::now().timestamp(),
        )
        .expect("collect hy2 access log");
        assert!(
            hy2_access_rep.inserted > 0,
            "expected real HY2 access events ingested, got {:?}",
            hy2_access_rep
        );
        let u1_post_access = db.find_user_by_id(u1_id).unwrap().unwrap();
        assert_eq!(
            (u1_post_access.up_bytes, u1_post_access.down_bytes),
            pre_access_u1,
            "B07: access_collector must NEVER double-bill traffic!"
        );
        let attributed_access_rows: i64 = db
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT COUNT(*) FROM access_details WHERE user_id > 0 AND client_id > 0 AND inbound_id > 0 AND bytes_unavailable_reason != ''",
                    [],
                    |r| r.get(0),
                )
                .map_err(|e| e.to_string())
            })
            .unwrap();
        assert!(
            attributed_access_rows > 0,
            "expected attributed access_details rows with exact user_id/client_id/inbound_id"
        );

        // --- STAGE 5: B09 REAL NodePulse xray_upgrade deploy + external HTTPS proxy probe + rollback ---
        let raw_xray_ver = ProductionSystemRuntime
            .xray_version(&iso_xray_bin)
            .expect("xray version");
        let real_tag = xray_upgrade::normalize_xray_version(&raw_xray_ver);
        assert!(real_tag.starts_with('v'), "unexpected xray tag: {}", real_tag);

        // Build genuine Stored ZIP + .dgst containing the real Xray binary
        let bundle_zip = dir.join("Xray-linux-64.zip");
        let bundle_dgst = dir.join("Xray-linux-64.zip.dgst");
        let zip_py = format!(
            "import zipfile, hashlib\n\
             with zipfile.ZipFile('{}', 'w', compression=zipfile.ZIP_STORED) as zf:\n\
                 zf.write('{}', arcname='xray')\n\
             h = hashlib.sha256(open('{}', 'rb').read()).hexdigest()\n\
             open('{}', 'w').write(f'SHA2-256= {{h}}\\n')\n",
            bundle_zip.display(),
            iso_xray_bin.display(),
            bundle_zip.display(),
            bundle_dgst.display()
        );
        assert!(Command::new("python3")
            .args(["-c", &zip_py])
            .status()
            .unwrap()
            .success());
        let zip_sha = sha256_bytes(&fs::read(&bundle_zip).unwrap());
        let local_gh = LocalBundleGitHubClient {
            zip_path: bundle_zip.clone(),
            dgst_path: bundle_dgst.clone(),
        };

        // 5a. Success path through real ProductionProxyProbeVerifier -> https://www.gstatic.com/generate_204
        let rt_ok = IsolatedXrayUpgradeRuntime {
            prod: ProductionSystemRuntime,
            ctrl: controller.clone(),
            fail_first_probe_as_auth_error: AtomicBool::new(false),
        };
        let task_ok_id = "e2e-b09-probe-ok";
        let now_b09 = Utc::now().timestamp();
        xray_upgrade::insert_task(
            &db,
            &XrayUpgradeTask {
                task_id: task_ok_id.into(),
                kind: "upgrade".into(),
                from_version: real_tag.clone(),
                target_tag: real_tag.clone(),
                repo: "XTLS/Xray-core".into(),
                release_id: 1,
                asset_id: 1,
                asset_name: "Xray-linux-64.zip".into(),
                download_url: "https://example.invalid/Xray-linux-64.zip".into(),
                dgst_url: "https://example.invalid/Xray-linux-64.zip.dgst".into(),
                expected_sha256: zip_sha.clone(),
                actual_sha256: String::new(),
                platform: "linux-64".into(),
                status: "queued".into(),
                cancel_requested: false,
                use_saved_config: false,
                stage_timings: json!({}),
                health_check: json!({}),
                error_message: String::new(),
                rollback_result: String::new(),
                actor: "admin".into(),
                request_id: "req-b09-ok".into(),
                created_at: now_b09,
                updated_at: now_b09,
                finished_at: 0,
            },
        )
        .unwrap();
        let staging_ok = dir.join("xray-staging").join(task_ok_id);
        xray_upgrade::run_deploy_pipeline(
            &cfg,
            &db,
            &coordinator,
            task_ok_id,
            &local_gh,
            &rt_ok,
            &AtomicBool::new(false),
            &staging_ok,
        )
        .await
        .expect("run_deploy_pipeline ok path");
        let t_ok = xray_upgrade::get_task(&db, task_ok_id).unwrap().unwrap();
        assert_eq!(t_ok.status, "succeeded", "B09 success task failed: {:?}", t_ok);
        assert_eq!(t_ok.health_check["proxy_probe_ok"], true);
        assert_eq!(t_ok.health_check["proxy_probe_status"], "passed");
        assert_eq!(t_ok.health_check["probe_identity_cleaned"], true);
        assert!(
            !fs::read_to_string(&cfg.xray_config_path)
                .unwrap()
                .contains("__np_probe_"),
            "probe identity must be cleaned from live xray.json"
        );

        // 5b. Probe auth failure -> real automatic rollback + rollback external HTTPS verification!
        let rt_rb = IsolatedXrayUpgradeRuntime {
            prod: ProductionSystemRuntime,
            ctrl: controller.clone(),
            fail_first_probe_as_auth_error: AtomicBool::new(true),
        };
        let task_rb_id = "e2e-b09-probe-rb";
        xray_upgrade::insert_task(
            &db,
            &XrayUpgradeTask {
                task_id: task_rb_id.into(),
                kind: "upgrade".into(),
                from_version: real_tag.clone(),
                target_tag: real_tag.clone(),
                repo: "XTLS/Xray-core".into(),
                release_id: 2,
                asset_id: 2,
                asset_name: "Xray-linux-64.zip".into(),
                download_url: "https://example.invalid/Xray-linux-64.zip".into(),
                dgst_url: "https://example.invalid/Xray-linux-64.zip.dgst".into(),
                expected_sha256: zip_sha,
                actual_sha256: String::new(),
                platform: "linux-64".into(),
                status: "queued".into(),
                cancel_requested: false,
                use_saved_config: false,
                stage_timings: json!({}),
                health_check: json!({}),
                error_message: String::new(),
                rollback_result: String::new(),
                actor: "admin".into(),
                request_id: "req-b09-rb".into(),
                created_at: now_b09 + 1,
                updated_at: now_b09 + 1,
                finished_at: 0,
            },
        )
        .unwrap();
        let staging_rb = dir.join("xray-staging").join(task_rb_id);
        xray_upgrade::run_deploy_pipeline(
            &cfg,
            &db,
            &coordinator,
            task_rb_id,
            &local_gh,
            &rt_rb,
            &AtomicBool::new(false),
            &staging_rb,
        )
        .await
        .expect("run_deploy_pipeline rollback path");
        let t_rb = xray_upgrade::get_task(&db, task_rb_id).unwrap().unwrap();
        assert_eq!(t_rb.status, "rolled_back", "B09 rollback task unexpected: {:?}", t_rb);
        assert!(
            !fs::read_to_string(&cfg.xray_config_path)
                .unwrap()
                .contains("__np_probe_"),
            "probe identity must be cleaned after rollback"
        );

        // --- STAGE 6: B11 REAL dual-protocol cert check (Nginx TLS + HY2 QUIC) via ProductionCertProber ---
        let cert_rec = run_cert_lifecycle_check_with_prober(
            &cfg,
            &db,
            CertCheckOverride {
                cert_path: Some(cfg.cert_fullchain_path.clone()),
                key_path: Some(cfg.cert_privkey_path.clone()),
                expected_domain: Some("localhost".into()),
                hook_path: Some(hook_path.to_string_lossy().into_owned()),
                tls_connect_addr: Some(format!("127.0.0.1:{}", TLS_DEST_PORT)),
                hy2_connect_addr: Some(format!("127.0.0.1:{}", HY2_PORT)),
                ..Default::default()
            },
            &ProductionCertProber,
        )
        .await
        .expect("B11 ProductionCertProber failed");
        assert!(cert_rec.nginx_tls_ok, "Nginx TLS probe failed: {:?}", cert_rec);
        assert!(cert_rec.hy2_quic_ok, "HY2 QUIC probe failed: {:?}", cert_rec);
        assert_eq!(cert_rec.nginx_loaded_fingerprint, cert_rec.disk_fingerprint);
        assert_eq!(cert_rec.hy2_loaded_fingerprint, cert_rec.disk_fingerprint);
        assert!(!cert_rec.stale_loaded_cert);
        assert!(cert_rec.overall_ok, "B11 overall_ok false: {:?}", cert_rec);

        // --- STAGE 7: B13 Rotation real auth rejection + B03 Disable HY2 inbound stops core & releases UDP ---
        let (st_rot, _, rot_resp) = send_admin_json(
            &admin_app,
            "POST",
            &format!("/api/clients/{}/rotate-credentials", alpha_vless.id),
            Some(&cookie),
            Some("idem-e2e-rotate-alpha-vless"),
            json!({"version": alpha_vless.version}),
        )
        .await;
        assert_eq!(st_rot, StatusCode::OK, "rotate-credentials failed: {}", rot_resp);
        assert_eq!(rot_resp["apply"]["ok"], true);

        // Old UUID MUST now fail authentication against live reloaded Xray!
        let old_uuid_res = run_vless_curl(
            &iso_xray_bin,
            &asset_dir,
            &dir,
            &parsed_av,
            EXTERNAL_HTTPS_TARGET,
            1,
        );
        assert!(
            old_uuid_res.is_err(),
            "B13: rotated-out old UUID MUST be rejected by live Xray, got {:?}",
            old_uuid_res
        );

        // Fresh UUID from NodePulse sub_server MUST succeed with external HTTPS 204!
        let (st_av2, _, raw_av2) =
            fetch_sub_text(&sub_app, &format!("/raw/{}", alpha_vless.sub_token)).await;
        assert_eq!(st_av2, StatusCode::OK);
        let parsed_av2 = parse_vless_uri(raw_av2.lines().next().unwrap());
        assert_ne!(parsed_av2.uuid, parsed_av.uuid, "rotated UUID must differ");
        let new_uuid_codes = run_vless_curl(
            &iso_xray_bin,
            &asset_dir,
            &dir,
            &parsed_av2,
            EXTERNAL_HTTPS_TARGET,
            1,
        )
        .expect("fresh rotated UUID must succeed");
        assert_eq!(new_uuid_codes, vec![204]);

        // B03: Disable the ONLY Hysteria2 inbound via NodePulse Admin API -> stops HY2 & closes UDP port!
        let hy2_ib_cur = db.find_inbound_by_id(hy2_ib_id).unwrap().unwrap();
        let (st_dis, _, dis_resp) = send_admin_json(
            &admin_app,
            "PUT",
            &format!("/api/inbounds/{}", hy2_ib_id),
            Some(&cookie),
            None,
            json!({
                "tag": hy2_ib_cur.tag,
                "remark": hy2_ib_cur.remark,
                "protocol": hy2_ib_cur.protocol,
                "listen": hy2_ib_cur.listen,
                "port": hy2_ib_cur.port,
                "enabled": false,
                "version": hy2_ib_cur.version,
                "settings": {}
            }),
        )
        .await;
        assert_eq!(st_dis, StatusCode::OK, "disable HY2 inbound failed: {}", dis_resp);
        assert_eq!(dis_resp["apply"]["ok"], true);
        assert_eq!(dis_resp["apply"]["hy2_stopped"], true);
        assert!(!controller.is_service_active("hysteria-server"));
        assert!(!Path::new(&cfg.hysteria_config_path).exists());
        verify_udp_listener_absent(HY2_PORT).expect("B03: HY2 UDP port must be closed");

        // Print strictly sanitized JSON summary (ZERO raw credentials/tokens/keys!)
        let summary = json!({
            "harness": "v03_linux_nodepulse_real_core_e2e",
            "xray_version_tag": real_tag,
            "external_https_target": EXTERNAL_HTTPS_TARGET,
            "rendered_xray_config_sha256": rendered_xray_sha,
            "rendered_hy2_config_sha256": rendered_hy2_sha,
            "vless_external_204_alpha": codes_av,
            "vless_external_204_beta": codes_bv,
            "hy2_external_204_alpha": codes_ah,
            "hy2_external_204_beta": codes_bh,
            "sec01_loopback_blocked": sec01_blocked,
            "collector_xray_billed_bytes": {
                "up": xray_commit.total_user_up,
                "down": xray_commit.total_user_down
            },
            "collector_hy2_billed_bytes": {
                "up": hy2_commit.total_user_up,
                "down": hy2_commit.total_user_down
            },
            "agg_daily_rows": agg_daily_cnt,
            "agg_client_daily_rows": agg_client_daily_cnt,
            "access_collector": {
                "xray_inserted": xray_access_rep.inserted,
                "hy2_inserted": hy2_access_rep.inserted,
                "attributed_rows": attributed_access_rows,
                "zero_double_billing": true
            },
            "b09_deploy_probe_ok": {
                "status": t_ok.status,
                "proxy_probe_status": t_ok.health_check["proxy_probe_status"],
                "probe_identity_cleaned": t_ok.health_check["probe_identity_cleaned"]
            },
            "b09_probe_fail_auto_rollback": {
                "status": t_rb.status,
                "rollback_result": t_rb.rollback_result
            },
            "b11_dual_protocol_cert": {
                "disk_fp_prefix": &cert_rec.disk_fingerprint[..cert_rec.disk_fingerprint.len().min(16)],
                "nginx_tls_ok": cert_rec.nginx_tls_ok,
                "hy2_quic_ok": cert_rec.hy2_quic_ok,
                "stale_loaded_cert": cert_rec.stale_loaded_cert,
                "overall_ok": cert_rec.overall_ok
            },
            "b13_rotate_old_uuid_rejected": old_uuid_res.is_err(),
            "b13_rotate_new_uuid_204": new_uuid_codes,
            "b03_disable_hy2_stopped_and_udp_closed": true
        });
        println!("NODEPULSE_REAL_CORE_E2E_SUMMARY: {}", summary);

        drop(coordinator);
        drop(controller);
        let _ = fs::remove_dir_all(&dir);
    }
}
