#![recursion_limit = "512"]

mod access_collector;
mod access_analytics;
mod admin_api;
mod auth;
mod backup_ops;
mod build_info;
mod collector;
mod config;
mod cores;
mod hy2_congestion;
mod init;
mod db;
mod migrations;
mod obs_audit;
mod openapi;
mod policy;
mod quic_probe;
mod reset;
mod sub_server;
mod validate;
mod xray_upgrade;

#[cfg(test)]
mod regression_tests;

use chrono::Utc;
use rusqlite::Connection;
use serde_json::{json, Value};
use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use crate::admin_api::{build_admin_router, AdminState};
use crate::auth::{hash_password, random_token, LoginRateLimiter};
use crate::collector::{spawn_collector, LiveTelemetry};
use crate::config::AppConfig;
use crate::cores::{apply_configs, ApplyCoordinator};
use crate::db::{Database, Inbound, TrafficPoint, User};
use crate::sub_server::{build_sub_router, SubState};

fn parse_arg(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("serve");
    let config_path = PathBuf::from(
        parse_arg(&args, "--config").unwrap_or_else(|| "/etc/nodepulse/config.json".to_string()),
    );

    match cmd {
        "serve" => {
            let cfg = AppConfig::load(&config_path).unwrap_or_else(|e| {
                eprintln!("[nodepulse] {}", e);
                std::process::exit(1);
            });
            run_server(cfg).await;
        }
        "init" => {
            let opts = init::parse_init_args(&args).unwrap_or_else(|e| {
                eprintln!("[init] ERROR: {}", e);
                std::process::exit(1);
            });
            match init::run_init_with_password(&opts, None).await {
                Ok(report) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
                    );
                }
                Err(e) => {
                    eprintln!("[init] ERROR: {}", e);
                    std::process::exit(1);
                }
            }
        }
        "init-dev" => {
            let dir = parse_arg(&args, "--dir").unwrap_or_else(|| "./dev-data".to_string());
            let db_path = PathBuf::from(format!("{}/nodepulse.db", dir));
            if config_path.exists() || db_path.exists() {
                eprintln!(
                    "[init-dev] ERROR: refusing to overwrite existing config ({}) or db ({})",
                    config_path.display(),
                    db_path.display()
                );
                std::process::exit(1);
            }
            let dev_pass = if let Some(pw_file) = parse_arg(&args, "--password-file") {
                std::fs::read_to_string(&pw_file)
                    .unwrap_or_else(|e| {
                        eprintln!("[init-dev] ERROR: read --password-file failed: {}", e);
                        std::process::exit(1);
                    })
                    .trim_end_matches(&['\r', '\n'][..])
                    .to_string()
            } else {
                init::generate_random_password(18)
            };
            if dev_pass.chars().count() < 12 {
                eprintln!("[init-dev] ERROR: password must be at least 12 characters");
                std::process::exit(1);
            }
            let mut cfg = AppConfig::default();
            cfg.data_dir = dir.clone();
            cfg.db_path = db_path.to_string_lossy().into_owned();
            cfg.dry_run = true;
            cfg.admin_base_path = "".to_string();
            cfg.sub_listen = "127.0.0.1:13097".to_string();
            cfg.admin_listen = "127.0.0.1:18080".to_string();
            cfg.raw_prefix = format!("/{}/", random_token(16).to_lowercase());
            cfg.clash_prefix = format!("/{}/", random_token(16).to_lowercase());
            cfg.save(&config_path).expect("save dev config");
            let db = Database::open(&cfg.db_path).expect("open dev db");
            seed_dev_data(&db, &dev_pass).expect("seed dev data");
            let dev_creds = PathBuf::from(format!("{}/dev-credentials.txt", dir));
            let _ = crate::cores::write_private_file_atomic(
                &dev_creds,
                format!("admin_username=admin\nadmin_password={}\n", dev_pass).as_bytes(),
            );
            println!(
                "dev environment initialized at {} (credentials saved to {})",
                config_path.display(),
                dev_creds.display()
            );
        }
        "set-password" => {
            let cfg = AppConfig::load(&config_path).expect("load config");
            let db = Database::open(&cfg.db_path).expect("open db");
            let user = parse_arg(&args, "--user").unwrap_or_else(|| "admin".to_string());
            let pass = parse_arg(&args, "--password").expect("--password required");
            if pass.len() < 10 {
                eprintln!("[set-password] ERROR: password must be at least 10 characters");
                std::process::exit(1);
            }
            let hash = hash_password(&pass).expect("hash password");
            db.set_setting("admin_username", &user).expect("set user");
            db.set_setting("admin_password_hash", &hash).expect("set pass");
            // SPEC AUTH-01 / F11: CLI password reset revokes all existing sessions
            let revoked = db.revoke_all_sessions().unwrap_or(0);
            let _ = db.append_audit_log(
                "cli",
                "set_password",
                "auth",
                &user,
                "ok",
                "cli",
                0,
                &json!({"revoked_sessions": revoked}).to_string(),
            );
            println!(
                "admin credentials updated for user '{}' (revoked {} existing sessions)",
                user, revoked
            );
        }
        "import-xui" => {
            let xui_db_path = parse_arg(&args, "--xui-db")
                .unwrap_or_else(|| "/etc/x-ui/x-ui.db".to_string());
            let xui_cfg_path = parse_arg(&args, "--xui-config")
                .unwrap_or_else(|| "/usr/local/x-ui/bin/config.json".to_string());
            let gw_cfg_path = parse_arg(&args, "--gateway-config")
                .unwrap_or_else(|| "/etc/xui-sub-gateway/config.json".to_string());
            let admin_pass = parse_arg(&args, "--admin-password").unwrap_or_else(|| random_token(16));
            let base_path = parse_arg(&args, "--base-path")
                .unwrap_or_else(|| format!("/np-{}", random_token(12).to_lowercase()));
            if let Err(e) = import_from_xui(
                &config_path,
                &xui_db_path,
                &xui_cfg_path,
                &gw_cfg_path,
                &admin_pass,
                &base_path,
            ) {
                eprintln!("[import-xui] ERROR: {}", e);
                std::process::exit(1);
            }
        }
        "render-configs" => {
            let cfg = AppConfig::load(&config_path).expect("load config");
            let db = Database::open(&cfg.db_path).expect("open db");
            let inbounds = db.list_inbounds().expect("inbounds");
            let users = db.list_users().expect("users");
            let reload = args.iter().any(|a| a == "--reload");
            match apply_configs(&cfg, &inbounds, &users, reload) {
                Ok(msg) => println!("[render-configs] {}", msg),
                Err(e) => {
                    eprintln!("[render-configs] ERROR: {}", e);
                    std::process::exit(1);
                }
            }
        }
        "version" => {
            let info = build_info::build_info();
            println!(
                "{}",
                serde_json::to_string_pretty(info).unwrap_or_else(|_| format!("{:?}", info))
            );
        }
        "db-migrate" => {
            let db_path = if let Some(p) = parse_arg(&args, "--db") {
                p
            } else {
                let cfg = AppConfig::load(&config_path).expect("load config");
                cfg.db_path
            };
            let db = Database::open(&db_path).expect("open & migrate db");
            let applied = db.list_migrations().expect("list migrations");
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "db_path": db_path,
                    "schema_version": db.schema_version().unwrap_or(0),
                    "migrations": applied
                }))
                .unwrap()
            );
        }
        other => {
            eprintln!("Unknown subcommand: {}", other);
            std::process::exit(1);
        }
    }
}

/// Unified startup crash recovery sequence (B05 / B06 / B08 / B09 / Supervisor Check 005).
/// Runs across backup_restore, config_apply, and xray_upgrade before serving traffic.
/// Sets `recovery_scan_finished = true`, and ONLY sets `recovery_succeeded = true` when
/// ZERO unresolved `degraded` operations remain across all recovery domains.
pub async fn run_startup_recovery(
    cfg_arc: Arc<AppConfig>,
    db: Database,
    coordinator: ApplyCoordinator,
) -> bool {
    coordinator.set_recovery_state(false, false, None);

    // Supervisor Check 004: Clean up pre-commit `in_progress` idempotency slots left by a hard crash
    // before DB commit (committed `pending_apply` and `completed` records are NEVER removed).
    match db.cleanup_stale_in_progress_idempotency() {
        Ok(n) if n > 0 => eprintln!("[nodepulse] cleaned {} stale pre-commit idempotency slot(s)", n),
        Err(e) => eprintln!("[nodepulse] warning: idempotency cleanup failed: {}", e),
        _ => {}
    }

    // B08.5: Converge interrupted backup_restore operations
    let (restore_recovered, restore_degraded) =
        crate::backup_ops::recover_pending_restore_operations_report(
            cfg_arc.clone(),
            db.clone(),
            coordinator.clone(),
        )
        .await;
    if !restore_recovered.is_empty() {
        eprintln!(
            "[nodepulse] backup restore startup recovery processed {} operation(s) (degraded={})",
            restore_recovered.len(),
            restore_degraded.len()
        );
    }

    // B05.4-5: Converge interrupted config_apply operations & roll back half-switched dual-core files
    let cfg_report = crate::cores::recover_pending_config_applies(
        &cfg_arc,
        &db,
        &coordinator,
    )
    .await;
    if !cfg_report.recovered_ops.is_empty() || !cfg_report.degraded_ops.is_empty() {
        eprintln!(
            "[nodepulse] config_apply startup recovery recovered={} degraded={}",
            cfg_report.recovered_ops.len(),
            cfg_report.degraded_ops.len()
        );
    }

    // B09: Recover any Xray upgrade/rollback tasks interrupted by a previous restart and clean __np_probe_*
    crate::xray_upgrade::recover_pending_tasks(
        cfg_arc.clone(),
        db.clone(),
        coordinator.clone(),
    )
    .await;

    // Aggregate ALL unresolved degraded operations across backup_restore, config_apply, and xray_upgrade
    let mut all_degraded: Vec<String> = Vec::new();
    for id in restore_degraded.into_iter().chain(cfg_report.degraded_ops.into_iter()) {
        if !all_degraded.contains(&id) {
            all_degraded.push(id);
        }
    }
    if let Ok(db_degraded) = db.list_degraded_recovery_operations() {
        for op in db_degraded {
            if !all_degraded.contains(&op.id) {
                all_degraded.push(op.id);
            }
        }
    }

    if all_degraded.is_empty() {
        coordinator.set_recovery_state(true, true, None);
        true
    } else {
        let reason = format!(
            "存在 {} 个未收敛的降级恢复任务: {}",
            all_degraded.len(),
            all_degraded.join(", ")
        );
        coordinator.set_recovery_state(true, false, Some(reason));
        false
    }
}

async fn run_server(cfg: AppConfig) {
    let db = Database::open(&cfg.db_path).expect("failed to open sqlite db");
    let cfg_arc = Arc::new(cfg.clone());
    let telemetry = LiveTelemetry::default();
    let coordinator = ApplyCoordinator::default();

    // Seed initial chart point if empty
    let now = Utc::now().timestamp();
    if db.list_traffic_samples(now - 3600).unwrap_or_default().is_empty() {
        let _ = db.record_traffic_sample(&TrafficPoint {
            ts: (now / 300) * 300,
            up_bps: 0.0,
            down_bps: 0.0,
            up_delta: 0,
            down_delta: 0,
            proxy_up_bps: 0.0,
            proxy_down_bps: 0.0,
            gap: false,
        });
    }

    // Ensure module schemas before startup recovery
    if let Err(e) = crate::xray_upgrade::ensure_schema(&db) {
        eprintln!("[nodepulse] warning: xray_upgrade::ensure_schema failed: {}", e);
    }

    // B05 / B06 / B08 / B09 / Supervisor Check 005:
    // Run unified startup crash recovery BEFORE opening listeners / accepting business traffic.
    // Explicitly distinguishes "recovery scan finished" from "recovery succeeded cleanly":
    // if any restore / config_apply / xray upgrade operation remains `degraded`, the node stays
    // in restricted diagnostic mode (readiness = 503 degraded_restricted, normal writes = 503).
    let recovery_ok = run_startup_recovery(cfg_arc.clone(), db.clone(), coordinator.clone()).await;
    if !recovery_ok {
        eprintln!(
            "[nodepulse] WARNING: startup recovery finished with unresolved degraded operations — node entering restricted diagnostic mode (reason={:?})",
            coordinator.recovery_degraded_reason()
        );
    }

    // M3-B: Startup health diagnostics (read-only logging/alerts; NEVER creates any backup!)
    let startup_diag = crate::backup_ops::run_diagnostics(&cfg, &db, &telemetry);
    eprintln!(
        "[nodepulse] startup diagnostics: status={} checks={}",
        startup_diag.overall_status,
        startup_diag.checks.len()
    );

    // B02: 3s decoupled traffic & periodic-reset collector
    spawn_collector(
        cfg.clone(),
        db.clone(),
        telemetry.clone(),
        coordinator.clone(),
    );

    // B07: Real Xray & Hysteria2 access log / connection log collector
    crate::access_collector::spawn_access_collector(cfg.clone(), db.clone());

    // B10: Durable alert outbox delivery worker with exponential backoff + restart resume
    let _alert_outbox_handle = crate::obs_audit::spawn_alert_outbox_worker(db.clone());

    // B11: Periodic read-only TLS + HY2 QUIC certificate lifecycle monitor (never triggers renewal)
    crate::backup_ops::spawn_cert_lifecycle_monitor(cfg.clone(), db.clone());

    let sub_app = build_sub_router(SubState {
        cfg: cfg_arc.clone(),
        db: db.clone(),
    });
    let admin_app = build_admin_router(AdminState {
        cfg: cfg_arc.clone(),
        db: db.clone(),
        telemetry,
        limiter: LoginRateLimiter::default(),
        coordinator,
    });

    let sub_listener = tokio::net::TcpListener::bind(&cfg.sub_listen)
        .await
        .unwrap_or_else(|e| panic!("failed to bind sub listener {}: {}", cfg.sub_listen, e));
    let admin_listener = tokio::net::TcpListener::bind(&cfg.admin_listen)
        .await
        .unwrap_or_else(|e| panic!("failed to bind admin listener {}: {}", cfg.admin_listen, e));

    println!(
        "[nodepulse] version={} git={} listening sub={} admin={}{}",
        build_info::build_info().version,
        build_info::build_info().git_sha,
        cfg.sub_listen,
        cfg.admin_listen,
        cfg.normalized_base_path()
    );

    let sub_srv = axum::serve(sub_listener, sub_app);
    let admin_srv = axum::serve(
        admin_listener,
        admin_app.into_make_service_with_connect_info::<SocketAddr>(),
    );

    tokio::select! {
        r = sub_srv => { if let Err(e) = r { eprintln!("sub server error: {}", e); } }
        r = admin_srv => { if let Err(e) = r { eprintln!("admin server error: {}", e); } }
        _ = tokio::signal::ctrl_c() => {
            println!("[nodepulse] shutting down gracefully");
        }
    }
}

/// Lossless migration from legacy x-ui.db + config.json + xui-sub-gateway/config.json
fn import_from_xui(
    out_cfg_path: &PathBuf,
    xui_db_path: &str,
    xui_cfg_path: &str,
    gw_cfg_path: &str,
    admin_password: &str,
    admin_base_path: &str,
) -> Result<(), String> {
    let gw: Value = serde_json::from_str(
        &std::fs::read_to_string(gw_cfg_path).map_err(|e| format!("read gateway cfg: {}", e))?,
    )
    .map_err(|e| e.to_string())?;
    let xui_cfg: Value = serde_json::from_str(
        &std::fs::read_to_string(xui_cfg_path).map_err(|e| format!("read xui cfg: {}", e))?,
    )
    .map_err(|e| e.to_string())?;

    let mut cfg = AppConfig::default();
    cfg.raw_prefix = gw["raw_prefix"].as_str().unwrap_or("/sub/").to_string();
    cfg.clash_prefix = gw["clash_prefix"].as_str().unwrap_or("/clash/").to_string();
    cfg.public_host = gw["upstream_host"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing upstream_host in gateway config".to_string())?
        .to_string();
    cfg.cert_fullchain_path = format!("/etc/letsencrypt/live/{}/fullchain.pem", cfg.public_host);
    cfg.cert_privkey_path = format!("/etc/letsencrypt/live/{}/privkey.pem", cfg.public_host);
    cfg.public_sub_port = gw["public_port"].as_u64().unwrap_or(2096) as u16;
    cfg.admin_base_path = admin_base_path.to_string();
    cfg.region_label = cfg.public_host.clone();
    cfg.save(out_cfg_path)?;

    let db = Database::open(&cfg.db_path)?;
    db.set_setting("admin_username", "admin")?;
    db.set_setting("admin_password_hash", &hash_password(admin_password)?)?;
    db.set_setting("region_label", &cfg.region_label)?;

    let legacy = Connection::open(xui_db_path).map_err(|e| format!("open x-ui.db: {}", e))?;

    let (remark, port, settings_str, stream_str, ib_up, ib_down): (String, u16, String, String, i64, i64) = legacy
        .query_row(
            "SELECT remark, port, settings, stream_settings, up, down FROM inbounds WHERE protocol = 'vless' AND enable = 1 LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u16, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .map_err(|e| format!("query vless inbound: {}", e))?;

    let stream: Value = serde_json::from_str(&stream_str).map_err(|e| e.to_string())?;
    let rs = &stream["realitySettings"];
    let rs_inner = &rs["settings"];

    let runtime_ib = xui_cfg["inbounds"]
        .as_array()
        .and_then(|arr| arr.iter().find(|i| i["protocol"] == "vless"))
        .cloned()
        .unwrap_or_else(|| json!({}));
    let rt_rs = &runtime_ib["streamSettings"]["realitySettings"];

    let dest = rt_rs["dest"]
        .as_str()
        .or_else(|| rt_rs["target"].as_str())
        .or_else(|| rs["dest"].as_str())
        .or_else(|| rs["target"].as_str())
        .unwrap_or("127.0.0.1:45153");
    let private_key = rt_rs["privateKey"]
        .as_str()
        .or_else(|| rs["privateKey"].as_str())
        .ok_or("missing reality privateKey")?;
    let public_key = rs_inner["publicKey"]
        .as_str()
        .or_else(|| rs["publicKey"].as_str())
        .ok_or("missing reality publicKey in x-ui.db")?;
    let server_name = rt_rs["serverNames"]
        .as_array()
        .and_then(|a| a.first())
        .and_then(|v| v.as_str())
        .unwrap_or(&cfg.public_host);
    let short_ids = rt_rs["shortIds"]
        .as_array()
        .or_else(|| rs["shortIds"].as_array())
        .cloned()
        .unwrap_or_else(|| vec![json!("")]);
    let fingerprint = rs_inner["fingerprint"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or("chrome");
    let xver = rt_rs["xver"].as_u64().unwrap_or(0);

    let vless_ib = Inbound {
        id: 0,
        tag: "in-443-tcp".to_string(),
        remark: if remark.is_empty() {
            "Node-VLESS".to_string()
        } else {
            format!("{}-VLESS", remark)
        },
        protocol: "vless-reality".to_string(),
        listen: "0.0.0.0".to_string(),
        port,
        enabled: true,
        settings_json: json!({
            "dest": dest,
            "xver": xver,
            "server_name": server_name,
            "private_key": private_key,
            "public_key": public_key,
            "short_ids": short_ids,
            "fingerprint": fingerprint
        })
        .to_string(),
        total_up: ib_up,
        total_down: ib_down,
        version: 1,
    };
    db.upsert_inbound(&vless_ib)?;

    let hy2_ib = Inbound {
        id: 0,
        tag: "in-443-udp".to_string(),
        remark: if remark.is_empty() {
            "Node-HY2".to_string()
        } else {
            format!("{}-HY2", remark)
        },
        protocol: "hysteria2".to_string(),
        listen: "0.0.0.0".to_string(),
        port: 443,
        enabled: true,
        settings_json: json!({
            "server_name": cfg.public_host,
            "cert_path": cfg.cert_fullchain_path,
            "key_path": cfg.cert_privkey_path,
            "masquerade_url": format!("https://{}", dest),
            "stats_secret": random_token(24)
        })
        .to_string(),
        total_up: 0,
        total_down: 0,
        version: 1,
    };
    db.upsert_inbound(&hy2_ib)?;

    let mut traffic_map = std::collections::HashMap::<String, (i64, i64, i64, i64)>::new();
    let mut stmt = legacy
        .prepare("SELECT email, up, down, total, expiry_time FROM client_traffics")
        .map_err(|e| format!("prepare client_traffics: {}", e))?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })
        .map_err(|e| e.to_string())?;
    for row in rows {
        let (email, up, down, total, exp_ms) = row.map_err(|e| e.to_string())?;
        let exp_secs = if exp_ms > 100_000_000_000 { exp_ms / 1000 } else { exp_ms };
        traffic_map.insert(email, (up, down, total, exp_secs));
    }

    let ib_settings: Value = serde_json::from_str(&settings_str).map_err(|e| e.to_string())?;
    let clients = ib_settings["clients"]
        .as_array()
        .ok_or("no clients in vless inbound")?;

    let mut imported_users = 0usize;
    for c in clients {
        let name = c["email"].as_str().unwrap_or("").trim().to_string();
        let uuid = c["id"].as_str().unwrap_or("").trim().to_string();
        let sub_id = c["subId"].as_str().unwrap_or("").trim().to_string();
        if name.is_empty() || uuid.is_empty() || sub_id.is_empty() {
            continue;
        }
        let flow = c["flow"].as_str().unwrap_or("").to_string();
        let enabled = c["enable"].as_bool().unwrap_or(true);
        let (up, down, total, exp_secs) = traffic_map.get(&name).copied().unwrap_or((0, 0, 0, 0));
        let u = User {
            id: 0,
            name: name.clone(),
            core_id: name.clone(),
            sub_token: sub_id,
            vless_uuid: uuid,
            vless_flow: flow,
            hy2_password: random_token(24),
            enabled,
            up_bytes: up,
            down_bytes: down,
            quota_bytes: total,
            expire_at: exp_secs,
            note: "migrated".to_string(),
            created_at: Utc::now().timestamp(),
            version: 1,
            total_up_lifetime: up,
            total_down_lifetime: down,
            last_active_at: 0,
            last_sub_at: 0,
            auto_reset_enabled: false,
            reset_day: 1,
            last_reset_period: String::new(),
            last_reset_at: 0,
        };
        let uid = db.upsert_user(&u)?;
        let all_ib_ids: Vec<i64> = db.list_inbounds()?.into_iter().map(|i| i.id).collect();
        let _ = db.set_user_inbounds(uid, &all_ib_ids);
        imported_users += 1;
        println!(
            "[import-xui] imported user '{}' (up={}B, down={}B, quota={}B, expire={})",
            name, up, down, total, exp_secs
        );
    }

    println!(
        "[import-xui] SUCCESS: imported 2 inbounds (VLESS-REALITY + HY2) and {} users into {}",
        imported_users, cfg.db_path
    );
    Ok(())
}

fn seed_dev_data(db: &Database, dev_password: &str) -> Result<(), String> {
    db.set_setting("admin_username", "admin")?;
    db.set_setting("admin_password_hash", &hash_password(dev_password)?)?;
    db.set_setting("region_label", "Dev · node.example.com")?;

    db.upsert_inbound(&Inbound {
        id: 0,
        tag: "in-443-tcp".into(),
        remark: "Dev-VLESS".into(),
        protocol: "vless-reality".into(),
        listen: "0.0.0.0".into(),
        port: 443,
        enabled: true,
        settings_json: json!({
            "dest": "127.0.0.1:45153",
            "xver": 0,
            "server_name": "node.example.com",
            "private_key": random_token(32),
            "public_key": random_token(32),
            "short_ids": ["a1b2c3d4"],
            "fingerprint": "chrome"
        })
        .to_string(),
        total_up: 4_194_377_388,
        total_down: 28_718_479_846,
        version: 1,
    })?;

    db.upsert_inbound(&Inbound {
        id: 0,
        tag: "in-443-udp".into(),
        remark: "Dev-HY2".into(),
        protocol: "hysteria2".into(),
        listen: "0.0.0.0".into(),
        port: 443,
        enabled: true,
        settings_json: json!({
            "server_name": "node.example.com",
            "cert_path": "/etc/letsencrypt/live/node.example.com/fullchain.pem",
            "key_path": "/etc/letsencrypt/live/node.example.com/privkey.pem",
            "masquerade_url": "https://127.0.0.1:45153",
            "stats_secret": random_token(24)
        })
        .to_string(),
        total_up: 1_200_000_000,
        total_down: 8_400_000_000,
        version: 1,
    })?;

    db.upsert_user(&User {
        id: 0,
        name: "dev_user_1".into(),
        core_id: "dev_user_1".into(),
        sub_token: random_token(24),
        vless_uuid: uuid::Uuid::new_v4().to_string(),
        vless_flow: "xtls-rprx-vision".into(),
        hy2_password: random_token(20),
        enabled: true,
        up_bytes: 4_194_377_388,
        down_bytes: 7_440_415_043,
        quota_bytes: 214_748_364_800,
        expire_at: 1823529600,
        note: "primary dev user".into(),
        created_at: Utc::now().timestamp(),
        version: 1,
        total_up_lifetime: 4_194_377_388,
        total_down_lifetime: 7_440_415_043,
        last_active_at: 0,
        last_sub_at: 0,
        auto_reset_enabled: false,
        reset_day: 1,
        last_reset_period: String::new(),
        last_reset_at: 0,
    })?;

    db.upsert_user(&User {
        id: 0,
        name: "dev_user_2".into(),
        core_id: "dev_user_2".into(),
        sub_token: random_token(24),
        vless_uuid: uuid::Uuid::new_v4().to_string(),
        vless_flow: "".into(),
        hy2_password: random_token(20),
        enabled: true,
        up_bytes: 459_879_605,
        down_bytes: 21_278_064_803,
        quota_bytes: 107_374_182_400,
        expire_at: 0,
        note: "备用客户端".into(),
        created_at: Utc::now().timestamp(),
        version: 1,
        total_up_lifetime: 459_879_605,
        total_down_lifetime: 21_278_064_803,
        last_active_at: 0,
        last_sub_at: 0,
        auto_reset_enabled: false,
        reset_day: 1,
        last_reset_period: String::new(),
        last_reset_at: 0,
    })?;
    let ib_ids: Vec<i64> = db.list_inbounds()?.into_iter().map(|i| i.id).collect();
    for u in db.list_users()? {
        let _ = db.set_user_inbounds(u.id, &ib_ids);
    }

    let now = (Utc::now().timestamp() / 300) * 300;
    for i in (0..48).rev() {
        let ts = now - i * 1800;
        let phase = (48 - i) as f64 / 48.0 * std::f64::consts::TAU;
        let down_mbps = 18.0 + 14.0 * (phase - 1.2).sin().abs() + (i % 5) as f64 * 2.1;
        let up_mbps = 4.5 + 4.2 * (phase * 1.3).cos().abs() + (i % 3) as f64 * 0.8;
        let _ = db.record_traffic_sample(&TrafficPoint {
            ts,
            up_bps: up_mbps * 1_000_000.0,
            down_bps: down_mbps * 1_000_000.0,
            up_delta: (up_mbps * 100_000.0) as i64,
            down_delta: (down_mbps * 100_000.0) as i64,
            proxy_up_bps: up_mbps * 900_000.0,
            proxy_down_bps: down_mbps * 900_000.0,
            gap: false,
        });
    }
    Ok(())
}
