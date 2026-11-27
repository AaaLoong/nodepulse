use chrono::Utc;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationRecord {
    pub version: i64,
    pub name: String,
    pub checksum: String,
    pub applied_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationReport {
    pub previous_version: i64,
    pub current_version: i64,
    pub applied_now: Vec<i64>,
}

struct Migration {
    version: i64,
    name: &'static str,
    sql_parts: &'static [&'static str],
}

const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "baseline_schema",
        sql_parts: &["
            CREATE TABLE IF NOT EXISTS kv_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS inbounds (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tag TEXT UNIQUE NOT NULL,
                remark TEXT NOT NULL,
                protocol TEXT NOT NULL,
                listen TEXT NOT NULL DEFAULT '0.0.0.0',
                port INTEGER NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                settings_json TEXT NOT NULL DEFAULT '{}',
                total_up INTEGER NOT NULL DEFAULT 0,
                total_down INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE NOT NULL,
                sub_token TEXT UNIQUE NOT NULL,
                vless_uuid TEXT NOT NULL,
                vless_flow TEXT NOT NULL DEFAULT 'xtls-rprx-vision',
                hy2_password TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                up_bytes INTEGER NOT NULL DEFAULT 0,
                down_bytes INTEGER NOT NULL DEFAULT 0,
                quota_bytes INTEGER NOT NULL DEFAULT 0,
                expire_at INTEGER NOT NULL DEFAULT 0,
                note TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS traffic_samples (
                ts INTEGER PRIMARY KEY,
                up_bps REAL NOT NULL,
                down_bps REAL NOT NULL,
                up_delta INTEGER NOT NULL DEFAULT 0,
                down_delta INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                expires_at INTEGER NOT NULL
            );
        "],
    },
    Migration {
        version: 2,
        name: "m1_reliability_ledger_and_sessions",
        sql_parts: &["
            ALTER TABLE users ADD COLUMN core_id TEXT NOT NULL DEFAULT '';
            ALTER TABLE users ADD COLUMN version INTEGER NOT NULL DEFAULT 1;
            ALTER TABLE users ADD COLUMN total_up_lifetime INTEGER NOT NULL DEFAULT 0;
            ALTER TABLE users ADD COLUMN total_down_lifetime INTEGER NOT NULL DEFAULT 0;
            ALTER TABLE users ADD COLUMN last_active_at INTEGER NOT NULL DEFAULT 0;
            ALTER TABLE users ADD COLUMN last_sub_at INTEGER NOT NULL DEFAULT 0;
            UPDATE users SET core_id = name WHERE core_id = '';
            UPDATE users SET total_up_lifetime = up_bytes, total_down_lifetime = down_bytes
                WHERE total_up_lifetime = 0 AND total_down_lifetime = 0;

            ALTER TABLE inbounds ADD COLUMN version INTEGER NOT NULL DEFAULT 1;

            ALTER TABLE sessions ADD COLUMN id TEXT NOT NULL DEFAULT '';
            ALTER TABLE sessions ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0;
            ALTER TABLE sessions ADD COLUMN last_seen_at INTEGER NOT NULL DEFAULT 0;
            ALTER TABLE sessions ADD COLUMN client_ip TEXT NOT NULL DEFAULT '';
            ALTER TABLE sessions ADD COLUMN user_agent TEXT NOT NULL DEFAULT '';
            ALTER TABLE sessions ADD COLUMN revoked_at INTEGER NOT NULL DEFAULT 0;
            UPDATE sessions SET id = substr(token_hash, 1, 16) WHERE id = '';

            ALTER TABLE traffic_samples ADD COLUMN proxy_up_bps REAL NOT NULL DEFAULT 0;
            ALTER TABLE traffic_samples ADD COLUMN proxy_down_bps REAL NOT NULL DEFAULT 0;
            ALTER TABLE traffic_samples ADD COLUMN gap INTEGER NOT NULL DEFAULT 0;

            CREATE TABLE IF NOT EXISTS config_versions (
                version INTEGER PRIMARY KEY AUTOINCREMENT,
                snapshot_json TEXT NOT NULL,
                xray_hash TEXT NOT NULL DEFAULT '',
                hy2_hash TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL,
                error_message TEXT NOT NULL DEFAULT '',
                trigger_source TEXT NOT NULL DEFAULT 'api',
                request_id TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL,
                applied_at INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS collector_checkpoints (
                source TEXT NOT NULL,
                metric_key TEXT NOT NULL,
                core_generation TEXT NOT NULL DEFAULT '',
                last_up INTEGER NOT NULL DEFAULT 0,
                last_down INTEGER NOT NULL DEFAULT 0,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (source, metric_key)
            );

            CREATE TABLE IF NOT EXISTS collector_batches (
                batch_id TEXT PRIMARY KEY,
                source TEXT NOT NULL,
                core_generation TEXT NOT NULL DEFAULT '',
                total_up INTEGER NOT NULL DEFAULT 0,
                total_down INTEGER NOT NULL DEFAULT 0,
                committed_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS collector_gaps (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source TEXT NOT NULL,
                started_at INTEGER NOT NULL,
                ended_at INTEGER NOT NULL DEFAULT 0,
                reason TEXT NOT NULL,
                last_checkpoint_at INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS traffic_agg_daily (
                day_key TEXT NOT NULL,
                user_id INTEGER NOT NULL,
                user_label TEXT NOT NULL DEFAULT '',
                protocol TEXT NOT NULL,
                inbound_tag TEXT NOT NULL,
                up_bytes INTEGER NOT NULL DEFAULT 0,
                down_bytes INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (day_key, user_id, protocol, inbound_tag)
            );

            CREATE TABLE IF NOT EXISTS traffic_agg_monthly (
                month_key TEXT NOT NULL,
                user_id INTEGER NOT NULL,
                user_label TEXT NOT NULL DEFAULT '',
                protocol TEXT NOT NULL,
                inbound_tag TEXT NOT NULL,
                up_bytes INTEGER NOT NULL DEFAULT 0,
                down_bytes INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (month_key, user_id, protocol, inbound_tag)
            );

            CREATE TABLE IF NOT EXISTS idempotency_keys (
                key TEXT PRIMARY KEY,
                endpoint TEXT NOT NULL,
                status_code INTEGER NOT NULL,
                response_json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                dedup_key TEXT UNIQUE NOT NULL,
                severity TEXT NOT NULL,
                category TEXT NOT NULL,
                message TEXT NOT NULL,
                active INTEGER NOT NULL DEFAULT 1,
                first_seen_at INTEGER NOT NULL,
                last_seen_at INTEGER NOT NULL,
                resolved_at INTEGER NOT NULL DEFAULT 0,
                occurrences INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                object_type TEXT NOT NULL,
                object_id TEXT NOT NULL,
                result TEXT NOT NULL,
                request_id TEXT NOT NULL DEFAULT '',
                config_version INTEGER NOT NULL DEFAULT 0,
                detail_json TEXT NOT NULL DEFAULT '{}'
            );
        "],
    },
    Migration {
        version: 3,
        name: "m2_grants_auto_reset_and_rule_templates",
        sql_parts: &["
            CREATE TABLE IF NOT EXISTS user_inbounds (
                user_id INTEGER NOT NULL,
                inbound_id INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                PRIMARY KEY (user_id, inbound_id)
            );
            INSERT OR IGNORE INTO user_inbounds (user_id, inbound_id, created_at)
                SELECT u.id, i.id, CAST(strftime('%s', 'now') AS INTEGER)
                FROM users u CROSS JOIN inbounds i;

            ALTER TABLE users ADD COLUMN auto_reset_enabled INTEGER NOT NULL DEFAULT 0;
            ALTER TABLE users ADD COLUMN reset_day INTEGER NOT NULL DEFAULT 1;
            ALTER TABLE users ADD COLUMN last_reset_period TEXT NOT NULL DEFAULT '';
            ALTER TABLE users ADD COLUMN last_reset_at INTEGER NOT NULL DEFAULT 0;

            CREATE TABLE IF NOT EXISTS traffic_reset_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                period_key TEXT NOT NULL,
                trigger_type TEXT NOT NULL,
                prev_up INTEGER NOT NULL,
                prev_down INTEGER NOT NULL,
                missed_periods INTEGER NOT NULL DEFAULT 0,
                executed_at INTEGER NOT NULL,
                UNIQUE(user_id, period_key)
            );

            CREATE TABLE IF NOT EXISTS rule_templates (
                version INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                status TEXT NOT NULL,
                config_json TEXT NOT NULL,
                checksum TEXT NOT NULL,
                note TEXT NOT NULL DEFAULT '',
                created_by TEXT NOT NULL DEFAULT 'admin',
                created_at INTEGER NOT NULL
            );
        "],
    },
    Migration {
        version: 4,
        name: "m3_obs_audit_backup_and_xray_upgrade",
        sql_parts: &[
            crate::obs_audit::V4_OBS_AUDIT_SQL,
            crate::backup_ops::V4_BACKUP_OPS_SQL,
            crate::xray_upgrade::V4_XRAY_UPGRADE_SQL,
        ],
    },
    Migration {
        version: 5,
        name: "v03_clients_sessions_ops_and_observability",
        sql_parts: &[V5_CORE_SQL],
    },
];

pub const V5_CORE_SQL: &str = "
CREATE TABLE IF NOT EXISTS clients (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    protocol TEXT NOT NULL,
    core_identity TEXT NOT NULL UNIQUE,
    sub_token TEXT NOT NULL UNIQUE,
    vless_uuid TEXT NOT NULL DEFAULT '',
    vless_flow TEXT NOT NULL DEFAULT '',
    hy2_password TEXT NOT NULL DEFAULT '',
    cred_version INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 1,
    expire_at INTEGER NOT NULL DEFAULT 0,
    up_bytes INTEGER NOT NULL DEFAULT 0,
    down_bytes INTEGER NOT NULL DEFAULT 0,
    total_up_lifetime INTEGER NOT NULL DEFAULT 0,
    total_down_lifetime INTEGER NOT NULL DEFAULT 0,
    last_active_at INTEGER NOT NULL DEFAULT 0,
    last_sub_at INTEGER NOT NULL DEFAULT 0,
    note TEXT NOT NULL DEFAULT '',
    is_default INTEGER NOT NULL DEFAULT 0,
    version INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    deleted_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_clients_user_id ON clients(user_id, deleted_at);
CREATE INDEX IF NOT EXISTS idx_clients_sub_token ON clients(sub_token);

CREATE TABLE IF NOT EXISTS client_inbounds (
    client_id INTEGER NOT NULL,
    inbound_id INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (client_id, inbound_id)
);
CREATE INDEX IF NOT EXISTS idx_client_inbounds_inbound ON client_inbounds(inbound_id);

CREATE TABLE IF NOT EXISTS core_identity_aliases (
    protocol TEXT NOT NULL,
    alias TEXT NOT NULL,
    client_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    inbound_id INTEGER NOT NULL DEFAULT 0,
    is_legacy INTEGER NOT NULL DEFAULT 0,
    conflict_flagged INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (protocol, alias)
);
CREATE INDEX IF NOT EXISTS idx_core_aliases_client ON core_identity_aliases(client_id);

CREATE TABLE IF NOT EXISTS identity_tombstones (
    entity_type TEXT NOT NULL,
    entity_id INTEGER NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    core_identity TEXT NOT NULL DEFAULT '',
    user_id INTEGER NOT NULL DEFAULT 0,
    protocol TEXT NOT NULL DEFAULT '',
    deleted_at INTEGER NOT NULL,
    PRIMARY KEY (entity_type, entity_id)
);
CREATE INDEX IF NOT EXISTS idx_tombstones_core_identity ON identity_tombstones(core_identity);

CREATE TABLE IF NOT EXISTS legacy_traffic_baseline (
    user_id INTEGER PRIMARY KEY,
    legacy_up_cycle INTEGER NOT NULL DEFAULT 0,
    legacy_down_cycle INTEGER NOT NULL DEFAULT 0,
    legacy_up_lifetime INTEGER NOT NULL DEFAULT 0,
    legacy_down_lifetime INTEGER NOT NULL DEFAULT 0,
    migrated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS traffic_agg_client_daily (
    day_key TEXT NOT NULL,
    client_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    inbound_id INTEGER NOT NULL DEFAULT 0,
    inbound_tag TEXT NOT NULL DEFAULT '',
    protocol TEXT NOT NULL,
    attribution TEXT NOT NULL DEFAULT 'exact',
    up_bytes INTEGER NOT NULL DEFAULT 0,
    down_bytes INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day_key, client_id, inbound_id, protocol)
);
CREATE INDEX IF NOT EXISTS idx_agg_client_daily_user ON traffic_agg_client_daily(user_id, day_key);

CREATE TABLE IF NOT EXISTS traffic_agg_client_monthly (
    month_key TEXT NOT NULL,
    client_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    inbound_id INTEGER NOT NULL DEFAULT 0,
    inbound_tag TEXT NOT NULL DEFAULT '',
    protocol TEXT NOT NULL,
    attribution TEXT NOT NULL DEFAULT 'exact',
    up_bytes INTEGER NOT NULL DEFAULT 0,
    down_bytes INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (month_key, client_id, inbound_id, protocol)
);
CREATE INDEX IF NOT EXISTS idx_agg_client_monthly_user ON traffic_agg_client_monthly(user_id, month_key);

ALTER TABLE traffic_agg_daily ADD COLUMN client_id INTEGER NOT NULL DEFAULT 0;
ALTER TABLE traffic_agg_daily ADD COLUMN inbound_id INTEGER NOT NULL DEFAULT 0;
ALTER TABLE traffic_agg_daily ADD COLUMN attribution TEXT NOT NULL DEFAULT 'unknown';

ALTER TABLE traffic_agg_monthly ADD COLUMN client_id INTEGER NOT NULL DEFAULT 0;
ALTER TABLE traffic_agg_monthly ADD COLUMN inbound_id INTEGER NOT NULL DEFAULT 0;
ALTER TABLE traffic_agg_monthly ADD COLUMN attribution TEXT NOT NULL DEFAULT 'unknown';

ALTER TABLE collector_checkpoints ADD COLUMN data_epoch INTEGER NOT NULL DEFAULT 1;
ALTER TABLE collector_checkpoints ADD COLUMN boot_id TEXT NOT NULL DEFAULT '';
ALTER TABLE collector_checkpoints ADD COLUMN start_monotonic_us INTEGER NOT NULL DEFAULT 0;
ALTER TABLE collector_checkpoints ADD COLUMN pid INTEGER NOT NULL DEFAULT 0;
ALTER TABLE collector_checkpoints ADD COLUMN gen_seq INTEGER NOT NULL DEFAULT 0;

ALTER TABLE collector_batches ADD COLUMN data_epoch INTEGER NOT NULL DEFAULT 1;

ALTER TABLE sessions ADD COLUMN issued_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN absolute_expires_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN last_user_activity_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN policy_version INTEGER NOT NULL DEFAULT 1;

CREATE TABLE IF NOT EXISTS reauth_grants (
    token_hash TEXT PRIMARY KEY,
    session_hash TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    object_id TEXT NOT NULL DEFAULT '',
    request_hash TEXT NOT NULL DEFAULT '',
    idempotency_key TEXT NOT NULL DEFAULT '',
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER NOT NULL DEFAULT 0,
    revoked_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_reauth_session ON reauth_grants(session_hash, expires_at);

CREATE TABLE IF NOT EXISTS operations (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    status TEXT NOT NULL,
    phase TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL DEFAULT 'system',
    request_id TEXT NOT NULL DEFAULT '',
    idempotency_key TEXT NOT NULL DEFAULT '',
    desired_revision INTEGER NOT NULL DEFAULT 0,
    applied_revision INTEGER NOT NULL DEFAULT 0,
    target_summary TEXT NOT NULL DEFAULT '',
    journal_path TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL DEFAULT '{}',
    result_json TEXT NOT NULL DEFAULT '{}',
    error_code TEXT NOT NULL DEFAULT '',
    error_message TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    finished_at INTEGER NOT NULL DEFAULT 0,
    version INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_operations_status ON operations(status, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_operations_created ON operations(created_at DESC);

CREATE TABLE IF NOT EXISTS idempotency_records (
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    object_id TEXT NOT NULL,
    idem_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'in_progress',
    operation_id TEXT NOT NULL DEFAULT '',
    status_code INTEGER NOT NULL DEFAULT 0,
    response_json TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (actor, action, object_id, idem_key)
);
CREATE INDEX IF NOT EXISTS idx_idem_expires ON idempotency_records(expires_at);

ALTER TABLE alerts ADD COLUMN state_version INTEGER NOT NULL DEFAULT 1;

CREATE TABLE IF NOT EXISTS alert_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    alert_dedup_key TEXT NOT NULL,
    alert_state_version INTEGER NOT NULL DEFAULT 1,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'system',
    message TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    max_retries INTEGER NOT NULL DEFAULT 5,
    next_retry_at INTEGER NOT NULL DEFAULT 0,
    last_http_status INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    delivered_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_alert_outbox_due ON alert_outbox(status, next_retry_at);
CREATE INDEX IF NOT EXISTS idx_alert_outbox_created ON alert_outbox(created_at DESC);

CREATE TABLE IF NOT EXISTS access_collector_cursors (
    source TEXT PRIMARY KEY,
    source_instance TEXT NOT NULL DEFAULT '',
    cursor_value TEXT NOT NULL DEFAULT '',
    parser_version INTEGER NOT NULL DEFAULT 1,
    last_started_at INTEGER NOT NULL DEFAULT 0,
    last_success_at INTEGER NOT NULL DEFAULT 0,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'idle',
    gap_since INTEGER NOT NULL DEFAULT 0,
    error_code TEXT NOT NULL DEFAULT '',
    error_message TEXT NOT NULL DEFAULT '',
    events_ingested INTEGER NOT NULL DEFAULT 0,
    parse_errors INTEGER NOT NULL DEFAULT 0
);

ALTER TABLE access_details ADD COLUMN client_id INTEGER NOT NULL DEFAULT 0;
ALTER TABLE access_details ADD COLUMN inbound_id INTEGER NOT NULL DEFAULT 0;
ALTER TABLE access_details ADD COLUMN source_instance TEXT NOT NULL DEFAULT '';
ALTER TABLE access_details ADD COLUMN event_dedup_key TEXT NOT NULL DEFAULT '';
ALTER TABLE access_details ADD COLUMN parser_version INTEGER NOT NULL DEFAULT 1;
ALTER TABLE access_details ADD COLUMN collected_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE access_details ADD COLUMN bytes_unavailable_reason TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_access_details_client_time ON access_details(client_id, connected_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_access_details_dedup
    ON access_details(source_core, event_dedup_key) WHERE event_dedup_key != '';

ALTER TABLE config_versions ADD COLUMN operation_id TEXT NOT NULL DEFAULT '';
ALTER TABLE config_versions ADD COLUMN phase TEXT NOT NULL DEFAULT 'applied';
ALTER TABLE config_versions ADD COLUMN journal_path TEXT NOT NULL DEFAULT '';
ALTER TABLE config_versions ADD COLUMN runtime_verified_at INTEGER NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS restore_previews (
    preview_id TEXT PRIMARY KEY,
    backup_id TEXT NOT NULL,
    backup_sha256 TEXT NOT NULL,
    scope TEXT NOT NULL,
    base_revision INTEGER NOT NULL,
    summary_json TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS cert_renewal_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hook_path TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'hook',
    executed_at INTEGER NOT NULL,
    exit_code INTEGER NOT NULL,
    ok INTEGER NOT NULL DEFAULT 0,
    cert_fingerprint TEXT NOT NULL DEFAULT '',
    nginx_fingerprint TEXT NOT NULL DEFAULT '',
    hy2_fingerprint TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_cert_renewal_runs_ts ON cert_renewal_runs(executed_at DESC);

ALTER TABLE cert_checks ADD COLUMN disk_fingerprint TEXT NOT NULL DEFAULT '';
ALTER TABLE cert_checks ADD COLUMN nginx_loaded_fingerprint TEXT NOT NULL DEFAULT '';
ALTER TABLE cert_checks ADD COLUMN hy2_loaded_fingerprint TEXT NOT NULL DEFAULT '';
ALTER TABLE cert_checks ADD COLUMN nginx_tls_ok INTEGER NOT NULL DEFAULT 0;
ALTER TABLE cert_checks ADD COLUMN hy2_quic_ok INTEGER NOT NULL DEFAULT 0;
ALTER TABLE cert_checks ADD COLUMN hy2_quic_detail TEXT NOT NULL DEFAULT '';
ALTER TABLE cert_checks ADD COLUMN last_renewal_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE cert_checks ADD COLUMN last_renewal_exit_code INTEGER;
";

fn migration_checksum(sql: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(sql.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn run_migrations(conn: &mut Connection) -> Result<MigrationReport, String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            checksum TEXT NOT NULL,
            applied_at INTEGER NOT NULL
        );",
    )
    .map_err(|e| format!("create schema_migrations failed: {}", e))?;

    let mut applied_map = std::collections::HashMap::<i64, String>::new();
    {
        let mut stmt = conn
            .prepare("SELECT version, checksum FROM schema_migrations ORDER BY version ASC")
            .map_err(|e| format!("read schema_migrations failed: {}", e))?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
            .map_err(|e| format!("query schema_migrations failed: {}", e))?;
        for row in rows {
            let (v, c) = row.map_err(|e| e.to_string())?;
            applied_map.insert(v, c);
        }
    }

    let previous_version = applied_map.keys().copied().max().unwrap_or(0);
    let mut applied_now = Vec::new();

    for m in MIGRATIONS {
        let full_sql = m.sql_parts.join("\n");
        let checksum = migration_checksum(&full_sql);
        if let Some(existing_checksum) = applied_map.get(&m.version) {
            if existing_checksum != &checksum {
                return Err(format!(
                    "migration V{} ({}) checksum mismatch: expected {}, found {}",
                    m.version, m.name, checksum, existing_checksum
                ));
            }
            continue;
        }

        let tx = conn
            .transaction()
            .map_err(|e| format!("begin migration V{} tx failed: {}", m.version, e))?;
        tx.execute_batch(&full_sql)
            .map_err(|e| format!("apply migration V{} ({}) failed: {}", m.version, m.name, e))?;
        if m.version == 5 {
            run_v5_data_migration_in_tx(&tx)?;
        }
        tx.execute(
            "INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (?1, ?2, ?3, ?4)",
            params![m.version, m.name, checksum, Utc::now().timestamp()],
        )
        .map_err(|e| format!("record migration V{} failed: {}", m.version, e))?;
        tx.commit()
            .map_err(|e| format!("commit migration V{} failed: {}", m.version, e))?;

        applied_now.push(m.version);
    }

    let current_version = MIGRATIONS
        .iter()
        .map(|m| m.version)
        .max()
        .unwrap_or(previous_version);

    Ok(MigrationReport {
        previous_version,
        current_version,
        applied_now,
    })
}

/// Idempotent V5 data migration helper (B01, B02, B13, B14):
/// - Deduplicates any legacy users.core_id conflicts and creates UNIQUE index on users(core_id)
/// - Migrates legacy users -> default VLESS/HY2 clients + client_inbounds + core_identity_aliases
/// - Preserves legacy user-level traffic in legacy_traffic_baseline without duplicating to clients
/// - Backfills unambiguous single-inbound HY2 aggregate attribution while keeping ambiguous Xray as 'unknown'
/// - One-time revokes legacy 7-day admin sessions (policy_version < 2) without affecting proxy clients
pub fn run_v5_data_migration_in_tx(tx: &rusqlite::Transaction<'_>) -> Result<(), String> {
    use rusqlite::OptionalExtension;
    use std::collections::{HashMap, HashSet};

    let now = Utc::now().timestamp();

    // 1. Enumerate legacy users and detect any core_id conflicts before unique indexing
    struct LegacyUserRow {
        id: i64,
        name: String,
        core_id: String,
        vless_uuid: String,
        vless_flow: String,
        hy2_password: String,
        enabled: i64,
        up_bytes: i64,
        down_bytes: i64,
        total_up_lifetime: i64,
        total_down_lifetime: i64,
        created_at: i64,
    }

    let mut users = Vec::new();
    {
        let mut stmt = tx
            .prepare(
                "SELECT id, name, core_id, vless_uuid, vless_flow, hy2_password, enabled,
                        up_bytes, down_bytes, total_up_lifetime, total_down_lifetime, created_at
                 FROM users ORDER BY id ASC",
            )
            .map_err(|e| format!("v5 read users failed: {}", e))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(LegacyUserRow {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    core_id: r.get(2)?,
                    vless_uuid: r.get(3)?,
                    vless_flow: r.get(4)?,
                    hy2_password: r.get(5)?,
                    enabled: r.get(6)?,
                    up_bytes: r.get(7)?,
                    down_bytes: r.get(8)?,
                    total_up_lifetime: r.get(9)?,
                    total_down_lifetime: r.get(10)?,
                    created_at: r.get(11)?,
                })
            })
            .map_err(|e| format!("v5 query users failed: {}", e))?;
        for r in rows {
            users.push(r.map_err(|e| e.to_string())?);
        }
    }

    // Count legacy effective core_id occurrences to detect collisions
    let mut core_id_counts: HashMap<String, usize> = HashMap::new();
    for u in &users {
        let eff = if u.core_id.trim().is_empty() {
            u.name.clone()
        } else {
            u.core_id.clone()
        };
        *core_id_counts.entry(eff).or_insert(0) += 1;
    }

    let mut used_user_core_ids: HashSet<String> = HashSet::new();
    let mut used_client_core_ids: HashSet<String> = HashSet::new();
    {
        let mut stmt = tx
            .prepare("SELECT core_identity FROM clients")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| e.to_string())?;
        for r in rows {
            used_client_core_ids.insert(r.map_err(|e| e.to_string())?);
        }
    }

    // Read inbounds map (id -> (tag, protocol))
    let mut inbound_map: HashMap<i64, (String, String)> = HashMap::new();
    let mut tag_to_inbounds: HashMap<String, Vec<(i64, String)>> = HashMap::new();
    {
        let mut stmt = tx
            .prepare("SELECT id, tag, protocol FROM inbounds")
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
        for r in rows {
            let (iid, tag, proto) = r.map_err(|e| e.to_string())?;
            inbound_map.insert(iid, (tag.clone(), proto.clone()));
            tag_to_inbounds.entry(tag).or_default().push((iid, proto));
        }
    }

    // Read existing user_inbounds grants
    let mut user_grants: HashMap<i64, Vec<i64>> = HashMap::new();
    {
        let mut stmt = tx
            .prepare("SELECT user_id, inbound_id FROM user_inbounds ORDER BY user_id ASC, inbound_id ASC")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))
            .map_err(|e| e.to_string())?;
        for r in rows {
            let (uid, iid) = r.map_err(|e| e.to_string())?;
            user_grants.entry(uid).or_default().push(iid);
        }
    }

    for u in &users {
        let legacy_eff = if u.core_id.trim().is_empty() {
            u.name.clone()
        } else {
            u.core_id.clone()
        };
        let is_conflicting = core_id_counts.get(&legacy_eff).copied().unwrap_or(0) > 1;

        // Ensure users.core_id is unique before adding unique index
        let unique_user_core_id = if !used_user_core_ids.contains(&legacy_eff) {
            used_user_core_ids.insert(legacy_eff.clone());
            legacy_eff.clone()
        } else {
            let gen = format!("usr_{}_{}", u.id, &uuid::Uuid::new_v4().simple().to_string()[..10]);
            used_user_core_ids.insert(gen.clone());
            gen
        };
        if u.core_id != unique_user_core_id {
            tx.execute(
                "UPDATE users SET core_id = ?1 WHERE id = ?2",
                params![unique_user_core_id, u.id],
            )
            .map_err(|e| format!("v5 normalize users.core_id failed: {}", e))?;
        }

        // Preserve legacy user-level traffic baseline idempotently (NEVER copy to clients!)
        tx.execute(
            "INSERT OR IGNORE INTO legacy_traffic_baseline
                (user_id, legacy_up_cycle, legacy_down_cycle, legacy_up_lifetime, legacy_down_lifetime, migrated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                u.id,
                u.up_bytes,
                u.down_bytes,
                u.total_up_lifetime,
                u.total_down_lifetime,
                now
            ],
        )
        .map_err(|e| format!("v5 legacy_traffic_baseline failed: {}", e))?;

        // Check if this user already has clients migrated
        let existing_clients: i64 = tx
            .query_row(
                "SELECT count(*) FROM clients WHERE user_id = ?1",
                params![u.id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if existing_clients > 0 {
            continue;
        }

        let grants = user_grants.get(&u.id).cloned().unwrap_or_default();
        let vless_grants: Vec<i64> = grants
            .iter()
            .copied()
            .filter(|iid| {
                inbound_map
                    .get(iid)
                    .map(|(_, p)| p == "vless-reality")
                    .unwrap_or(false)
            })
            .collect();
        let hy2_grants: Vec<i64> = grants
            .iter()
            .copied()
            .filter(|iid| {
                inbound_map
                    .get(iid)
                    .map(|(_, p)| p == "hysteria2")
                    .unwrap_or(false)
            })
            .collect();

        // 1a. Default VLESS client (preserve original vless_uuid and vless_flow)
        if !u.vless_uuid.trim().is_empty() {
            let vless_core_id = format!(
                "cli_v_{}_{}",
                u.id,
                &uuid::Uuid::new_v4().simple().to_string()[..10]
            );
            used_client_core_ids.insert(vless_core_id.clone());
            let vless_sub_token = {
                let mut tok = crate::auth::generate_sub_token();
                while tx
                    .query_row(
                        "SELECT 1 FROM users WHERE sub_token = ?1 UNION SELECT 1 FROM clients WHERE sub_token = ?1",
                        params![tok],
                        |_| Ok(true),
                    )
                    .optional()
                    .unwrap_or(None)
                    .unwrap_or(false)
                {
                    tok = crate::auth::generate_sub_token();
                }
                tok
            };
            let vless_name = format!("{}-VLESS", u.name);
            tx.execute(
                "INSERT INTO clients
                    (user_id, name, protocol, core_identity, sub_token, vless_uuid, vless_flow,
                     hy2_password, cred_version, enabled, expire_at, note, is_default, version, created_at, deleted_at)
                 VALUES (?1, ?2, 'vless-reality', ?3, ?4, ?5, ?6, '', 1, ?7, 0, 'migrated-default', 1, 1, ?8, 0)",
                params![
                    u.id,
                    vless_name,
                    vless_core_id,
                    vless_sub_token,
                    u.vless_uuid,
                    u.vless_flow,
                    u.enabled,
                    if u.created_at > 0 { u.created_at } else { now }
                ],
            )
            .map_err(|e| format!("v5 create default vless client failed: {}", e))?;
            let vless_cid = tx.last_insert_rowid();

            for iid in &vless_grants {
                tx.execute(
                    "INSERT OR IGNORE INTO client_inbounds (client_id, inbound_id, created_at) VALUES (?1, ?2, ?3)",
                    params![vless_cid, iid, now],
                )
                .map_err(|e| e.to_string())?;
                let scoped_alias = format!("{}@ib{}", vless_core_id, iid);
                tx.execute(
                    "INSERT OR IGNORE INTO core_identity_aliases
                        (protocol, alias, client_id, user_id, inbound_id, is_legacy, conflict_flagged, created_at)
                     VALUES ('vless-reality', ?1, ?2, ?3, ?4, 0, 0, ?5)",
                    params![scoped_alias, vless_cid, u.id, iid, now],
                )
                .map_err(|e| e.to_string())?;
            }
            // Register client's own core_identity alias
            tx.execute(
                "INSERT OR IGNORE INTO core_identity_aliases
                    (protocol, alias, client_id, user_id, inbound_id, is_legacy, conflict_flagged, created_at)
                 VALUES ('vless-reality', ?1, ?2, ?3, 0, 0, 0, ?4)",
                params![vless_core_id, vless_cid, u.id, now],
            )
            .map_err(|e| e.to_string())?;
            // Register legacy core_id alias (mark conflict_flagged if ambiguous)
            tx.execute(
                "INSERT OR IGNORE INTO core_identity_aliases
                    (protocol, alias, client_id, user_id, inbound_id, is_legacy, conflict_flagged, created_at)
                 VALUES ('vless-reality', ?1, ?2, ?3, 0, 1, ?4, ?5)",
                params![
                    legacy_eff,
                    vless_cid,
                    u.id,
                    if is_conflicting { 1 } else { 0 },
                    now
                ],
            )
            .map_err(|e| e.to_string())?;
        }

        // 1b. Default HY2 client (preserve original hy2_password and non-conflicting legacy core_id so
        //     existing HY2 clients keep authenticating without disruption per SPEC B13.9)
        if !u.hy2_password.trim().is_empty() {
            let hy2_core_id = if !is_conflicting && !used_client_core_ids.contains(&legacy_eff) {
                used_client_core_ids.insert(legacy_eff.clone());
                legacy_eff.clone()
            } else {
                let gen = format!(
                    "cli_h_{}_{}",
                    u.id,
                    &uuid::Uuid::new_v4().simple().to_string()[..10]
                );
                used_client_core_ids.insert(gen.clone());
                gen
            };
            let hy2_sub_token = {
                let mut tok = crate::auth::generate_sub_token();
                while tx
                    .query_row(
                        "SELECT 1 FROM users WHERE sub_token = ?1 UNION SELECT 1 FROM clients WHERE sub_token = ?1",
                        params![tok],
                        |_| Ok(true),
                    )
                    .optional()
                    .unwrap_or(None)
                    .unwrap_or(false)
                {
                    tok = crate::auth::generate_sub_token();
                }
                tok
            };
            let hy2_name = format!("{}-HY2", u.name);
            tx.execute(
                "INSERT INTO clients
                    (user_id, name, protocol, core_identity, sub_token, vless_uuid, vless_flow,
                     hy2_password, cred_version, enabled, expire_at, note, is_default, version, created_at, deleted_at)
                 VALUES (?1, ?2, 'hysteria2', ?3, ?4, '', '', ?5, 1, ?6, 0, 'migrated-default', 1, 1, ?7, 0)",
                params![
                    u.id,
                    hy2_name,
                    hy2_core_id,
                    hy2_sub_token,
                    u.hy2_password,
                    u.enabled,
                    if u.created_at > 0 { u.created_at } else { now }
                ],
            )
            .map_err(|e| format!("v5 create default hy2 client failed: {}", e))?;
            let hy2_cid = tx.last_insert_rowid();

            for iid in &hy2_grants {
                tx.execute(
                    "INSERT OR IGNORE INTO client_inbounds (client_id, inbound_id, created_at) VALUES (?1, ?2, ?3)",
                    params![hy2_cid, iid, now],
                )
                .map_err(|e| e.to_string())?;
            }
            let single_hy2_iid = if hy2_grants.len() == 1 { hy2_grants[0] } else { 0 };
            tx.execute(
                "INSERT OR IGNORE INTO core_identity_aliases
                    (protocol, alias, client_id, user_id, inbound_id, is_legacy, conflict_flagged, created_at)
                 VALUES ('hysteria2', ?1, ?2, ?3, ?4, 0, 0, ?5)",
                params![hy2_core_id, hy2_cid, u.id, single_hy2_iid, now],
            )
            .map_err(|e| e.to_string())?;
            if hy2_core_id != legacy_eff {
                tx.execute(
                    "INSERT OR IGNORE INTO core_identity_aliases
                        (protocol, alias, client_id, user_id, inbound_id, is_legacy, conflict_flagged, created_at)
                     VALUES ('hysteria2', ?1, ?2, ?3, ?4, 1, ?5, ?6)",
                    params![
                        legacy_eff,
                        hy2_cid,
                        u.id,
                        single_hy2_iid,
                        if is_conflicting { 1 } else { 0 },
                        now
                    ],
                )
                .map_err(|e| e.to_string())?;
            }
        }
    }

    // Create UNIQUE index on users(core_id) to guarantee no future collisions (B01.5)
    tx.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_core_id_unique ON users(core_id) WHERE core_id != ''",
        [],
    )
    .map_err(|e| format!("v5 unique index users.core_id failed: {}", e))?;

    // 2. Backfill unambiguous single-inbound HY2 historical aggregates; keep ambiguous Xray as 'unknown' (B02.5)
    for (tag, matches) in &tag_to_inbounds {
        if matches.len() == 1 && matches[0].1 == "hysteria2" {
            let iid = matches[0].0;
            tx.execute(
                "UPDATE traffic_agg_daily
                 SET inbound_id = ?1, attribution = 'migrated_single_inbound'
                 WHERE protocol = 'hysteria2' AND inbound_tag = ?2 AND inbound_id = 0",
                params![iid, tag],
            )
            .map_err(|e| e.to_string())?;
            tx.execute(
                "UPDATE traffic_agg_monthly
                 SET inbound_id = ?1, attribution = 'migrated_single_inbound'
                 WHERE protocol = 'hysteria2' AND inbound_tag = ?2 AND inbound_id = 0",
                params![iid, tag],
            )
            .map_err(|e| e.to_string())?;
        }
    }

    // 3. B14.4.3 One-time migration of legacy 7-day admin sessions (policy_version < 2)
    let policy_ver: i64 = tx
        .query_row(
            "SELECT value FROM kv_settings WHERE key = 'session_policy_version'",
            [],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(|e| e.to_string())?
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(1);

    if policy_ver < crate::auth::SESSION_POLICY_VERSION {
        tx.execute(
            "UPDATE sessions
             SET revoked_at = ?1
             WHERE revoked_at = 0 AND policy_version < ?2",
            params![now, crate::auth::SESSION_POLICY_VERSION],
        )
        .map_err(|e| format!("v5 revoke legacy sessions failed: {}", e))?;
        tx.execute(
            "INSERT INTO kv_settings (key, value) VALUES ('session_policy_version', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![crate::auth::SESSION_POLICY_VERSION.to_string()],
        )
        .map_err(|e| e.to_string())?;
    }

    // 4. Initialize data_epoch & desired_revision if absent
    tx.execute(
        "INSERT OR IGNORE INTO kv_settings (key, value) VALUES ('data_epoch', '1')",
        [],
    )
    .map_err(|e| e.to_string())?;
    let max_cfg_ver: i64 = tx
        .query_row("SELECT COALESCE(MAX(version), 0) FROM config_versions", [], |r| r.get(0))
        .unwrap_or(0);
    tx.execute(
        "INSERT OR IGNORE INTO kv_settings (key, value) VALUES ('desired_revision', ?1)",
        params![max_cfg_ver.to_string()],
    )
    .map_err(|e| e.to_string())?;

    Ok(())
}

pub fn list_applied_migrations(conn: &Connection) -> Result<Vec<MigrationRecord>, String> {
    let mut stmt = conn
        .prepare("SELECT version, name, checksum, applied_at FROM schema_migrations ORDER BY version ASC")
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |r| {
            Ok(MigrationRecord {
                version: r.get(0)?,
                name: r.get(1)?,
                checksum: r.get(2)?,
                applied_at: r.get(3)?,
            })
        })
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(|e| e.to_string())?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_migrations_fresh_and_idempotent() {
        let mut conn = Connection::open_in_memory().unwrap();
        let r1 = run_migrations(&mut conn).unwrap();
        assert_eq!(r1.previous_version, 0);
        assert_eq!(r1.current_version, 5);
        assert_eq!(r1.applied_now, vec![1, 2, 3, 4, 5]);

        let r2 = run_migrations(&mut conn).unwrap();
        assert_eq!(r2.previous_version, 5);
        assert_eq!(r2.current_version, 5);
        assert!(r2.applied_now.is_empty());

        let list = list_applied_migrations(&conn).unwrap();
        assert_eq!(list.len(), 5);
        assert_eq!(list[0].name, "baseline_schema");
        assert_eq!(list[1].name, "m1_reliability_ledger_and_sessions");
        assert_eq!(list[2].name, "m2_grants_auto_reset_and_rule_templates");
        assert_eq!(list[3].name, "m3_obs_audit_backup_and_xray_upgrade");
        assert_eq!(list[4].name, "v03_clients_sessions_ops_and_observability");
    }

    #[test]
    fn test_migrations_lossless_on_legacy_db() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE kv_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE inbounds (id INTEGER PRIMARY KEY AUTOINCREMENT, tag TEXT UNIQUE NOT NULL, remark TEXT NOT NULL, protocol TEXT NOT NULL, listen TEXT NOT NULL DEFAULT '0.0.0.0', port INTEGER NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, settings_json TEXT NOT NULL DEFAULT '{}', total_up INTEGER NOT NULL DEFAULT 0, total_down INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL, sub_token TEXT UNIQUE NOT NULL, vless_uuid TEXT NOT NULL, vless_flow TEXT NOT NULL DEFAULT 'xtls-rprx-vision', hy2_password TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, up_bytes INTEGER NOT NULL DEFAULT 0, down_bytes INTEGER NOT NULL DEFAULT 0, quota_bytes INTEGER NOT NULL DEFAULT 0, expire_at INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
             CREATE TABLE traffic_samples (ts INTEGER PRIMARY KEY, up_bps REAL NOT NULL, down_bps REAL NOT NULL, up_delta INTEGER NOT NULL DEFAULT 0, down_delta INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, username TEXT NOT NULL, expires_at INTEGER NOT NULL);
             INSERT INTO inbounds (tag, remark, protocol, listen, port, enabled, settings_json) VALUES ('in-443-tcp', 'VLESS', 'vless-reality', '0.0.0.0', 443, 1, '{}');
             INSERT INTO users (name, sub_token, vless_uuid, vless_flow, hy2_password, enabled, up_bytes, down_bytes, quota_bytes, expire_at, note, created_at)
             VALUES ('vless', 'legacy_tok_12345', '11111111-2222-4333-8444-555555555555', 'xtls-rprx-vision', 'legacy_hy2', 1, 4200015604, 7450185389, 214748364800, 1823529600, 'migrated', 1795593912);
             INSERT INTO sessions (token_hash, username, expires_at) VALUES ('old_7d_hash_01', 'admin', 9999999999);",
        )
        .unwrap();

        let report = run_migrations(&mut conn).unwrap();
        assert_eq!(report.current_version, 5);

        let (name, core_id, tok, up, down, life_up, ver): (String, String, String, i64, i64, i64, i64) = conn
            .query_row(
                "SELECT name, core_id, sub_token, up_bytes, down_bytes, total_up_lifetime, version FROM users WHERE name='vless'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
            )
            .unwrap();
        assert_eq!(name, "vless");
        assert_eq!(core_id, "vless");
        assert_eq!(tok, "legacy_tok_12345");
        assert_eq!(up, 4200015604);
        assert_eq!(down, 7450185389);
        assert_eq!(life_up, 4200015604);
        assert_eq!(ver, 1);

        // Verify V5 migrated default VLESS + HY2 clients and client_inbounds without duplicating traffic
        let client_count: i64 = conn
            .query_row("SELECT count(*) FROM clients WHERE deleted_at = 0", [], |r| r.get(0))
            .unwrap();
        assert_eq!(client_count, 2);
        let client_up_sum: i64 = conn
            .query_row("SELECT COALESCE(SUM(up_bytes), 0) FROM clients", [], |r| r.get(0))
            .unwrap();
        assert_eq!(client_up_sum, 0, "legacy user traffic must not be copied onto clients");
        let ci_count: i64 = conn
            .query_row("SELECT count(*) FROM client_inbounds", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ci_count, 1);

        // Verify B14 one-time revocation of legacy 7-day session
        let revoked: i64 = conn
            .query_row(
                "SELECT revoked_at FROM sessions WHERE token_hash = 'old_7d_hash_01'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(revoked > 0, "legacy 7-day session must be revoked on V5 migration");
    }
}
