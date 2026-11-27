//! B12: Versioned OpenAPI 3.1 specification & error code dictionary.
//! Owned by Phase 1-A (`worker_api_ops`).

use serde_json::{json, Map, Value};

pub const OPENAPI_SPEC_VERSION: &str = "0.3.0";

fn err_content() -> Value {
    json!({
        "application/json": {
            "schema": { "$ref": "#/components/schemas/ErrorResponse" }
        }
    })
}

fn std_errors() -> Value {
    let content = err_content();
    json!({
        "400": { "description": "Invalid request or JSON payload", "content": content },
        "401": { "description": "Unauthenticated or session expired/revoked", "content": content },
        "403": { "description": "CSRF rejected or password reauthentication required/invalid", "content": content },
        "404": { "description": "Resource not found", "content": content },
        "409": { "description": "Optimistic lock, idempotency, or state conflict", "content": content },
        "423": { "description": "Exclusive maintenance / restore barrier active", "content": content }
    })
}

fn op(
    summary: &str,
    tags: &[&str],
    auth: bool,
    reauth: bool,
    idempotent: bool,
    success_code: &str,
    success_desc: &str,
) -> Value {
    let mut security = Vec::new();
    if auth {
        security.push(json!({ "SessionCookie": [] }));
    }
    if reauth {
        security.push(json!({ "ReauthToken": [] }));
    }
    let mut parameters = Vec::new();
    if idempotent {
        parameters.push(json!({
            "name": "Idempotency-Key",
            "in": "header",
            "required": false,
            "description": "Scoped idempotency key (retained 7 days). Same key + same canonical request replays prior outcome; different payload returns 409 IDEMPOTENCY_CONFLICT.",
            "schema": { "type": "string", "minLength": 1, "maxLength": 128 }
        }));
    }
    if reauth {
        parameters.push(json!({
            "name": "X-Reauth-Token",
            "in": "header",
            "required": true,
            "description": "Single-use short-lived reauthentication token minted by POST /api/auth/reauthenticate, strictly bound to session, action, object_id, canonical SHA-256 request_hash, and exact idempotency_key.",
            "schema": { "type": "string" }
        }));
    }
    let mut responses = std_errors();
    responses[success_code] = json!({
        "description": success_desc,
        "headers": {
            "Cache-Control": { "schema": { "type": "string", "enum": ["no-store"] } },
            "X-Request-Id": { "schema": { "type": "string" } }
        },
        "content": {
            "application/json": {
                "schema": { "type": "object" }
            }
        }
    });
    json!({
        "summary": summary,
        "tags": tags,
        "security": security,
        "parameters": parameters,
        "responses": responses
    })
}

fn build_schemas() -> Value {
    let mut m = Map::new();
    m.insert(
        "ErrorResponse".into(),
        json!({
            "type": "object",
            "required": ["ok", "code", "message", "request_id"],
            "properties": {
                "ok": { "type": "boolean", "const": false },
                "code": { "type": "string" },
                "message": { "type": "string" },
                "error": { "type": "string" },
                "field": { "type": ["string", "null"] },
                "request_id": { "type": "string" },
                "operation_id": { "type": ["string", "null"] }
            }
        }),
    );
    m.insert(
        "PaginationMeta".into(),
        json!({
            "type": "object",
            "required": ["total", "limit", "offset", "has_more"],
            "properties": {
                "total": { "type": "integer", "minimum": 0 },
                "limit": { "type": "integer", "minimum": 1 },
                "offset": { "type": "integer", "minimum": 0 },
                "has_more": { "type": "boolean" }
            }
        }),
    );
    m.insert(
        "AuthStatusResponse".into(),
        json!({
            "type": "object",
            "required": ["authenticated", "server_time", "policy_version", "request_id"],
            "properties": {
                "authenticated": { "type": "boolean" },
                "username": { "type": ["string", "null"] },
                "server_time": { "type": "integer" },
                "issued_at": { "type": ["integer", "null"] },
                "last_user_activity_at": { "type": ["integer", "null"] },
                "idle_expires_at": { "type": ["integer", "null"] },
                "absolute_expires_at": { "type": ["integer", "null"] },
                "effective_expires_at": { "type": ["integer", "null"] },
                "policy_version": { "type": "integer" },
                "request_id": { "type": "string" }
            }
        }),
    );
    m.insert(
        "ReauthRequest".into(),
        json!({
            "type": "object",
            "required": ["password", "action", "request_hash"],
            "properties": {
                "password": { "type": "string" },
                "action": { "type": "string" },
                "object_id": { "type": "string" },
                "request_hash": { "type": "string", "minLength": 64, "maxLength": 64 },
                "idempotency_key": { "type": "string" }
            }
        }),
    );
    m.insert(
        "ClientSummary".into(),
        json!({
            "type": "object",
            "required": ["id", "user_id", "name", "protocol", "core_identity", "cred_version", "enabled", "version", "secrets_redacted"],
            "properties": {
                "id": { "type": "integer" },
                "user_id": { "type": "integer" },
                "name": { "type": "string" },
                "protocol": { "type": "string", "enum": ["vless-reality", "hysteria2"] },
                "core_identity": { "type": "string" },
                "cred_version": { "type": "integer" },
                "enabled": { "type": "boolean" },
                "active": { "type": "boolean" },
                "expire_at": { "type": "integer" },
                "effective_expire_at": { "type": "integer" },
                "inbound_ids": { "type": "array", "items": { "type": "integer" } },
                "up_bytes": { "type": "integer" },
                "down_bytes": { "type": "integer" },
                "online_conns": { "type": ["integer", "null"] },
                "online_conns_unavailable_reason": { "type": ["string", "null"] },
                "secrets_redacted": { "type": "boolean", "const": true },
                "version": { "type": "integer" }
            }
        }),
    );
    m.insert(
        "OperationRecord".into(),
        json!({
            "type": "object",
            "required": ["id", "kind", "status", "phase", "desired_revision", "applied_revision", "created_at", "updated_at", "version"],
            "properties": {
                "id": { "type": "string" },
                "kind": { "type": "string" },
                "status": {
                    "type": "string",
                    "enum": ["queued", "validating", "downloading", "verifying", "applying", "switching", "restarting", "rolling_back", "succeeded", "failed", "rolled_back", "degraded", "cancelled"]
                },
                "phase": { "type": "string" },
                "actor": { "type": "string" },
                "request_id": { "type": "string" },
                "desired_revision": { "type": "integer" },
                "applied_revision": { "type": "integer" },
                "error_code": { "type": "string" },
                "error_message": { "type": "string" },
                "created_at": { "type": "integer" },
                "updated_at": { "type": "integer" },
                "finished_at": { "type": "integer" },
                "version": { "type": "integer" }
            }
        }),
    );
    m.insert(
        "AsyncAcceptedResponse".into(),
        json!({
            "type": "object",
            "required": ["accepted", "operation_id", "operation_status", "desired_revision", "applied_revision", "request_id"],
            "properties": {
                "accepted": { "type": "boolean", "const": true },
                "operation_id": { "type": "string" },
                "operation_status": { "type": "string" },
                "desired_revision": { "type": "integer" },
                "applied_revision": { "type": "integer" },
                "request_id": { "type": "string" }
            }
        }),
    );
    Value::Object(m)
}

fn build_paths() -> Value {
    let mut p = Map::new();

    // Health & discovery
    p.insert("/health/live".into(), json!({ "get": op("Liveness probe (public, minimal non-sensitive status)", &["Health"], false, false, false, "200", "Process alive") }));
    p.insert("/health/ready".into(), json!({ "get": op("Readiness probe checking DB writability, task recovery completion, maintenance barrier, core & collector freshness", &["Health"], false, false, false, "200", "Node ready (returns 503 if not ready)") }));
    p.insert("/capabilities".into(), json!({ "get": op("Query supported protocols, metric field availability with unavailable_reason, and subscription client verification status", &["Health"], true, false, false, "200", "Runtime capabilities matrix") }));
    p.insert("/collectors/status".into(), json!({ "get": op("Query system/Xray/HY2/access collector freshness, generation, latency, and gaps", &["Health"], true, false, false, "200", "Collector status snapshot") }));
    p.insert("/openapi.json".into(), json!({ "get": op("Retrieve versioned OpenAPI 3.1 specification and error code dictionary", &["Health"], true, false, false, "200", "OpenAPI 3.1 JSON document") }));

    // Auth & B14
    p.insert("/auth/status".into(), json!({ "get": op("Query current admin session deadlines and server time without extending idle timeout", &["Auth"], false, false, false, "200", "Session status") }));
    p.insert("/auth/login".into(), json!({ "post": op("Authenticate admin and issue 8h-absolute / 15m-idle session cookie", &["Auth"], false, false, false, "200", "Authenticated") }));
    p.insert("/auth/logout".into(), json!({ "post": op("Revoke current admin session and all its unconsumed reauthentication grants", &["Auth"], true, false, false, "200", "Logged out") }));
    p.insert("/auth/activity".into(), json!({ "post": op("Record genuine user interaction and advance server-side idle deadline without altering absolute_expires_at", &["Auth"], true, false, false, "200", "Idle deadline advanced") }));
    p.insert("/auth/reauthenticate".into(), json!({ "post": op("Verify current admin password on an active session to mint a single-use scoped X-Reauth-Token (TTL <= 300s, capped by session expiry)", &["Auth"], true, false, false, "200", "Scoped reauth token minted") }));
    p.insert("/auth/password".into(), json!({ "post": op("Change admin password (verifies current password, revokes all prior sessions and unconsumed reauth grants)", &["Auth"], true, false, false, "200", "Password changed") }));
    p.insert("/auth/settings".into(), json!({ "post": op("Update admin authentication settings (requires X-Reauth-Token)", &["Auth"], true, true, false, "200", "Auth settings updated") }));
    p.insert("/auth/sessions".into(), json!({ "get": op("List active admin sessions", &["Auth"], true, false, false, "200", "Active sessions") }));
    p.insert("/auth/sessions/{id}".into(), json!({ "delete": op("Revoke a specific admin session and its unconsumed reauth grants", &["Auth"], true, false, false, "200", "Session revoked") }));
    p.insert("/auth/sessions/revoke-others".into(), json!({ "post": op("Revoke all other admin sessions and their unconsumed reauth grants", &["Auth"], true, false, false, "200", "Other sessions revoked") }));

    // Overview & Inbounds
    p.insert("/overview".into(), json!({ "get": op("System telemetry, cores, inbounds, 24h traffic series, config sync, and active alerts", &["Overview"], true, false, false, "200", "Overview snapshot") }));
    p.insert("/inbounds".into(), json!({
        "get": op("List inbounds with pagination", &["Inbounds"], true, false, false, "200", "Paginated inbound list"),
        "post": op("Create inbound and apply config", &["Inbounds"], true, false, false, "201", "Inbound created")
    }));
    p.insert("/inbounds/generate-reality-keys".into(), json!({ "post": op("Generate REALITY x25519 keypair and short ID", &["Inbounds"], true, false, false, "200", "Keypair generated") }));
    p.insert("/inbounds/{id}".into(), json!({
        "put": op("Update inbound with optimistic lock and apply config", &["Inbounds"], true, false, false, "200", "Inbound updated"),
        "delete": op("Delete inbound (tombstoned, removes grants only) and apply config", &["Inbounds"], true, false, false, "200", "Inbound deleted")
    }));
    p.insert("/inbounds/{id}/reveal-secrets".into(), json!({
        "post": op("Reveal inbound private_key / stats_secret (requires X-Reauth-Token)", &["Inbounds"], true, true, false, "200", "Inbound secrets revealed")
    }));

    // Users
    p.insert("/users".into(), json!({
        "get": op("List users (paginated, redacted by default: no plaintext UUID/HY2 password/sub_token/URLs)", &["Users"], true, false, false, "200", "Paginated redacted user list"),
        "post": op("Atomically create user, default clients, and validated inbound grants", &["Users"], true, false, true, "201", "User created")
    }));
    p.insert("/users/{id}".into(), json!({
        "put": op("Update user profile & compatible default-client grants with optimistic locking (409 on ambiguous multi-client edits)", &["Users"], true, false, false, "200", "User updated"),
        "delete": op("Delete user and tombstone all child clients", &["Users"], true, false, true, "200", "User deleted")
    }));
    p.insert("/users/{id}/reveal-secrets".into(), json!({ "post": op("Reveal user aggregate subscription URLs and credentials (requires X-Reauth-Token)", &["Users"], true, true, false, "200", "User secrets revealed") }));
    p.insert("/users/{id}/reset-traffic".into(), json!({ "post": op("Reset user & child client current cycle traffic (preserves lifetime & permanent aggregates; idempotent)", &["Users"], true, false, true, "200", "Cycle traffic reset") }));
    p.insert("/users/{id}/adjust-quota".into(), json!({ "post": op("Adjust user shared quota bytes", &["Users"], true, false, true, "200", "Quota adjusted") }));
    p.insert("/users/{id}/renew".into(), json!({ "post": op("Renew user expiry (relative extend_days protected by idempotency; never re-enables manually disabled user)", &["Users"], true, false, true, "200", "User renewed") }));
    p.insert("/users/{id}/reset-history".into(), json!({ "get": op("Get user periodic reset history", &["Users"], true, false, false, "200", "Reset history") }));
    p.insert("/users/{id}/rotate-token".into(), json!({ "post": op("Rotate user aggregate subscription token without restarting cores", &["Users"], true, false, true, "200", "User token rotated") }));
    p.insert("/users/{id}/rotate-credentials".into(), json!({ "post": op("Rotate legacy default-client credentials (409 on multi-client ambiguity)", &["Users"], true, false, true, "200", "Credentials rotated") }));

    // Clients (B13)
    p.insert("/users/{id}/clients".into(), json!({
        "get": op("List independent clients of a user (paginated, secrets redacted)", &["Clients"], true, false, false, "200", "Paginated client list"),
        "post": op("Atomically create an independent protocol client with validated same-protocol inbound grants", &["Clients"], true, false, true, "201", "Client created")
    }));
    p.insert("/clients/{id}".into(), json!({
        "get": op("Get independent client details (secrets redacted)", &["Clients"], true, false, false, "200", "Client detail"),
        "patch": op("Partially update independent client with optimistic lock version", &["Clients"], true, false, false, "200", "Client updated"),
        "delete": op("Delete independent client (secret-free tombstone preserved for history) and revoke access", &["Clients"], true, false, true, "200", "Client deleted")
    }));
    p.insert("/clients/{id}/reveal-secrets".into(), json!({ "post": op("Reveal independent client credentials and client-scoped subscription URLs (requires X-Reauth-Token)", &["Clients"], true, true, false, "200", "Client secrets revealed") }));
    p.insert("/clients/{id}/inbounds".into(), json!({ "put": op("Atomically validate same-protocol inbounds and replace client_inbounds grants with optimistic lock", &["Clients"], true, false, false, "200", "Client inbounds updated") }));
    p.insert("/clients/{id}/rotate-credentials".into(), json!({ "post": op("Rotate independent client protocol credential (UUID or HY2 password) with optimistic lock & idempotency", &["Clients"], true, false, true, "200", "Client credentials rotated") }));
    p.insert("/clients/{id}/rotate-token".into(), json!({ "post": op("Rotate independent client subscription token only (no core restart)", &["Clients"], true, false, true, "200", "Client subscription token rotated") }));
    p.insert("/clients/{id}/stats".into(), json!({ "get": op("Query client usage, attribution quality, and online connection capability (supports tombstoned clients)", &["Clients"], true, false, false, "200", "Client statistics") }));
    p.insert("/subscriptions/preview/{id}".into(), json!({ "get": op("Admin preview of user aggregate subscription output", &["Subscriptions"], true, false, false, "200", "User subscription preview") }));
    p.insert("/subscriptions/clients/{id}/preview".into(), json!({ "get": op("Admin preview of client-isolated subscription output", &["Subscriptions"], true, false, false, "200", "Client subscription preview") }));

    // Operations (B05/B12)
    p.insert("/operations".into(), json!({ "get": op("List persistent operations with filtering (kind, status) and pagination", &["Operations"], true, false, false, "200", "Paginated operations") }));
    p.insert("/operations/{id}".into(), json!({ "get": op("Get detailed persistent operation state, phase, revisions, and result", &["Operations"], true, false, false, "200", "Operation record") }));
    p.insert("/operations/{id}/retry".into(), json!({ "post": op("Controlled retry of an eligible terminal operation", &["Operations"], true, false, true, "200", "Operation retried") }));
    p.insert("/operations/{id}/cancel".into(), json!({ "post": op("Cancel a pre-switch operation according to legal state machine transitions", &["Operations"], true, false, true, "200", "Operation cancelled") }));

    // Stats & Audit
    p.insert("/stats/reconciliation".into(), json!({ "get": op("Reconcile cycle_usage, lifetime_usage, host_nic_usage, legacy_unattributed, and client vs user sums", &["Stats"], true, false, false, "200", "Reconciliation report") }));
    p.insert("/stats/summary".into(), json!({ "get": op("Query permanent daily/monthly traffic aggregates", &["Stats"], true, false, false, "200", "Aggregate summary") }));
    p.insert("/stats/export".into(), json!({ "get": op("Export permanent traffic aggregates (CSV/JSON)", &["Stats"], true, false, false, "200", "Exported stats") }));
    p.insert("/stats/access-details".into(), json!({ "get": op("Query access event details with source/availability metadata", &["Stats"], true, false, false, "200", "Access details") }));
    p.insert("/stats/access-details/cleanup".into(), json!({ "post": op("Clean expired access details only (never deletes permanent aggregates)", &["Stats"], true, false, false, "200", "Access details cleaned") }));
    p.insert("/stats/aggregates/manual-purge".into(), json!({ "post": op("Explicit manual purge of permanent aggregates (requires confirm token + X-Reauth-Token)", &["Stats"], true, true, true, "200", "Aggregates purged") }));
    p.insert("/stats/storage".into(), json!({ "get": op("Inspect data directory disk usage and table retention status", &["Stats"], true, false, false, "200", "Storage status") }));
    p.insert("/audit-logs".into(), json!({ "get": op("Query sanitized admin & system audit logs", &["Audit"], true, false, false, "200", "Audit logs") }));

    // Rules, Cores, Alerts, Settings
    p.insert("/rules/templates".into(), json!({
        "get": op("Get active routing/DNS template and version history", &["Rules"], true, false, false, "200", "Rule templates"),
        "post": op("Validate and save a new active routing/DNS template version", &["Rules"], true, false, false, "201", "Template saved")
    }));
    p.insert("/rules/templates/preview".into(), json!({ "post": op("Validate and preview compiled routing rules", &["Rules"], true, false, false, "200", "Template preview") }));
    p.insert("/rules/templates/{version}/rollback".into(), json!({ "post": op("Rollback active routing/DNS template to a previous version", &["Rules"], true, false, false, "200", "Template rolled back") }));
    p.insert("/rules/templates/reset-default".into(), json!({ "post": op("Reset routing/DNS template to builtin default", &["Rules"], true, false, false, "200", "Template reset") }));
    p.insert("/cores".into(), json!({ "get": op("Get core runtime statuses, cert summary, config sync, and collector health", &["Cores"], true, false, false, "200", "Core statuses") }));
    p.insert("/cores/{service}/restart".into(), json!({ "post": op("Serialized restart and health verification of a core service", &["Cores"], true, false, false, "200", "Core restarted") }));
    p.insert("/cores/apply".into(), json!({ "post": op("Force-render, validate, and apply configs for Xray and Hysteria2", &["Cores"], true, false, false, "200", "Configs applied") }));
    p.insert("/config-versions".into(), json!({ "get": op("List config version history with pagination", &["Cores"], true, false, false, "200", "Config versions") }));
    p.insert("/alerts".into(), json!({ "get": op("List active/historical alerts and collector gaps", &["Alerts"], true, false, false, "200", "Alerts") }));
    p.insert("/alerts/webhooks".into(), json!({
        "get": op("Get masked webhook config and deliveries", &["Alerts"], true, false, false, "200", "Webhook config"),
        "put": op("Update webhook notification config", &["Alerts"], true, false, false, "200", "Webhook updated")
    }));
    p.insert("/alerts/webhooks/test".into(), json!({ "post": op("Send test webhook alert", &["Alerts"], true, false, false, "200", "Test dispatched") }));
    p.insert("/logs".into(), json!({ "get": op("Read sanitized service logs", &["Logs"], true, false, false, "200", "Sanitized logs") }));
    p.insert("/settings".into(), json!({
        "get": op("Read panel settings and node metadata", &["Settings"], true, false, false, "200", "Panel settings"),
        "put": op("Update panel display settings", &["Settings"], true, false, false, "200", "Settings saved")
    }));

    // Backups & Ops
    p.insert("/backup/export".into(), json!({ "get": op("Legacy JSON backup export (requires X-Reauth-Token)", &["Backups"], true, true, false, "200", "Backup JSON exported") }));
    p.insert("/backups".into(), json!({ "get": op("List manual business backups", &["Backups"], true, false, false, "200", "Backup list") }));
    p.insert("/backups/manual".into(), json!({ "post": op("Create manual consistent backup package", &["Backups"], true, false, true, "201", "Backup created") }));
    p.insert("/backups/import".into(), json!({ "post": op("Import and verify external backup package (up to 64 MiB)", &["Backups"], true, false, false, "201", "Backup imported") }));
    p.insert("/backups/{id}/download".into(), json!({ "get": op("Download backup archive (requires X-Reauth-Token)", &["Backups"], true, true, false, "200", "Backup archive") }));
    p.insert("/backups/{id}/verify".into(), json!({ "post": op("Verify backup archive checksum, format, and SQLite integrity", &["Backups"], true, false, false, "200", "Verification report") }));
    p.insert("/backups/{id}/preview-restore".into(), json!({ "post": op("Generate restore diff preview and bound preview_id", &["Backups"], true, false, false, "200", "Restore preview") }));
    p.insert("/backups/{id}/restore".into(), json!({ "post": op("Execute transactional backup restore (requires preview_id, confirm=true, Idempotency-Key, X-Reauth-Token)", &["Backups"], true, true, true, "202", "Restore accepted/completed") }));
    p.insert("/backups/{id}".into(), json!({ "delete": op("Delete manual backup archive", &["Backups"], true, false, false, "200", "Backup deleted") }));
    p.insert("/ops/diagnostics".into(), json!({ "get": op("Run read-only operational diagnostics", &["Ops"], true, false, false, "200", "Diagnostics report") }));
    p.insert("/ops/diagnostics/bundle".into(), json!({ "get": op("Download secret-free diagnostic bundle", &["Ops"], true, false, false, "200", "Diagnostic bundle") }));
    p.insert("/ops/cert/status".into(), json!({ "get": op("Get TLS certificate disk/live/hook status and history", &["Ops"], true, false, false, "200", "Certificate status") }));
    p.insert("/ops/cert/check".into(), json!({ "post": op("Run on-demand TLS & QUIC certificate verification", &["Ops"], true, false, false, "200", "Certificate check result") }));
    p.insert("/ops/cert/renewal-result".into(), json!({ "post": op("Record certificate renewal execution result and reconcile dual-protocol alerts", &["Ops"], true, false, false, "200", "Renewal result recorded") }));
    p.insert("/ops/xray/releases".into(), json!({ "get": op("List official XTLS/Xray-core GitHub Releases", &["Ops"], true, false, false, "200", "Release list") }));
    p.insert("/ops/xray/versions".into(), json!({ "get": op("List locally archived verified Xray versions for offline rollback", &["Ops"], true, false, false, "200", "Installed versions") }));
    p.insert("/ops/xray/tasks".into(), json!({ "get": op("List Xray upgrade/rollback tasks", &["Ops"], true, false, false, "200", "Task list") }));
    p.insert("/ops/xray/tasks/{task_id}".into(), json!({ "get": op("Get single Xray upgrade/rollback task progress", &["Ops"], true, false, false, "200", "Task detail") }));
    p.insert("/ops/xray/tasks/{task_id}/cancel".into(), json!({ "post": op("Cancel pre-switch Xray upgrade task", &["Ops"], true, false, false, "200", "Task cancelled") }));
    p.insert("/ops/xray/deploy".into(), json!({ "post": op("Start official Xray version background deployment (requires Idempotency-Key + X-Reauth-Token)", &["Ops"], true, true, true, "202", "Deployment accepted") }));
    p.insert("/ops/xray/rollback".into(), json!({ "post": op("Start offline Xray rollback to a locally verified version (requires Idempotency-Key + X-Reauth-Token)", &["Ops"], true, true, true, "202", "Rollback accepted") }));

    Value::Object(p)
}

fn build_error_codes() -> Value {
    let entries: &[(&str, u16, bool, &str)] = &[
        ("INVALID_JSON", 400, false, "Request body is not valid JSON or missing required fields"),
        ("BAD_REQUEST", 400, false, "Malformed path/query parameter or invalid request syntax"),
        ("INVALID_INBOUND_ID", 400, false, "Inbound ID must be a positive integer"),
        ("DUPLICATE_INBOUND_ID", 400, false, "Duplicate inbound ID in authorization list"),
        ("PROTOCOL_INBOUND_MISMATCH", 400, false, "Inbound protocol does not match client protocol"),
        ("INVALID_REAUTH_SCOPE", 400, false, "Reauthentication request missing valid action, 64-hex SHA-256 request_hash, or required idempotency_key"),
        ("UNAUTHORIZED", 401, false, "Missing or invalid admin session cookie"),
        ("SESSION_IDLE_EXPIRED", 401, false, "Admin session exceeded 15-minute idle timeout (background polling does not extend)"),
        ("SESSION_ABSOLUTE_EXPIRED", 401, false, "Admin session exceeded 8-hour absolute lifetime"),
        ("SESSION_REVOKED", 401, false, "Admin session was logged out, revoked, or invalidated by policy migration/password change/restore"),
        ("SESSION_CLOCK_ANOMALY", 401, false, "Server clock jumped backward beyond tolerance; re-login required"),
        ("INVALID_CREDENTIALS", 401, false, "Invalid admin username or password"),
        ("CSRF_CROSS_SITE", 403, false, "Cross-site state-changing request rejected"),
        ("CSRF_ORIGIN_MISMATCH", 403, false, "Origin header does not match panel host"),
        ("REAUTH_REQUIRED", 403, false, "Sensitive operation requires X-Reauth-Token from POST /api/auth/reauthenticate"),
        ("REAUTH_INVALID", 403, false, "Reauthentication token is invalid, expired, consumed, or does not match session/action/object/request_hash/idempotency_key"),
        ("NOT_FOUND", 404, false, "Requested endpoint or resource does not exist"),
        ("METHOD_NOT_ALLOWED", 405, false, "HTTP method is not allowed for this endpoint"),
        ("VERSION_CONFLICT", 409, true, "Optimistic lock version mismatch; refresh resource and retry"),
        ("IDEMPOTENCY_CONFLICT", 409, false, "Idempotency-Key reused with a different canonical request payload"),
        ("IDEMPOTENCY_IN_PROGRESS", 409, true, "Identical Idempotency-Key request is currently in progress (see operation_id)"),
        ("IDEMPOTENCY_KEY_EXPIRED", 409, false, "Idempotency-Key exceeded retention TTL; confirm intent with a fresh key"),
        ("AMBIGUOUS_MULTI_CLIENT_USER", 409, false, "Legacy user-level edit/grant target is ambiguous when user has multiple same-protocol clients; use /api/clients/{id}"),
        ("INVALID_OPERATION_STATE", 409, false, "Operation cannot transition via requested cancel/retry action from its current state"),
        ("PAYLOAD_TOO_LARGE", 413, false, "Request body exceeded route size limit"),
        ("MAINTENANCE_ACTIVE", 423, true, "Exclusive maintenance or restore barrier is active; retry after barrier clears"),
        ("RATE_LIMITED", 429, true, "Too many failed login or reauthentication attempts"),
        ("CONFIG_APPLY_FAILED", 500, true, "Configuration validation, switch, or core health verification failed"),
        ("NOT_READY", 503, true, "Node readiness check failed (DB write, recovery, maintenance, core, or collector freshness)"),
    ];
    Value::Array(
        entries
            .iter()
            .map(|(code, status, retryable, desc)| {
                json!({
                    "code": code,
                    "http_status": status,
                    "retryable": retryable,
                    "description": desc
                })
            })
            .collect(),
    )
}

pub fn openapi_document() -> Value {
    let build = crate::build_info::build_info();
    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "NodePulse v0.3 Admin & Runtime API",
            "version": OPENAPI_SPEC_VERSION,
            "description": "Single-node proxy management API for Xray-core (VLESS REALITY) and Hysteria2 with independent clients (B13), strict 15m idle / 8h absolute session & password reauthentication (B14), scoped idempotency & optimistic locking (B06), and unified operations/health observability (B12).",
            "x-build": {
                "version": build.version,
                "git_sha": build.git_sha,
                "profile": build.profile
            },
            "x-session-policy": {
                "policy_version": crate::auth::SESSION_POLICY_VERSION,
                "idle_timeout_secs": crate::auth::SESSION_IDLE_TIMEOUT_SECS,
                "absolute_ttl_secs": crate::auth::SESSION_ABSOLUTE_TTL_SECS,
                "reauth_grant_ttl_secs": crate::auth::REAUTH_GRANT_TTL_SECS,
                "background_polling_extends_idle": false
            }
        },
        "servers": [
            { "url": "/api", "description": "Mounted beneath the configured hidden admin_base_path" }
        ],
        "components": {
            "securitySchemes": {
                "SessionCookie": {
                    "type": "apiKey",
                    "in": "cookie",
                    "name": crate::auth::SESSION_COOKIE,
                    "description": "HttpOnly SameSite=Strict admin session cookie (Max-Age <= 28800s)."
                },
                "ReauthToken": {
                    "type": "apiKey",
                    "in": "header",
                    "name": "X-Reauth-Token",
                    "description": "Single-use scoped password reauthentication grant from POST /api/auth/reauthenticate."
                },
                "IdempotencyKey": {
                    "type": "apiKey",
                    "in": "header",
                    "name": "Idempotency-Key",
                    "description": "Caller-generated idempotency key for side-effecting operations (7-day TTL)."
                }
            },
            "schemas": build_schemas()
        },
        "paths": build_paths(),
        "x-error-codes": build_error_codes()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_openapi_document_completeness() {
        let doc = openapi_document();
        assert_eq!(doc["openapi"], "3.1.0");
        assert_eq!(doc["info"]["version"], "0.3.0");
        let paths = doc["paths"].as_object().unwrap();
        for required in [
            "/health/live",
            "/health/ready",
            "/capabilities",
            "/collectors/status",
            "/stats/reconciliation",
            "/openapi.json",
            "/auth/status",
            "/auth/activity",
            "/auth/reauthenticate",
            "/auth/settings",
            "/users/{id}/reveal-secrets",
            "/users/{id}/clients",
            "/clients/{id}",
            "/clients/{id}/reveal-secrets",
            "/clients/{id}/inbounds",
            "/clients/{id}/rotate-credentials",
            "/clients/{id}/rotate-token",
            "/clients/{id}/stats",
            "/subscriptions/clients/{id}/preview",
            "/operations",
            "/operations/{id}",
            "/operations/{id}/retry",
            "/operations/{id}/cancel",
            "/backup/export",
        ] {
            assert!(paths.contains_key(required), "missing path {}", required);
        }
        let codes = doc["x-error-codes"].as_array().unwrap();
        assert!(codes.iter().any(|c| c["code"] == "SESSION_IDLE_EXPIRED"));
        assert!(codes.iter().any(|c| c["code"] == "REAUTH_REQUIRED"));
        assert!(codes.iter().any(|c| c["code"] == "IDEMPOTENCY_CONFLICT"));
        assert!(codes.iter().any(|c| c["code"] == "PAYLOAD_TOO_LARGE"));
    }
}
