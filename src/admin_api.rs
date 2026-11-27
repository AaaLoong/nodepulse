use axum::{
    async_trait,
    body::Body,
    extract::{
        rejection::JsonRejection, ConnectInfo, FromRequest, Path as AxumPath, Query, Request, State,
    },
    http::{HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post, put},
    Json, Router,
};
use chrono::Utc;
use rusqlite::params;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use tower_http::limit::RequestBodyLimitLayer;
use uuid::Uuid;

use crate::auth::{
    canonical_json_hash, current_session_hash, extract_cookie, generate_sub_token, hash_password,
    issue_session_at, issue_session_with_meta, random_token, resolve_client_ip, sha256_hex,
    verify_csrf_origin, verify_password, verify_session_cookie_detailed_at, LoginRateLimiter,
    SessionAuthError, ValidatedSession, SESSION_ABSOLUTE_TTL_SECS, SESSION_COOKIE,
    SESSION_IDLE_TIMEOUT_SECS, SESSION_POLICY_VERSION,
};
use crate::build_info::build_info;
use crate::collector::LiveTelemetry;
use crate::config::AppConfig;
use crate::cores::{
    detect_public_self_ips, get_core_statuses, read_cert_info, read_sanitized_logs,
    ApplyCoordinator, ApplyOutcome,
};
use crate::db::{
    Client, ClientPatch, CoreGeneration, Database, DbError, IdempotencyClaim, Inbound,
    OperationRecord, User, UserProfileUpdate,
};
use crate::policy::{
    build_nodes_for_clients, build_user_nodes_for_grants, compile_routing_template, detect_platform,
    render_nodes_subscription_with_direct_hosts, render_subscription_with_direct_hosts,
    RoutingTemplateConfig,
};
use crate::validate::{
    generate_reality_keypair, normalize_pagination, parse_business_expire_date,
    validate_client_fields, validate_inbound, validate_inbound_id_list, validate_user_fields,
    ValidationError,
};

mod embedded_dist {
    include!(concat!(env!("OUT_DIR"), "/embedded_dist_assets.rs"));
}

const DIST_INDEX_HTML: &str = include_str!("../web/dist/index.html");
const LEGACY_INDEX_HTML: &str = include_str!("../web/legacy/index.html");
const LEGACY_ACCESS_ANALYTICS_JS: &str = include_str!("../web/legacy/access-analytics.js");
const DEFAULT_IDEMPOTENCY_TTL_SECS: i64 = 7 * 86400;

#[derive(Clone)]
pub struct AdminState {
    pub cfg: Arc<AppConfig>,
    pub db: Database,
    pub telemetry: LiveTelemetry,
    pub limiter: LoginRateLimiter,
    pub coordinator: ApplyCoordinator,
}

// ============================================================================
// Unified JSON Extractor & Framework Error Normalization (B12 / Sec 3.2)
// ============================================================================

/// Custom JSON extractor that always returns unified `{code, message, field?, request_id}` with
/// `Cache-Control: no-store` instead of Axum's plain-text rejection responses.
struct ApiJson<T>(T);

#[async_trait]
impl<S, T> FromRequest<S> for ApiJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(val)) => Ok(ApiJson(val)),
            Err(rejection) => {
                let req_id = new_request_id();
                let (status, code, msg) = match &rejection {
                    JsonRejection::BytesRejection(br)
                        if br.status() == StatusCode::PAYLOAD_TOO_LARGE =>
                    {
                        (
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "PAYLOAD_TOO_LARGE",
                            "请求体超过允许大小限制".to_string(),
                        )
                    }
                    JsonRejection::MissingJsonContentType(_) => (
                        StatusCode::BAD_REQUEST,
                        "INVALID_JSON",
                        "缺少 Content-Type: application/json 请求头".to_string(),
                    ),
                    JsonRejection::JsonSyntaxError(e) => (
                        StatusCode::BAD_REQUEST,
                        "INVALID_JSON",
                        format!("JSON 语法无效: {}", e.body_text()),
                    ),
                    JsonRejection::JsonDataError(e) => (
                        StatusCode::BAD_REQUEST,
                        "INVALID_JSON",
                        format!("JSON 字段校验失败: {}", e.body_text()),
                    ),
                    other => (
                        StatusCode::BAD_REQUEST,
                        "INVALID_JSON",
                        format!("请求体解析失败: {}", other.body_text()),
                    ),
                };
                Err(json_err(status, &req_id, code, None, msg))
            }
        }
    }
}

/// Optional JSON extractor accepting either an empty body (decoded as `T::default()`) or a JSON object.
struct OptionalApiJson<T>(T);

#[async_trait]
impl<S, T> FromRequest<S> for OptionalApiJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned + Default,
{
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let bytes = match axum::body::Bytes::from_request(req, state).await {
            Ok(b) => b,
            Err(e) => {
                let req_id = new_request_id();
                if e.status() == StatusCode::PAYLOAD_TOO_LARGE {
                    return Err(json_err(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        &req_id,
                        "PAYLOAD_TOO_LARGE",
                        None,
                        "请求体超过允许大小限制",
                    ));
                }
                return Err(json_err(
                    StatusCode::BAD_REQUEST,
                    &req_id,
                    "INVALID_JSON",
                    None,
                    format!("读取请求体失败: {}", e),
                ));
            }
        };
        if bytes.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(OptionalApiJson(T::default()));
        }
        match serde_json::from_slice::<T>(&bytes) {
            Ok(v) => Ok(OptionalApiJson(v)),
            Err(e) => {
                let req_id = new_request_id();
                Err(json_err(
                    StatusCode::BAD_REQUEST,
                    &req_id,
                    "INVALID_JSON",
                    None,
                    format!("JSON 解析失败: {}", e),
                ))
            }
        }
    }
}

async fn normalize_framework_errors(req: Request<Body>, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let status = resp.status();
    let is_json = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase().contains("application/json"))
        .unwrap_or(false);

    if !is_json
        && matches!(
            status,
            StatusCode::BAD_REQUEST
                | StatusCode::NOT_FOUND
                | StatusCode::METHOD_NOT_ALLOWED
                | StatusCode::PAYLOAD_TOO_LARGE
                | StatusCode::UNSUPPORTED_MEDIA_TYPE
                | StatusCode::UNPROCESSABLE_ENTITY
        )
    {
        let req_id = new_request_id();
        let (out_status, code, msg) = match status {
            StatusCode::PAYLOAD_TOO_LARGE => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "PAYLOAD_TOO_LARGE",
                "请求体超过大小限制",
            ),
            StatusCode::METHOD_NOT_ALLOWED => (
                StatusCode::METHOD_NOT_ALLOWED,
                "METHOD_NOT_ALLOWED",
                "该接口不支持此 HTTP 方法",
            ),
            StatusCode::NOT_FOUND => (
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                "请求的 API 接口不存在",
            ),
            StatusCode::UNSUPPORTED_MEDIA_TYPE => (
                StatusCode::BAD_REQUEST,
                "INVALID_JSON",
                "不支持的 Content-Type，请使用 application/json",
            ),
            StatusCode::UNPROCESSABLE_ENTITY => (
                StatusCode::BAD_REQUEST,
                "INVALID_JSON",
                "请求体 JSON 字段缺失或类型不合法",
            ),
            _ => (
                StatusCode::BAD_REQUEST,
                "BAD_REQUEST",
                "请求参数格式无效",
            ),
        };
        return json_err(out_status, &req_id, code, None, msg);
    }

    if !resp.headers().contains_key("cache-control") {
        resp.headers_mut()
            .insert("cache-control", HeaderValue::from_static("no-store"));
    }
    resp
}

async fn api_not_found_fallback() -> Response {
    let req_id = new_request_id();
    json_err(
        StatusCode::NOT_FOUND,
        &req_id,
        "NOT_FOUND",
        None,
        "请求的 API 接口不存在",
    )
}

pub fn build_admin_router(state: AdminState) -> Router {
    let base = state.cfg.normalized_base_path();
    let standard_api = Router::new()
        // B12: Public minimal health probes + authenticated runtime discovery
        .route("/health/live", get(health_live))
        .route("/health/ready", get(health_ready))
        .route("/capabilities", get(get_capabilities))
        .route("/collectors/status", get(get_collectors_status))
        .route("/stats/reconciliation", get(get_stats_reconciliation))
        .route("/openapi.json", get(get_openapi_spec))
        // B12/B05: Persistent operations
        .route("/operations", get(list_operations))
        .route("/operations/:id", get(get_operation))
        .route("/operations/:id/retry", post(retry_operation))
        .route("/operations/:id/cancel", post(cancel_operation))
        // B14: Auth, activity, reauthentication & session lifecycle
        .route("/auth/status", get(auth_status))
        .route("/auth/login", post(auth_login))
        .route("/auth/logout", post(auth_logout))
        .route("/auth/activity", post(auth_activity))
        .route("/auth/reauthenticate", post(auth_reauthenticate))
        .route("/auth/password", post(auth_change_password))
        .route("/auth/settings", post(auth_update_settings))
        .route("/auth/sessions", get(list_sessions))
        .route("/auth/sessions/:id", delete(revoke_session))
        .route("/auth/sessions/revoke-others", post(revoke_other_sessions))
        // Overview & Inbounds
        .route("/overview", get(get_overview))
        .route("/inbounds", get(list_inbounds).post(save_inbound))
        .route("/inbounds/generate-reality-keys", post(generate_reality_keys))
        .route("/inbounds/:id", put(update_inbound).delete(delete_inbound))
        .route("/inbounds/:id/reveal-secrets", post(reveal_inbound_secrets))
        // Users (B01/B06/B13/B14)
        .route("/users", get(list_users).post(save_user))
        .route("/users/:id", put(update_user).delete(delete_user))
        .route("/users/:id/reveal-secrets", post(reveal_user_secrets))
        .route("/users/:id/reset-traffic", post(reset_user_traffic))
        .route("/users/:id/adjust-quota", post(adjust_user_quota))
        .route("/users/:id/renew", post(renew_user))
        .route("/users/:id/reset-history", get(get_user_reset_history))
        .route("/users/:id/rotate-token", post(rotate_user_token))
        .route("/users/:id/rotate-credentials", post(rotate_user_credentials))
        // B13: Independent client entities
        .route("/users/:id/clients", get(list_user_clients).post(create_client))
        .route(
            "/clients/:id",
            get(get_client).patch(patch_client).delete(delete_client),
        )
        .route("/clients/:id/reveal-secrets", post(reveal_client_secrets))
        .route("/clients/:id/inbounds", put(set_client_inbounds))
        .route(
            "/clients/:id/rotate-credentials",
            post(rotate_client_credentials),
        )
        .route("/clients/:id/rotate-token", post(rotate_client_token))
        .route("/clients/:id/stats", get(get_client_stats))
        .route("/subscriptions/preview/:id", get(preview_subscription))
        .route(
            "/subscriptions/clients/:id/preview",
            get(preview_client_subscription),
        )
        // Routing templates, cores, logs, settings, legacy backup export
        .route("/rules/templates", get(get_rule_templates).post(save_rule_template))
        .route("/rules/templates/preview", post(preview_rule_template))
        .route(
            "/rules/templates/:version/rollback",
            post(rollback_rule_template),
        )
        .route(
            "/rules/templates/reset-default",
            post(reset_rule_template_default),
        )
        .route("/cores", get(get_cores))
        .route("/cores/:service/restart", post(restart_core))
        .route("/cores/apply", post(apply_all_configs))
        .route("/config-versions", get(list_config_versions))
        .route("/alerts", get(list_alerts))
        .route("/logs", get(get_logs))
        .route("/settings", get(get_settings).put(save_settings))
        .route("/backup/export", get(export_backup))
        .merge(crate::obs_audit::router())
        .merge(crate::access_analytics::router())
        .merge(crate::xray_upgrade::router())
        .layer(RequestBodyLimitLayer::new(512 * 1024));

    // `backup_ops::router()` caps `/backups/import` at 64 MiB and all other routes at 512 KiB.
    let api = standard_api
        .merge(crate::backup_ops::router())
        .fallback(api_not_found_fallback)
        .layer(middleware::from_fn(normalize_framework_errors));

    if base.is_empty() {
        Router::new()
            .route("/", get(serve_index))
            .route("/legacy", get(serve_legacy_index))
            .route("/legacy/", get(serve_legacy_index))
            .route("/assets/*path", get(serve_dist_asset))
            .nest("/api", api)
            .with_state(state)
    } else {
        let with_slash = format!("{}/", base);
        let legacy_path = format!("{}/legacy", base);
        let legacy_slash = format!("{}/legacy/", base);
        let assets_path = format!("{}/assets/*path", base);
        let api_prefix = format!("{}/api", base);
        Router::new()
            .route(&base, get(serve_index))
            .route(&with_slash, get(serve_index))
            .route(&legacy_path, get(serve_legacy_index))
            .route(&legacy_slash, get(serve_legacy_index))
            .route(&assets_path, get(serve_dist_asset))
            .nest(&api_prefix, api)
            .with_state(state)
    }
}

pub(crate) fn new_request_id() -> String {
    format!("req-{}", &Uuid::new_v4().simple().to_string()[..12])
}

pub(crate) fn no_store_headers(req_id: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert("cache-control", HeaderValue::from_static("no-store"));
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    if let Ok(v) = HeaderValue::from_str(req_id) {
        h.insert("x-request-id", v);
    }
    h
}

pub(crate) fn json_ok(status: StatusCode, req_id: &str, body: Value) -> Response {
    (status, no_store_headers(req_id), Json(body)).into_response()
}

pub(crate) fn json_err(
    status: StatusCode,
    req_id: &str,
    code: &str,
    field: Option<&str>,
    message: impl Into<String>,
) -> Response {
    json_err_with_op(status, req_id, code, field, None, message)
}

pub(crate) fn json_err_with_op(
    status: StatusCode,
    req_id: &str,
    code: &str,
    field: Option<&str>,
    operation_id: Option<&str>,
    message: impl Into<String>,
) -> Response {
    let msg = message.into();
    let mut payload = json!({
        "ok": false,
        "error": msg,
        "code": code,
        "message": msg,
        "request_id": req_id
    });
    if let Some(f) = field {
        payload["field"] = json!(f);
    }
    if let Some(op) = operation_id.filter(|s| !s.is_empty()) {
        payload["operation_id"] = json!(op);
    }
    (status, no_store_headers(req_id), Json(payload)).into_response()
}

fn validation_err_resp(req_id: &str, err: ValidationError) -> Response {
    let status = if err.conflict {
        StatusCode::CONFLICT
    } else {
        StatusCode::BAD_REQUEST
    };
    json_err(status, req_id, &err.code, Some(&err.field), err.message)
}

fn db_err_resp(req_id: &str, err: DbError) -> Response {
    match err {
        DbError::BadRequest {
            code,
            field,
            message,
        } => json_err(StatusCode::BAD_REQUEST, req_id, &code, Some(&field), message),
        DbError::Conflict {
            code,
            field,
            message,
        } => json_err(StatusCode::CONFLICT, req_id, &code, Some(&field), message),
        DbError::NotFound(msg) => json_err(StatusCode::NOT_FOUND, req_id, "NOT_FOUND", None, msg),
        DbError::Internal(msg) => {
            json_err(StatusCode::INTERNAL_SERVER_ERROR, req_id, "DB_ERROR", None, msg)
        }
    }
}

fn apply_outcome_resp(
    success_status: StatusCode,
    req_id: &str,
    extra: Value,
    outcome: ApplyOutcome,
) -> Response {
    let body = apply_outcome_body(req_id, extra, &outcome);
    if outcome.ok {
        json_ok(success_status, req_id, body)
    } else {
        json_ok(StatusCode::INTERNAL_SERVER_ERROR, req_id, body)
    }
}

fn apply_outcome_body(req_id: &str, extra: Value, outcome: &ApplyOutcome) -> Value {
    if outcome.ok {
        let mut body = extra;
        if let Some(obj) = body.as_object_mut() {
            obj.insert("ok".into(), json!(true));
            obj.insert("message".into(), json!(outcome.message));
            obj.insert("target_version".into(), json!(outcome.target_version));
            obj.insert("applied_version".into(), json!(outcome.applied_version));
            obj.insert("desired_revision".into(), json!(outcome.desired_revision));
            obj.insert("applied_revision".into(), json!(outcome.applied_revision));
            obj.insert(
                "runtime_verified_at".into(),
                json!(outcome.runtime_verified_at),
            );
            obj.insert("operation_id".into(), json!(outcome.operation_id));
            obj.insert("operation_status".into(), json!(outcome.operation_status));
            obj.insert("apply_status".into(), json!(outcome.status));
            obj.insert("xray_restarted".into(), json!(outcome.xray_restarted));
            obj.insert("hy2_restarted".into(), json!(outcome.hy2_restarted));
            obj.insert("hy2_stopped".into(), json!(outcome.hy2_stopped));
            obj.insert("request_id".into(), json!(req_id));
        }
        body
    } else {
        let err_text = outcome
            .error
            .clone()
            .unwrap_or_else(|| outcome.message.clone());
        json!({
            "ok": false,
            "error": err_text,
            "code": "CONFIG_APPLY_FAILED",
            "message": outcome.message,
            "target_version": outcome.target_version,
            "applied_version": outcome.applied_version,
            "desired_revision": outcome.desired_revision,
            "applied_revision": outcome.applied_revision,
            "runtime_verified_at": outcome.runtime_verified_at,
            "operation_id": outcome.operation_id,
            "operation_status": outcome.operation_status,
            "apply_status": outcome.status,
            "rolled_back": outcome.rolled_back,
            "request_id": req_id
        })
    }
}

// ============================================================================
// B14 Session & Reauthentication Guards (exported for obs_audit / backup_ops / xray_upgrade)
// ============================================================================

fn session_err_resp(req_id: &str, err: &SessionAuthError) -> Response {
    let status = match err {
        SessionAuthError::DbError(_) => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::UNAUTHORIZED,
    };
    json_err(status, req_id, err.code(), None, err.message())
}

pub(crate) fn require_auth_session(
    state: &AdminState,
    headers: &HeaderMap,
    req_id: &str,
) -> Result<ValidatedSession, Response> {
    let cookie = headers.get("cookie").and_then(|v| v.to_str().ok());
    let now = Utc::now().timestamp();
    // Normal API requests update `last_seen_at` ONLY (NEVER advance `last_user_activity_at`).
    verify_session_cookie_detailed_at(&state.db, cookie, now, true)
        .map_err(|e| session_err_resp(req_id, &e))
}

pub(crate) fn require_auth_write_session(
    state: &AdminState,
    headers: &HeaderMap,
    req_id: &str,
) -> Result<ValidatedSession, Response> {
    if let Err((status, code, msg)) = verify_csrf_origin(headers, &state.cfg.public_host) {
        return Err(json_err(status, req_id, code, None, msg));
    }
    require_auth_session(state, headers, req_id)
}

pub(crate) fn require_auth(
    state: &AdminState,
    headers: &HeaderMap,
    req_id: &str,
) -> Result<String, Response> {
    require_auth_session(state, headers, req_id).map(|s| s.username)
}

pub(crate) fn require_auth_write(
    state: &AdminState,
    headers: &HeaderMap,
    req_id: &str,
) -> Result<String, Response> {
    require_auth_write_session(state, headers, req_id).map(|s| s.username)
}

/// Shared B14.3 sensitive-operation reauthentication guard for exact single-use token consumption.
/// Exported for reuse across `admin_api.rs`, `obs_audit.rs`, `backup_ops.rs`, and `xray_upgrade.rs`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn require_reauth(
    state: &AdminState,
    headers: &HeaderMap,
    session: &ValidatedSession,
    action: &str,
    object_id: &str,
    request_hash: &str,
    idempotency_key: &str,
    req_id: &str,
) -> Result<(), Response> {
    let raw_token = headers
        .get("x-reauth-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(token) = raw_token else {
        return Err(json_err(
            StatusCode::FORBIDDEN,
            req_id,
            "REAUTH_REQUIRED",
            Some("X-Reauth-Token"),
            "此敏感操作需要重新验证当前管理员密码（缺少 X-Reauth-Token）",
        ));
    };
    let now = Utc::now().timestamp();
    match state.db.consume_reauth_grant_at(
        token,
        &session.token_hash,
        action,
        object_id,
        request_hash,
        idempotency_key,
        now,
    ) {
        Ok(()) => Ok(()),
        Err(msg) => {
            let _ = state.db.append_audit_log(
                &session.username,
                "reauth_verify_failed",
                action,
                object_id,
                "denied",
                req_id,
                0,
                &json!({"session_id": session.session_id, "reason": "grant_mismatch_or_expired"})
                    .to_string(),
            );
            Err(json_err(
                StatusCode::FORBIDDEN,
                req_id,
                "REAUTH_INVALID",
                Some("X-Reauth-Token"),
                msg,
            ))
        }
    }
}

/// Shared B14.3.4 atomic guard that consumes the exact single-use reauthentication grant AND
/// inserts the durable `operations` acceptance record inside ONE SQLite transaction.
#[allow(dead_code)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn require_reauth_and_accept_operation(
    state: &AdminState,
    headers: &HeaderMap,
    session: &ValidatedSession,
    action: &str,
    object_id: &str,
    request_hash: &str,
    idempotency_key: &str,
    op: &OperationRecord,
    req_id: &str,
) -> Result<(), Response> {
    let raw_token = headers
        .get("x-reauth-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(token) = raw_token else {
        return Err(json_err(
            StatusCode::FORBIDDEN,
            req_id,
            "REAUTH_REQUIRED",
            Some("X-Reauth-Token"),
            "此敏感操作需要重新验证当前管理员密码（缺少 X-Reauth-Token）",
        ));
    };
    let now = Utc::now().timestamp();
    match state.db.consume_reauth_and_accept_operation_at(
        token,
        &session.token_hash,
        action,
        object_id,
        request_hash,
        idempotency_key,
        now,
        op,
    ) {
        Ok(()) => Ok(()),
        Err(msg) => {
            let _ = state.db.append_audit_log(
                &session.username,
                "reauth_verify_failed",
                action,
                object_id,
                "denied",
                req_id,
                0,
                &json!({"session_id": session.session_id, "operation_id": op.id}).to_string(),
            );
            Err(json_err(
                StatusCode::FORBIDDEN,
                req_id,
                "REAUTH_INVALID",
                Some("X-Reauth-Token"),
                msg,
            ))
        }
    }
}

/// Acquire shared mutation guard (Level 1 lock) or immediately return 423 Locked when an exclusive
/// maintenance / restore barrier is active, or 503 Service Unavailable when startup recovery left
/// the node in degraded restricted mode (B05 / B08 / B12 / Supervisor Check 001 & 005).
/// Callers MUST explicitly `drop(mut_guard)` BEFORE calling `state.coordinator.apply_from_db(...)`!
fn try_enter_mutation_guard<'a>(
    coordinator: &'a ApplyCoordinator,
    req_id: &str,
) -> Result<tokio::sync::RwLockReadGuard<'a, ()>, Response> {
    if !coordinator.is_recovery_scan_finished() {
        return Err(json_err(
            StatusCode::SERVICE_UNAVAILABLE,
            req_id,
            "RECOVERY_IN_PROGRESS",
            None,
            "节点正在执行启动恢复扫描，请稍后重试",
        ));
    }
    if !coordinator.is_recovery_succeeded() {
        let detail = coordinator
            .recovery_degraded_reason()
            .unwrap_or_else(|| "存在未收敛的降级恢复任务".to_string());
        return Err(json_err(
            StatusCode::SERVICE_UNAVAILABLE,
            req_id,
            "RECOVERY_DEGRADED_RESTRICTED",
            None,
            format!(
                "节点处于启动恢复降级受限模式，已暂停普通业务写入，请先通过诊断/运维接口排查并完成恢复（{}）",
                detail
            ),
        ));
    }
    coordinator.try_enter_mutation().map_err(|_| {
        json_err(
            StatusCode::LOCKED,
            req_id,
            "MAINTENANCE_ACTIVE",
            None,
            "系统正在执行维护或备份恢复屏障，请稍后重试",
        )
    })
}

// ============================================================================
// B06 Scoped Atomic Idempotency Helpers (7-day TTL, secret-free response cache)
// ============================================================================

struct IdemSlot {
    actor: String,
    action: String,
    object_id: String,
    key: String,
}

enum IdemDecision {
    Proceed(Option<IdemSlot>),
    RetryApplyOnly {
        slot: IdemSlot,
        success_status: StatusCode,
        committed_extra: Value,
        prev_operation_id: String,
    },
}

impl IdemSlot {
    fn tx_meta<'a>(&'a self, operation_id: &'a str, success_status: StatusCode) -> crate::db::IdemTxMeta<'a> {
        crate::db::IdemTxMeta {
            actor: &self.actor,
            action: &self.action,
            object_id: &self.object_id,
            idem_key: &self.key,
            operation_id,
            success_status: success_status.as_u16(),
        }
    }

    fn mark_pending_apply(
        &self,
        db: &Database,
        op_id: &str,
        success_status: StatusCode,
        committed_extra: &Value,
    ) -> Result<(), String> {
        let mut sanitized = committed_extra.clone();
        strip_secrets_from_cache(&mut sanitized);
        db.mark_idempotency_pending_apply(
            &self.actor,
            &self.action,
            &self.object_id,
            &self.key,
            op_id,
            success_status.as_u16(),
            &sanitized.to_string(),
        )
    }

    fn complete(&self, db: &Database, op_id: &str, status: StatusCode, body: &Value) -> Result<(), String> {
        let mut sanitized = body.clone();
        strip_secrets_from_cache(&mut sanitized);
        db.complete_idempotency(
            &self.actor,
            &self.action,
            &self.object_id,
            &self.key,
            op_id,
            status.as_u16(),
            &sanitized.to_string(),
        )
    }

    /// Release an idempotency slot ONLY when a failure occurred BEFORE the business DB transaction committed.
    /// NEVER call this after a business write has committed (Supervisor Check 004 / B06 / R06).
    fn release_failed(&self, db: &Database) {
        let _ = db.release_failed_idempotency(&self.actor, &self.action, &self.object_id, &self.key);
    }
}

/// Defense-in-depth: never cache plaintext secrets in `idempotency_records` (B06.5).
fn strip_secrets_from_cache(val: &mut Value) {
    match val {
        Value::Object(map) => {
            for secret_key in [
                "vless_uuid",
                "hy2_password",
                "sub_token",
                "password",
                "reauth_token",
                "private_key",
                "stats_secret",
                "urls",
                "nodes",
            ] {
                map.remove(secret_key);
            }
            for v in map.values_mut() {
                strip_secrets_from_cache(v);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                strip_secrets_from_cache(item);
            }
        }
        _ => {}
    }
}

fn extract_idem_key(headers: &HeaderMap, req_id: &str) -> Result<Option<String>, Response> {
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

#[allow(clippy::too_many_arguments)]
fn claim_idem_slot(
    db: &Database,
    actor: &str,
    action: &str,
    object_id: &str,
    idem_key: Option<String>,
    request_payload: &Value,
    op_id: &str,
    req_id: &str,
) -> Result<IdemDecision, Response> {
    let Some(key) = idem_key else {
        return Ok(IdemDecision::Proceed(None));
    };
    let req_hash = canonical_json_hash(request_payload);
    let now = Utc::now().timestamp();
    match db.claim_idempotency(
        actor,
        action,
        object_id,
        &key,
        &req_hash,
        op_id,
        now,
        DEFAULT_IDEMPOTENCY_TTL_SECS,
    ) {
        Ok(IdempotencyClaim::Claimed) => Ok(IdemDecision::Proceed(Some(IdemSlot {
            actor: actor.to_string(),
            action: action.to_string(),
            object_id: object_id.to_string(),
            key,
        }))),
        Ok(IdempotencyClaim::PendingApply {
            status_code,
            response_json,
            operation_id,
        }) => {
            let success_status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::OK);
            let committed_extra: Value =
                serde_json::from_str(&response_json).unwrap_or_else(|_| json!({}));
            Ok(IdemDecision::RetryApplyOnly {
                slot: IdemSlot {
                    actor: actor.to_string(),
                    action: action.to_string(),
                    object_id: object_id.to_string(),
                    key,
                },
                success_status,
                committed_extra,
                prev_operation_id: operation_id,
            })
        }
        Ok(IdempotencyClaim::ReplayCompleted {
            status_code,
            response_json,
            operation_id,
        }) => {
            let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::OK);
            let mut val: Value = serde_json::from_str(&response_json).unwrap_or_else(|_| json!({}));
            if let Some(obj) = val.as_object_mut() {
                obj.insert("idempotent_replay".into(), json!(true));
                obj.insert("request_id".into(), json!(req_id));
                if !operation_id.is_empty() && !obj.contains_key("operation_id") {
                    obj.insert("operation_id".into(), json!(operation_id));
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
            "相同 Idempotency-Key 的操作正在执行中，请稍后查询任务结果",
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

/// Complete the core-apply phase after a business DB transaction has already committed.
/// If core apply fails, NEVER release the idempotency slot (which would allow re-running the
/// already-committed business mutation); instead persist `pending_apply` with the latest
/// operation_id so retries ONLY retry the apply phase (Supervisor Check 004 / B06 / R06).
#[allow(clippy::too_many_arguments)]
async fn finish_idempotent_apply(
    state: &AdminState,
    actor: &str,
    audit_action: &str,
    object_type: &str,
    object_id: &str,
    apply_reason: &str,
    req_id: &str,
    success_status: StatusCode,
    committed_extra: Value,
    audit_extra: Value,
    slot: Option<IdemSlot>,
    prev_operation_id: Option<&str>,
) -> Response {
    let outcome = state
        .coordinator
        .apply_from_db(&state.cfg, &state.db, apply_reason, req_id, true, false)
        .await;

    let mut audit_obj = match audit_extra {
        Value::Object(m) => m,
        _ => serde_json::Map::new(),
    };
    audit_obj.insert("operation_id".into(), json!(outcome.operation_id));
    if let Some(prev_op) = prev_operation_id {
        audit_obj.insert("idempotent_apply_retry".into(), json!(true));
        audit_obj.insert("prev_operation_id".into(), json!(prev_op));
    }
    let _ = state.db.append_audit_log(
        actor,
        audit_action,
        object_type,
        object_id,
        if outcome.ok { "ok" } else { "failed" },
        req_id,
        outcome.target_version,
        &Value::Object(audit_obj).to_string(),
    );

    let mut resp_extra = committed_extra.clone();
    if let Some(prev_op) = prev_operation_id {
        if let Some(obj) = resp_extra.as_object_mut() {
            obj.insert("idempotent_apply_retry".into(), json!(true));
            obj.insert("prev_operation_id".into(), json!(prev_op));
        }
    }
    let body = apply_outcome_body(req_id, resp_extra, &outcome);
    let status = if outcome.ok {
        success_status
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };
    if let Some(s) = slot {
        if outcome.ok {
            if let Err(e) = s.complete(&state.db, &outcome.operation_id, status, &body) {
                eprintln!("[idempotency] warning: complete_idempotency failed (action={}, op={}): {}", s.action, outcome.operation_id, e);
            }
        } else {
            // Business write ALREADY committed — keep `pending_apply`, NEVER delete slot!
            if let Err(e) = s.mark_pending_apply(&state.db, &outcome.operation_id, success_status, &committed_extra) {
                eprintln!("[idempotency] warning: update pending_apply op_id failed (action={}, op={}): {}", s.action, outcome.operation_id, e);
            }
        }
    }
    json_ok(status, req_id, body)
}

// ============================================================================
// Redaction & Online-Connection Capability Helpers (B14.3.1 / B07-D)
// ============================================================================

fn mask_token_preview(token: &str) -> String {
    let chars: Vec<char> = token.chars().collect();
    if chars.len() <= 8 {
        "****".to_string()
    } else {
        let head: String = chars[..4].iter().collect();
        let tail: String = chars[chars.len() - 4..].iter().collect();
        format!("{}****{}", head, tail)
    }
}

const REDACTED_MARKER: &str = "[REDACTED]";
const REDACTED_SUB_MARKER: &str = "[REDACTED_REAUTH_REQUIRED]";

/// Redact sensitive inbound settings (`private_key`, `stats_secret`) for normal read endpoints (B14 / Check 003).
fn redact_inbound_settings_json(raw: &str) -> (String, bool, bool) {
    let Ok(mut val) = serde_json::from_str::<Value>(raw) else {
        return (raw.to_string(), false, false);
    };
    let mut has_priv = false;
    let mut has_stats_sec = false;
    if let Some(obj) = val.as_object_mut() {
        if let Some(pk) = obj.get("private_key").and_then(|v| v.as_str()) {
            if !pk.trim().is_empty() && pk != REDACTED_MARKER {
                has_priv = true;
                obj.insert("private_key".into(), json!(REDACTED_MARKER));
            }
        }
        if let Some(ss) = obj.get("stats_secret").and_then(|v| v.as_str()) {
            if !ss.trim().is_empty() && ss != REDACTED_MARKER {
                has_stats_sec = true;
                obj.insert("stats_secret".into(), json!(REDACTED_MARKER));
            }
        }
    }
    (val.to_string(), has_priv, has_stats_sec)
}

/// Preserve existing `private_key` / `stats_secret` on inbound update when caller sends empty or `[REDACTED]`.
fn merge_redacted_inbound_settings(old_raw: &str, mut incoming: Value) -> Value {
    let old_val = serde_json::from_str::<Value>(old_raw).unwrap_or_else(|_| json!({}));
    if let (Some(old_obj), Some(inc_obj)) = (old_val.as_object(), incoming.as_object_mut()) {
        for key in ["private_key", "stats_secret"] {
            let preserve = match inc_obj.get(key).and_then(|v| v.as_str()) {
                None => true,
                Some(s) => {
                    let t = s.trim();
                    t.is_empty() || t == REDACTED_MARKER
                }
            };
            if preserve {
                if let Some(old_secret) = old_obj.get(key) {
                    inc_obj.insert(key.to_string(), old_secret.clone());
                }
            }
        }
    }
    incoming
}

/// Thoroughly redact all plaintext VLESS UUIDs, HY2 passwords, and auth pairs from subscription previews
/// when the caller has NOT presented a valid scoped `X-Reauth-Token` (B14 / Check 003).
fn redact_subscription_preview_content(
    mut content: String,
    user: &User,
    clients: &[Client],
    is_raw_base64: bool,
) -> String {
    use base64::Engine as _;
    let mut working = if is_raw_base64 {
        base64::engine::general_purpose::STANDARD
            .decode(content.trim())
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_else(|| content.clone())
    } else {
        content.clone()
    };

    let mut secrets: Vec<String> = Vec::new();
    let push_secret = |list: &mut Vec<String>, s: &str| {
        let t = s.trim();
        if !t.is_empty() {
            list.push(t.to_string());
            let enc = urlencoding::encode(t).into_owned();
            if enc != t {
                list.push(enc);
            }
        }
    };

    for c in clients {
        if !c.vless_uuid.trim().is_empty() {
            push_secret(&mut secrets, &c.vless_uuid);
        }
        if !c.hy2_password.trim().is_empty() {
            let pair = format!("{}:{}", c.core_identity, c.hy2_password);
            push_secret(&mut secrets, &pair);
            push_secret(&mut secrets, &c.hy2_password);
        }
        if !c.sub_token.trim().is_empty() {
            push_secret(&mut secrets, &c.sub_token);
        }
    }
    if !user.vless_uuid.trim().is_empty() {
        push_secret(&mut secrets, &user.vless_uuid);
    }
    if !user.hy2_password.trim().is_empty() {
        let pair = format!("{}:{}", user.effective_core_id(), user.hy2_password);
        push_secret(&mut secrets, &pair);
        push_secret(&mut secrets, &user.hy2_password);
    }
    if !user.sub_token.trim().is_empty() {
        push_secret(&mut secrets, &user.sub_token);
    }

    // Replace longer strings first (e.g. `core_id:hy2_password` before `hy2_password`)
    secrets.sort_by(|a, b| b.len().cmp(&a.len()));
    secrets.dedup();
    for s in secrets {
        working = working.replace(&s, REDACTED_SUB_MARKER);
    }

    if is_raw_base64 {
        content = base64::engine::general_purpose::STANDARD.encode(working.as_bytes());
        content
    } else {
        working
    }
}

fn redact_inbound_json(ib: &Inbound) -> Value {
    let (redacted_settings, has_private_key, has_stats_secret) =
        redact_inbound_settings_json(&ib.settings_json);
    json!({
        "id": ib.id,
        "tag": ib.tag,
        "remark": ib.remark,
        "protocol": ib.protocol,
        "listen": ib.listen,
        "port": ib.port,
        "enabled": ib.enabled,
        "settings_json": redacted_settings,
        "has_private_key": has_private_key,
        "has_stats_secret": has_stats_secret,
        "secrets_redacted": true,
        "total_up": ib.total_up,
        "total_down": ib.total_down,
        "version": ib.version
    })
}

fn client_online_status(
    client: &Client,
    allowed_inbounds: &[i64],
    inbounds_by_id: &HashMap<i64, &Inbound>,
    online_map: &HashMap<String, i64>,
    hy2_degraded: bool,
    legacy_user_core_id: Option<&str>,
) -> (Value, Value) {
    if client.protocol == "vless-reality" {
        return (Value::Null, json!("xray_online_connections_not_collected"));
    }
    let has_active_hy2_ib = allowed_inbounds.iter().any(|iid| {
        inbounds_by_id
            .get(iid)
            .map(|ib| ib.enabled && ib.protocol == "hysteria2")
            .unwrap_or(false)
    });
    if !has_active_hy2_ib {
        return (Value::Null, json!("no_active_hysteria2_inbound"));
    }
    if hy2_degraded {
        return (Value::Null, json!("hysteria2_collector_degraded"));
    }
    let count = online_map
        .get(&client.core_identity)
        .copied()
        .or_else(|| {
            if client.is_default {
                legacy_user_core_id.and_then(|k| online_map.get(k).copied())
            } else {
                None
            }
        })
        .unwrap_or(0);
    (json!(count), Value::Null)
}

fn build_client_summary_json(
    c: &Client,
    owner: Option<&User>,
    allowed_inbounds: &[i64],
    inbounds_by_id: &HashMap<i64, &Inbound>,
    online_map: &HashMap<String, i64>,
    hy2_degraded: bool,
    now: i64,
) -> Value {
    let (online_conns, online_unavail) = client_online_status(
        c,
        allowed_inbounds,
        inbounds_by_id,
        online_map,
        hy2_degraded,
        owner.map(|u| u.effective_core_id()),
    );
    let effective_active = owner
        .map(|u| c.is_effective_active(u, now))
        .unwrap_or_else(|| c.is_self_active(now));
    let effective_expire = owner
        .map(|u| c.effective_expire_at(u))
        .unwrap_or(c.expire_at);

    json!({
        "id": c.id,
        "user_id": c.user_id,
        "name": c.name,
        "protocol": c.protocol,
        "core_identity": c.core_identity,
        "cred_version": c.cred_version,
        "sub_token_preview": if c.is_deleted() { Value::Null } else { json!(mask_token_preview(&c.sub_token)) },
        "vless_flow": if c.protocol == "vless-reality" { json!(c.vless_flow) } else { Value::Null },
        "has_vless_uuid": !c.vless_uuid.is_empty(),
        "has_hy2_password": !c.hy2_password.is_empty(),
        "enabled": c.enabled,
        "self_active": c.is_self_active(now),
        "active": effective_active,
        "deleted": c.is_deleted(),
        "deleted_at": c.deleted_at,
        "expired": c.is_expired(now),
        "expire_at": c.expire_at,
        "effective_expire_at": effective_expire,
        "up_bytes": c.up_bytes,
        "down_bytes": c.down_bytes,
        "used_bytes": c.used_bytes(),
        "total_up_lifetime": c.total_up_lifetime,
        "total_down_lifetime": c.total_down_lifetime,
        "last_active_at": c.last_active_at,
        "last_sub_at": c.last_sub_at,
        "inbound_ids": allowed_inbounds,
        "is_default": c.is_default,
        "note": c.note,
        "version": c.version,
        "created_at": c.created_at,
        "online_conns": online_conns,
        "online_conns_unavailable_reason": online_unavail,
        "secrets_redacted": true,
        "subscription_scope": "client_isolated"
    })
}

fn build_session_cookie(cfg: &AppConfig, headers: &HeaderMap, token: &str, max_age: i64) -> String {
    let base = cfg.normalized_base_path();
    let cookie_path = if base.is_empty() { "/" } else { &base };
    let is_https = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|v| v == "https")
        .unwrap_or(false);
    let secure = if is_https { "; Secure" } else { "" };
    // B14.1.4: Cookie Max-Age must NEVER exceed 28800 seconds (8 hours)
    let clamped_age = max_age.clamp(0, SESSION_ABSOLUTE_TTL_SECS);
    format!(
        "{}={}; Path={}; HttpOnly; SameSite=Strict; Max-Age={}{}",
        SESSION_COOKIE, token, cookie_path, clamped_age, secure
    )
}

fn config_sync_summary(db: &Database) -> Value {
    let latest = db.get_latest_config_version().ok().flatten();
    let applied = db.get_applied_config_version().ok().flatten();
    let target_version = latest.as_ref().map(|r| r.version).unwrap_or(0);
    let applied_version = applied.as_ref().map(|r| r.version).unwrap_or(0);
    let desired_revision = db
        .get_desired_revision()
        .unwrap_or(target_version)
        .max(target_version);
    let status = if let Some(ref l) = latest {
        l.status.clone()
    } else {
        "synced".to_string()
    };
    let last_error = latest
        .as_ref()
        .filter(|l| l.status != "applied")
        .map(|l| l.error_message.clone())
        .unwrap_or_default();
    let last_applied_at = applied.as_ref().map(|a| a.applied_at).unwrap_or(0);
    json!({
        "target_version": target_version,
        "applied_version": applied_version,
        "desired_revision": desired_revision,
        "applied_revision": applied_version,
        "pending": desired_revision > applied_version || target_version > applied_version,
        "status": status,
        "last_error": last_error,
        "last_applied_at": last_applied_at
    })
}

fn html_security_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("cache-control", HeaderValue::from_static("no-store"));
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    headers
}

fn render_legacy_html(base: &str) -> (HeaderMap, Html<String>) {
    let html = LEGACY_INDEX_HTML
        .replace("__BASE_PATH__", base)
        .replace("__ACCESS_ANALYTICS_SCRIPT__", LEGACY_ACCESS_ANALYTICS_JS);
    (html_security_headers(), Html(html))
}

async fn serve_index(State(state): State<AdminState>) -> impl IntoResponse {
    let base = state.cfg.normalized_base_path();
    let runtime_legacy = std::env::var("NODEPULSE_UI").ok().as_deref() == Some("legacy")
        || std::env::var("NODEPULSE_LEGACY_UI").ok().as_deref() == Some("1");
    if matches!(option_env!("NODEPULSE_UI"), Some("legacy")) || runtime_legacy {
        return render_legacy_html(&base);
    }
    let html = DIST_INDEX_HTML.replace("__BASE_PATH__", &base);
    (html_security_headers(), Html(html))
}

async fn serve_legacy_index(State(state): State<AdminState>) -> impl IntoResponse {
    let base = state.cfg.normalized_base_path();
    render_legacy_html(&base)
}

async fn serve_dist_asset(AxumPath(asset_path): AxumPath<String>) -> Response {
    let clean = asset_path.trim_start_matches('/');
    if clean.is_empty()
        || clean.contains('\\')
        || clean
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some((mime, bytes)) = embedded_dist::get_dist_asset(clean) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut headers = HeaderMap::new();
    headers.insert("content-type", HeaderValue::from_static(mime));
    headers.insert(
        "cache-control",
        HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    (StatusCode::OK, headers, Body::from(bytes)).into_response()
}

// ============================================================================
// B12: Health, Capabilities, Collectors, Reconciliation, Operations, OpenAPI
// ============================================================================

async fn health_live() -> Response {
    let req_id = new_request_id();
    let now = Utc::now().timestamp();
    json_ok(
        StatusCode::OK,
        &req_id,
        json!({
            "ok": true,
            "status": "alive",
            "server_time": now,
            "request_id": req_id
        }),
    )
}

async fn health_ready(State(state): State<AdminState>) -> Response {
    let req_id = new_request_id();
    let now = Utc::now().timestamp();

    // 1. Verify DB is genuinely writable (not read-only or locked)
    let db_writable = state
        .db
        .with_conn(|conn| {
            conn.execute_batch("BEGIN IMMEDIATE; ROLLBACK;")
                .map_err(|e| e.to_string())
        })
        .is_ok();

    // 2. Startup task recovery: explicitly distinguish "scan finished" vs "succeeded cleanly"
    //    and verify no unresolved degraded operations exist (B05 / B08 / B12 / Supervisor Check 005).
    let recovery_scan_finished = state.coordinator.is_recovery_scan_finished();
    let recovery_succeeded = state.coordinator.is_recovery_succeeded();
    let degraded_ops = state
        .db
        .list_degraded_recovery_operations()
        .unwrap_or_default();
    let degraded_op_ids: Vec<String> = degraded_ops.iter().map(|o| o.id.clone()).collect();
    let no_degraded_operations = degraded_op_ids.is_empty();
    let recovery_completed = recovery_scan_finished && recovery_succeeded && no_degraded_operations;
    let degraded_reason = state.coordinator.recovery_degraded_reason().or_else(|| {
        if !degraded_op_ids.is_empty() {
            Some(format!(
                "存在 {} 个未恢复的降级操作: {}",
                degraded_op_ids.len(),
                degraded_op_ids.join(", ")
            ))
        } else {
            None
        }
    });
    let maintenance_inactive = !state.coordinator.is_maintenance_active();

    // 3. Core readiness & collector freshness
    let inbounds = state.db.list_inbounds().unwrap_or_default();
    let has_vless = inbounds
        .iter()
        .any(|i| i.enabled && i.protocol == "vless-reality");
    // An enabled inbound with no effective clients is intentionally stopped by config apply.
    // Share the certificate monitor's effective-config decision; DB errors remain fail-closed.
    let has_hy2 = crate::backup_ops::resolve_hy2_probe_target(&state.cfg, &state.db)
        .map(|target| target.is_some())
        .unwrap_or(true);

    let (cores_ready, collectors_fresh) = if state.cfg.dry_run {
        (true, true)
    } else {
        let cores = get_core_statuses(&state.cfg);
        let xray_ok = !has_vless
            || cores
                .iter()
                .find(|c| c.service == "xray")
                .map(|c| c.active)
                .unwrap_or(false);
        let hy2_ok = !has_hy2
            || cores
                .iter()
                .find(|c| c.service == "hysteria-server")
                .map(|c| c.active)
                .unwrap_or(false);

        let snap = state.telemetry.snapshot();
        let src_ok = |name: &str, required: bool| -> bool {
            if !required {
                return true;
            }
            let Some(s) = snap.sources.iter().find(|x| x.source == name) else {
                return false;
            };
            !s.degraded && s.last_success_at > 0 && now.saturating_sub(s.last_success_at) <= 30
        };
        let fresh = src_ok("system", true) && src_ok("xray", has_vless) && src_ok("hysteria2", has_hy2);
        (xray_ok && hy2_ok, fresh)
    };

    let ready = db_writable && recovery_completed && maintenance_inactive && cores_ready && collectors_fresh;
    let is_restricted = recovery_scan_finished && (!recovery_succeeded || !no_degraded_operations);
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let status_label = if ready {
        "ready"
    } else if is_restricted {
        "degraded_restricted"
    } else {
        "not_ready"
    };
    let mut body = json!({
        "ok": ready,
        "status": status_label,
        "restricted_mode": is_restricted,
        "degraded_reason": degraded_reason,
        "degraded_operation_ids": degraded_op_ids,
        "server_time": now,
        "checks": {
            "db_writable": db_writable,
            "recovery_scan_finished": recovery_scan_finished,
            "recovery_succeeded": recovery_succeeded,
            "no_degraded_operations": no_degraded_operations,
            "recovery_completed": recovery_completed,
            "maintenance_inactive": maintenance_inactive,
            "cores_ready": cores_ready,
            "collectors_fresh": collectors_fresh
        },
        "request_id": req_id
    });
    if !ready {
        body["code"] = json!(if is_restricted {
            "RECOVERY_DEGRADED_RESTRICTED"
        } else {
            "NOT_READY"
        });
        body["message"] = json!(if is_restricted {
            "节点启动恢复存在未收敛降级任务，当前处于受限诊断模式"
        } else {
            "节点尚未就绪"
        });
    }
    json_ok(status, &req_id, body)
}

async fn get_capabilities(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    let build = build_info();
    json_ok(
        StatusCode::OK,
        &req_id,
        json!({
            "api_version": crate::openapi::OPENAPI_SPEC_VERSION,
            "build": build,
            "schema_version": state.db.schema_version().unwrap_or(0),
            "protocols": [
                {
                    "id": "vless-reality",
                    "transport": "tcp",
                    "max_inbounds": "multiple",
                    "core": "xray",
                    "fields": {
                        "client_inbound_traffic": { "available": true, "source": "xray_stats_service_per_inbound_email" },
                        "online_conns": {
                            "available": false,
                            "unavailable_reason": "xray_online_connections_not_collected"
                        },
                        "access_details": {
                            "available": true,
                            "source": "xray_access_log_tail"
                        }
                    }
                },
                {
                    "id": "hysteria2",
                    "transport": "udp",
                    "max_inbounds": 1,
                    "core": "hysteria-server",
                    "fields": {
                        "client_inbound_traffic": { "available": true, "source": "hysteria2_traffic_stats_api" },
                        "online_conns": { "available": true, "source": "hysteria2_online_api" },
                        "access_details": {
                            "available": true,
                            "source": "hysteria2_journal_or_log"
                        }
                    }
                }
            ],
            "subscription_formats": [
                {
                    "format": "mihomo",
                    "protocols": ["vless-reality", "hysteria2"],
                    "verification_status": "isolated_and_existing_verified",
                    "note": "仅在隔离及既有配置环境下完成验证"
                },
                {
                    "format": "raw",
                    "protocols": ["vless-reality", "hysteria2"],
                    "verification_status": "contract_verified",
                    "note": "URI 编码与 Base64 契约已验证"
                },
                {
                    "format": "shadowrocket",
                    "protocols": ["vless-reality", "hysteria2"],
                    "verification_status": "unverified",
                    "note": "iOS 真机尚未实测验证，不得宣称完全兼容"
                },
                {
                    "format": "quantumultx",
                    "protocols": ["vless-reality"],
                    "verification_status": "unverified",
                    "note": "仅支持 VLESS REALITY；iOS 真机尚未实测验证"
                }
            ],
            "session_policy": {
                "policy_version": SESSION_POLICY_VERSION,
                "idle_timeout_secs": SESSION_IDLE_TIMEOUT_SECS,
                "absolute_ttl_secs": SESSION_ABSOLUTE_TTL_SECS,
                "reauth_grant_ttl_secs": crate::auth::REAUTH_GRANT_TTL_SECS,
                "background_polling_extends_idle": false
            },
            "request_id": req_id
        }),
    )
}

async fn get_collectors_status(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    let now = Utc::now().timestamp();
    let snap = state.telemetry.snapshot();
    let gaps = state.db.list_collector_gaps(50).unwrap_or_default();

    let build_source = |name: &str, svc: Option<&str>| -> Value {
        let sh = snap.sources.iter().find(|s| s.source == name);
        let latest_gap = gaps.iter().find(|g| g.source == name);
        let gen_raw = svc.map(|s| state.coordinator.service_generation(s));
        let gen_parsed = gen_raw
            .as_deref()
            .and_then(CoreGeneration::parse);
        let (last_started, last_finished, last_success, degraded, failures, skipped, last_err) =
            if let Some(s) = sh {
                (
                    s.last_started_at,
                    s.last_finished_at,
                    s.last_success_at,
                    s.degraded,
                    s.consecutive_failures,
                    s.in_flight_skipped,
                    s.last_error.clone(),
                )
            } else {
                (0, 0, 0, false, 0, 0, String::new())
            };
        let latency_ms = if last_finished >= last_started && last_started > 0 {
            Some((last_finished - last_started) * 1000)
        } else {
            None
        };
        let stale = last_success > 0 && now.saturating_sub(last_success) > 30;
        let status = if degraded {
            "degraded"
        } else if last_started == 0 {
            "idle"
        } else if stale {
            "stale"
        } else {
            "ok"
        };
        let gap_since = if degraded {
            latest_gap.map(|g| g.started_at).or(Some(last_success))
        } else {
            None
        };
        json!({
            "source": name,
            "status": status,
            "last_started_at": last_started,
            "last_finished_at": last_finished,
            "last_success_at": last_success,
            "latency_ms": latency_ms,
            "consecutive_failures": failures,
            "in_flight_skipped": skipped,
            "core_generation": gen_raw,
            "core_generation_parsed": gen_parsed,
            "generation_uncertain_reason": if svc.is_some() && gen_parsed.is_none() {
                json!("core_generation_unavailable_or_unparseable")
            } else {
                Value::Null
            },
            "gap_since": gap_since,
            "error_code": if last_err.is_empty() { Value::Null } else { json!("COLLECTOR_POLL_ERROR") },
            "last_error": last_err
        })
    };

    // Inspect access_collector_cursors if present
    let access_cursors: Vec<Value> = state
        .db
        .with_conn(|conn| {
            let mut out = Vec::new();
            let Ok(mut stmt) = conn.prepare(
                "SELECT source, source_instance, cursor_offset, parser_version, last_started_at,
                        last_success_at, last_error, status, gap_since
                 FROM access_collector_cursors ORDER BY source ASC",
            ) else {
                return Ok(out);
            };
            let Ok(rows) = stmt.query_map([], |r| {
                Ok(json!({
                    "source": r.get::<_, String>(0)?,
                    "source_instance": r.get::<_, String>(1)?,
                    "cursor_offset": r.get::<_, i64>(2)?,
                    "parser_version": r.get::<_, String>(3)?,
                    "last_started_at": r.get::<_, i64>(4)?,
                    "last_success_at": r.get::<_, i64>(5)?,
                    "last_error": r.get::<_, String>(6)?,
                    "status": r.get::<_, String>(7)?,
                    "gap_since": r.get::<_, i64>(8)?
                }))
            }) else {
                return Ok(out);
            };
            for r in rows.flatten() {
                out.push(r);
            }
            Ok(out)
        })
        .unwrap_or_default();

    let access_source = if access_cursors.is_empty() {
        json!({
            "source": "access",
            "status": "idle",
            "last_started_at": 0,
            "last_success_at": 0,
            "latency_ms": Value::Null,
            "gap_since": Value::Null,
            "error_code": Value::Null,
            "cursors": []
        })
    } else {
        let any_err = access_cursors
            .iter()
            .any(|c| c["status"].as_str() == Some("degraded") || c["status"].as_str() == Some("error"));
        let max_started = access_cursors
            .iter()
            .filter_map(|c| c["last_started_at"].as_i64())
            .max()
            .unwrap_or(0);
        let max_success = access_cursors
            .iter()
            .filter_map(|c| c["last_success_at"].as_i64())
            .max()
            .unwrap_or(0);
        json!({
            "source": "access",
            "status": if any_err { "degraded" } else if max_success > 0 { "ok" } else { "idle" },
            "last_started_at": max_started,
            "last_success_at": max_success,
            "latency_ms": Value::Null,
            "gap_since": Value::Null,
            "error_code": if any_err { json!("ACCESS_COLLECTOR_ERROR") } else { Value::Null },
            "cursors": access_cursors
        })
    };

    json_ok(
        StatusCode::OK,
        &req_id,
        json!({
            "server_time": now,
            "poll_interval_secs": snap.poll_interval_secs.max(3),
            "collector_degraded": snap.collector_degraded,
            "data_epoch": state.db.get_data_epoch().unwrap_or(1),
            "sources": [
                build_source("system", None),
                build_source("xray", Some("xray")),
                build_source("hysteria2", Some("hysteria-server")),
                access_source
            ],
            "recent_gaps": gaps,
            "request_id": req_id
        }),
    )
}

#[derive(Deserialize)]
struct ReconciliationQuery {
    user_id: Option<i64>,
}

async fn get_stats_reconciliation(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Query(q): Query<ReconciliationQuery>,
) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    let now = Utc::now().timestamp();
    let users = match state.db.list_users() {
        Ok(u) => u,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e),
    };
    let clients = state.db.list_clients(true).unwrap_or_default();
    let inbounds = state.db.list_inbounds().unwrap_or_default();
    let samples_24h = state
        .db
        .list_traffic_samples(now - 24 * 3600)
        .unwrap_or_default();
    let sys = state.telemetry.snapshot();

    let filtered_users: Vec<&User> = match q.user_id {
        Some(uid) => users.iter().filter(|u| u.id == uid).collect(),
        None => users.iter().collect(),
    };

    let mut total_user_cycle_up = 0i64;
    let mut total_user_cycle_down = 0i64;
    let mut total_user_life_up = 0i64;
    let mut total_user_life_down = 0i64;

    let mut total_client_cycle_up = 0i64;
    let mut total_client_cycle_down = 0i64;
    let mut total_client_life_up = 0i64;
    let mut total_client_life_down = 0i64;

    let mut total_legacy_cycle_up = 0i64;
    let mut total_legacy_cycle_down = 0i64;
    let mut total_legacy_life_up = 0i64;
    let mut total_legacy_life_down = 0i64;

    let mut per_user = Vec::new();
    for u in &filtered_users {
        total_user_cycle_up = total_user_cycle_up.saturating_add(u.up_bytes);
        total_user_cycle_down = total_user_cycle_down.saturating_add(u.down_bytes);
        total_user_life_up = total_user_life_up.saturating_add(u.total_up_lifetime);
        total_user_life_down = total_user_life_down.saturating_add(u.total_down_lifetime);

        let mut c_cyc_up = 0i64;
        let mut c_cyc_down = 0i64;
        let mut c_life_up = 0i64;
        let mut c_life_down = 0i64;
        for c in clients.iter().filter(|c| c.user_id == u.id) {
            if !c.is_deleted() {
                c_cyc_up = c_cyc_up.saturating_add(c.up_bytes);
                c_cyc_down = c_cyc_down.saturating_add(c.down_bytes);
            }
            c_life_up = c_life_up.saturating_add(c.total_up_lifetime);
            c_life_down = c_life_down.saturating_add(c.total_down_lifetime);
        }
        total_client_cycle_up = total_client_cycle_up.saturating_add(c_cyc_up);
        total_client_cycle_down = total_client_cycle_down.saturating_add(c_cyc_down);
        total_client_life_up = total_client_life_up.saturating_add(c_life_up);
        total_client_life_down = total_client_life_down.saturating_add(c_life_down);

        let leg = state
            .db
            .get_legacy_traffic_baseline(u.id)
            .ok()
            .flatten();
        let (l_cyc_up, l_cyc_down, l_life_up, l_life_down) = leg
            .as_ref()
            .map(|b| {
                (
                    b.legacy_up_cycle,
                    b.legacy_down_cycle,
                    b.legacy_up_lifetime,
                    b.legacy_down_lifetime,
                )
            })
            .unwrap_or((0, 0, 0, 0));
        total_legacy_cycle_up = total_legacy_cycle_up.saturating_add(l_cyc_up);
        total_legacy_cycle_down = total_legacy_cycle_down.saturating_add(l_cyc_down);
        total_legacy_life_up = total_legacy_life_up.saturating_add(l_life_up);
        total_legacy_life_down = total_legacy_life_down.saturating_add(l_life_down);

        let user_cycle_tot = u.used_bytes();
        let explained_cycle_tot = c_cyc_up
            .saturating_add(c_cyc_down)
            .saturating_add(l_cyc_up)
            .saturating_add(l_cyc_down);
        let user_life_tot = u.total_up_lifetime.saturating_add(u.total_down_lifetime);
        let explained_life_tot = c_life_up
            .saturating_add(c_life_down)
            .saturating_add(l_life_up)
            .saturating_add(l_life_down);

        per_user.push(json!({
            "user_id": u.id,
            "user_name": u.name,
            "cycle_usage": { "up_bytes": u.up_bytes, "down_bytes": u.down_bytes, "total_bytes": user_cycle_tot },
            "client_cycle_sum": { "up_bytes": c_cyc_up, "down_bytes": c_cyc_down, "total_bytes": c_cyc_up.saturating_add(c_cyc_down) },
            "legacy_unattributed_cycle": { "up_bytes": l_cyc_up, "down_bytes": l_cyc_down, "total_bytes": l_cyc_up.saturating_add(l_cyc_down) },
            "cycle_diff_bytes": user_cycle_tot.saturating_sub(explained_cycle_tot),
            "lifetime_usage": { "up_bytes": u.total_up_lifetime, "down_bytes": u.total_down_lifetime, "total_bytes": user_life_tot },
            "client_lifetime_sum": { "up_bytes": c_life_up, "down_bytes": c_life_down, "total_bytes": c_life_up.saturating_add(c_life_down) },
            "legacy_unattributed_lifetime": { "up_bytes": l_life_up, "down_bytes": l_life_down, "total_bytes": l_life_up.saturating_add(l_life_down) },
            "lifetime_diff_bytes": user_life_tot.saturating_sub(explained_life_tot),
            "balanced": user_cycle_tot == explained_cycle_tot && user_life_tot == explained_life_tot
        }));
    }

    let nic_up_24h: i64 = samples_24h.iter().map(|p| p.up_delta).sum();
    let nic_down_24h: i64 = samples_24h.iter().map(|p| p.down_delta).sum();
    let ib_up: i64 = inbounds.iter().map(|i| i.total_up).sum();
    let ib_down: i64 = inbounds.iter().map(|i| i.total_down).sum();

    let agg_by_attribution: Vec<Value> = state
        .db
        .with_conn(|conn| {
            let mut out = Vec::new();
            let mut stmt = conn
                .prepare(
                    "SELECT attribution, COALESCE(SUM(up_bytes),0), COALESCE(SUM(down_bytes),0)
                     FROM traffic_agg_daily
                     WHERE (?1 IS NULL OR user_id = ?1)
                     GROUP BY attribution ORDER BY attribution ASC",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(params![q.user_id], |r| {
                    let up: i64 = r.get(1)?;
                    let down: i64 = r.get(2)?;
                    Ok(json!({
                        "attribution": r.get::<_, String>(0)?,
                        "up_bytes": up,
                        "down_bytes": down,
                        "total_bytes": up.saturating_add(down)
                    }))
                })
                .map_err(|e| e.to_string())?;
            for r in rows {
                out.push(r.map_err(|e| e.to_string())?);
            }
            Ok(out)
        })
        .unwrap_or_default();

    let total_cycle_diff = (total_user_cycle_up + total_user_cycle_down)
        .saturating_sub(total_client_cycle_up + total_client_cycle_down + total_legacy_cycle_up + total_legacy_cycle_down);
    let total_life_diff = (total_user_life_up + total_user_life_down)
        .saturating_sub(total_client_life_up + total_client_life_down + total_legacy_life_up + total_legacy_life_down);

    json_ok(
        StatusCode::OK,
        &req_id,
        json!({
            "server_time": now,
            "data_epoch": state.db.get_data_epoch().unwrap_or(1),
            "cycle_usage": {
                "up_bytes": total_user_cycle_up,
                "down_bytes": total_user_cycle_down,
                "total_bytes": total_user_cycle_up.saturating_add(total_user_cycle_down)
            },
            "lifetime_usage": {
                "up_bytes": total_user_life_up,
                "down_bytes": total_user_life_down,
                "total_bytes": total_user_life_up.saturating_add(total_user_life_down)
            },
            "client_usage_sum": {
                "cycle_up_bytes": total_client_cycle_up,
                "cycle_down_bytes": total_client_cycle_down,
                "lifetime_up_bytes": total_client_life_up,
                "lifetime_down_bytes": total_client_life_down
            },
            "legacy_unattributed": {
                "cycle_up_bytes": total_legacy_cycle_up,
                "cycle_down_bytes": total_legacy_cycle_down,
                "lifetime_up_bytes": total_legacy_life_up,
                "lifetime_down_bytes": total_legacy_life_down
            },
            "inbound_usage": {
                "up_bytes": ib_up,
                "down_bytes": ib_down,
                "total_bytes": ib_up.saturating_add(ib_down)
            },
            "host_nic_usage": {
                "window": "24h_samples",
                "up_bytes_24h": nic_up_24h,
                "down_bytes_24h": nic_down_24h,
                "total_bytes_24h": nic_up_24h.saturating_add(nic_down_24h),
                "live_up_bps": sys.live_up_bps,
                "live_down_bps": sys.live_down_bps,
                "note": "整机网卡流量与代理用户计费口径独立，包含系统及 TLS/QUIC 协议开销"
            },
            "aggregate_attribution_breakdown": agg_by_attribution,
            "reconciliation_diff": {
                "cycle_diff_bytes": total_cycle_diff,
                "lifetime_diff_bytes": total_life_diff,
                "balanced": total_cycle_diff == 0 && total_life_diff == 0,
                "per_user": per_user
            },
            "request_id": req_id
        }),
    )
}

async fn get_openapi_spec(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    json_ok(StatusCode::OK, &req_id, crate::openapi::openapi_document())
}

#[derive(Deserialize)]
struct OperationsQuery {
    kind: Option<String>,
    status: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
}

fn sanitize_operation_for_api(mut op: OperationRecord) -> OperationRecord {
    for field in [&mut op.payload_json, &mut op.result_json] {
        if let Ok(mut v) = serde_json::from_str::<Value>(field) {
            strip_secrets_from_cache(&mut v);
            *field = v.to_string();
        }
    }
    op
}

async fn list_operations(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Query(q): Query<OperationsQuery>,
) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    let (limit, offset) = normalize_pagination(q.limit, q.offset, 50, 200);
    let all = match state
        .db
        .list_operations(q.kind.as_deref(), q.status.as_deref(), 200)
    {
        Ok(v) => v,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e),
    };
    let total = all.len();
    let page: Vec<OperationRecord> = all
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(sanitize_operation_for_api)
        .collect();
    let has_more = offset.saturating_add(page.len()) < total;
    json_ok(
        StatusCode::OK,
        &req_id,
        json!({
            "operations": page,
            "pagination": {
                "total": total,
                "limit": limit,
                "offset": offset,
                "has_more": has_more
            },
            "request_id": req_id
        }),
    )
}

async fn get_operation(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    match state.db.get_operation(&id) {
        Ok(Some(op)) => json_ok(
            StatusCode::OK,
            &req_id,
            json!({
                "operation": sanitize_operation_for_api(op),
                "request_id": req_id
            }),
        ),
        Ok(None) => json_err(
            StatusCode::NOT_FOUND,
            &req_id,
            "OPERATION_NOT_FOUND",
            None,
            "操作记录不存在",
        ),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e),
    }
}

#[derive(Deserialize, Default)]
struct OperationActionReq {
    version: Option<i64>,
}

async fn cancel_operation(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    OptionalApiJson(req): OptionalApiJson<OperationActionReq>,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let idem_key = match extract_idem_key(&headers, &req_id) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let slot = match claim_idem_slot(
        &state.db,
        &actor,
        "cancel_operation",
        &id,
        idem_key,
        &json!({"version": req.version}),
        &id,
        &req_id,
    ) {
        Ok(IdemDecision::Proceed(s)) => s,
        Ok(IdemDecision::RetryApplyOnly { slot, .. }) => Some(slot),
        Err(r) => return r,
    };

    let op = match state.db.get_operation(&id) {
        Ok(Some(o)) => o,
        Ok(None) => {
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return json_err(
                StatusCode::NOT_FOUND,
                &req_id,
                "OPERATION_NOT_FOUND",
                None,
                "操作记录不存在",
            );
        }
        Err(e) => {
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e);
        }
    };
    if let Some(ev) = req.version {
        if op.version != ev {
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return json_err(
                StatusCode::CONFLICT,
                &req_id,
                "VERSION_CONFLICT",
                Some("version"),
                "操作版本已变化，请刷新后重试",
            );
        }
    }
    // B05/B12 state machine: only pre-switch states may be cancelled
    if !matches!(
        op.status.as_str(),
        "queued" | "validating" | "downloading" | "verifying"
    ) {
        if let Some(s) = slot {
            s.release_failed(&state.db);
        }
        return json_err_with_op(
            StatusCode::CONFLICT,
            &req_id,
            "INVALID_OPERATION_STATE",
            None,
            Some(&op.id),
            format!("当前状态 '{}' 不允许取消", op.status),
        );
    }

    if let Err(e) = state.db.update_operation_state(
        &op.id,
        "cancelled",
        "cancelled_by_admin",
        None,
        None,
        Some("CANCELLED"),
        Some("管理员主动取消"),
        true,
    ) {
        if let Some(s) = slot {
            s.release_failed(&state.db);
        }
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e);
    }

    let _ = state.db.append_audit_log(
        &actor,
        "cancel_operation",
        "operation",
        &op.id,
        "ok",
        &req_id,
        0,
        &json!({"prev_status": op.status}).to_string(),
    );
    let body = json!({
        "ok": true,
        "operation_id": op.id,
        "operation_status": "cancelled",
        "request_id": req_id
    });
    if let Some(s) = slot {
        let _ = s.complete(&state.db, &op.id, StatusCode::OK, &body);
    }
    json_ok(StatusCode::OK, &req_id, body)
}

async fn retry_operation(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    OptionalApiJson(req): OptionalApiJson<OperationActionReq>,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let idem_key = match extract_idem_key(&headers, &req_id) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let slot = match claim_idem_slot(
        &state.db,
        &actor,
        "retry_operation",
        &id,
        idem_key,
        &json!({"version": req.version}),
        &req_id,
        &req_id,
    ) {
        Ok(IdemDecision::Proceed(s)) => s,
        Ok(IdemDecision::RetryApplyOnly { slot, .. }) => Some(slot),
        Err(r) => return r,
    };

    let op = match state.db.get_operation(&id) {
        Ok(Some(o)) => o,
        Ok(None) => {
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return json_err(
                StatusCode::NOT_FOUND,
                &req_id,
                "OPERATION_NOT_FOUND",
                None,
                "操作记录不存在",
            );
        }
        Err(e) => {
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e);
        }
    };
    if let Some(ev) = req.version {
        if op.version != ev {
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return json_err(
                StatusCode::CONFLICT,
                &req_id,
                "VERSION_CONFLICT",
                Some("version"),
                "操作版本已变化，请刷新后重试",
            );
        }
    }
    if !matches!(
        op.status.as_str(),
        "failed" | "rolled_back" | "degraded" | "cancelled"
    ) {
        if let Some(s) = slot {
            s.release_failed(&state.db);
        }
        return json_err_with_op(
            StatusCode::CONFLICT,
            &req_id,
            "INVALID_OPERATION_STATE",
            None,
            Some(&op.id),
            format!("当前状态 '{}' 不允许重试", op.status),
        );
    }

    if op.kind == "config_apply" {
        let outcome = state
            .coordinator
            .apply_from_db(
                &state.cfg,
                &state.db,
                &format!("api:retry_operation:{}", op.id),
                &req_id,
                true,
                true,
            )
            .await;
        let _ = state.db.append_audit_log(
            &actor,
            "retry_operation",
            "operation",
            &op.id,
            if outcome.ok { "ok" } else { "failed" },
            &req_id,
            outcome.target_version,
            &json!({"new_operation_id": outcome.operation_id}).to_string(),
        );
        let body = apply_outcome_body(
            &req_id,
            json!({"retried_from": op.id}),
            &outcome,
        );
        let status = if outcome.ok {
            StatusCode::OK
        } else {
            StatusCode::INTERNAL_SERVER_ERROR
        };
        if let Some(s) = slot {
            let _ = s.complete(&state.db, &outcome.operation_id, status, &body);
        }
        return json_ok(status, &req_id, body);
    }

    if let Some(s) = slot {
        s.release_failed(&state.db);
    }
    json_err_with_op(
        StatusCode::CONFLICT,
        &req_id,
        "RETRY_REQUIRES_NEW_SUBMISSION",
        None,
        Some(&op.id),
        format!(
            "任务类型 '{}' 涉及敏感变更或新预览确认，请通过对应接口使用新 Idempotency-Key 与密码再认证重新发起",
            op.kind
        ),
    )
}

// ============================================================================
// B14: Auth Status, Activity, Login, Logout, Reauthenticate, Password, Settings
// ============================================================================

async fn auth_status(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    let now = Utc::now().timestamp();
    let cookie = headers.get("cookie").and_then(|v| v.to_str().ok());
    // B14.2.1: Status query MUST NOT update `last_user_activity_at` or `last_seen_at`!
    match verify_session_cookie_detailed_at(&state.db, cookie, now, false) {
        Ok(sess) => json_ok(
            StatusCode::OK,
            &req_id,
            json!({
                "authenticated": true,
                "username": sess.username,
                "session_id": sess.session_id,
                "server_time": now,
                "issued_at": sess.issued_at,
                "last_user_activity_at": sess.last_user_activity_at,
                "idle_expires_at": sess.idle_expires_at,
                "absolute_expires_at": sess.absolute_expires_at,
                "effective_expires_at": sess.effective_expires_at,
                "idle_timeout_secs": SESSION_IDLE_TIMEOUT_SECS,
                "absolute_ttl_secs": SESSION_ABSOLUTE_TTL_SECS,
                "policy_version": sess.policy_version,
                "request_id": req_id
            }),
        ),
        Err(err) => json_ok(
            StatusCode::OK,
            &req_id,
            json!({
                "authenticated": false,
                "username": Value::Null,
                "reason_code": err.code(),
                "server_time": now,
                "issued_at": Value::Null,
                "idle_expires_at": Value::Null,
                "absolute_expires_at": Value::Null,
                "effective_expires_at": Value::Null,
                "policy_version": SESSION_POLICY_VERSION,
                "request_id": req_id
            }),
        ),
    }
}

async fn auth_activity(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err((status, code, msg)) = verify_csrf_origin(&headers, &state.cfg.public_host) {
        return json_err(status, &req_id, code, None, msg);
    }
    let cookie = headers.get("cookie").and_then(|v| v.to_str().ok());
    let Some(session_hash) = current_session_hash(cookie) else {
        return session_err_resp(&req_id, &SessionAuthError::Missing);
    };
    // B14.2.3: Always use server wall-clock time; never accept client-supplied timestamps!
    let now = Utc::now().timestamp();
    match state.db.touch_user_activity_at(&session_hash, now) {
        Ok(sess) => json_ok(
            StatusCode::OK,
            &req_id,
            json!({
                "ok": true,
                "authenticated": true,
                "username": sess.username,
                "server_time": now,
                "issued_at": sess.issued_at,
                "last_user_activity_at": sess.last_user_activity_at,
                "idle_expires_at": sess.idle_expires_at,
                "absolute_expires_at": sess.absolute_expires_at,
                "effective_expires_at": sess.effective_expires_at,
                "policy_version": sess.policy_version,
                "request_id": req_id
            }),
        ),
        Err(err) => session_err_resp(&req_id, &err),
    }
}

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
}

async fn auth_login(
    State(state): State<AdminState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<LoginReq>,
) -> Response {
    let req_id = new_request_id();
    if let Err((status, code, msg)) = verify_csrf_origin(&headers, &state.cfg.public_host) {
        return json_err(status, &req_id, code, None, msg);
    }

    let ip = resolve_client_ip(
        peer.map(|c| c.0.ip()),
        &headers,
        &state.cfg.trusted_proxies,
    );
    if state.limiter.check_blocked(&ip) {
        return json_err(
            StatusCode::TOO_MANY_REQUESTS,
            &req_id,
            "RATE_LIMITED",
            None,
            "登录尝试过于频繁，请 10 分钟后再试",
        );
    }

    let stored_user = state
        .db
        .get_setting("admin_username")
        .ok()
        .flatten()
        .unwrap_or_else(|| "admin".to_string());
    let stored_hash = match state.db.get_setting("admin_password_hash").ok().flatten() {
        Some(h) => h,
        None => {
            return json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &req_id,
                "PASSWORD_UNINITIALIZED",
                None,
                "管理员密码尚未初始化",
            );
        }
    };

    if req.username.trim() != stored_user || !verify_password(&req.password, &stored_hash) {
        state.limiter.record_failure(&ip);
        let _ = state.db.append_audit_log(
            req.username.trim(),
            "login",
            "auth",
            &ip,
            "failed",
            &req_id,
            0,
            "{}",
        );
        return json_err(
            StatusCode::UNAUTHORIZED,
            &req_id,
            "INVALID_CREDENTIALS",
            None,
            "用户名或密码错误",
        );
    }

    state.limiter.clear(&ip);
    let ua = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .chars()
        .take(180)
        .collect::<String>();
    let now = Utc::now().timestamp();
    let (token, sid) = match issue_session_at(&state.db, &stored_user, &ip, &ua, now) {
        Ok(v) => v,
        Err(e) => {
            return json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &req_id,
                "SESSION_ERROR",
                None,
                e,
            )
        }
    };

    let _ = state.db.append_audit_log(
        &stored_user,
        "login",
        "session",
        &sid,
        "ok",
        &req_id,
        0,
        &json!({"ip": ip, "policy_version": SESSION_POLICY_VERSION}).to_string(),
    );

    let idle_exp = now + SESSION_IDLE_TIMEOUT_SECS;
    let abs_exp = now + SESSION_ABSOLUTE_TTL_SECS;
    let mut resp_headers = no_store_headers(&req_id);
    // B14.1.4: Max-Age <= 28800 (8 hours)
    let cookie_val = build_session_cookie(&state.cfg, &headers, &token, SESSION_ABSOLUTE_TTL_SECS);
    if let Ok(v) = HeaderValue::from_str(&cookie_val) {
        resp_headers.insert("set-cookie", v);
    }
    (
        StatusCode::OK,
        resp_headers,
        Json(json!({
            "ok": true,
            "username": stored_user,
            "session_id": sid,
            "server_time": now,
            "issued_at": now,
            "idle_expires_at": idle_exp,
            "absolute_expires_at": abs_exp,
            "effective_expires_at": idle_exp.min(abs_exp),
            "policy_version": SESSION_POLICY_VERSION,
            "request_id": req_id
        })),
    )
        .into_response()
}

async fn auth_logout(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err((status, code, msg)) = verify_csrf_origin(&headers, &state.cfg.public_host) {
        return json_err(status, &req_id, code, None, msg);
    }
    if let Some(raw) = extract_cookie(
        headers.get("cookie").and_then(|v| v.to_str().ok()),
        SESSION_COOKIE,
    ) {
        let _ = state.db.delete_session(&sha256_hex(&raw));
    }
    let mut resp_headers = no_store_headers(&req_id);
    let cookie_val = build_session_cookie(&state.cfg, &headers, "", 0);
    if let Ok(v) = HeaderValue::from_str(&cookie_val) {
        resp_headers.insert("set-cookie", v);
    }
    (
        StatusCode::OK,
        resp_headers,
        Json(json!({"ok": true, "request_id": req_id})),
    )
        .into_response()
}

#[derive(Deserialize)]
struct ReauthReq {
    password: String,
    action: String,
    #[serde(default)]
    object_id: String,
    request_hash: String,
    #[serde(default)]
    idempotency_key: String,
}

async fn auth_reauthenticate(
    State(state): State<AdminState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<ReauthReq>,
) -> Response {
    let req_id = new_request_id();
    // B14.3.2: Must hold an active primary session; expired session returns 401 and CANNOT be revived
    let sess = match require_auth_write_session(&state, &headers, &req_id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let ip = resolve_client_ip(
        peer.map(|c| c.0.ip()),
        &headers,
        &state.cfg.trusted_proxies,
    );
    let acct_key = format!("reauth:acct:{}", sess.username);
    let ip_key = format!("reauth:ip:{}", ip);
    if state.limiter.check_blocked(&acct_key) || state.limiter.check_blocked(&ip_key) {
        return json_err(
            StatusCode::TOO_MANY_REQUESTS,
            &req_id,
            "RATE_LIMITED",
            None,
            "密码再认证失败次数过多，请稍后再试",
        );
    }

    let stored_hash = state
        .db
        .get_setting("admin_password_hash")
        .ok()
        .flatten()
        .unwrap_or_default();
    if !verify_password(&req.password, &stored_hash) {
        state.limiter.record_failure(&acct_key);
        state.limiter.record_failure(&ip_key);
        let _ = state.db.append_audit_log(
            &sess.username,
            "reauthenticate",
            "auth",
            &sess.session_id,
            "failed",
            &req_id,
            0,
            &json!({"ip": ip, "action": req.action.trim(), "object_id": req.object_id.trim()})
                .to_string(),
        );
        return json_err(
            StatusCode::UNAUTHORIZED,
            &req_id,
            "INVALID_CREDENTIALS",
            Some("password"),
            "管理员密码不正确",
        );
    }

    state.limiter.clear(&acct_key);
    state.limiter.clear(&ip_key);
    let now = Utc::now().timestamp();
    let act = req.action.trim();
    let obj_id = req.object_id.trim();
    let req_hash = req.request_hash.trim();
    let idem_key = req.idempotency_key.trim();

    match state.db.create_reauth_grant_at(
        &sess.token_hash,
        &sess.username,
        act,
        obj_id,
        req_hash,
        idem_key,
        sess.effective_expires_at,
        now,
    ) {
        Ok((reauth_token, expires_at)) => {
            // Audit without password or reauth_token!
            let _ = state.db.append_audit_log(
                &sess.username,
                "reauthenticate",
                "auth",
                &sess.session_id,
                "ok",
                &req_id,
                0,
                &json!({
                    "ip": ip,
                    "action": act,
                    "object_id": obj_id,
                    "expires_at": expires_at
                })
                .to_string(),
            );
            json_ok(
                StatusCode::OK,
                &req_id,
                json!({
                    "ok": true,
                    "reauth_token": reauth_token,
                    "action": act,
                    "object_id": obj_id,
                    "request_hash": req_hash,
                    "idempotency_key": idem_key,
                    "expires_at": expires_at,
                    "server_time": now,
                    "request_id": req_id
                }),
            )
        }
        Err(msg) => json_err(
            StatusCode::BAD_REQUEST,
            &req_id,
            "INVALID_REAUTH_SCOPE",
            None,
            msg,
        ),
    }
}

#[derive(Deserialize)]
struct ChangePasswordReq {
    current_password: String,
    new_password: String,
}

async fn auth_change_password(
    State(state): State<AdminState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<ChangePasswordReq>,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    if req.new_password.len() < 10 {
        return json_err(
            StatusCode::BAD_REQUEST,
            &req_id,
            "WEAK_PASSWORD",
            Some("new_password"),
            "新密码长度至少 10 位",
        );
    }
    let stored_hash = state
        .db
        .get_setting("admin_password_hash")
        .ok()
        .flatten()
        .unwrap_or_default();
    if !verify_password(&req.current_password, &stored_hash) {
        return json_err(
            StatusCode::UNAUTHORIZED,
            &req_id,
            "INVALID_CURRENT_PASSWORD",
            Some("current_password"),
            "当前密码不正确",
        );
    }
    let new_hash = match hash_password(&req.new_password) {
        Ok(h) => h,
        Err(e) => {
            return json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &req_id,
                "HASH_ERROR",
                None,
                e,
            )
        }
    };

    let mut_guard = match try_enter_mutation_guard(&state.coordinator, &req_id) {
        Ok(g) => g,
        Err(r) => return r,
    };
    if let Err(e) = state.db.set_setting("admin_password_hash", &new_hash) {
        drop(mut_guard);
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e);
    }
    // B14.1.4 / F11: Revoke ALL previous sessions and ALL unconsumed reauth grants
    let revoked_count = state.db.revoke_all_sessions().unwrap_or(0);
    let ip = resolve_client_ip(
        peer.map(|c| c.0.ip()),
        &headers,
        &state.cfg.trusted_proxies,
    );
    let ua = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .chars()
        .take(180)
        .collect::<String>();
    let now = Utc::now().timestamp();
    let (new_token, new_sid) = match issue_session_at(&state.db, &actor, &ip, &ua, now) {
        Ok(v) => v,
        Err(e) => {
            drop(mut_guard);
            return json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &req_id,
                "SESSION_ERROR",
                None,
                e,
            );
        }
    };
    drop(mut_guard);

    let _ = state.db.append_audit_log(
        &actor,
        "change_password",
        "auth",
        &actor,
        "ok",
        &req_id,
        0,
        &json!({"revoked_sessions": revoked_count, "new_session_id": new_sid}).to_string(),
    );

    let mut resp_headers = no_store_headers(&req_id);
    let cookie_val = build_session_cookie(&state.cfg, &headers, &new_token, SESSION_ABSOLUTE_TTL_SECS);
    if let Ok(v) = HeaderValue::from_str(&cookie_val) {
        resp_headers.insert("set-cookie", v);
    }
    let idle_exp = now + SESSION_IDLE_TIMEOUT_SECS;
    let abs_exp = now + SESSION_ABSOLUTE_TTL_SECS;
    (
        StatusCode::OK,
        resp_headers,
        Json(json!({
            "ok": true,
            "revoked_sessions": revoked_count,
            "session_id": new_sid,
            "server_time": now,
            "issued_at": now,
            "idle_expires_at": idle_exp,
            "absolute_expires_at": abs_exp,
            "effective_expires_at": idle_exp.min(abs_exp),
            "policy_version": SESSION_POLICY_VERSION,
            "request_id": req_id
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct AuthSettingsReq {
    admin_username: Option<String>,
}

async fn auth_update_settings(
    State(state): State<AdminState>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<AuthSettingsReq>,
) -> Response {
    let req_id = new_request_id();
    let sess = match require_auth_write_session(&state, &headers, &req_id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let canonical_payload = json!({
        "admin_username": req.admin_username
    });
    let req_hash = canonical_json_hash(&canonical_payload);
    if let Err(r) = require_reauth(
        &state,
        &headers,
        &sess,
        "change_auth_settings",
        "auth_settings",
        &req_hash,
        "",
        &req_id,
    ) {
        return r;
    }

    let Some(raw_user) = req.admin_username.as_deref() else {
        return json_err(
            StatusCode::BAD_REQUEST,
            &req_id,
            "MISSING_AUTH_SETTING",
            Some("admin_username"),
            "未提供可变更的认证设置项",
        );
    };
    let new_user = raw_user.trim();
    if new_user.is_empty()
        || new_user.chars().count() > 64
        || new_user.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return json_err(
            StatusCode::BAD_REQUEST,
            &req_id,
            "INVALID_ADMIN_USERNAME",
            Some("admin_username"),
            "管理员账号需为 1-64 位非空白有效字符",
        );
    }

    let mut_guard = match try_enter_mutation_guard(&state.coordinator, &req_id) {
        Ok(g) => g,
        Err(r) => return r,
    };
    let prev_user = state
        .db
        .get_setting("admin_username")
        .ok()
        .flatten()
        .unwrap_or_else(|| "admin".to_string());
    if let Err(e) = state.db.set_setting("admin_username", new_user) {
        drop(mut_guard);
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e);
    }
    let revoked_others = state
        .db
        .revoke_other_sessions(&sess.token_hash)
        .unwrap_or(0);
    drop(mut_guard);

    let _ = state.db.append_audit_log(
        &sess.username,
        "change_auth_settings",
        "auth",
        "auth_settings",
        "ok",
        &req_id,
        0,
        &json!({
            "before_admin_username": prev_user,
            "after_admin_username": new_user,
            "revoked_other_sessions": revoked_others
        })
        .to_string(),
    );
    json_ok(
        StatusCode::OK,
        &req_id,
        json!({
            "ok": true,
            "admin_username": new_user,
            "revoked_other_sessions": revoked_others,
            "request_id": req_id
        }),
    )
}

async fn list_sessions(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    let cur_hash = current_session_hash(headers.get("cookie").and_then(|v| v.to_str().ok()));
    match state.db.list_active_sessions(cur_hash.as_deref()) {
        Ok(sessions) => json_ok(
            StatusCode::OK,
            &req_id,
            json!({"sessions": sessions, "request_id": req_id}),
        ),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e),
    }
}

async fn revoke_session(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    match state.db.revoke_session_by_id(&id) {
        Ok(true) => {
            let _ = state.db.append_audit_log(
                &actor,
                "revoke_session",
                "session",
                &id,
                "ok",
                &req_id,
                0,
                "{}",
            );
            json_ok(StatusCode::OK, &req_id, json!({"ok": true, "request_id": req_id}))
        }
        Ok(false) => json_err(
            StatusCode::NOT_FOUND,
            &req_id,
            "SESSION_NOT_FOUND",
            None,
            "会话不存在或已撤销",
        ),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e),
    }
}

async fn revoke_other_sessions(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    let sess = match require_auth_write_session(&state, &headers, &req_id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    match state.db.revoke_other_sessions(&sess.token_hash) {
        Ok(n) => {
            let _ = state.db.append_audit_log(
                &sess.username,
                "revoke_other_sessions",
                "session",
                "others",
                "ok",
                &req_id,
                0,
                &json!({"revoked": n}).to_string(),
            );
            json_ok(
                StatusCode::OK,
                &req_id,
                json!({"ok": true, "revoked": n, "request_id": req_id}),
            )
        }
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e),
    }
}

// ============================================================================
// Overview & Inbounds
// ============================================================================

async fn get_overview(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    let now = Utc::now().timestamp();
    let inbounds = state.db.list_inbounds().unwrap_or_default();
    let users = state.db.list_users().unwrap_or_default();
    let clients = state.db.list_clients(false).unwrap_or_default();
    let samples = state
        .db
        .list_traffic_samples(now - 24 * 3600)
        .unwrap_or_default();
    let sys = state.telemetry.snapshot();
    let cores = get_core_statuses(&state.cfg);
    let alerts = state.db.list_alerts(true).unwrap_or_default();
    let sync = config_sync_summary(&state.db);

    let total_used: i64 = users.iter().map(|u| u.used_bytes()).sum();
    let total_quota: i64 = users.iter().map(|u| u.quota_bytes).sum();
    let xray_active = cores
        .iter()
        .find(|c| c.service == "xray")
        .map(|c| c.active)
        .unwrap_or(false);
    let hy2_active = cores
        .iter()
        .find(|c| c.service == "hysteria-server")
        .map(|c| c.active)
        .unwrap_or(false);
    let online_inbounds = inbounds
        .iter()
        .filter(|i| {
            i.enabled
                && ((i.protocol == "vless-reality" && xray_active)
                    || (i.protocol == "hysteria2" && hy2_active))
        })
        .count();
    let active_users = users.iter().filter(|u| u.is_active(now)).count();
    let region_label = state
        .db
        .get_setting("region_label")
        .ok()
        .flatten()
        .unwrap_or_else(|| state.cfg.region_label.clone());

    let grants = state.db.list_all_grants().unwrap_or_default();
    let enriched_inbounds: Vec<Value> = inbounds
        .iter()
        .map(|ib| {
            let core_ok = (ib.protocol == "vless-reality" && xray_active)
                || (ib.protocol == "hysteria2" && hy2_active);
            let runtime_status = if !ib.enabled {
                "disabled"
            } else if sync["pending"].as_bool().unwrap_or(false) {
                "pending"
            } else if core_ok {
                "online"
            } else {
                "core_down"
            };
            let granted_users = grants.values().filter(|ids| ids.contains(&ib.id)).count();
            let active_granted_users = users
                .iter()
                .filter(|u| {
                    u.is_active(now)
                        && grants
                            .get(&u.id)
                            .map(|ids| ids.contains(&ib.id))
                            .unwrap_or(false)
                })
                .count();
            let (redacted_settings, has_private_key, has_stats_secret) =
                redact_inbound_settings_json(&ib.settings_json);
            json!({
                "id": ib.id,
                "tag": ib.tag,
                "remark": ib.remark,
                "protocol": ib.protocol,
                "listen": ib.listen,
                "port": ib.port,
                "enabled": ib.enabled,
                "settings_json": redacted_settings,
                "has_private_key": has_private_key,
                "has_stats_secret": has_stats_secret,
                "secrets_redacted": true,
                "total_up": ib.total_up,
                "total_down": ib.total_down,
                "version": ib.version,
                "runtime_status": runtime_status,
                "granted_users": granted_users,
                "active_granted_users": active_granted_users
            })
        })
        .collect();

    json_ok(
        StatusCode::OK,
        &req_id,
        json!({
            "region_label": region_label,
            "public_host": state.cfg.public_host,
            "business_timezone": "Asia/Shanghai",
            "business_tz_offset_secs": state.cfg.business_tz_offset_secs,
            "total_used_bytes": total_used,
            "total_quota_bytes": total_quota,
            "online_inbounds": online_inbounds,
            "total_inbounds": inbounds.len(),
            "active_users": active_users,
            "total_users": users.len(),
            "total_clients": clients.len(),
            "system": sys,
            "cores": cores,
            "inbounds": enriched_inbounds,
            "traffic_24h": samples,
            "config_sync": sync,
            "alerts": alerts,
            "request_id": req_id
        }),
    )
}

#[derive(Deserialize)]
struct PaginationQuery {
    limit: Option<usize>,
    offset: Option<usize>,
}

async fn list_inbounds(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Query(q): Query<PaginationQuery>,
) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    let (limit, offset) = normalize_pagination(q.limit, q.offset, 50, 200);
    match state.db.list_inbounds() {
        Ok(list) => {
            let total = list.len();
            let page: Vec<Value> = list
                .into_iter()
                .skip(offset)
                .take(limit)
                .map(|ib| redact_inbound_json(&ib))
                .collect();
            let has_more = offset.saturating_add(page.len()) < total;
            json_ok(
                StatusCode::OK,
                &req_id,
                json!({
                    "inbounds": page,
                    "public_host": state.cfg.public_host,
                    "pagination": {
                        "total": total,
                        "limit": limit,
                        "offset": offset,
                        "has_more": has_more
                    },
                    "request_id": req_id
                }),
            )
        }
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e),
    }
}

async fn generate_reality_keys(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth_write(&state, &headers, &req_id) {
        return r;
    }
    let short_id = hex::encode(&Uuid::new_v4().as_bytes()[..4]);
    if state.cfg.dry_run {
        return json_ok(
            StatusCode::OK,
            &req_id,
            json!({
                "private_key": random_token(43),
                "public_key": random_token(43),
                "short_id": short_id,
                "request_id": req_id
            }),
        );
    }
    match generate_reality_keypair(&state.cfg.xray_bin) {
        Ok((priv_k, pub_k)) => json_ok(
            StatusCode::OK,
            &req_id,
            json!({
                "private_key": priv_k,
                "public_key": pub_k,
                "short_id": short_id,
                "request_id": req_id
            }),
        ),
        Err(e) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &req_id,
            "KEYGEN_FAILED",
            None,
            e,
        ),
    }
}

#[derive(Deserialize)]
struct InboundPayload {
    tag: String,
    remark: String,
    protocol: String,
    listen: Option<String>,
    port: u16,
    enabled: Option<bool>,
    settings: Value,
    version: Option<i64>,
}

async fn save_inbound(
    State(state): State<AdminState>,
    headers: HeaderMap,
    ApiJson(p): ApiJson<InboundPayload>,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };

    let ib = Inbound {
        id: 0,
        tag: p.tag.trim().to_string(),
        remark: p.remark.trim().to_string(),
        protocol: p.protocol.trim().to_string(),
        listen: p
            .listen
            .unwrap_or_else(|| "0.0.0.0".to_string())
            .trim()
            .to_string(),
        port: p.port,
        enabled: p.enabled.unwrap_or(true),
        settings_json: p.settings.to_string(),
        total_up: 0,
        total_down: 0,
        version: 1,
    };

    let existing = state.db.list_inbounds().unwrap_or_default();
    if let Err(ve) = validate_inbound(&ib, &existing, &state.cfg, true) {
        return validation_err_resp(&req_id, ve);
    }

    let mut_guard = match try_enter_mutation_guard(&state.coordinator, &req_id) {
        Ok(g) => g,
        Err(r) => return r,
    };
    let id = match state.db.create_inbound(&ib) {
        Ok(id) => id,
        Err(e) => {
            drop(mut_guard);
            return db_err_resp(&req_id, e);
        }
    };
    drop(mut_guard);

    let outcome = state
        .coordinator
        .apply_from_db(&state.cfg, &state.db, "api:create_inbound", &req_id, true, false)
        .await;
    let _ = state.db.append_audit_log(
        &actor,
        "create_inbound",
        "inbound",
        &id.to_string(),
        if outcome.ok { "ok" } else { "failed" },
        &req_id,
        outcome.target_version,
        &json!({
            "inbound_id": id,
            "tag": ib.tag,
            "protocol": ib.protocol,
            "port": ib.port,
            "operation_id": outcome.operation_id
        })
        .to_string(),
    );
    apply_outcome_resp(StatusCode::CREATED, &req_id, json!({"id": id}), outcome)
}

async fn update_inbound(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
    ApiJson(p): ApiJson<InboundPayload>,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let Ok(Some(old)) = state.db.find_inbound_by_id(id) else {
        return json_err(
            StatusCode::NOT_FOUND,
            &req_id,
            "INBOUND_NOT_FOUND",
            None,
            "入站不存在",
        );
    };
    let merged_settings = merge_redacted_inbound_settings(&old.settings_json, p.settings);
    let ib = Inbound {
        id,
        tag: p.tag.trim().to_string(),
        remark: p.remark.trim().to_string(),
        protocol: p.protocol.trim().to_string(),
        listen: p
            .listen
            .unwrap_or_else(|| "0.0.0.0".to_string())
            .trim()
            .to_string(),
        port: p.port,
        enabled: p.enabled.unwrap_or(true),
        settings_json: merged_settings.to_string(),
        total_up: 0,
        total_down: 0,
        version: p.version.unwrap_or(1),
    };

    let existing = state.db.list_inbounds().unwrap_or_default();
    if let Err(ve) = validate_inbound(&ib, &existing, &state.cfg, true) {
        return validation_err_resp(&req_id, ve);
    }

    let mut_guard = match try_enter_mutation_guard(&state.coordinator, &req_id) {
        Ok(g) => g,
        Err(r) => return r,
    };
    if let Err(e) = state.db.update_inbound_profile(&ib, p.version) {
        drop(mut_guard);
        return db_err_resp(&req_id, e);
    }
    drop(mut_guard);

    let outcome = state
        .coordinator
        .apply_from_db(&state.cfg, &state.db, "api:update_inbound", &req_id, true, false)
        .await;
    let _ = state.db.append_audit_log(
        &actor,
        "update_inbound",
        "inbound",
        &id.to_string(),
        if outcome.ok { "ok" } else { "failed" },
        &req_id,
        outcome.target_version,
        &json!({
            "inbound_id": id,
            "before": {"tag": old.tag, "port": old.port, "enabled": old.enabled},
            "after": {"tag": ib.tag, "port": ib.port, "enabled": ib.enabled},
            "operation_id": outcome.operation_id
        })
        .to_string(),
    );
    apply_outcome_resp(StatusCode::OK, &req_id, json!({"id": id}), outcome)
}

async fn delete_inbound(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let mut_guard = match try_enter_mutation_guard(&state.coordinator, &req_id) {
        Ok(g) => g,
        Err(r) => return r,
    };
    match state.db.delete_inbound(id) {
        Ok(false) => {
            drop(mut_guard);
            return json_err(
                StatusCode::NOT_FOUND,
                &req_id,
                "INBOUND_NOT_FOUND",
                None,
                "入站不存在",
            );
        }
        Err(e) => {
            drop(mut_guard);
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e);
        }
        Ok(true) => {}
    }
    drop(mut_guard);

    let outcome = state
        .coordinator
        .apply_from_db(&state.cfg, &state.db, "api:delete_inbound", &req_id, true, false)
        .await;
    let _ = state.db.append_audit_log(
        &actor,
        "delete_inbound",
        "inbound",
        &id.to_string(),
        if outcome.ok { "ok" } else { "failed" },
        &req_id,
        outcome.target_version,
        &json!({"inbound_id": id, "tombstoned": true, "operation_id": outcome.operation_id})
            .to_string(),
    );
    apply_outcome_resp(StatusCode::OK, &req_id, json!({"id": id}), outcome)
}

async fn reveal_inbound_secrets(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Response {
    let req_id = new_request_id();
    let sess = match require_auth_write_session(&state, &headers, &req_id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let req_hash = canonical_json_hash(&json!({}));
    if let Err(r) = require_reauth(
        &state,
        &headers,
        &sess,
        "reveal_inbound_secrets",
        &id.to_string(),
        &req_hash,
        "",
        &req_id,
    ) {
        return r;
    }
    let Some(ib) = state.db.find_inbound_by_id(id).ok().flatten() else {
        return json_err(
            StatusCode::NOT_FOUND,
            &req_id,
            "INBOUND_NOT_FOUND",
            None,
            "入站不存在",
        );
    };
    let settings_val: Value =
        serde_json::from_str(&ib.settings_json).unwrap_or_else(|_| json!({}));
    let _ = state.db.append_audit_log(
        &sess.username,
        "reveal_inbound_secrets",
        "inbound",
        &id.to_string(),
        "ok",
        &req_id,
        0,
        &json!({"inbound_id": id, "tag": ib.tag, "protocol": ib.protocol}).to_string(),
    );
    json_ok(
        StatusCode::OK,
        &req_id,
        json!({
            "id": ib.id,
            "tag": ib.tag,
            "remark": ib.remark,
            "protocol": ib.protocol,
            "settings_json": ib.settings_json,
            "settings": settings_val,
            "secrets_redacted": false,
            "request_id": req_id
        }),
    )
}

// ============================================================================
// Users (B01, B06, B13 compatibility, B14 default redaction + reveal-secrets)
// ============================================================================

async fn list_users(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Query(q): Query<PaginationQuery>,
) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    let (limit, offset) = normalize_pagination(q.limit, q.offset, 50, 200);
    let now = Utc::now().timestamp();
    let inbounds = state.db.list_inbounds().unwrap_or_default();
    let inbounds_by_id: HashMap<i64, &Inbound> = inbounds.iter().map(|i| (i.id, i)).collect();
    let users = match state.db.list_users() {
        Ok(u) => u,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e),
    };
    let all_clients = state.db.list_clients(false).unwrap_or_default();
    let client_grants = state.db.list_all_client_grants().unwrap_or_default();
    let grants = state.db.list_all_grants().unwrap_or_default();

    let snap = state.telemetry.snapshot();
    let online_map = &snap.online_users;
    let hy2_degraded = snap
        .sources
        .iter()
        .find(|s| s.source == "hysteria2")
        .map(|s| s.degraded)
        .unwrap_or(false);

    let mut clients_by_user: HashMap<i64, Vec<&Client>> = HashMap::new();
    for c in &all_clients {
        clients_by_user.entry(c.user_id).or_default().push(c);
    }

    let total = users.len();
    let page_users: Vec<&User> = users.iter().skip(offset).take(limit).collect();
    let has_more = offset.saturating_add(page_users.len()) < total;

    // B14.3.1: Default user list MUST NOT return plaintext vless_uuid, hy2_password, sub_token, urls, or nodes!
    let enriched: Vec<Value> = page_users
        .into_iter()
        .map(|u| {
            let allowed = grants.get(&u.id).cloned().unwrap_or_default();
            let u_clients = clients_by_user.get(&u.id).cloned().unwrap_or_default();

            let mut has_vless = false;
            let mut has_hy2 = false;
            let mut hy2_online_sum: i64 = 0;
            let mut client_summaries = Vec::with_capacity(u_clients.len());
            let mut protocols_set: HashSet<&str> = HashSet::new();

            for c in &u_clients {
                let c_ibs = client_grants.get(&c.id).map(Vec::as_slice).unwrap_or(&[]);
                protocols_set.insert(c.protocol.as_str());
                let c_has_enabled_ib = c_ibs.iter().any(|iid| {
                    inbounds_by_id
                        .get(iid)
                        .map(|ib| ib.enabled && ib.protocol == c.protocol)
                        .unwrap_or(false)
                });
                if c.protocol == "vless-reality" && c_has_enabled_ib {
                    has_vless = true;
                } else if c.protocol == "hysteria2" && c_has_enabled_ib {
                    has_hy2 = true;
                    let cnt = online_map
                        .get(&c.core_identity)
                        .copied()
                        .or_else(|| {
                            if c.is_default {
                                online_map.get(u.effective_core_id()).copied()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    hy2_online_sum = hy2_online_sum.saturating_add(cnt);
                }
                client_summaries.push(json!({
                    "id": c.id,
                    "name": c.name,
                    "protocol": c.protocol,
                    "enabled": c.enabled,
                    "active": c.is_effective_active(u, now),
                    "inbound_ids": c_ibs,
                    "version": c.version,
                    "cred_version": c.cred_version,
                    "is_default": c.is_default
                }));
            }

            // B07-D: NEVER fake 0 for VLESS-only users when online_conns is unavailable!
            let (online_conns, online_scope, online_unavail) = if !has_hy2 {
                (
                    Value::Null,
                    Value::Null,
                    json!("xray_online_connections_not_collected"),
                )
            } else if hy2_degraded {
                (
                    Value::Null,
                    Value::Null,
                    json!("hysteria2_collector_degraded"),
                )
            } else if has_vless {
                (
                    json!(hy2_online_sum),
                    json!("hysteria2_only"),
                    json!("xray_online_connections_not_collected"),
                )
            } else {
                (json!(hy2_online_sum), json!("hysteria2"), Value::Null)
            };

            let mut protocols: Vec<&str> = protocols_set.into_iter().collect();
            protocols.sort_unstable();

            json!({
                "id": u.id,
                "name": u.name,
                "core_id": u.effective_core_id(),
                "version": u.version,
                "secrets_redacted": true,
                "sub_token_preview": mask_token_preview(&u.sub_token),
                "has_vless_uuid": !u.vless_uuid.is_empty(),
                "vless_flow": u.vless_flow,
                "has_hy2_password": !u.hy2_password.is_empty(),
                "enabled": u.enabled,
                "active": u.is_active(now),
                "over_quota": u.is_over_quota(),
                "expired": u.is_expired(now),
                "disable_reasons": u.disable_reasons(now),
                "up_bytes": u.up_bytes,
                "down_bytes": u.down_bytes,
                "used_bytes": u.used_bytes(),
                "total_up_lifetime": u.total_up_lifetime,
                "total_down_lifetime": u.total_down_lifetime,
                "quota_bytes": u.quota_bytes,
                "expire_at": u.expire_at,
                "note": u.note,
                "auto_reset_enabled": u.auto_reset_enabled,
                "reset_day": u.reset_day,
                "last_reset_period": u.last_reset_period,
                "last_reset_at": u.last_reset_at,
                "inbound_ids": allowed,
                "client_count": u_clients.len(),
                "protocols": protocols,
                "clients_summary": client_summaries,
                "last_active_at": u.last_active_at,
                "last_sub_at": u.last_sub_at,
                "online_conns": online_conns,
                "online_conns_scope": online_scope,
                "online_conns_unavailable_reason": online_unavail,
                "subscription_scope": "user_aggregate"
            })
        })
        .collect();

    json_ok(
        StatusCode::OK,
        &req_id,
        json!({
            "users": enriched,
            "pagination": {
                "total": total,
                "limit": limit,
                "offset": offset,
                "has_more": has_more
            },
            "business_timezone": "Asia/Shanghai",
            "business_tz_offset_secs": state.cfg.business_tz_offset_secs,
            "request_id": req_id
        }),
    )
}

async fn reveal_user_secrets(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Response {
    let req_id = new_request_id();
    let sess = match require_auth_write_session(&state, &headers, &req_id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let req_hash = canonical_json_hash(&json!({}));
    if let Err(r) = require_reauth(
        &state,
        &headers,
        &sess,
        "reveal_user_secrets",
        &id.to_string(),
        &req_hash,
        "",
        &req_id,
    ) {
        return r;
    }

    let Some(u) = state.db.find_user_by_id(id).ok().flatten() else {
        return json_err(
            StatusCode::NOT_FOUND,
            &req_id,
            "USER_NOT_FOUND",
            None,
            "用户不存在",
        );
    };
    let now = Utc::now().timestamp();
    let inbounds = state.db.list_inbounds().unwrap_or_default();
    let clients = state.db.list_clients_for_user(u.id, false).unwrap_or_default();
    let client_grants = state.db.list_all_client_grants().unwrap_or_default();
    let host = &state.cfg.public_host;
    let port = state.cfg.public_sub_port;
    let raw_pref = state.cfg.raw_prefix.trim_end_matches('/');
    let clash_pref = state.cfg.clash_prefix.trim_end_matches('/');

    let nodes = if !clients.is_empty() {
        let active_clients: Vec<Client> = clients
            .iter()
            .filter(|c| c.is_effective_active(&u, now))
            .cloned()
            .collect();
        build_nodes_for_clients(&active_clients, &client_grants, &inbounds, host)
    } else {
        let allowed = state.db.get_user_inbound_ids(u.id).unwrap_or_default();
        build_user_nodes_for_grants(&u, &inbounds, Some(&allowed), host, now)
    };
    let uris: Vec<Value> = nodes
        .iter()
        .map(|n| {
            json!({
                "client_id": n.client_id,
                "inbound_id": n.inbound_id,
                "name": n.name,
                "protocol": n.protocol,
                "uri": n.uri
            })
        })
        .collect();

    let client_secrets: Vec<Value> = clients
        .iter()
        .map(|c| {
            json!({
                "id": c.id,
                "name": c.name,
                "protocol": c.protocol,
                "sub_token": c.sub_token,
                "vless_uuid": if c.protocol == "vless-reality" { json!(c.vless_uuid) } else { Value::Null },
                "vless_flow": if c.protocol == "vless-reality" { json!(c.vless_flow) } else { Value::Null },
                "hy2_password": if c.protocol == "hysteria2" { json!(c.hy2_password) } else { Value::Null },
                "urls": {
                    "universal": format!("https://{}:{}{}/{}", host, port, raw_pref, c.sub_token),
                    "clash": format!("https://{}:{}{}/{}", host, port, clash_pref, c.sub_token),
                    "qx": format!("https://{}:{}{}/{}?format=quantumultx", host, port, raw_pref, c.sub_token),
                    "raw": format!("https://{}:{}{}/{}?format=raw", host, port, raw_pref, c.sub_token)
                },
                "scope": "client_isolated"
            })
        })
        .collect();

    let _ = state.db.append_audit_log(
        &sess.username,
        "reveal_user_secrets",
        "user",
        &id.to_string(),
        "ok",
        &req_id,
        0,
        &json!({"user_id": id, "client_count": clients.len()}).to_string(),
    );

    json_ok(
        StatusCode::OK,
        &req_id,
        json!({
            "id": u.id,
            "name": u.name,
            "scope": "user_aggregate",
            "scope_warning": "此为用户聚合订阅，包含该用户下全部有效客户端；如需单设备隔离请分发客户端独立订阅链接",
            "sub_token": u.sub_token,
            "vless_uuid": u.vless_uuid,
            "vless_flow": u.vless_flow,
            "hy2_password": u.hy2_password,
            "urls": {
                "universal": format!("https://{}:{}{}/{}", host, port, raw_pref, u.sub_token),
                "clash": format!("https://{}:{}{}/{}", host, port, clash_pref, u.sub_token),
                "qx": format!("https://{}:{}{}/{}?format=quantumultx", host, port, raw_pref, u.sub_token),
                "raw": format!("https://{}:{}{}/{}?format=raw", host, port, raw_pref, u.sub_token),
            },
            "nodes": uris,
            "clients": client_secrets,
            "request_id": req_id
        }),
    )
}

#[derive(Deserialize)]
struct UserPayload {
    name: String,
    sub_token: Option<String>,
    vless_uuid: Option<String>,
    vless_flow: Option<String>,
    hy2_password: Option<String>,
    enabled: Option<bool>,
    quota_bytes: i64,
    expire_at: Option<i64>,
    /// Inclusive business date "YYYY-MM-DD" in Asia/Shanghai -> next day 00:00:00+08:00 (USR-04)
    expire_date: Option<String>,
    note: Option<String>,
    version: Option<i64>,
    inbound_ids: Option<Vec<i64>>,
    auto_reset_enabled: Option<bool>,
    reset_day: Option<i32>,
}

async fn save_user(
    State(state): State<AdminState>,
    headers: HeaderMap,
    ApiJson(p): ApiJson<UserPayload>,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let idem_key = match extract_idem_key(&headers, &req_id) {
        Ok(k) => k,
        Err(r) => return r,
    };

    let canonical_req = json!({
        "name": p.name.trim(),
        "sub_token": p.sub_token.as_deref().map(str::trim),
        "vless_uuid": p.vless_uuid.as_deref().map(str::trim),
        "vless_flow": p.vless_flow.as_deref().map(str::trim),
        "hy2_password": p.hy2_password.as_deref().map(str::trim),
        "enabled": p.enabled,
        "quota_bytes": p.quota_bytes,
        "expire_at": p.expire_at,
        "expire_date": p.expire_date,
        "note": p.note.as_deref().map(str::trim),
        "inbound_ids": p.inbound_ids,
        "auto_reset_enabled": p.auto_reset_enabled,
        "reset_day": p.reset_day
    });
    let slot = match claim_idem_slot(
        &state.db,
        &actor,
        "create_user",
        "users",
        idem_key,
        &canonical_req,
        &req_id,
        &req_id,
    ) {
        Ok(IdemDecision::Proceed(s)) => s,
        Ok(IdemDecision::RetryApplyOnly {
            slot,
            success_status,
            committed_extra,
            prev_operation_id,
        }) => {
            let oid = committed_extra["id"].as_i64().unwrap_or(0).to_string();
            return finish_idempotent_apply(
                &state,
                &actor,
                "create_user",
                "user",
                &oid,
                "api:create_user",
                &req_id,
                success_status,
                committed_extra.clone(),
                committed_extra,
                Some(slot),
                Some(&prev_operation_id),
            )
            .await;
        }
        Err(r) => return r,
    };

    let expire_at = if let Some(ref d) = p.expire_date {
        match parse_business_expire_date(d, state.cfg.business_tz_offset_secs) {
            Ok(ts) => ts,
            Err(ve) => {
                if let Some(s) = slot {
                    s.release_failed(&state.db);
                }
                return validation_err_resp(&req_id, ve);
            }
        }
    } else {
        p.expire_at.unwrap_or(0)
    };

    let name = p.name.trim().to_string();
    let sub_token = p
        .sub_token
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(generate_sub_token);
    let vless_uuid = p
        .vless_uuid
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let vless_flow = p
        .vless_flow
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "xtls-rprx-vision".to_string());
    let hy2_password = p
        .hy2_password
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| random_token(24));
    let note = p.note.unwrap_or_default().trim().to_string();

    if let Err(ve) = validate_user_fields(
        &name,
        &sub_token,
        &vless_uuid,
        &vless_flow,
        &hy2_password,
        p.quota_bytes,
        expire_at,
        &note,
    ) {
        if let Some(s) = slot {
            s.release_failed(&state.db);
        }
        return validation_err_resp(&req_id, ve);
    }

    let reset_day = p.reset_day.unwrap_or(1);
    if !(1..=31).contains(&reset_day) {
        if let Some(s) = slot {
            s.release_failed(&state.db);
        }
        return json_err(
            StatusCode::BAD_REQUEST,
            &req_id,
            "INVALID_RESET_DAY",
            Some("reset_day"),
            "重置日必须在 1 至 31 之间",
        );
    }

    // If caller omitted inbound_ids, default to all currently enabled inbounds;
    // if caller provided inbound_ids, pass verbatim to atomic DB validation (fixes R07 / B01-B).
    let granted_ids: Vec<i64> = match p.inbound_ids {
        Some(ids) => {
            if let Err(ve) = validate_inbound_id_list(&ids) {
                if let Some(s) = slot {
                    s.release_failed(&state.db);
                }
                return validation_err_resp(&req_id, ve);
            }
            ids
        }
        None => state
            .db
            .list_inbounds()
            .unwrap_or_default()
            .into_iter()
            .filter(|i| i.enabled)
            .map(|i| i.id)
            .collect(),
    };

    let u = User {
        id: 0,
        name: name.clone(),
        core_id: String::new(), // B01: DB allocates non-reusable random core_id
        sub_token,
        vless_uuid,
        vless_flow,
        hy2_password,
        enabled: p.enabled.unwrap_or(true),
        up_bytes: 0,
        down_bytes: 0,
        quota_bytes: p.quota_bytes,
        expire_at,
        note,
        created_at: Utc::now().timestamp(),
        version: 1,
        total_up_lifetime: 0,
        total_down_lifetime: 0,
        last_active_at: 0,
        last_sub_at: 0,
        auto_reset_enabled: p.auto_reset_enabled.unwrap_or(false),
        reset_day,
        last_reset_period: String::new(),
        last_reset_at: 0,
    };

    let mut_guard = match try_enter_mutation_guard(&state.coordinator, &req_id) {
        Ok(g) => g,
        Err(r) => {
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return r;
        }
    };
    let idem_meta = slot.as_ref().map(|s| s.tx_meta(&req_id, StatusCode::CREATED));
    let (id, rev) = match state.db.create_user_with_inbounds_atomic_idem(
        &u,
        Some(&granted_ids),
        idem_meta,
        &actor,
        &req_id,
    ) {
        Ok(v) => v,
        Err(e) => {
            drop(mut_guard);
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return db_err_resp(&req_id, e);
        }
    };
    let committed_extra = json!({"id": id, "version": 1, "inbound_ids": granted_ids, "desired_revision": rev});
    drop(mut_guard);

    finish_idempotent_apply(
        &state,
        &actor,
        "create_user",
        "user",
        &id.to_string(),
        "api:create_user",
        &req_id,
        StatusCode::CREATED,
        committed_extra,
        json!({
            "user_id": id,
            "name": u.name,
            "quota_bytes": u.quota_bytes,
            "expire_at": u.expire_at,
            "added_inbound_ids": granted_ids
        }),
        slot,
        None,
    )
    .await
}

async fn update_user(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
    ApiJson(p): ApiJson<UserPayload>,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let Ok(Some(old)) = state.db.find_user_by_id(id) else {
        return json_err(
            StatusCode::NOT_FOUND,
            &req_id,
            "USER_NOT_FOUND",
            None,
            "用户不存在",
        );
    };

    let expire_at = if let Some(ref d) = p.expire_date {
        match parse_business_expire_date(d, state.cfg.business_tz_offset_secs) {
            Ok(ts) => ts,
            Err(ve) => return validation_err_resp(&req_id, ve),
        }
    } else {
        p.expire_at.unwrap_or(old.expire_at)
    };

    let reset_day = p.reset_day.unwrap_or(old.reset_day);
    if !(1..=31).contains(&reset_day) {
        return json_err(
            StatusCode::BAD_REQUEST,
            &req_id,
            "INVALID_RESET_DAY",
            Some("reset_day"),
            "重置日必须在 1 至 31 之间",
        );
    }

    let next_sub_token = p
        .sub_token
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| old.sub_token.clone());
    let next_vless_uuid = p
        .vless_uuid
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| old.vless_uuid.clone());
    let next_vless_flow = p
        .vless_flow
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| old.vless_flow.clone());
    let next_hy2_pw = p
        .hy2_password
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| old.hy2_password.clone());

    let patch = UserProfileUpdate {
        name: p.name.trim().to_string(),
        sub_token: next_sub_token,
        vless_uuid: next_vless_uuid,
        vless_flow: next_vless_flow,
        hy2_password: next_hy2_pw,
        enabled: p.enabled.unwrap_or(old.enabled),
        quota_bytes: p.quota_bytes,
        expire_at,
        note: p
            .note
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| old.note.clone()),
        auto_reset_enabled: p.auto_reset_enabled.unwrap_or(old.auto_reset_enabled),
        reset_day,
    };

    if let Err(ve) = validate_user_fields(
        &patch.name,
        &patch.sub_token,
        &patch.vless_uuid,
        &patch.vless_flow,
        &patch.hy2_password,
        patch.quota_bytes,
        patch.expire_at,
        &patch.note,
    ) {
        return validation_err_resp(&req_id, ve);
    }
    if let Some(ref ids) = p.inbound_ids {
        if let Err(ve) = validate_inbound_id_list(ids) {
            return validation_err_resp(&req_id, ve);
        }
    }

    let vless_uuid_changed = patch.vless_uuid != old.vless_uuid;
    let vless_flow_changed = patch.vless_flow != old.vless_flow;
    let hy2_pw_changed = patch.hy2_password != old.hy2_password;
    let sub_token_changed = patch.sub_token != old.sub_token;

    let mut_guard = match try_enter_mutation_guard(&state.coordinator, &req_id) {
        Ok(g) => g,
        Err(r) => return r,
    };

    // Pre-check version, multi-client ambiguity (B13.11), and inbound existence BEFORE mutating any table
    // so errors never leave half-updated state.
    if let Some(ev) = p.version {
        if old.version != ev {
            drop(mut_guard);
            return json_err(
                StatusCode::CONFLICT,
                &req_id,
                "VERSION_CONFLICT",
                Some("version"),
                "该用户已被其他会话修改，请刷新页面后重试",
            );
        }
    }
    let user_clients = state.db.list_clients_for_user(id, false).unwrap_or_default();
    let vless_cnt = user_clients
        .iter()
        .filter(|c| c.protocol == "vless-reality")
        .count();
    let hy2_cnt = user_clients
        .iter()
        .filter(|c| c.protocol == "hysteria2")
        .count();
    if (vless_uuid_changed || vless_flow_changed) && vless_cnt > 1 {
        drop(mut_guard);
        return json_err(
            StatusCode::CONFLICT,
            &req_id,
            "AMBIGUOUS_MULTI_CLIENT_USER",
            Some("vless_uuid"),
            "该用户存在多个 VLESS 客户端，请改用 /api/clients/{id} 精确修改",
        );
    }
    if hy2_pw_changed && hy2_cnt > 1 {
        drop(mut_guard);
        return json_err(
            StatusCode::CONFLICT,
            &req_id,
            "AMBIGUOUS_MULTI_CLIENT_USER",
            Some("hy2_password"),
            "该用户存在多个 Hysteria2 客户端，请改用 /api/clients/{id} 精确修改",
        );
    }
    if let Some(ref ids) = p.inbound_ids {
        if vless_cnt > 1 || hy2_cnt > 1 {
            drop(mut_guard);
            return json_err(
                StatusCode::CONFLICT,
                &req_id,
                "AMBIGUOUS_MULTI_CLIENT_USER",
                Some("inbound_ids"),
                "该用户下存在多个同协议独立客户端，请改用 /api/clients/{client_id}/inbounds 精确授权",
            );
        }
        let existing_ib_ids: HashSet<i64> = state
            .db
            .list_inbounds()
            .unwrap_or_default()
            .into_iter()
            .map(|i| i.id)
            .collect();
        for &iid in ids {
            if !existing_ib_ids.contains(&iid) {
                drop(mut_guard);
                return json_err(
                    StatusCode::NOT_FOUND,
                    &req_id,
                    "NOT_FOUND",
                    Some("inbound_ids"),
                    format!("入站 ID {} 不存在", iid),
                );
            }
        }
    }

    let prev_inbound_ids = state.db.get_user_inbound_ids(id).unwrap_or_default();

    let updated = match state.db.update_user_profile(id, p.version, &patch) {
        Ok(u) => u,
        Err(e) => {
            drop(mut_guard);
            return db_err_resp(&req_id, e);
        }
    };

    if vless_uuid_changed || vless_flow_changed || hy2_pw_changed {
        if let Err(e) = state.db.sync_default_clients_from_user_patch(
            id,
            if vless_uuid_changed {
                Some(patch.vless_uuid.as_str())
            } else {
                None
            },
            if vless_flow_changed {
                Some(patch.vless_flow.as_str())
            } else {
                None
            },
            if hy2_pw_changed {
                Some(patch.hy2_password.as_str())
            } else {
                None
            },
        ) {
            drop(mut_guard);
            return db_err_resp(&req_id, e);
        }
    }

    let mut added_inbound_ids = Vec::new();
    let mut removed_inbound_ids = Vec::new();
    if let Some(ref ids) = p.inbound_ids {
        if let Err(e) = state.db.set_user_inbounds_checked(id, ids) {
            drop(mut_guard);
            return db_err_resp(&req_id, e);
        }
        let prev_set: HashSet<i64> = prev_inbound_ids.iter().copied().collect();
        let next_set: HashSet<i64> = ids.iter().copied().collect();
        added_inbound_ids = next_set.difference(&prev_set).copied().collect();
        removed_inbound_ids = prev_set.difference(&next_set).copied().collect();
        added_inbound_ids.sort_unstable();
        removed_inbound_ids.sort_unstable();
    }

    drop(mut_guard);

    let outcome = state
        .coordinator
        .apply_from_db(&state.cfg, &state.db, "api:update_user", &req_id, true, false)
        .await;

    // Sanitized before/after diff for audit log (B10.1-2, zero plaintext credentials!)
    let mut changes = serde_json::Map::new();
    if old.name != updated.name {
        changes.insert("name".into(), json!({"before": old.name, "after": updated.name}));
    }
    if old.enabled != updated.enabled {
        changes.insert("enabled".into(), json!({"before": old.enabled, "after": updated.enabled}));
    }
    if old.quota_bytes != updated.quota_bytes {
        changes.insert("quota_bytes".into(), json!({"before": old.quota_bytes, "after": updated.quota_bytes}));
    }
    if old.expire_at != updated.expire_at {
        changes.insert("expire_at".into(), json!({"before": old.expire_at, "after": updated.expire_at}));
    }
    if old.note != updated.note {
        changes.insert("note".into(), json!({"before": old.note, "after": updated.note}));
    }
    if old.auto_reset_enabled != updated.auto_reset_enabled {
        changes.insert(
            "auto_reset_enabled".into(),
            json!({"before": old.auto_reset_enabled, "after": updated.auto_reset_enabled}),
        );
    }
    if old.reset_day != updated.reset_day {
        changes.insert("reset_day".into(), json!({"before": old.reset_day, "after": updated.reset_day}));
    }
    if vless_uuid_changed || hy2_pw_changed {
        changes.insert(
            "credentials_changed".into(),
            json!({"vless_uuid": vless_uuid_changed, "hy2_password": hy2_pw_changed}),
        );
    }
    if sub_token_changed {
        changes.insert("sub_token_changed".into(), json!(true));
    }

    let _ = state.db.append_audit_log(
        &actor,
        "update_user",
        "user",
        &id.to_string(),
        if outcome.ok { "ok" } else { "failed" },
        &req_id,
        outcome.target_version,
        &json!({
            "user_id": id,
            "version": updated.version,
            "changes": changes,
            "added_inbound_ids": added_inbound_ids,
            "removed_inbound_ids": removed_inbound_ids,
            "operation_id": outcome.operation_id
        })
        .to_string(),
    );
    apply_outcome_resp(
        StatusCode::OK,
        &req_id,
        json!({
            "id": id,
            "version": updated.version,
            "added_inbound_ids": added_inbound_ids,
            "removed_inbound_ids": removed_inbound_ids
        }),
        outcome,
    )
}

async fn delete_user(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let idem_key = match extract_idem_key(&headers, &req_id) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let slot = match claim_idem_slot(
        &state.db,
        &actor,
        "delete_user",
        &id.to_string(),
        idem_key,
        &json!({"user_id": id}),
        &req_id,
        &req_id,
    ) {
        Ok(IdemDecision::Proceed(s)) => s,
        Ok(IdemDecision::RetryApplyOnly {
            slot,
            success_status,
            committed_extra,
            prev_operation_id,
        }) => {
            return finish_idempotent_apply(
                &state,
                &actor,
                "delete_user",
                "user",
                &id.to_string(),
                "api:delete_user",
                &req_id,
                success_status,
                committed_extra.clone(),
                committed_extra,
                Some(slot),
                Some(&prev_operation_id),
            )
            .await;
        }
        Err(r) => return r,
    };

    let mut_guard = match try_enter_mutation_guard(&state.coordinator, &req_id) {
        Ok(g) => g,
        Err(r) => {
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return r;
        }
    };
    let idem_meta = slot.as_ref().map(|s| s.tx_meta(&req_id, StatusCode::OK));
    let (old_name, rev) = match state
        .db
        .delete_user_atomic_idem(id, idem_meta, &actor, &req_id)
    {
        Ok(Some(v)) => v,
        Ok(None) => {
            drop(mut_guard);
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return json_err(
                StatusCode::NOT_FOUND,
                &req_id,
                "USER_NOT_FOUND",
                None,
                "用户不存在",
            );
        }
        Err(e) => {
            drop(mut_guard);
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e);
        }
    };
    let committed_extra = json!({"id": id, "tombstoned": true, "desired_revision": rev});
    drop(mut_guard);

    finish_idempotent_apply(
        &state,
        &actor,
        "delete_user",
        "user",
        &id.to_string(),
        "api:delete_user",
        &req_id,
        StatusCode::OK,
        committed_extra,
        json!({"user_id": id, "name": old_name, "tombstoned": true}),
        slot,
        None,
    )
    .await
}

async fn reset_user_traffic(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let idem_key = match extract_idem_key(&headers, &req_id) {
        Ok(k) => k,
        Err(r) => return r,
    };
    // B06-A / R06 / Supervisor Check 004:
    // Once reset commits in SQLite (atomically with desired_revision + pending_apply + audit),
    // any subsequent retry with the same Idempotency-Key NEVER re-zeroes newly accrued traffic;
    // it ONLY retries the core-apply phase!
    let slot = match claim_idem_slot(
        &state.db,
        &actor,
        "reset_user_traffic",
        &id.to_string(),
        idem_key,
        &json!({"user_id": id}),
        &req_id,
        &req_id,
    ) {
        Ok(IdemDecision::Proceed(s)) => s,
        Ok(IdemDecision::RetryApplyOnly {
            slot,
            success_status,
            committed_extra,
            prev_operation_id,
        }) => {
            return finish_idempotent_apply(
                &state,
                &actor,
                "reset_traffic",
                "user",
                &id.to_string(),
                "api:reset_traffic",
                &req_id,
                success_status,
                committed_extra.clone(),
                committed_extra,
                Some(slot),
                Some(&prev_operation_id),
            )
            .await;
        }
        Err(r) => return r,
    };

    let mut_guard = match try_enter_mutation_guard(&state.coordinator, &req_id) {
        Ok(g) => g,
        Err(r) => {
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return r;
        }
    };
    let idem_meta = slot.as_ref().map(|s| s.tx_meta(&req_id, StatusCode::OK));
    let (prev_up, prev_down, rev) = match state
        .db
        .reset_user_traffic_atomic(id, idem_meta, &actor, &req_id)
    {
        Ok(Some(v)) => v,
        Ok(None) => {
            drop(mut_guard);
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return json_err(
                StatusCode::NOT_FOUND,
                &req_id,
                "USER_NOT_FOUND",
                None,
                "用户不存在",
            );
        }
        Err(e) => {
            drop(mut_guard);
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e);
        }
    };
    drop(mut_guard);

    let committed_extra = json!({
        "id": id,
        "prev_up_bytes": prev_up,
        "prev_down_bytes": prev_down,
        "desired_revision": rev
    });
    finish_idempotent_apply(
        &state,
        &actor,
        "reset_traffic",
        "user",
        &id.to_string(),
        "api:reset_traffic",
        &req_id,
        StatusCode::OK,
        committed_extra,
        json!({
            "user_id": id,
            "prev_up_bytes": prev_up,
            "prev_down_bytes": prev_down,
            "desired_revision": rev
        }),
        slot,
        None,
    )
    .await
}

#[derive(Deserialize, Default)]
struct RotateTokenReq {
    version: Option<i64>,
}

async fn rotate_user_token(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
    OptionalApiJson(req): OptionalApiJson<RotateTokenReq>,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let idem_key = match extract_idem_key(&headers, &req_id) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let slot = match claim_idem_slot(
        &state.db,
        &actor,
        "rotate_user_token",
        &id.to_string(),
        idem_key,
        &json!({"user_id": id, "version": req.version}),
        &req_id,
        &req_id,
    ) {
        Ok(IdemDecision::Proceed(s)) => s,
        Ok(IdemDecision::RetryApplyOnly {
            slot,
            success_status,
            committed_extra,
            prev_operation_id,
        }) => {
            return finish_idempotent_apply(
                &state,
                &actor,
                "rotate_sub_token",
                "user",
                &id.to_string(),
                "api:rotate_token",
                &req_id,
                success_status,
                committed_extra.clone(),
                committed_extra,
                Some(slot),
                Some(&prev_operation_id),
            )
            .await;
        }
        Err(r) => return r,
    };

    let mut_guard = match try_enter_mutation_guard(&state.coordinator, &req_id) {
        Ok(g) => g,
        Err(r) => {
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return r;
        }
    };
    let Ok(Some(old)) = state.db.find_user_by_id(id) else {
        drop(mut_guard);
        if let Some(s) = slot {
            s.release_failed(&state.db);
        }
        return json_err(
            StatusCode::NOT_FOUND,
            &req_id,
            "USER_NOT_FOUND",
            None,
            "用户不存在",
        );
    };
    let new_token = generate_sub_token();
    let token_preview = mask_token_preview(&new_token);
    let patch = UserProfileUpdate {
        name: old.name,
        sub_token: new_token,
        vless_uuid: old.vless_uuid,
        vless_flow: old.vless_flow,
        hy2_password: old.hy2_password,
        enabled: old.enabled,
        quota_bytes: old.quota_bytes,
        expire_at: old.expire_at,
        note: old.note,
        auto_reset_enabled: old.auto_reset_enabled,
        reset_day: old.reset_day,
    };
    let committed_extra_template = json!({
        "id": id,
        "token_rotated": true,
        "sub_token_preview": token_preview,
        "secrets_redacted": true
    });
    let audit_detail = json!({"user_id": id, "token_rotated": true});
    let idem_arg = slot
        .as_ref()
        .map(|s| (s.tx_meta(&req_id, StatusCode::OK), committed_extra_template.clone()));
    let (updated, rev) = match state.db.update_user_profile_atomic(
        id,
        req.version,
        &patch,
        None,
        idem_arg,
        "rotate_sub_token",
        &actor,
        &req_id,
        &audit_detail,
    ) {
        Ok(v) => v,
        Err(e) => {
            drop(mut_guard);
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return db_err_resp(&req_id, e);
        }
    };
    drop(mut_guard);

    let committed_extra = json!({
        "id": id,
        "token_rotated": true,
        "sub_token_preview": token_preview,
        "secrets_redacted": true,
        "version": updated.version,
        "desired_revision": rev
    });
    // Rotating sub_token only updates applied snapshot, NEVER restarts proxy cores (CFG-03)
    finish_idempotent_apply(
        &state,
        &actor,
        "rotate_sub_token",
        "user",
        &id.to_string(),
        "api:rotate_token",
        &req_id,
        StatusCode::OK,
        committed_extra,
        json!({
            "user_id": id,
            "token_rotated": true,
            "version": updated.version
        }),
        slot,
        None,
    )
    .await
}

#[derive(Deserialize, Default)]
struct RotateCredsReq {
    /// "vless" | "hy2" | "both"
    protocol: Option<String>,
    version: Option<i64>,
}

async fn rotate_user_credentials(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
    OptionalApiJson(req): OptionalApiJson<RotateCredsReq>,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let scope = req.protocol.as_deref().unwrap_or("both");
    if !matches!(scope, "vless" | "hy2" | "both") {
        return json_err(
            StatusCode::BAD_REQUEST,
            &req_id,
            "INVALID_PROTOCOL_SCOPE",
            Some("protocol"),
            "protocol 仅支持 vless、hy2 或 both",
        );
    }
    let idem_key = match extract_idem_key(&headers, &req_id) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let slot = match claim_idem_slot(
        &state.db,
        &actor,
        "rotate_user_credentials",
        &id.to_string(),
        idem_key,
        &json!({"user_id": id, "protocol": scope, "version": req.version}),
        &req_id,
        &req_id,
    ) {
        Ok(IdemDecision::Proceed(s)) => s,
        Ok(IdemDecision::RetryApplyOnly {
            slot,
            success_status,
            committed_extra,
            prev_operation_id,
        }) => {
            return finish_idempotent_apply(
                &state,
                &actor,
                "rotate_credentials",
                "user",
                &id.to_string(),
                "api:rotate_credentials",
                &req_id,
                success_status,
                committed_extra.clone(),
                committed_extra,
                Some(slot),
                Some(&prev_operation_id),
            )
            .await;
        }
        Err(r) => return r,
    };

    let mut_guard = match try_enter_mutation_guard(&state.coordinator, &req_id) {
        Ok(g) => g,
        Err(r) => {
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return r;
        }
    };
    let Ok(Some(old)) = state.db.find_user_by_id(id) else {
        drop(mut_guard);
        if let Some(s) = slot {
            s.release_failed(&state.db);
        }
        return json_err(
            StatusCode::NOT_FOUND,
            &req_id,
            "USER_NOT_FOUND",
            None,
            "用户不存在",
        );
    };

    // B13.11: Reject ambiguous legacy rotate if multiple clients exist for targeted protocol
    let user_clients = state.db.list_clients_for_user(id, false).unwrap_or_default();
    let rotate_vless = scope == "vless" || scope == "both";
    let rotate_hy2 = scope == "hy2" || scope == "both";
    if rotate_vless
        && user_clients
            .iter()
            .filter(|c| c.protocol == "vless-reality")
            .count()
            > 1
    {
        drop(mut_guard);
        if let Some(s) = slot {
            s.release_failed(&state.db);
        }
        return json_err(
            StatusCode::CONFLICT,
            &req_id,
            "AMBIGUOUS_MULTI_CLIENT_USER",
            Some("protocol"),
            "该用户存在多个 VLESS 客户端，请改用 /api/clients/{id}/rotate-credentials 精确轮换",
        );
    }
    if rotate_hy2
        && user_clients
            .iter()
            .filter(|c| c.protocol == "hysteria2")
            .count()
            > 1
    {
        drop(mut_guard);
        if let Some(s) = slot {
            s.release_failed(&state.db);
        }
        return json_err(
            StatusCode::CONFLICT,
            &req_id,
            "AMBIGUOUS_MULTI_CLIENT_USER",
            Some("protocol"),
            "该用户存在多个 Hysteria2 客户端，请改用 /api/clients/{id}/rotate-credentials 精确轮换",
        );
    }

    let new_uuid = if rotate_vless {
        Uuid::new_v4().to_string()
    } else {
        old.vless_uuid
    };
    let new_hy2 = if rotate_hy2 {
        random_token(24)
    } else {
        old.hy2_password
    };
    let patch = UserProfileUpdate {
        name: old.name,
        sub_token: old.sub_token,
        vless_uuid: new_uuid.clone(),
        vless_flow: old.vless_flow,
        hy2_password: new_hy2.clone(),
        enabled: old.enabled,
        quota_bytes: old.quota_bytes,
        expire_at: old.expire_at,
        note: old.note,
        auto_reset_enabled: old.auto_reset_enabled,
        reset_day: old.reset_day,
    };
    let committed_extra_template = json!({
        "id": id,
        "scope": scope,
        "credentials_rotated": true,
        "secrets_redacted": true
    });
    let audit_detail = json!({"user_id": id, "scope": scope, "credentials_rotated": true});
    let idem_arg = slot
        .as_ref()
        .map(|s| (s.tx_meta(&req_id, StatusCode::OK), committed_extra_template.clone()));
    let sync_arg = Some((
        if rotate_vless { Some(new_uuid.as_str()) } else { None },
        None,
        if rotate_hy2 { Some(new_hy2.as_str()) } else { None },
    ));
    let (updated, rev) = match state.db.update_user_profile_atomic(
        id,
        req.version,
        &patch,
        sync_arg,
        idem_arg,
        "rotate_credentials",
        &actor,
        &req_id,
        &audit_detail,
    ) {
        Ok(v) => v,
        Err(e) => {
            drop(mut_guard);
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return db_err_resp(&req_id, e);
        }
    };
    drop(mut_guard);

    let committed_extra = json!({
        "id": id,
        "scope": scope,
        "credentials_rotated": true,
        "secrets_redacted": true,
        "version": updated.version,
        "desired_revision": rev
    });
    finish_idempotent_apply(
        &state,
        &actor,
        "rotate_credentials",
        "user",
        &id.to_string(),
        "api:rotate_credentials",
        &req_id,
        StatusCode::OK,
        committed_extra,
        json!({
            "user_id": id,
            "scope": scope,
            "credentials_rotated": true,
            "version": updated.version
        }),
        slot,
        None,
    )
    .await
}

#[derive(Deserialize)]
struct AdjustQuotaReq {
    quota_bytes: i64,
    version: Option<i64>,
}

async fn adjust_user_quota(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
    ApiJson(req): ApiJson<AdjustQuotaReq>,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    if req.quota_bytes < 0 {
        return json_err(
            StatusCode::BAD_REQUEST,
            &req_id,
            "INVALID_QUOTA",
            Some("quota_bytes"),
            "流量配额不能为负数",
        );
    }
    let idem_key = match extract_idem_key(&headers, &req_id) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let slot = match claim_idem_slot(
        &state.db,
        &actor,
        "adjust_user_quota",
        &id.to_string(),
        idem_key,
        &json!({"user_id": id, "quota_bytes": req.quota_bytes, "version": req.version}),
        &req_id,
        &req_id,
    ) {
        Ok(IdemDecision::Proceed(s)) => s,
        Ok(IdemDecision::RetryApplyOnly {
            slot,
            success_status,
            committed_extra,
            prev_operation_id,
        }) => {
            return finish_idempotent_apply(
                &state,
                &actor,
                "adjust_quota",
                "user",
                &id.to_string(),
                "api:adjust_quota",
                &req_id,
                success_status,
                committed_extra.clone(),
                committed_extra,
                Some(slot),
                Some(&prev_operation_id),
            )
            .await;
        }
        Err(r) => return r,
    };

    let mut_guard = match try_enter_mutation_guard(&state.coordinator, &req_id) {
        Ok(g) => g,
        Err(r) => {
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return r;
        }
    };
    let Ok(Some(old)) = state.db.find_user_by_id(id) else {
        drop(mut_guard);
        if let Some(s) = slot {
            s.release_failed(&state.db);
        }
        return json_err(
            StatusCode::NOT_FOUND,
            &req_id,
            "USER_NOT_FOUND",
            None,
            "用户不存在",
        );
    };
    let prev_quota = old.quota_bytes;
    let patch = UserProfileUpdate {
        name: old.name,
        sub_token: old.sub_token,
        vless_uuid: old.vless_uuid,
        vless_flow: old.vless_flow,
        hy2_password: old.hy2_password,
        enabled: old.enabled,
        quota_bytes: req.quota_bytes,
        expire_at: old.expire_at,
        note: old.note,
        auto_reset_enabled: old.auto_reset_enabled,
        reset_day: old.reset_day,
    };
    let now_ts = Utc::now().timestamp();
    let committed_extra_template = json!({
        "id": id,
        "before_quota_bytes": prev_quota,
        "after_quota_bytes": req.quota_bytes
    });
    let audit_detail = json!({
        "user_id": id,
        "before_quota_bytes": prev_quota,
        "after_quota_bytes": req.quota_bytes
    });
    let idem_arg = slot
        .as_ref()
        .map(|s| (s.tx_meta(&req_id, StatusCode::OK), committed_extra_template.clone()));
    let (updated, rev) = match state.db.update_user_profile_atomic(
        id,
        req.version,
        &patch,
        None,
        idem_arg,
        "adjust_quota",
        &actor,
        &req_id,
        &audit_detail,
    ) {
        Ok(v) => v,
        Err(e) => {
            drop(mut_guard);
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return db_err_resp(&req_id, e);
        }
    };
    drop(mut_guard);

    let committed_extra = json!({
        "id": id,
        "version": updated.version,
        "before_quota_bytes": prev_quota,
        "after_quota_bytes": updated.quota_bytes,
        "active": updated.is_active(now_ts),
        "desired_revision": rev
    });
    finish_idempotent_apply(
        &state,
        &actor,
        "adjust_quota",
        "user",
        &id.to_string(),
        "api:adjust_quota",
        &req_id,
        StatusCode::OK,
        committed_extra,
        json!({
            "user_id": id,
            "before_quota_bytes": prev_quota,
            "after_quota_bytes": updated.quota_bytes,
            "version": updated.version
        }),
        slot,
        None,
    )
    .await
}

#[derive(Deserialize)]
struct RenewReq {
    extend_days: Option<i64>,
    expire_date: Option<String>,
    expire_at: Option<i64>,
    version: Option<i64>,
}

async fn renew_user(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
    ApiJson(req): ApiJson<RenewReq>,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let idem_key = match extract_idem_key(&headers, &req_id) {
        Ok(k) => k,
        Err(r) => return r,
    };
    // B06-A / Supervisor Check 004: Relative renew with same Idempotency-Key extends ONLY ONCE,
    // even if core apply fails or the process restarts immediately after DB commit!
    let slot = match claim_idem_slot(
        &state.db,
        &actor,
        "renew_user",
        &id.to_string(),
        idem_key,
        &json!({
            "user_id": id,
            "extend_days": req.extend_days,
            "expire_date": req.expire_date,
            "expire_at": req.expire_at,
            "version": req.version
        }),
        &req_id,
        &req_id,
    ) {
        Ok(IdemDecision::Proceed(s)) => s,
        Ok(IdemDecision::RetryApplyOnly {
            slot,
            success_status,
            committed_extra,
            prev_operation_id,
        }) => {
            return finish_idempotent_apply(
                &state,
                &actor,
                "renew_user",
                "user",
                &id.to_string(),
                "api:renew_user",
                &req_id,
                success_status,
                committed_extra.clone(),
                committed_extra,
                Some(slot),
                Some(&prev_operation_id),
            )
            .await;
        }
        Err(r) => return r,
    };

    let mut_guard = match try_enter_mutation_guard(&state.coordinator, &req_id) {
        Ok(g) => g,
        Err(r) => {
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return r;
        }
    };
    let Ok(Some(old)) = state.db.find_user_by_id(id) else {
        drop(mut_guard);
        if let Some(s) = slot {
            s.release_failed(&state.db);
        }
        return json_err(
            StatusCode::NOT_FOUND,
            &req_id,
            "USER_NOT_FOUND",
            None,
            "用户不存在",
        );
    };
    let now = Utc::now().timestamp();
    let new_expire = if let Some(ref d) = req.expire_date {
        match parse_business_expire_date(d, state.cfg.business_tz_offset_secs) {
            Ok(ts) => ts,
            Err(ve) => {
                drop(mut_guard);
                if let Some(s) = slot {
                    s.release_failed(&state.db);
                }
                return validation_err_resp(&req_id, ve);
            }
        }
    } else if let Some(days) = req.extend_days {
        if days <= 0 || days > 3650 {
            drop(mut_guard);
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return json_err(
                StatusCode::BAD_REQUEST,
                &req_id,
                "INVALID_EXTEND_DAYS",
                Some("extend_days"),
                "续期天数需在 1-3650 之间",
            );
        }
        let base = old.expire_at.max(now);
        base + days * 86400
    } else if let Some(ts) = req.expire_at {
        if ts < 0 {
            drop(mut_guard);
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return json_err(
                StatusCode::BAD_REQUEST,
                &req_id,
                "INVALID_EXPIRE_AT",
                Some("expire_at"),
                "到期时间不能为负",
            );
        }
        ts
    } else {
        drop(mut_guard);
        if let Some(s) = slot {
            s.release_failed(&state.db);
        }
        return json_err(
            StatusCode::BAD_REQUEST,
            &req_id,
            "MISSING_RENEW_PARAM",
            None,
            "需提供 extend_days、expire_date 或 expire_at",
        );
    };

    // SPEC D02: Renewal clears ONLY expiry condition; manually disabled users stay disabled!
    let prev_expire = old.expire_at;
    let patch = UserProfileUpdate {
        name: old.name,
        sub_token: old.sub_token,
        vless_uuid: old.vless_uuid,
        vless_flow: old.vless_flow,
        hy2_password: old.hy2_password,
        enabled: old.enabled,
        quota_bytes: old.quota_bytes,
        expire_at: new_expire,
        note: old.note,
        auto_reset_enabled: old.auto_reset_enabled,
        reset_day: old.reset_day,
    };
    let committed_extra_template = json!({
        "id": id,
        "before_expire_at": prev_expire,
        "after_expire_at": new_expire,
        "enabled": patch.enabled
    });
    let audit_detail = json!({
        "user_id": id,
        "before_expire_at": prev_expire,
        "after_expire_at": new_expire,
        "enabled": patch.enabled
    });
    let idem_arg = slot
        .as_ref()
        .map(|s| (s.tx_meta(&req_id, StatusCode::OK), committed_extra_template.clone()));
    let (updated, rev) = match state.db.update_user_profile_atomic(
        id,
        req.version,
        &patch,
        None,
        idem_arg,
        "renew_user",
        &actor,
        &req_id,
        &audit_detail,
    ) {
        Ok(v) => v,
        Err(e) => {
            drop(mut_guard);
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return db_err_resp(&req_id, e);
        }
    };
    drop(mut_guard);

    let committed_extra = json!({
        "id": id,
        "version": updated.version,
        "before_expire_at": prev_expire,
        "after_expire_at": updated.expire_at,
        "enabled": updated.enabled,
        "active": updated.is_active(now),
        "desired_revision": rev
    });
    finish_idempotent_apply(
        &state,
        &actor,
        "renew_user",
        "user",
        &id.to_string(),
        "api:renew_user",
        &req_id,
        StatusCode::OK,
        committed_extra,
        json!({
            "user_id": id,
            "before_expire_at": prev_expire,
            "after_expire_at": updated.expire_at,
            "enabled": updated.enabled,
            "version": updated.version
        }),
        slot,
        None,
    )
    .await
}

async fn get_user_reset_history(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    match state.db.list_reset_history(id, 36) {
        Ok(history) => json_ok(
            StatusCode::OK,
            &req_id,
            json!({"history": history, "request_id": req_id}),
        ),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e),
    }
}

// ============================================================================
// B13: Independent Client Entities Full CRUD, Grants, Rotation, Stats & Preview
// ============================================================================

#[derive(Deserialize)]
struct ListClientsQuery {
    limit: Option<usize>,
    offset: Option<usize>,
    include_deleted: Option<bool>,
}

async fn list_user_clients(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(user_id): AxumPath<i64>,
    Query(q): Query<ListClientsQuery>,
) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    let Some(owner) = state.db.find_user_by_id(user_id).ok().flatten() else {
        return json_err(
            StatusCode::NOT_FOUND,
            &req_id,
            "USER_NOT_FOUND",
            None,
            "用户不存在",
        );
    };
    let (limit, offset) = normalize_pagination(q.limit, q.offset, 50, 200);
    let include_deleted = q.include_deleted.unwrap_or(false);
    let clients = match state.db.list_clients_for_user(user_id, include_deleted) {
        Ok(list) => list,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e),
    };
    let inbounds = state.db.list_inbounds().unwrap_or_default();
    let inbounds_by_id: HashMap<i64, &Inbound> = inbounds.iter().map(|i| (i.id, i)).collect();
    let client_grants = state.db.list_all_client_grants().unwrap_or_default();
    let snap = state.telemetry.snapshot();
    let hy2_degraded = snap
        .sources
        .iter()
        .find(|s| s.source == "hysteria2")
        .map(|s| s.degraded)
        .unwrap_or(false);
    let now = Utc::now().timestamp();

    let total = clients.len();
    let page: Vec<Value> = clients
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|c| {
            let allowed = client_grants.get(&c.id).map(Vec::as_slice).unwrap_or(&[]);
            build_client_summary_json(
                &c,
                Some(&owner),
                allowed,
                &inbounds_by_id,
                &snap.online_users,
                hy2_degraded,
                now,
            )
        })
        .collect();
    let has_more = offset.saturating_add(page.len()) < total;

    json_ok(
        StatusCode::OK,
        &req_id,
        json!({
            "user_id": user_id,
            "user_name": owner.name,
            "clients": page,
            "pagination": {
                "total": total,
                "limit": limit,
                "offset": offset,
                "has_more": has_more
            },
            "request_id": req_id
        }),
    )
}

#[derive(Deserialize)]
struct CreateClientReq {
    name: String,
    protocol: String,
    vless_uuid: Option<String>,
    vless_flow: Option<String>,
    hy2_password: Option<String>,
    sub_token: Option<String>,
    enabled: Option<bool>,
    expire_at: Option<i64>,
    expire_date: Option<String>,
    note: Option<String>,
    #[serde(default)]
    inbound_ids: Vec<i64>,
}

async fn create_client(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(user_id): AxumPath<i64>,
    ApiJson(req): ApiJson<CreateClientReq>,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let idem_key = match extract_idem_key(&headers, &req_id) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let canonical_req = json!({
        "user_id": user_id,
        "name": req.name.trim(),
        "protocol": req.protocol.trim(),
        "vless_uuid": req.vless_uuid.as_deref().map(str::trim),
        "vless_flow": req.vless_flow.as_deref().map(str::trim),
        "hy2_password": req.hy2_password.as_deref().map(str::trim),
        "sub_token": req.sub_token.as_deref().map(str::trim),
        "enabled": req.enabled,
        "expire_at": req.expire_at,
        "expire_date": req.expire_date,
        "note": req.note.as_deref().map(str::trim),
        "inbound_ids": req.inbound_ids
    });
    let slot = match claim_idem_slot(
        &state.db,
        &actor,
        "create_client",
        &user_id.to_string(),
        idem_key,
        &canonical_req,
        &req_id,
        &req_id,
    ) {
        Ok(IdemDecision::Proceed(s)) => s,
        Ok(IdemDecision::RetryApplyOnly {
            slot,
            success_status,
            committed_extra,
            prev_operation_id,
        }) => {
            let cid = committed_extra["id"].as_i64().unwrap_or(0).to_string();
            return finish_idempotent_apply(
                &state,
                &actor,
                "create_client",
                "client",
                &cid,
                "api:create_client",
                &req_id,
                success_status,
                committed_extra.clone(),
                committed_extra,
                Some(slot),
                Some(&prev_operation_id),
            )
            .await;
        }
        Err(r) => return r,
    };

    let expire_at = if let Some(ref d) = req.expire_date {
        match parse_business_expire_date(d, state.cfg.business_tz_offset_secs) {
            Ok(ts) => ts,
            Err(ve) => {
                if let Some(s) = slot {
                    s.release_failed(&state.db);
                }
                return validation_err_resp(&req_id, ve);
            }
        }
    } else {
        req.expire_at.unwrap_or(0)
    };
    let note = req.note.as_deref().unwrap_or("");
    if let Err(ve) = validate_client_fields(
        &req.name,
        req.protocol.trim(),
        req.vless_uuid.as_deref(),
        req.vless_flow.as_deref(),
        req.hy2_password.as_deref(),
        req.sub_token.as_deref(),
        expire_at,
        note,
    ) {
        if let Some(s) = slot {
            s.release_failed(&state.db);
        }
        return validation_err_resp(&req_id, ve);
    }
    if let Err(ve) = validate_inbound_id_list(&req.inbound_ids) {
        if let Some(s) = slot {
            s.release_failed(&state.db);
        }
        return validation_err_resp(&req_id, ve);
    }

    let mut_guard = match try_enter_mutation_guard(&state.coordinator, &req_id) {
        Ok(g) => g,
        Err(r) => {
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return r;
        }
    };
    let idem_meta = slot.as_ref().map(|s| s.tx_meta(&req_id, StatusCode::CREATED));
    let (created, rev) = match state.db.create_client_with_inbounds_atomic_idem(
        user_id,
        &req.name,
        req.protocol.trim(),
        req.vless_uuid.as_deref(),
        req.vless_flow.as_deref(),
        req.hy2_password.as_deref(),
        req.sub_token.as_deref(),
        req.enabled.unwrap_or(true),
        expire_at,
        note,
        &req.inbound_ids,
        idem_meta,
        &actor,
        &req_id,
    ) {
        Ok(v) => v,
        Err(e) => {
            drop(mut_guard);
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return db_err_resp(&req_id, e);
        }
    };
    let owner = state.db.find_user_by_id(user_id).ok().flatten();
    let inbounds = state.db.list_inbounds().unwrap_or_default();
    let inbounds_by_id: HashMap<i64, &Inbound> = inbounds.iter().map(|i| (i.id, i)).collect();
    let snap = state.telemetry.snapshot();
    let summary = build_client_summary_json(
        &created,
        owner.as_ref(),
        &req.inbound_ids,
        &inbounds_by_id,
        &snap.online_users,
        false,
        Utc::now().timestamp(),
    );
    let committed_extra = json!({
        "id": created.id,
        "client_id": created.id,
        "version": created.version,
        "desired_revision": rev,
        "client": summary
    });
    drop(mut_guard);

    finish_idempotent_apply(
        &state,
        &actor,
        "create_client",
        "client",
        &created.id.to_string(),
        "api:create_client",
        &req_id,
        StatusCode::CREATED,
        committed_extra,
        json!({
            "client_id": created.id,
            "user_id": user_id,
            "name": created.name,
            "protocol": created.protocol,
            "core_identity": created.core_identity,
            "cred_version": created.cred_version,
            "added_inbound_ids": req.inbound_ids
        }),
        slot,
        None,
    )
    .await
}

async fn get_client(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    let Some(c) = state.db.find_client_by_id(id).ok().flatten() else {
        return json_err(
            StatusCode::NOT_FOUND,
            &req_id,
            "CLIENT_NOT_FOUND",
            None,
            "客户端不存在",
        );
    };
    let owner = state.db.find_user_by_id(c.user_id).ok().flatten();
    let allowed = state.db.get_client_inbound_ids(c.id).unwrap_or_default();
    let inbounds = state.db.list_inbounds().unwrap_or_default();
    let inbounds_by_id: HashMap<i64, &Inbound> = inbounds.iter().map(|i| (i.id, i)).collect();
    let snap = state.telemetry.snapshot();
    let hy2_degraded = snap
        .sources
        .iter()
        .find(|s| s.source == "hysteria2")
        .map(|s| s.degraded)
        .unwrap_or(false);
    let summary = build_client_summary_json(
        &c,
        owner.as_ref(),
        &allowed,
        &inbounds_by_id,
        &snap.online_users,
        hy2_degraded,
        Utc::now().timestamp(),
    );
    json_ok(
        StatusCode::OK,
        &req_id,
        json!({
            "client": summary,
            "request_id": req_id
        }),
    )
}

#[derive(Deserialize)]
struct PatchClientReq {
    version: Option<i64>,
    name: Option<String>,
    enabled: Option<bool>,
    expire_at: Option<i64>,
    expire_date: Option<String>,
    vless_flow: Option<String>,
    note: Option<String>,
}

async fn patch_client(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
    ApiJson(req): ApiJson<PatchClientReq>,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let Some(old) = state
        .db
        .find_client_by_id(id)
        .ok()
        .flatten()
        .filter(|c| !c.is_deleted())
    else {
        return json_err(
            StatusCode::NOT_FOUND,
            &req_id,
            "CLIENT_NOT_FOUND",
            None,
            "客户端不存在或已删除",
        );
    };

    let expire_at_opt = if let Some(ref d) = req.expire_date {
        match parse_business_expire_date(d, state.cfg.business_tz_offset_secs) {
            Ok(ts) => Some(ts),
            Err(ve) => return validation_err_resp(&req_id, ve),
        }
    } else {
        req.expire_at
    };

    if let Some(ref note) = req.note {
        if note.chars().count() > 256 {
            return json_err(
                StatusCode::BAD_REQUEST,
                &req_id,
                "INVALID_NOTE",
                Some("note"),
                "备注长度不能超过 256 个字符",
            );
        }
    }

    let patch = ClientPatch {
        name: req.name,
        enabled: req.enabled,
        expire_at: expire_at_opt,
        vless_flow: req.vless_flow,
        note: req.note,
    };

    let mut_guard = match try_enter_mutation_guard(&state.coordinator, &req_id) {
        Ok(g) => g,
        Err(r) => return r,
    };
    let updated = match state.db.update_client(id, req.version, &patch) {
        Ok(c) => c,
        Err(e) => {
            drop(mut_guard);
            return db_err_resp(&req_id, e);
        }
    };
    drop(mut_guard);

    let outcome = state
        .coordinator
        .apply_from_db(
            &state.cfg,
            &state.db,
            "api:update_client",
            &req_id,
            true,
            false,
        )
        .await;

    let mut changes = serde_json::Map::new();
    if old.name != updated.name {
        changes.insert("name".into(), json!({"before": old.name, "after": updated.name}));
    }
    if old.enabled != updated.enabled {
        changes.insert("enabled".into(), json!({"before": old.enabled, "after": updated.enabled}));
    }
    if old.expire_at != updated.expire_at {
        changes.insert("expire_at".into(), json!({"before": old.expire_at, "after": updated.expire_at}));
    }
    if old.vless_flow != updated.vless_flow {
        changes.insert("vless_flow".into(), json!({"before": old.vless_flow, "after": updated.vless_flow}));
    }
    if old.note != updated.note {
        changes.insert("note".into(), json!({"before": old.note, "after": updated.note}));
    }

    let _ = state.db.append_audit_log(
        &actor,
        "update_client",
        "client",
        &id.to_string(),
        if outcome.ok { "ok" } else { "failed" },
        &req_id,
        outcome.target_version,
        &json!({
            "client_id": id,
            "user_id": updated.user_id,
            "version": updated.version,
            "changes": changes,
            "operation_id": outcome.operation_id
        })
        .to_string(),
    );

    let owner = state.db.find_user_by_id(updated.user_id).ok().flatten();
    let allowed = state.db.get_client_inbound_ids(updated.id).unwrap_or_default();
    let inbounds = state.db.list_inbounds().unwrap_or_default();
    let inbounds_by_id: HashMap<i64, &Inbound> = inbounds.iter().map(|i| (i.id, i)).collect();
    let snap = state.telemetry.snapshot();
    let summary = build_client_summary_json(
        &updated,
        owner.as_ref(),
        &allowed,
        &inbounds_by_id,
        &snap.online_users,
        false,
        Utc::now().timestamp(),
    );
    apply_outcome_resp(
        StatusCode::OK,
        &req_id,
        json!({"id": id, "version": updated.version, "client": summary}),
        outcome,
    )
}

async fn delete_client(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let idem_key = match extract_idem_key(&headers, &req_id) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let slot = match claim_idem_slot(
        &state.db,
        &actor,
        "delete_client",
        &id.to_string(),
        idem_key,
        &json!({"client_id": id}),
        &req_id,
        &req_id,
    ) {
        Ok(IdemDecision::Proceed(s)) => s,
        Ok(IdemDecision::RetryApplyOnly {
            slot,
            success_status,
            committed_extra,
            prev_operation_id,
        }) => {
            return finish_idempotent_apply(
                &state,
                &actor,
                "delete_client",
                "client",
                &id.to_string(),
                "api:delete_client",
                &req_id,
                success_status,
                committed_extra.clone(),
                committed_extra,
                Some(slot),
                Some(&prev_operation_id),
            )
            .await;
        }
        Err(r) => return r,
    };

    let mut_guard = match try_enter_mutation_guard(&state.coordinator, &req_id) {
        Ok(g) => g,
        Err(r) => {
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return r;
        }
    };
    let idem_meta = slot.as_ref().map(|s| s.tx_meta(&req_id, StatusCode::OK));
    let (deleted, rev) = match state
        .db
        .delete_client_atomic_idem(id, idem_meta, &actor, &req_id)
    {
        Ok(Some(v)) => v,
        Ok(None) => {
            drop(mut_guard);
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return json_err(
                StatusCode::NOT_FOUND,
                &req_id,
                "CLIENT_NOT_FOUND",
                None,
                "客户端不存在或已删除",
            );
        }
        Err(e) => {
            drop(mut_guard);
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e);
        }
    };
    let committed_extra = json!({"id": id, "user_id": deleted.user_id, "tombstoned": true, "desired_revision": rev});
    drop(mut_guard);

    finish_idempotent_apply(
        &state,
        &actor,
        "delete_client",
        "client",
        &id.to_string(),
        "api:delete_client",
        &req_id,
        StatusCode::OK,
        committed_extra,
        json!({
            "client_id": id,
            "user_id": deleted.user_id,
            "name": deleted.name,
            "protocol": deleted.protocol,
            "core_identity": deleted.core_identity,
            "tombstoned": true
        }),
        slot,
        None,
    )
    .await
}

#[derive(Deserialize)]
struct SetClientInboundsReq {
    version: Option<i64>,
    inbound_ids: Vec<i64>,
}

async fn set_client_inbounds(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
    ApiJson(req): ApiJson<SetClientInboundsReq>,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(ve) = validate_inbound_id_list(&req.inbound_ids) {
        return validation_err_resp(&req_id, ve);
    }

    let mut_guard = match try_enter_mutation_guard(&state.coordinator, &req_id) {
        Ok(g) => g,
        Err(r) => return r,
    };
    let (updated, prev_ids, next_ids) =
        match state.db.set_client_inbounds(id, req.version, &req.inbound_ids) {
            Ok(v) => v,
            Err(e) => {
                drop(mut_guard);
                return db_err_resp(&req_id, e);
            }
        };
    drop(mut_guard);

    let prev_set: HashSet<i64> = prev_ids.iter().copied().collect();
    let next_set: HashSet<i64> = next_ids.iter().copied().collect();
    let mut added: Vec<i64> = next_set.difference(&prev_set).copied().collect();
    let mut removed: Vec<i64> = prev_set.difference(&next_set).copied().collect();
    added.sort_unstable();
    removed.sort_unstable();

    let outcome = state
        .coordinator
        .apply_from_db(
            &state.cfg,
            &state.db,
            "api:set_client_inbounds",
            &req_id,
            true,
            false,
        )
        .await;
    let _ = state.db.append_audit_log(
        &actor,
        "set_client_inbounds",
        "client",
        &id.to_string(),
        if outcome.ok { "ok" } else { "failed" },
        &req_id,
        outcome.target_version,
        &json!({
            "client_id": id,
            "user_id": updated.user_id,
            "protocol": updated.protocol,
            "version": updated.version,
            "before_inbound_ids": prev_ids,
            "after_inbound_ids": next_ids,
            "added_inbound_ids": added,
            "removed_inbound_ids": removed,
            "operation_id": outcome.operation_id
        })
        .to_string(),
    );
    apply_outcome_resp(
        StatusCode::OK,
        &req_id,
        json!({
            "id": id,
            "version": updated.version,
            "inbound_ids": next_ids,
            "added_inbound_ids": added,
            "removed_inbound_ids": removed
        }),
        outcome,
    )
}

#[derive(Deserialize, Default)]
struct ClientVersionReq {
    version: Option<i64>,
}

async fn rotate_client_credentials(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
    OptionalApiJson(req): OptionalApiJson<ClientVersionReq>,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let idem_key = match extract_idem_key(&headers, &req_id) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let slot = match claim_idem_slot(
        &state.db,
        &actor,
        "rotate_client_credentials",
        &id.to_string(),
        idem_key,
        &json!({"client_id": id, "version": req.version}),
        &req_id,
        &req_id,
    ) {
        Ok(IdemDecision::Proceed(s)) => s,
        Ok(IdemDecision::RetryApplyOnly {
            slot,
            success_status,
            committed_extra,
            prev_operation_id,
        }) => {
            return finish_idempotent_apply(
                &state,
                &actor,
                "rotate_client_credentials",
                "client",
                &id.to_string(),
                "api:rotate_client_credentials",
                &req_id,
                success_status,
                committed_extra.clone(),
                committed_extra,
                Some(slot),
                Some(&prev_operation_id),
            )
            .await;
        }
        Err(r) => return r,
    };

    let mut_guard = match try_enter_mutation_guard(&state.coordinator, &req_id) {
        Ok(g) => g,
        Err(r) => {
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return r;
        }
    };
    let idem_meta = slot.as_ref().map(|s| s.tx_meta(&req_id, StatusCode::OK));
    let (updated, rev) = match state.db.rotate_client_credentials_atomic_idem(
        id,
        req.version,
        idem_meta,
        &actor,
        &req_id,
    ) {
        Ok(v) => v,
        Err(e) => {
            drop(mut_guard);
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return db_err_resp(&req_id, e);
        }
    };
    let committed_extra = json!({
        "id": id,
        "user_id": updated.user_id,
        "protocol": updated.protocol,
        "cred_version": updated.cred_version,
        "credentials_rotated": true,
        "secrets_redacted": true,
        "version": updated.version,
        "desired_revision": rev
    });
    drop(mut_guard);

    finish_idempotent_apply(
        &state,
        &actor,
        "rotate_client_credentials",
        "client",
        &id.to_string(),
        "api:rotate_client_credentials",
        &req_id,
        StatusCode::OK,
        committed_extra,
        json!({
            "client_id": id,
            "user_id": updated.user_id,
            "protocol": updated.protocol,
            "core_identity": updated.core_identity,
            "cred_version": updated.cred_version,
            "credentials_rotated": true,
            "version": updated.version
        }),
        slot,
        None,
    )
    .await
}

async fn rotate_client_token(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
    OptionalApiJson(req): OptionalApiJson<ClientVersionReq>,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let idem_key = match extract_idem_key(&headers, &req_id) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let slot = match claim_idem_slot(
        &state.db,
        &actor,
        "rotate_client_token",
        &id.to_string(),
        idem_key,
        &json!({"client_id": id, "version": req.version}),
        &req_id,
        &req_id,
    ) {
        Ok(IdemDecision::Proceed(s)) => s,
        Ok(IdemDecision::RetryApplyOnly {
            slot,
            success_status,
            committed_extra,
            prev_operation_id,
        }) => {
            return finish_idempotent_apply(
                &state,
                &actor,
                "rotate_client_token",
                "client",
                &id.to_string(),
                "api:rotate_client_token",
                &req_id,
                success_status,
                committed_extra.clone(),
                committed_extra,
                Some(slot),
                Some(&prev_operation_id),
            )
            .await;
        }
        Err(r) => return r,
    };

    let mut_guard = match try_enter_mutation_guard(&state.coordinator, &req_id) {
        Ok(g) => g,
        Err(r) => {
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return r;
        }
    };
    let idem_meta = slot.as_ref().map(|s| s.tx_meta(&req_id, StatusCode::OK));
    let (updated, rev) = match state.db.rotate_client_sub_token_atomic_idem(
        id,
        req.version,
        idem_meta,
        &actor,
        &req_id,
    ) {
        Ok(v) => v,
        Err(e) => {
            drop(mut_guard);
            if let Some(s) = slot {
                s.release_failed(&state.db);
            }
            return db_err_resp(&req_id, e);
        }
    };
    let committed_extra = json!({
        "id": id,
        "user_id": updated.user_id,
        "token_rotated": true,
        "sub_token_preview": mask_token_preview(&updated.sub_token),
        "secrets_redacted": true,
        "version": updated.version,
        "desired_revision": rev
    });
    drop(mut_guard);

    // Client sub_token rotation NEVER restarts Xray or Hysteria2 cores (B13.4)
    finish_idempotent_apply(
        &state,
        &actor,
        "rotate_client_token",
        "client",
        &id.to_string(),
        "api:rotate_client_token",
        &req_id,
        StatusCode::OK,
        committed_extra,
        json!({
            "client_id": id,
            "user_id": updated.user_id,
            "token_rotated": true,
            "version": updated.version
        }),
        slot,
        None,
    )
    .await
}

async fn reveal_client_secrets(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Response {
    let req_id = new_request_id();
    let sess = match require_auth_write_session(&state, &headers, &req_id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let req_hash = canonical_json_hash(&json!({}));
    if let Err(r) = require_reauth(
        &state,
        &headers,
        &sess,
        "reveal_client_secrets",
        &id.to_string(),
        &req_hash,
        "",
        &req_id,
    ) {
        return r;
    }

    let Some(c) = state
        .db
        .find_client_by_id(id)
        .ok()
        .flatten()
        .filter(|x| !x.is_deleted())
    else {
        return json_err(
            StatusCode::NOT_FOUND,
            &req_id,
            "CLIENT_NOT_FOUND",
            None,
            "客户端不存在或已删除",
        );
    };
    let Some(owner) = state.db.find_user_by_id(c.user_id).ok().flatten() else {
        return json_err(
            StatusCode::NOT_FOUND,
            &req_id,
            "USER_NOT_FOUND",
            None,
            "所属用户不存在",
        );
    };
    let allowed = state.db.get_client_inbound_ids(c.id).unwrap_or_default();
    let inbounds = state.db.list_inbounds().unwrap_or_default();
    let mut cg = HashMap::new();
    cg.insert(c.id, allowed.clone());
    let now = Utc::now().timestamp();
    let host = &state.cfg.public_host;
    let port = state.cfg.public_sub_port;
    let raw_pref = state.cfg.raw_prefix.trim_end_matches('/');
    let clash_pref = state.cfg.clash_prefix.trim_end_matches('/');

    let nodes = if c.is_effective_active(&owner, now) {
        build_nodes_for_clients(&[c.clone()], &cg, &inbounds, host)
    } else {
        Vec::new()
    };
    let uris: Vec<Value> = nodes
        .iter()
        .map(|n| {
            json!({
                "client_id": n.client_id,
                "inbound_id": n.inbound_id,
                "name": n.name,
                "protocol": n.protocol,
                "uri": n.uri
            })
        })
        .collect();

    let _ = state.db.append_audit_log(
        &sess.username,
        "reveal_client_secrets",
        "client",
        &id.to_string(),
        "ok",
        &req_id,
        0,
        &json!({"client_id": id, "user_id": c.user_id, "protocol": c.protocol}).to_string(),
    );

    json_ok(
        StatusCode::OK,
        &req_id,
        json!({
            "id": c.id,
            "user_id": c.user_id,
            "name": c.name,
            "protocol": c.protocol,
            "core_identity": c.core_identity,
            "cred_version": c.cred_version,
            "scope": "client_isolated",
            "sub_token": c.sub_token,
            "vless_uuid": if c.protocol == "vless-reality" { json!(c.vless_uuid) } else { Value::Null },
            "vless_flow": if c.protocol == "vless-reality" { json!(c.vless_flow) } else { Value::Null },
            "hy2_password": if c.protocol == "hysteria2" { json!(c.hy2_password) } else { Value::Null },
            "inbound_ids": allowed,
            "urls": {
                "universal": format!("https://{}:{}{}/{}", host, port, raw_pref, c.sub_token),
                "clash": format!("https://{}:{}{}/{}", host, port, clash_pref, c.sub_token),
                "qx": format!("https://{}:{}{}/{}?format=quantumultx", host, port, raw_pref, c.sub_token),
                "raw": format!("https://{}:{}{}/{}?format=raw", host, port, raw_pref, c.sub_token)
            },
            "nodes": uris,
            "request_id": req_id
        }),
    )
}

async fn get_client_stats(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    // B07.6 / B13.12: Deleted clients remain queryable by stable tombstoned ID!
    let Some(c) = state.db.find_client_by_id(id).ok().flatten() else {
        return json_err(
            StatusCode::NOT_FOUND,
            &req_id,
            "CLIENT_NOT_FOUND",
            None,
            "客户端不存在",
        );
    };
    let owner = state.db.find_user_by_id(c.user_id).ok().flatten();
    let allowed = state.db.get_client_inbound_ids(c.id).unwrap_or_default();
    let inbounds = state.db.list_inbounds().unwrap_or_default();
    let inbounds_by_id: HashMap<i64, &Inbound> = inbounds.iter().map(|i| (i.id, i)).collect();
    let snap = state.telemetry.snapshot();
    let hy2_degraded = snap
        .sources
        .iter()
        .find(|s| s.source == "hysteria2")
        .map(|s| s.degraded)
        .unwrap_or(false);
    let (online_conns, online_unavail) = client_online_status(
        &c,
        &allowed,
        &inbounds_by_id,
        &snap.online_users,
        hy2_degraded,
        owner.as_ref().map(|u| u.effective_core_id()),
    );

    let daily: Vec<Value> = state
        .db
        .with_conn(|conn| {
            let mut out = Vec::new();
            let mut stmt = conn
                .prepare(
                    "SELECT day_key, inbound_id, inbound_tag, protocol, attribution, up_bytes, down_bytes
                     FROM traffic_agg_client_daily
                     WHERE client_id = ?1
                     ORDER BY day_key DESC, inbound_id ASC LIMIT 90",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(params![id], |r| {
                    let up: i64 = r.get(5)?;
                    let down: i64 = r.get(6)?;
                    Ok(json!({
                        "day_key": r.get::<_, String>(0)?,
                        "inbound_id": r.get::<_, i64>(1)?,
                        "inbound_tag": r.get::<_, String>(2)?,
                        "protocol": r.get::<_, String>(3)?,
                        "attribution": r.get::<_, String>(4)?,
                        "up_bytes": up,
                        "down_bytes": down,
                        "total_bytes": up.saturating_add(down)
                    }))
                })
                .map_err(|e| e.to_string())?;
            for r in rows {
                out.push(r.map_err(|e| e.to_string())?);
            }
            Ok(out)
        })
        .unwrap_or_default();

    let monthly: Vec<Value> = state
        .db
        .with_conn(|conn| {
            let mut out = Vec::new();
            let mut stmt = conn
                .prepare(
                    "SELECT month_key, inbound_id, inbound_tag, protocol, attribution, up_bytes, down_bytes
                     FROM traffic_agg_client_monthly
                     WHERE client_id = ?1
                     ORDER BY month_key DESC, inbound_id ASC LIMIT 36",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(params![id], |r| {
                    let up: i64 = r.get(5)?;
                    let down: i64 = r.get(6)?;
                    Ok(json!({
                        "month_key": r.get::<_, String>(0)?,
                        "inbound_id": r.get::<_, i64>(1)?,
                        "inbound_tag": r.get::<_, String>(2)?,
                        "protocol": r.get::<_, String>(3)?,
                        "attribution": r.get::<_, String>(4)?,
                        "up_bytes": up,
                        "down_bytes": down,
                        "total_bytes": up.saturating_add(down)
                    }))
                })
                .map_err(|e| e.to_string())?;
            for r in rows {
                out.push(r.map_err(|e| e.to_string())?);
            }
            Ok(out)
        })
        .unwrap_or_default();

    let legacy_baseline = state
        .db
        .get_legacy_traffic_baseline(c.user_id)
        .ok()
        .flatten();

    json_ok(
        StatusCode::OK,
        &req_id,
        json!({
            "client_id": c.id,
            "user_id": c.user_id,
            "name": c.name,
            "protocol": c.protocol,
            "deleted": c.is_deleted(),
            "deleted_at": c.deleted_at,
            "cycle_usage": {
                "up_bytes": c.up_bytes,
                "down_bytes": c.down_bytes,
                "total_bytes": c.used_bytes()
            },
            "lifetime_usage": {
                "up_bytes": c.total_up_lifetime,
                "down_bytes": c.total_down_lifetime,
                "total_bytes": c.total_up_lifetime.saturating_add(c.total_down_lifetime)
            },
            "shared_user_quota": owner.as_ref().map(|u| json!({
                "user_used_bytes": u.used_bytes(),
                "user_quota_bytes": u.quota_bytes,
                "over_quota": u.is_over_quota()
            })),
            "legacy_user_unattributed": legacy_baseline,
            "online_conns": online_conns,
            "online_conns_unavailable_reason": online_unavail,
            "daily": daily,
            "monthly": monthly,
            "request_id": req_id
        }),
    )
}

#[derive(Deserialize)]
struct PreviewQuery {
    format: Option<String>,
}

async fn preview_subscription(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
    Query(q): Query<PreviewQuery>,
) -> Response {
    let req_id = new_request_id();
    let sess = match require_auth_session(&state, &headers, &req_id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let fmt = q
        .format
        .as_deref()
        .unwrap_or("mihomo")
        .trim()
        .to_ascii_lowercase();
    let has_reauth_hdr = headers
        .get("x-reauth-token")
        .and_then(|v| v.to_str().ok())
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let reveal_raw = if has_reauth_hdr {
        let req_hash = canonical_json_hash(&json!({"format": fmt}));
        if let Err(r) = require_reauth(
            &state,
            &headers,
            &sess,
            "preview_subscription_raw",
            &id.to_string(),
            &req_hash,
            "",
            &req_id,
        ) {
            return r;
        }
        true
    } else {
        false
    };

    let user = match state.db.find_user_by_id(id).ok().flatten() {
        Some(u) => u,
        None => {
            return json_err(
                StatusCode::NOT_FOUND,
                &req_id,
                "USER_NOT_FOUND",
                None,
                "用户不存在",
            )
        }
    };
    let inbounds = state.db.list_inbounds().unwrap_or_default();
    let clients = state.db.list_clients_for_user(user.id, false).unwrap_or_default();
    let client_grants = state.db.list_all_client_grants().unwrap_or_default();
    let active_tpl: Option<RoutingTemplateConfig> = state
        .db
        .get_active_rule_template()
        .ok()
        .flatten()
        .and_then(|r| serde_json::from_str(&r.config_json).ok());
    let plat = detect_platform("", Some(fmt.as_str()), false);
    let now = Utc::now().timestamp();

    let direct_ips = detect_public_self_ips(&state.cfg);
    let rendered = if !clients.is_empty() {
        if !user.is_active(now) {
            Err("user is inactive, expired, or over quota".to_string())
        } else {
            let active_clients: Vec<Client> = clients
                .iter()
                .filter(|c| c.is_effective_active(&user, now))
                .cloned()
                .collect();
            let nodes = build_nodes_for_clients(
                &active_clients,
                &client_grants,
                &inbounds,
                &state.cfg.public_host,
            );
            render_nodes_subscription_with_direct_hosts(
                plat,
                &nodes,
                false,
                active_tpl.as_ref(),
                &direct_ips,
            )
        }
    } else {
        let allowed = state.db.get_user_inbound_ids(user.id).unwrap_or_default();
        render_subscription_with_direct_hosts(
            plat,
            &user,
            &inbounds,
            Some(&allowed),
            &state.cfg.public_host,
            false,
            active_tpl.as_ref(),
            &direct_ips,
        )
    };
    match rendered {
        Ok((content, filename)) => {
            let is_raw_b64 = plat == crate::policy::Platform::Raw;
            let out_content = if reveal_raw {
                let _ = state.db.append_audit_log(
                    &sess.username,
                    "preview_subscription_raw",
                    "user",
                    &id.to_string(),
                    "ok",
                    &req_id,
                    0,
                    &json!({"format": fmt}).to_string(),
                );
                content
            } else {
                redact_subscription_preview_content(content, &user, &clients, is_raw_b64)
            };
            json_ok(
                StatusCode::OK,
                &req_id,
                json!({
                    "scope": "user_aggregate",
                    "user_id": user.id,
                    "filename": filename,
                    "content": out_content,
                    "secrets_redacted": !reveal_raw,
                    "request_id": req_id
                }),
            )
        }
        Err(e) => json_err(
            StatusCode::FORBIDDEN,
            &req_id,
            "SUBSCRIPTION_INACTIVE",
            None,
            e,
        ),
    }
}

async fn preview_client_subscription(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(client_id): AxumPath<i64>,
    Query(q): Query<PreviewQuery>,
) -> Response {
    let req_id = new_request_id();
    let sess = match require_auth_session(&state, &headers, &req_id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let fmt = q
        .format
        .as_deref()
        .unwrap_or("mihomo")
        .trim()
        .to_ascii_lowercase();
    let has_reauth_hdr = headers
        .get("x-reauth-token")
        .and_then(|v| v.to_str().ok())
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let reveal_raw = if has_reauth_hdr {
        let req_hash = canonical_json_hash(&json!({"format": fmt}));
        if let Err(r) = require_reauth(
            &state,
            &headers,
            &sess,
            "preview_client_subscription_raw",
            &client_id.to_string(),
            &req_hash,
            "",
            &req_id,
        ) {
            return r;
        }
        true
    } else {
        false
    };

    let Some(client) = state
        .db
        .find_client_by_id(client_id)
        .ok()
        .flatten()
        .filter(|c| !c.is_deleted())
    else {
        return json_err(
            StatusCode::NOT_FOUND,
            &req_id,
            "CLIENT_NOT_FOUND",
            None,
            "客户端不存在或已删除",
        );
    };
    let Some(owner) = state.db.find_user_by_id(client.user_id).ok().flatten() else {
        return json_err(
            StatusCode::NOT_FOUND,
            &req_id,
            "USER_NOT_FOUND",
            None,
            "所属用户不存在",
        );
    };
    let inbounds = state.db.list_inbounds().unwrap_or_default();
    let allowed = state.db.get_client_inbound_ids(client.id).unwrap_or_default();
    let mut cg = HashMap::new();
    cg.insert(client.id, allowed);
    let now = Utc::now().timestamp();
    if !client.is_effective_active(&owner, now) {
        return json_err(
            StatusCode::FORBIDDEN,
            &req_id,
            "SUBSCRIPTION_INACTIVE",
            None,
            "客户端或所属用户已停用、过期或超额",
        );
    }
    let nodes = build_nodes_for_clients(
        &[client.clone()],
        &cg,
        &inbounds,
        &state.cfg.public_host,
    );
    let active_tpl: Option<RoutingTemplateConfig> = state
        .db
        .get_active_rule_template()
        .ok()
        .flatten()
        .and_then(|r| serde_json::from_str(&r.config_json).ok());
    let plat = detect_platform("", Some(fmt.as_str()), false);
    let direct_ips = detect_public_self_ips(&state.cfg);
    match render_nodes_subscription_with_direct_hosts(
        plat,
        &nodes,
        false,
        active_tpl.as_ref(),
        &direct_ips,
    ) {
        Ok((content, filename)) => {
            let is_raw_b64 = plat == crate::policy::Platform::Raw;
            let out_content = if reveal_raw {
                let _ = state.db.append_audit_log(
                    &sess.username,
                    "preview_client_subscription_raw",
                    "client",
                    &client_id.to_string(),
                    "ok",
                    &req_id,
                    0,
                    &json!({"format": fmt}).to_string(),
                );
                content
            } else {
                redact_subscription_preview_content(
                    content,
                    &owner,
                    std::slice::from_ref(&client),
                    is_raw_b64,
                )
            };
            json_ok(
                StatusCode::OK,
                &req_id,
                json!({
                    "scope": "client_isolated",
                    "client_id": client.id,
                    "user_id": owner.id,
                    "node_count": nodes.len(),
                    "filename": filename,
                    "content": out_content,
                    "secrets_redacted": !reveal_raw,
                    "request_id": req_id
                }),
            )
        }
        Err(e) => json_err(
            StatusCode::FORBIDDEN,
            &req_id,
            "SUBSCRIPTION_INACTIVE",
            None,
            e,
        ),
    }
}

// ============================================================================
// Routing & DNS Template Management (SUB-02)
// ============================================================================

async fn get_rule_templates(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    let active_rec = state.db.get_active_rule_template().ok().flatten();
    let active_cfg: RoutingTemplateConfig = active_rec
        .as_ref()
        .and_then(|r| serde_json::from_str(&r.config_json).ok())
        .unwrap_or_default();
    let report = compile_routing_template(&active_cfg).ok().map(|(_, r)| r);
    let history = state.db.list_rule_templates(20).unwrap_or_default();
    json_ok(
        StatusCode::OK,
        &req_id,
        json!({
            "active_version": active_rec.as_ref().map(|r| r.version).unwrap_or(0),
            "active_name": active_rec.as_ref().map(|r| r.name.as_str()).unwrap_or("builtin-default"),
            "active_updated_at": active_rec.as_ref().map(|r| r.created_at).unwrap_or(0),
            "config": active_cfg,
            "report": report,
            "versions": history.into_iter().map(|h| json!({
                "version": h.version,
                "name": h.name,
                "status": h.status,
                "checksum": &h.checksum[..h.checksum.len().min(12)],
                "note": h.note,
                "created_by": h.created_by,
                "created_at": h.created_at
            })).collect::<Vec<_>>(),
            "request_id": req_id
        }),
    )
}

#[derive(Deserialize)]
struct SaveRuleTemplateReq {
    name: Option<String>,
    note: Option<String>,
    config: RoutingTemplateConfig,
}

async fn preview_rule_template(
    State(state): State<AdminState>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<SaveRuleTemplateReq>,
) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth_write(&state, &headers, &req_id) {
        return r;
    }
    match compile_routing_template(&req.config) {
        Ok((rules, report)) => {
            let head: Vec<String> = rules
                .iter()
                .take(25)
                .map(crate::policy::mihomo_rule)
                .collect();
            let tail: Vec<String> = rules
                .iter()
                .rev()
                .take(10)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .map(crate::policy::mihomo_rule)
                .collect();
            json_ok(
                StatusCode::OK,
                &req_id,
                json!({
                    "ok": true,
                    "report": report,
                    "sample_head": head,
                    "sample_tail": tail,
                    "request_id": req_id
                }),
            )
        }
        Err(e) => json_err(
            StatusCode::BAD_REQUEST,
            &req_id,
            "INVALID_RULE_TEMPLATE",
            Some("config"),
            e,
        ),
    }
}

async fn save_rule_template(
    State(state): State<AdminState>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<SaveRuleTemplateReq>,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let (_rules, report) = match compile_routing_template(&req.config) {
        Ok(v) => v,
        Err(e) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                &req_id,
                "INVALID_RULE_TEMPLATE",
                Some("config"),
                e,
            )
        }
    };
    let name = req
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("custom-template");
    let note = req.note.as_deref().map(str::trim).unwrap_or("");
    let cfg_json = serde_json::to_string(&req.config).unwrap_or_else(|_| "{}".into());

    let mut_guard = match try_enter_mutation_guard(&state.coordinator, &req_id) {
        Ok(g) => g,
        Err(r) => return r,
    };
    let res = state
        .db
        .save_rule_template(name, &cfg_json, &report.checksum, note, &actor);
    drop(mut_guard);

    match res {
        Ok(ver) => {
            let _ = state.db.append_audit_log(
                &actor,
                "save_rule_template",
                "rule_template",
                &ver.to_string(),
                "ok",
                &req_id,
                0,
                &json!({"name": name, "rule_count": report.rule_count, "checksum": &report.checksum[..12]}).to_string(),
            );
            json_ok(
                StatusCode::CREATED,
                &req_id,
                json!({
                    "ok": true,
                    "version": ver,
                    "report": report,
                    "request_id": req_id
                }),
            )
        }
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e),
    }
}

async fn rollback_rule_template(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(version): AxumPath<i64>,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let mut_guard = match try_enter_mutation_guard(&state.coordinator, &req_id) {
        Ok(g) => g,
        Err(r) => return r,
    };
    let res = state.db.rollback_rule_template(version);
    drop(mut_guard);

    match res {
        Ok(Some(rec)) => {
            let _ = state.db.append_audit_log(
                &actor,
                "rollback_rule_template",
                "rule_template",
                &version.to_string(),
                "ok",
                &req_id,
                0,
                &json!({"name": rec.name}).to_string(),
            );
            json_ok(
                StatusCode::OK,
                &req_id,
                json!({"ok": true, "active_version": rec.version, "name": rec.name, "request_id": req_id}),
            )
        }
        Ok(None) => json_err(
            StatusCode::NOT_FOUND,
            &req_id,
            "TEMPLATE_NOT_FOUND",
            None,
            "目标模板版本不存在",
        ),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e),
    }
}

async fn reset_rule_template_default(
    State(state): State<AdminState>,
    headers: HeaderMap,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let def = RoutingTemplateConfig::default();
    let (_, report) = compile_routing_template(&def).unwrap();
    let cfg_json = serde_json::to_string(&def).unwrap();

    let mut_guard = match try_enter_mutation_guard(&state.coordinator, &req_id) {
        Ok(g) => g,
        Err(r) => return r,
    };
    let res = state.db.save_rule_template(
        "builtin-default",
        &cfg_json,
        &report.checksum,
        "恢复默认 931 条分流与 DNS 模板",
        &actor,
    );
    drop(mut_guard);

    match res {
        Ok(ver) => {
            let _ = state.db.append_audit_log(
                &actor,
                "reset_rule_template_default",
                "rule_template",
                &ver.to_string(),
                "ok",
                &req_id,
                0,
                "{}",
            );
            json_ok(
                StatusCode::OK,
                &req_id,
                json!({"ok": true, "version": ver, "report": report, "request_id": req_id}),
            )
        }
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e),
    }
}

// ============================================================================
// Cores, Config Versions, Alerts, Logs, Settings, Legacy Backup Export
// ============================================================================

async fn get_cores(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    let cores = get_core_statuses(&state.cfg);
    let cert = read_cert_info(&state.cfg.cert_fullchain_path);
    let sync = config_sync_summary(&state.db);
    let telemetry = state.telemetry.snapshot();
    json_ok(
        StatusCode::OK,
        &req_id,
        json!({
            "cores": cores,
            "cert": cert,
            "config_sync": sync,
            "collector": {
                "interval_secs": telemetry.poll_interval_secs,
                "degraded": telemetry.collector_degraded,
                "sources": telemetry.sources
            },
            "build": build_info(),
            "schema_version": state.db.schema_version().unwrap_or(0),
            "request_id": req_id
        }),
    )
}

async fn restart_core(
    State(state): State<AdminState>,
    headers: HeaderMap,
    AxumPath(service): AxumPath<String>,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    match state
        .coordinator
        .restart_core_serialized(&state.cfg, &state.db, &service)
        .await
    {
        Ok(_) => {
            let _ = state.db.append_audit_log(
                &actor,
                "restart_core",
                "core",
                &service,
                "ok",
                &req_id,
                0,
                "{}",
            );
            json_ok(
                StatusCode::OK,
                &req_id,
                json!({"ok": true, "message": format!("{} 已重启并完成健康检查", service), "request_id": req_id}),
            )
        }
        Err(e) => {
            let _ = state.db.append_audit_log(
                &actor,
                "restart_core",
                "core",
                &service,
                "failed",
                &req_id,
                0,
                &json!({"error": e}).to_string(),
            );
            json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &req_id,
                "CORE_RESTART_FAILED",
                None,
                e,
            )
        }
    }
}

async fn apply_all_configs(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let outcome = state
        .coordinator
        .apply_from_db(&state.cfg, &state.db, "api:manual_apply", &req_id, true, true)
        .await;
    let _ = state.db.append_audit_log(
        &actor,
        "apply_configs",
        "config",
        &outcome.target_version.to_string(),
        if outcome.ok { "ok" } else { "failed" },
        &req_id,
        outcome.target_version,
        &json!({"operation_id": outcome.operation_id}).to_string(),
    );
    apply_outcome_resp(StatusCode::OK, &req_id, json!({}), outcome)
}

async fn list_config_versions(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Query(q): Query<PaginationQuery>,
) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    let (limit, offset) = normalize_pagination(q.limit, q.offset, 30, 200);
    let versions = state.db.list_config_versions(200).unwrap_or_default();
    let total = versions.len();
    let items: Vec<Value> = versions
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|v| {
            json!({
                "version": v.version,
                "status": v.status,
                "error_message": v.error_message,
                "trigger_source": v.trigger_source,
                "request_id": v.request_id,
                "created_at": v.created_at,
                "applied_at": v.applied_at,
                "xray_hash": &v.xray_hash[..v.xray_hash.len().min(12)],
                "hy2_hash": &v.hy2_hash[..v.hy2_hash.len().min(12)]
            })
        })
        .collect();
    let has_more = offset.saturating_add(items.len()) < total;
    json_ok(
        StatusCode::OK,
        &req_id,
        json!({
            "versions": items,
            "summary": config_sync_summary(&state.db),
            "pagination": {
                "total": total,
                "limit": limit,
                "offset": offset,
                "has_more": has_more
            },
            "request_id": req_id
        }),
    )
}

async fn list_alerts(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    let alerts = state.db.list_alerts(false).unwrap_or_default();
    let gaps = state.db.list_collector_gaps(20).unwrap_or_default();
    json_ok(
        StatusCode::OK,
        &req_id,
        json!({"alerts": alerts, "collector_gaps": gaps, "request_id": req_id}),
    )
}

#[derive(Deserialize)]
struct LogQuery {
    service: Option<String>,
    lines: Option<usize>,
}

async fn get_logs(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Query(q): Query<LogQuery>,
) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    let svc = q.service.as_deref().unwrap_or("xray");
    let lines = q.lines.unwrap_or(80);
    match read_sanitized_logs(&state.cfg, svc, lines) {
        Ok(out) => json_ok(
            StatusCode::OK,
            &req_id,
            json!({"service": svc, "lines": out, "request_id": req_id}),
        ),
        Err(e) => json_err(
            StatusCode::BAD_REQUEST,
            &req_id,
            "INVALID_LOG_SERVICE",
            None,
            e,
        ),
    }
}

async fn get_settings(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(r) = require_auth(&state, &headers, &req_id) {
        return r;
    }
    let region_label = state
        .db
        .get_setting("region_label")
        .ok()
        .flatten()
        .unwrap_or_else(|| state.cfg.region_label.clone());
    let cert = read_cert_info(&state.cfg.cert_fullchain_path);
    json_ok(
        StatusCode::OK,
        &req_id,
        json!({
            "region_label": region_label,
            "public_host": state.cfg.public_host,
            "public_sub_port": state.cfg.public_sub_port,
            "raw_prefix": state.cfg.raw_prefix,
            "clash_prefix": state.cfg.clash_prefix,
            "admin_base_path": state.cfg.normalized_base_path(),
            "business_timezone": "Asia/Shanghai",
            "business_tz_offset_secs": state.cfg.business_tz_offset_secs,
            "schema_version": state.db.schema_version().unwrap_or(0),
            "build": build_info(),
            "cert": cert,
            "session_policy": {
                "idle_timeout_secs": SESSION_IDLE_TIMEOUT_SECS,
                "absolute_ttl_secs": SESSION_ABSOLUTE_TTL_SECS,
                "policy_version": SESSION_POLICY_VERSION
            },
            "request_id": req_id
        }),
    )
}

#[derive(Deserialize)]
struct SettingsPayload {
    region_label: String,
}

async fn save_settings(
    State(state): State<AdminState>,
    headers: HeaderMap,
    ApiJson(p): ApiJson<SettingsPayload>,
) -> Response {
    let req_id = new_request_id();
    let actor = match require_auth_write(&state, &headers, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let label = p.region_label.trim();
    if label.is_empty() || label.chars().count() > 80 {
        return json_err(
            StatusCode::BAD_REQUEST,
            &req_id,
            "INVALID_REGION_LABEL",
            Some("region_label"),
            "区域标签需为 1-80 个字符",
        );
    }
    let mut_guard = match try_enter_mutation_guard(&state.coordinator, &req_id) {
        Ok(g) => g,
        Err(r) => return r,
    };
    let res = state.db.set_setting("region_label", label);
    drop(mut_guard);

    match res {
        Ok(_) => {
            let _ = state.db.append_audit_log(
                &actor,
                "save_settings",
                "settings",
                "region_label",
                "ok",
                &req_id,
                0,
                &json!({"region_label": label}).to_string(),
            );
            json_ok(StatusCode::OK, &req_id, json!({"ok": true, "request_id": req_id}))
        }
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &req_id, "DB_ERROR", None, e),
    }
}

async fn export_backup(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    let sess = match require_auth_session(&state, &headers, &req_id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    // B14.3: Sensitive export MUST consume exact single-use X-Reauth-Token (never wildcard!)
    let req_hash = canonical_json_hash(&json!({}));
    if let Err(r) = require_reauth(
        &state,
        &headers,
        &sess,
        "export_backup",
        "legacy-export",
        &req_hash,
        "",
        &req_id,
    ) {
        return r;
    }

    let inbounds = state.db.list_inbounds().unwrap_or_default();
    let users = state.db.list_users().unwrap_or_default();
    let clients = state.db.list_clients(true).unwrap_or_default();
    let client_grants = state.db.list_all_client_grants().unwrap_or_default();
    let payload = json!({
        "format_version": 3,
        "exported_at": Utc::now().to_rfc3339(),
        "build": build_info(),
        "schema_version": state.db.schema_version().unwrap_or(0),
        "public_host": state.cfg.public_host,
        "inbounds": inbounds,
        "users": users,
        "clients": clients,
        "client_grants": client_grants
    });
    let _ = state.db.append_audit_log(
        &sess.username,
        "export_backup",
        "backup",
        "legacy-export",
        "ok",
        &req_id,
        0,
        &json!({"users": users.len(), "clients": clients.len(), "inbounds": inbounds.len()})
            .to_string(),
    );
    let mut resp_headers = no_store_headers(&req_id);
    resp_headers.insert("content-type", HeaderValue::from_static("application/json"));
    resp_headers.insert(
        "content-disposition",
        HeaderValue::from_static("attachment; filename=nodepulse-backup.json"),
    );
    (
        StatusCode::OK,
        resp_headers,
        serde_json::to_string_pretty(&payload).unwrap_or_default(),
    )
        .into_response()
}

// ============================================================================
// Unit & API Contract Tests (B01, B05, B06, B12, B13, B14)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn make_test_state(base_path: &str) -> AdminState {
        let mut cfg = AppConfig::default();
        cfg.dry_run = true;
        cfg.admin_base_path = base_path.to_string();
        let db = Database::open(":memory:").unwrap();
        db.set_setting("admin_username", "admin").unwrap();
        db.set_setting("admin_password_hash", &hash_password("TestPass12345").unwrap())
            .unwrap();
        AdminState {
            cfg: Arc::new(cfg),
            db,
            telemetry: LiveTelemetry::default(),
            limiter: LoginRateLimiter::default(),
            coordinator: ApplyCoordinator::default(),
        }
    }

    #[tokio::test]
    async fn health_ready_skips_hy2_without_effective_clients() {
        let mut state = make_test_state("");
        Arc::make_mut(&mut state.cfg).dry_run = false;
        state.db.create_inbound(&Inbound {
            id: 0, tag: "idle-hy2".into(), remark: "idle".into(),
            protocol: "hysteria2".into(), listen: "127.0.0.1".into(),
            port: 443, enabled: true, settings_json: "{}".into(),
            total_up: 0, total_down: 0, version: 1,
        }).unwrap();
        state.telemetry.update(crate::collector::SystemMetrics {
            sources: vec![crate::collector::SourceHealth {
                source: "system".into(), last_success_at: Utc::now().timestamp(),
                status: "ok".into(), ..Default::default()
            }], ..Default::default()
        });
        let (status, _, body) = send_json(build_admin_router(state), "GET", "/api/health/ready", None, &[], None).await;
        assert_eq!(status, StatusCode::OK, "{}", body);
        assert_eq!(body["checks"]["cores_ready"], true);
        assert_eq!(body["checks"]["collectors_fresh"], true);
    }

    fn make_test_router(base_path: &str) -> Router {
        build_admin_router(make_test_state(base_path))
    }

    async fn send_json(
        app: Router,
        method: &str,
        uri: &str,
        cookie: Option<&str>,
        extra_headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> (StatusCode, HeaderMap, Value) {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(c) = cookie {
            builder = builder.header("cookie", c);
        }
        for &(k, v) in extra_headers {
            builder = builder.header(k, v);
        }
        let req = if let Some(b) = body {
            builder
                .header("content-type", "application/json")
                .body(Body::from(b.to_string()))
                .unwrap()
        } else {
            builder.body(Body::empty()).unwrap()
        };
        let res = app.oneshot(req).await.unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, headers, val)
    }

    fn make_session_cookie(db: &Database) -> String {
        let (raw, _) = issue_session_with_meta(db, "admin", "127.0.0.1", "test").unwrap();
        format!("{}={}", SESSION_COOKIE, raw)
    }

    async fn mint_reauth(
        app: &Router,
        cookie: &str,
        action: &str,
        object_id: &str,
        req_body: &Value,
        idem_key: &str,
    ) -> String {
        let req_hash = canonical_json_hash(req_body);
        let (st, _, v) = send_json(
            app.clone(),
            "POST",
            "/api/auth/reauthenticate",
            Some(cookie),
            &[],
            Some(json!({
                "password": "TestPass12345",
                "action": action,
                "object_id": object_id,
                "request_hash": req_hash,
                "idempotency_key": idem_key
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "mint_reauth failed: {:?}", v);
        v["reauth_token"].as_str().unwrap().to_string()
    }

    #[tokio::test]
    async fn test_hidden_base_path_routing_and_root_404() {
        let app = make_test_router("/np-secret42");

        let res = app
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/auth/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);

        for path in ["/np-secret42", "/np-secret42/"] {
            let res = app
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK, "failed on {}", path);
            let body = res.into_body().collect().await.unwrap().to_bytes();
            let text = String::from_utf8_lossy(&body);
            assert!(text.contains("const RAW_BASE = \"/np-secret42\";"));
            assert!(!text.contains("__BASE_PATH__"));
        }

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/np-secret42/api/auth/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = res.into_body().collect().await.unwrap().to_bytes();
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["authenticated"], false);

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/np-secret42/api/overview")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        let login_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/np-secret42/api/auth/login")
                    .header("content-type", "application/json")
                    .header("x-forwarded-proto", "https")
                    .body(Body::from(
                        r#"{"username":"admin","password":"TestPass12345"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_res.status(), StatusCode::OK);
        let cookie_hdr = login_res
            .headers()
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(cookie_hdr.contains("Path=/np-secret42"));
        assert!(cookie_hdr.contains("HttpOnly"));
        assert!(cookie_hdr.contains("Secure"));
        assert!(cookie_hdr.contains("Max-Age=28800"));
        let session_kv = cookie_hdr.split(';').next().unwrap().to_string();

        let ov_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/np-secret42/api/overview")
                    .header("cookie", session_kv)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ov_res.status(), StatusCode::OK);
        assert_eq!(ov_res.headers().get("cache-control").unwrap(), "no-store");
    }

    #[tokio::test]
    async fn test_b14_session_status_activity_and_reauth_exact_binding() {
        let state = make_test_state("");
        let app = build_admin_router(state.clone());

        // 1. Login -> Max-Age <= 28800 and deadlines returned
        let (st, hdrs, login_body) = send_json(
            app.clone(),
            "POST",
            "/api/auth/login",
            None,
            &[],
            Some(json!({"username": "admin", "password": "TestPass12345"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(login_body["policy_version"], SESSION_POLICY_VERSION);
        let sc = hdrs.get("set-cookie").unwrap().to_str().unwrap();
        assert!(sc.contains("Max-Age=28800"));
        let ck = sc.split(';').next().unwrap().to_string();
        let ck_other = make_session_cookie(&state.db);

        // 2. GET /api/auth/status does NOT modify last_user_activity_at
        let (st_s, _, s1) = send_json(app.clone(), "GET", "/api/auth/status", Some(&ck), &[], None).await;
        assert_eq!(st_s, StatusCode::OK);
        assert_eq!(s1["authenticated"], true);
        let abs1 = s1["absolute_expires_at"].as_i64().unwrap();
        assert!(s1["idle_expires_at"].as_i64().unwrap() <= abs1);

        // 3. POST /api/auth/activity succeeds without changing absolute_expires_at
        let (st_a, _, a1) = send_json(app.clone(), "POST", "/api/auth/activity", Some(&ck), &[], None).await;
        assert_eq!(st_a, StatusCode::OK);
        assert_eq!(a1["absolute_expires_at"].as_i64().unwrap(), abs1);

        // 4. Seed user + check default GET /api/users redacts secrets AND returns null online_conns for VLESS-only
        let vless_ib = state
            .db
            .create_inbound(&Inbound {
                id: 0,
                tag: "in-vless".into(),
                remark: "VLESS".into(),
                protocol: "vless-reality".into(),
                listen: "0.0.0.0".into(),
                port: 443,
                enabled: true,
                settings_json: json!({
                    "dest": "127.0.0.1:45153",
                    "server_name": "example.com",
                    "private_key": "priv",
                    "public_key": "pub",
                    "short_ids": ["abcd"]
                })
                .to_string(),
                total_up: 0,
                total_down: 0,
                version: 1,
            })
            .unwrap();
        let (cu_st, _, cu_body) = send_json(
            app.clone(),
            "POST",
            "/api/users",
            Some(&ck),
            &[],
            Some(json!({
                "name": "alice",
                "quota_bytes": 10000,
                "inbound_ids": [vless_ib]
            })),
        )
        .await;
        assert_eq!(cu_st, StatusCode::CREATED);
        let uid = cu_body["id"].as_i64().unwrap();

        let (lu_st, _, lu_body) = send_json(app.clone(), "GET", "/api/users", Some(&ck), &[], None).await;
        assert_eq!(lu_st, StatusCode::OK);
        let u0 = &lu_body["users"][0];
        assert_eq!(u0["secrets_redacted"], true);
        assert!(u0.get("vless_uuid").is_none());
        assert!(u0.get("hy2_password").is_none());
        assert!(u0.get("sub_token").is_none());
        assert!(u0.get("urls").is_none());
        assert!(u0.get("nodes").is_none());
        // B07-D: VLESS-only user online_conns MUST be null, NEVER 0!
        assert!(u0["online_conns"].is_null());
        assert_eq!(
            u0["online_conns_unavailable_reason"],
            "xray_online_connections_not_collected"
        );

        // 5. Sensitive reveal-secrets without X-Reauth-Token is rejected (403 REAUTH_REQUIRED)
        let (r_no, _, b_no) = send_json(
            app.clone(),
            "POST",
            &format!("/api/users/{}/reveal-secrets", uid),
            Some(&ck),
            &[],
            Some(json!({})),
        )
        .await;
        assert_eq!(r_no, StatusCode::FORBIDDEN);
        assert_eq!(b_no["code"], "REAUTH_REQUIRED");

        // 6. Mint reauth token for reveal_user_secrets on uid -> cross-session fails, wrong object fails, exact match succeeds ONCE, replay fails!
        let tok = mint_reauth(&app, &ck, "reveal_user_secrets", &uid.to_string(), &json!({}), "").await;

        // Cross-session MUST fail
        let (r_xs, _, b_xs) = send_json(
            app.clone(),
            "POST",
            &format!("/api/users/{}/reveal-secrets", uid),
            Some(&ck_other),
            &[("x-reauth-token", &tok)],
            Some(json!({})),
        )
        .await;
        assert_eq!(r_xs, StatusCode::FORBIDDEN);
        assert_eq!(b_xs["code"], "REAUTH_INVALID");

        // Wrong object_id MUST fail (and token still unconsumed for real target)
        let (r_wo, _, _) = send_json(
            app.clone(),
            "POST",
            &format!("/api/users/{}/reveal-secrets", uid + 999),
            Some(&ck),
            &[("x-reauth-token", &tok)],
            Some(json!({})),
        )
        .await;
        assert_eq!(r_wo, StatusCode::FORBIDDEN);

        // Exact match succeeds and reveals plaintext secrets
        let (r_ok, _, b_ok) = send_json(
            app.clone(),
            "POST",
            &format!("/api/users/{}/reveal-secrets", uid),
            Some(&ck),
            &[("x-reauth-token", &tok)],
            Some(json!({})),
        )
        .await;
        assert_eq!(r_ok, StatusCode::OK);
        assert!(b_ok["sub_token"].as_str().unwrap().len() >= 16);
        assert!(b_ok["vless_uuid"].as_str().unwrap().len() >= 32);

        // Replay of consumed single-use token MUST fail!
        let (r_rep, _, b_rep) = send_json(
            app.clone(),
            "POST",
            &format!("/api/users/{}/reveal-secrets", uid),
            Some(&ck),
            &[("x-reauth-token", &tok)],
            Some(json!({})),
        )
        .await;
        assert_eq!(r_rep, StatusCode::FORBIDDEN);
        assert_eq!(b_rep["code"], "REAUTH_INVALID");

        // 7. GET /api/backup/export requires X-Reauth-Token with action="export_backup", object_id="legacy-export"
        let (ex_no, _, _) = send_json(app.clone(), "GET", "/api/backup/export", Some(&ck), &[], None).await;
        assert_eq!(ex_no, StatusCode::FORBIDDEN);
        let ex_tok = mint_reauth(&app, &ck, "export_backup", "legacy-export", &json!({}), "").await;
        let (ex_ok, _, ex_body) = send_json(
            app.clone(),
            "GET",
            "/api/backup/export",
            Some(&ck),
            &[("x-reauth-token", &ex_tok)],
            None,
        )
        .await;
        assert_eq!(ex_ok, StatusCode::OK);
        assert_eq!(ex_body["format_version"], 3);
    }

    #[tokio::test]
    async fn test_b13_independent_clients_and_b01_invalid_inbounds_atomic() {
        let state = make_test_state("");
        let app = build_admin_router(state.clone());
        let ck = make_session_cookie(&state.db);

        let vless_ib = state
            .db
            .create_inbound(&Inbound {
                id: 0,
                tag: "in-v1".into(),
                remark: "VLESS-1".into(),
                protocol: "vless-reality".into(),
                listen: "0.0.0.0".into(),
                port: 443,
                enabled: true,
                settings_json: json!({
                    "dest": "127.0.0.1:45153",
                    "server_name": "example.com",
                    "private_key": "p",
                    "public_key": "k",
                    "short_ids": ["1122"]
                })
                .to_string(),
                total_up: 0,
                total_down: 0,
                version: 1,
            })
            .unwrap();
        let hy2_ib = state
            .db
            .create_inbound(&Inbound {
                id: 0,
                tag: "in-h1".into(),
                remark: "HY2-1".into(),
                protocol: "hysteria2".into(),
                listen: "0.0.0.0".into(),
                port: 443,
                enabled: true,
                settings_json: json!({
                    "server_name": "example.com",
                    "stats_secret": "s"
                })
                .to_string(),
                total_up: 0,
                total_down: 0,
                version: 1,
            })
            .unwrap();

        // B01-B / R07: Non-existent, duplicate, negative inbound_ids rejected with ZERO partial user!
        for (bad_ids, expected_status) in [
            (vec![99999], StatusCode::NOT_FOUND),
            (vec![vless_ib, vless_ib], StatusCode::BAD_REQUEST),
            (vec![-1], StatusCode::BAD_REQUEST),
        ] {
            let (st, _, _) = send_json(
                app.clone(),
                "POST",
                "/api/users",
                Some(&ck),
                &[],
                Some(json!({
                    "name": "bad-grant-user",
                    "quota_bytes": 1000,
                    "inbound_ids": bad_ids
                })),
            )
            .await;
            assert_eq!(st, expected_status);
            assert!(state.db.list_users().unwrap().is_empty());
        }

        // Create valid user
        let (st, _, u_res) = send_json(
            app.clone(),
            "POST",
            "/api/users",
            Some(&ck),
            &[],
            Some(json!({
                "name": "bob",
                "quota_bytes": 50000,
                "inbound_ids": [vless_ib, hy2_ib]
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let uid = u_res["id"].as_i64().unwrap();

        // Create second VLESS client -> protocol mismatch rejected with 400
        let (bad_p, _, bad_pb) = send_json(
            app.clone(),
            "POST",
            &format!("/api/users/{}/clients", uid),
            Some(&ck),
            &[],
            Some(json!({
                "name": "iPad-VLESS",
                "protocol": "vless-reality",
                "inbound_ids": [hy2_ib]
            })),
        )
        .await;
        assert_eq!(bad_p, StatusCode::BAD_REQUEST);
        assert_eq!(bad_pb["code"], "PROTOCOL_INBOUND_MISMATCH");

        // Create second VLESS client cleanly with Idempotency-Key
        let (c_st, _, c_res) = send_json(
            app.clone(),
            "POST",
            &format!("/api/users/{}/clients", uid),
            Some(&ck),
            &[("idempotency-key", "create-ipad-1")],
            Some(json!({
                "name": "iPad-VLESS",
                "protocol": "vless-reality",
                "inbound_ids": [vless_ib]
            })),
        )
        .await;
        assert_eq!(c_st, StatusCode::CREATED);
        let cid = c_res["client_id"].as_i64().unwrap();
        assert_eq!(c_res["client"]["secrets_redacted"], true);
        assert!(c_res["client"]["online_conns"].is_null());

        // Legacy PUT /api/users/:id changing inbound_ids now returns 409 AMBIGUOUS_MULTI_CLIENT_USER!
        let (amb_st, _, amb_b) = send_json(
            app.clone(),
            "PUT",
            &format!("/api/users/{}", uid),
            Some(&ck),
            &[],
            Some(json!({
                "name": "bob",
                "quota_bytes": 50000,
                "version": 1,
                "inbound_ids": [vless_ib]
            })),
        )
        .await;
        assert_eq!(amb_st, StatusCode::CONFLICT);
        assert_eq!(amb_b["code"], "AMBIGUOUS_MULTI_CLIENT_USER");

        // PATCH client with optimistic lock + PUT inbounds + rotate credentials + rotate token + preview + stats
        let (p_st, _, p_res) = send_json(
            app.clone(),
            "PATCH",
            &format!("/api/clients/{}", cid),
            Some(&ck),
            &[],
            Some(json!({"version": 1, "name": "iPad-Pro", "note": "personal"})),
        )
        .await;
        assert_eq!(p_st, StatusCode::OK);
        assert_eq!(p_res["version"], 2);

        // Stale version fails 409
        let (p_stale, _, _) = send_json(
            app.clone(),
            "PATCH",
            &format!("/api/clients/{}", cid),
            Some(&ck),
            &[],
            Some(json!({"version": 1, "name": "Stale"})),
        )
        .await;
        assert_eq!(p_stale, StatusCode::CONFLICT);

        // PUT /api/clients/:id/inbounds
        let (ib_st, _, ib_res) = send_json(
            app.clone(),
            "PUT",
            &format!("/api/clients/{}/inbounds", cid),
            Some(&ck),
            &[],
            Some(json!({"version": 2, "inbound_ids": []})),
        )
        .await;
        assert_eq!(ib_st, StatusCode::OK);
        assert_eq!(ib_res["removed_inbound_ids"], json!([vless_ib]));
        let ver = ib_res["version"].as_i64().unwrap();

        // Re-grant inbound
        let (ib_st2, _, ib_res2) = send_json(
            app.clone(),
            "PUT",
            &format!("/api/clients/{}/inbounds", cid),
            Some(&ck),
            &[],
            Some(json!({"version": ver, "inbound_ids": [vless_ib]})),
        )
        .await;
        assert_eq!(ib_st2, StatusCode::OK);
        assert_eq!(ib_res2["added_inbound_ids"], json!([vless_ib]));
        let ver = ib_res2["version"].as_i64().unwrap();

        // Rotate credentials (returns cred_version=2, zero plaintext)
        let (rc_st, _, rc_res) = send_json(
            app.clone(),
            "POST",
            &format!("/api/clients/{}/rotate-credentials", cid),
            Some(&ck),
            &[("idempotency-key", "rot-cred-1")],
            Some(json!({"version": ver})),
        )
        .await;
        assert_eq!(rc_st, StatusCode::OK);
        assert_eq!(rc_res["cred_version"], 2);
        assert_eq!(rc_res["credentials_rotated"], true);
        assert!(rc_res.get("vless_uuid").is_none());
        let ver = rc_res["version"].as_i64().unwrap();

        // Rotate client token (zero plaintext)
        let (rt_st, _, rt_res) = send_json(
            app.clone(),
            "POST",
            &format!("/api/clients/{}/rotate-token", cid),
            Some(&ck),
            &[("idempotency-key", "rot-tok-1")],
            Some(json!({"version": ver})),
        )
        .await;
        assert_eq!(rt_st, StatusCode::OK);
        assert_eq!(rt_res["token_rotated"], true);
        assert!(rt_res.get("sub_token").is_none());

        // Preview client-isolated subscription
        let (pv_st, _, pv_res) = send_json(
            app.clone(),
            "GET",
            &format!("/api/subscriptions/clients/{}/preview?format=mihomo", cid),
            Some(&ck),
            &[],
            None,
        )
        .await;
        assert_eq!(pv_st, StatusCode::OK);
        assert_eq!(pv_res["scope"], "client_isolated");
        assert_eq!(pv_res["node_count"], 1);

        // Reveal client secrets with reauth
        let c_tok = mint_reauth(&app, &ck, "reveal_client_secrets", &cid.to_string(), &json!({}), "").await;
        let (rv_st, _, rv_res) = send_json(
            app.clone(),
            "POST",
            &format!("/api/clients/{}/reveal-secrets", cid),
            Some(&ck),
            &[("x-reauth-token", &c_tok)],
            Some(json!({})),
        )
        .await;
        assert_eq!(rv_st, StatusCode::OK);
        assert_eq!(rv_res["scope"], "client_isolated");
        assert!(rv_res["vless_uuid"].as_str().unwrap().len() >= 32);

        // Delete client (tombstoned) & stats remain queryable!
        let (del_st, _, _) = send_json(
            app.clone(),
            "DELETE",
            &format!("/api/clients/{}", cid),
            Some(&ck),
            &[("idempotency-key", "del-cli-1")],
            None,
        )
        .await;
        assert_eq!(del_st, StatusCode::OK);
        let (st_stats, _, stats_res) = send_json(
            app.clone(),
            "GET",
            &format!("/api/clients/{}/stats", cid),
            Some(&ck),
            &[],
            None,
        )
        .await;
        assert_eq!(st_stats, StatusCode::OK);
        assert_eq!(stats_res["deleted"], true);
    }

    #[tokio::test]
    async fn test_b06_idempotency_reset_renew_and_payload_conflict() {
        let state = make_test_state("");
        let app = build_admin_router(state.clone());
        let ck = make_session_cookie(&state.db);

        let (st, _, created) = send_json(
            app.clone(),
            "POST",
            "/api/users",
            Some(&ck),
            &[("idempotency-key", "user-create-k1")],
            Some(json!({"name": "idem-user", "quota_bytes": 10000})),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let uid = created["id"].as_i64().unwrap();

        // Same key + same payload replays cleanly
        let (st2, _, replay) = send_json(
            app.clone(),
            "POST",
            "/api/users",
            Some(&ck),
            &[("idempotency-key", "user-create-k1")],
            Some(json!({"name": "idem-user", "quota_bytes": 10000})),
        )
        .await;
        assert_eq!(st2, StatusCode::CREATED);
        assert_eq!(replay["id"], uid);
        assert_eq!(replay["idempotent_replay"], true);

        // Same key + different payload -> 409 IDEMPOTENCY_CONFLICT
        let (st3, _, conflict) = send_json(
            app.clone(),
            "POST",
            "/api/users",
            Some(&ck),
            &[("idempotency-key", "user-create-k1")],
            Some(json!({"name": "other-user", "quota_bytes": 99999})),
        )
        .await;
        assert_eq!(st3, StatusCode::CONFLICT);
        assert_eq!(conflict["code"], "IDEMPOTENCY_CONFLICT");

        // R06 / B06-A: Reset traffic with Idempotency-Key -> accrue 55 new bytes -> retry MUST keep 55 bytes!
        let u = state.db.find_user_by_id(uid).unwrap().unwrap();
        state
            .db
            .add_user_traffic(u.effective_core_id(), 100, 200)
            .unwrap();
        let (rst1, _, rb1) = send_json(
            app.clone(),
            "POST",
            &format!("/api/users/{}/reset-traffic", uid),
            Some(&ck),
            &[("idempotency-key", "reset-k1")],
            None,
        )
        .await;
        assert_eq!(rst1, StatusCode::OK);
        assert_eq!(rb1["prev_up_bytes"], 100);
        assert_eq!(rb1["prev_down_bytes"], 200);

        state
            .db
            .add_user_traffic(u.effective_core_id(), 20, 35)
            .unwrap();
        let (rst2, _, rb2) = send_json(
            app.clone(),
            "POST",
            &format!("/api/users/{}/reset-traffic", uid),
            Some(&ck),
            &[("idempotency-key", "reset-k1")],
            None,
        )
        .await;
        assert_eq!(rst2, StatusCode::OK);
        assert_eq!(rb2["idempotent_replay"], true);
        assert_eq!(rb2["prev_up_bytes"], 100);
        assert_eq!(
            state.db.find_user_by_id(uid).unwrap().unwrap().used_bytes(),
            55
        );

        // Relative renew with same key extends ONLY once
        let (rn1, _, rnb1) = send_json(
            app.clone(),
            "POST",
            &format!("/api/users/{}/renew", uid),
            Some(&ck),
            &[("idempotency-key", "renew-k1")],
            Some(json!({"extend_days": 30})),
        )
        .await;
        assert_eq!(rn1, StatusCode::OK);
        let exp1 = rnb1["after_expire_at"].as_i64().unwrap();

        let (rn2, _, rnb2) = send_json(
            app.clone(),
            "POST",
            &format!("/api/users/{}/renew", uid),
            Some(&ck),
            &[("idempotency-key", "renew-k1")],
            Some(json!({"extend_days": 30})),
        )
        .await;
        assert_eq!(rn2, StatusCode::OK);
        assert_eq!(rnb2["idempotent_replay"], true);
        assert_eq!(
            state.db.find_user_by_id(uid).unwrap().unwrap().expire_at,
            exp1
        );
    }

    #[tokio::test]
    async fn test_b12_health_capabilities_openapi_operations_and_unified_errors() {
        let state = make_test_state("");
        let app = build_admin_router(state.clone());
        let ck = make_session_cookie(&state.db);

        // Public health probes
        let (st_l, hdr_l, live) = send_json(app.clone(), "GET", "/api/health/live", None, &[], None).await;
        assert_eq!(st_l, StatusCode::OK);
        assert_eq!(live["status"], "alive");
        assert_eq!(hdr_l.get("cache-control").unwrap(), "no-store");

        let (st_r, _, ready) = send_json(app.clone(), "GET", "/api/health/ready", None, &[], None).await;
        assert_eq!(st_r, StatusCode::OK);
        assert_eq!(ready["status"], "ready");

        // When recovery not completed -> 503 NOT_READY
        state.coordinator.set_recovery_completed(false);
        let (st_nr, _, nr) = send_json(app.clone(), "GET", "/api/health/ready", None, &[], None).await;
        assert_eq!(st_nr, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(nr["code"], "NOT_READY");
        state.coordinator.set_recovery_completed(true);

        // Capabilities, collectors, reconciliation, openapi
        let (st_cap, _, cap) = send_json(app.clone(), "GET", "/api/capabilities", Some(&ck), &[], None).await;
        assert_eq!(st_cap, StatusCode::OK);
        assert_eq!(cap["api_version"], "0.3.0");
        assert!(cap["subscription_formats"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["format"] == "shadowrocket" && f["verification_status"] == "unverified"));

        let (st_col, _, col) = send_json(app.clone(), "GET", "/api/collectors/status", Some(&ck), &[], None).await;
        assert_eq!(st_col, StatusCode::OK);
        assert_eq!(col["sources"].as_array().unwrap().len(), 4);

        let (st_rec, _, rec) = send_json(app.clone(), "GET", "/api/stats/reconciliation", Some(&ck), &[], None).await;
        assert_eq!(st_rec, StatusCode::OK);
        assert!(rec.get("cycle_usage").is_some());
        assert!(rec.get("lifetime_usage").is_some());
        assert!(rec.get("host_nic_usage").is_some());
        assert!(rec.get("legacy_unattributed").is_some());

        let (st_oa, _, oa) = send_json(app.clone(), "GET", "/api/openapi.json", Some(&ck), &[], None).await;
        assert_eq!(st_oa, StatusCode::OK);
        assert_eq!(oa["openapi"], "3.1.0");

        // Unified framework errors: invalid JSON (400), 404, 405, 413 -> ALL JSON with code/message/request_id + no-store!
        let bad_json_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/users")
                    .header("content-type", "application/json")
                    .header("cookie", &ck)
                    .body(Body::from("{invalid json"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_json_res.status(), StatusCode::BAD_REQUEST);
        assert_eq!(bad_json_res.headers().get("cache-control").unwrap(), "no-store");
        let bj: Value =
            serde_json::from_slice(&bad_json_res.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(bj["code"], "INVALID_JSON");
        assert!(bj["request_id"].as_str().is_some());

        let (st_404, hdr_404, b_404) =
            send_json(app.clone(), "GET", "/api/does-not-exist", Some(&ck), &[], None).await;
        assert_eq!(st_404, StatusCode::NOT_FOUND);
        assert_eq!(b_404["code"], "NOT_FOUND");
        assert_eq!(hdr_404.get("cache-control").unwrap(), "no-store");

        let (st_405, hdr_405, b_405) =
            send_json(app.clone(), "DELETE", "/api/health/live", Some(&ck), &[], None).await;
        assert_eq!(st_405, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(b_405["code"], "METHOD_NOT_ALLOWED");
        assert_eq!(hdr_405.get("cache-control").unwrap(), "no-store");

        let big_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/users")
                    .header("content-type", "application/json")
                    .header("cookie", &ck)
                    .body(Body::from("x".repeat(600 * 1024)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(big_res.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(big_res.headers().get("cache-control").unwrap(), "no-store");
        let bp: Value =
            serde_json::from_slice(&big_res.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(bp["code"], "PAYLOAD_TOO_LARGE");

        // Operations list + cancel state machine
        let now = Utc::now().timestamp();
        state
            .db
            .create_operation(&OperationRecord {
                id: "op_test_cancel".into(),
                kind: "config_apply".into(),
                status: "queued".into(),
                phase: "queued".into(),
                actor: "admin".into(),
                request_id: "req-1".into(),
                idempotency_key: String::new(),
                desired_revision: 1,
                applied_revision: 0,
                target_summary: "test".into(),
                journal_path: String::new(),
                payload_json: "{}".into(),
                result_json: "{}".into(),
                error_code: String::new(),
                error_message: String::new(),
                created_at: now,
                updated_at: now,
                finished_at: 0,
                version: 1,
            })
            .unwrap();
        let (op_c, _, op_cb) = send_json(
            app.clone(),
            "POST",
            "/api/operations/op_test_cancel/cancel",
            Some(&ck),
            &[],
            Some(json!({"version": 1})),
        )
        .await;
        assert_eq!(op_c, StatusCode::OK);
        assert_eq!(op_cb["operation_status"], "cancelled");

        // Cancelling already cancelled op -> 409 INVALID_OPERATION_STATE
        let (op_c2, _, op_cb2) = send_json(
            app.clone(),
            "POST",
            "/api/operations/op_test_cancel/cancel",
            Some(&ck),
            &[],
            None,
        )
        .await;
        assert_eq!(op_c2, StatusCode::CONFLICT);
        assert_eq!(op_cb2["code"], "INVALID_OPERATION_STATE");
    }

    #[tokio::test]
    async fn test_b05_maintenance_barrier_blocks_writes_with_423() {
        let state = make_test_state("");
        let app = build_admin_router(state.clone());
        let ck = make_session_cookie(&state.db);

        let barrier = state.coordinator.acquire().await;
        let (st, _, body) = send_json(
            app.clone(),
            "POST",
            "/api/users",
            Some(&ck),
            &[],
            Some(json!({"name": "blocked-user", "quota_bytes": 100})),
        )
        .await;
        assert_eq!(st, StatusCode::LOCKED);
        assert_eq!(body["code"], "MAINTENANCE_ACTIVE");
        drop(barrier);

        let (st2, _, _) = send_json(
            app.clone(),
            "POST",
            "/api/users",
            Some(&ck),
            &[],
            Some(json!({"name": "allowed-user", "quota_bytes": 100})),
        )
        .await;
        assert_eq!(st2, StatusCode::CREATED);
    }

    /// Supervisor Check 003 / B14 anti-bypass regression test:
    /// Construct known synthetic secrets and assert NO standard read-only endpoint leaks ANY of them
    /// with only a normal session cookie, while scoped X-Reauth-Token grants controlled reveal and
    /// `PUT /api/inbounds/:id` preserves redacted `private_key` / `stats_secret`.
    #[tokio::test]
    async fn test_b14_readonly_endpoints_never_leak_secrets_without_reauth() {
        let state = make_test_state("");
        let app = build_admin_router(state.clone());
        let ck = make_session_cookie(&state.db);

        let synth_vless_uuid = "99999999-aaaa-4bbb-8ccc-dddddddddddd";
        let synth_hy2_pass = "SynthHy2SecretPass987654";
        let synth_user_token = "synth_user_sub_tok_888888";
        let synth_client_vless_uuid = "88888888-1111-4222-8333-444444444444";
        let synth_client_token = "synth_client_sub_tok_7777";
        let synth_reality_priv = "SYNTH_REALITY_PRIVATE_KEY_ABCDEF123456";
        let synth_hy2_stats_secret = "SYNTH_HY2_STATS_SECRET_XYZ987";

        let all_secrets = [
            synth_vless_uuid,
            synth_hy2_pass,
            synth_user_token,
            synth_client_vless_uuid,
            synth_client_token,
            synth_reality_priv,
            synth_hy2_stats_secret,
        ];

        let vless_ib = state
            .db
            .create_inbound(&Inbound {
                id: 0,
                tag: "in-vless-sec".into(),
                remark: "VLESS-SEC".into(),
                protocol: "vless-reality".into(),
                listen: "0.0.0.0".into(),
                port: 443,
                enabled: true,
                settings_json: json!({
                    "dest": "127.0.0.1:45153",
                    "server_name": "example.com",
                    "private_key": synth_reality_priv,
                    "public_key": "public_key_non_secret",
                    "short_ids": ["1234"]
                })
                .to_string(),
                total_up: 0,
                total_down: 0,
                version: 1,
            })
            .unwrap();
        let hy2_ib = state
            .db
            .create_inbound(&Inbound {
                id: 0,
                tag: "in-hy2-sec".into(),
                remark: "HY2-SEC".into(),
                protocol: "hysteria2".into(),
                listen: "0.0.0.0".into(),
                port: 443,
                enabled: true,
                settings_json: json!({
                    "server_name": "example.com",
                    "stats_secret": synth_hy2_stats_secret
                })
                .to_string(),
                total_up: 0,
                total_down: 0,
                version: 1,
            })
            .unwrap();

        let (cu_st, _, cu_b) = send_json(
            app.clone(),
            "POST",
            "/api/users",
            Some(&ck),
            &[],
            Some(json!({
                "name": "sec-user",
                "sub_token": synth_user_token,
                "vless_uuid": synth_vless_uuid,
                "hy2_password": synth_hy2_pass,
                "quota_bytes": 100000,
                "inbound_ids": [vless_ib, hy2_ib]
            })),
        )
        .await;
        assert_eq!(cu_st, StatusCode::CREATED);
        let uid = cu_b["id"].as_i64().unwrap();

        let (cc_st, _, cc_b) = send_json(
            app.clone(),
            "POST",
            &format!("/api/users/{}/clients", uid),
            Some(&ck),
            &[],
            Some(json!({
                "name": "sec-client",
                "protocol": "vless-reality",
                "vless_uuid": synth_client_vless_uuid,
                "sub_token": synth_client_token,
                "inbound_ids": [vless_ib]
            })),
        )
        .await;
        assert_eq!(cc_st, StatusCode::CREATED);
        let cid = cc_b["client_id"].as_i64().unwrap();

        let readonly_paths = vec![
            "/api/overview".to_string(),
            "/api/inbounds".to_string(),
            "/api/users".to_string(),
            format!("/api/users/{}/clients", uid),
            format!("/api/clients/{}", cid),
            format!("/api/subscriptions/preview/{}?format=mihomo", uid),
            format!("/api/subscriptions/preview/{}?format=raw", uid),
            format!("/api/subscriptions/clients/{}/preview?format=mihomo", cid),
            format!("/api/subscriptions/clients/{}/preview?format=raw", cid),
            "/api/config-versions".to_string(),
            "/api/operations".to_string(),
            "/api/logs".to_string(),
            "/api/backup/export".to_string(),
        ];

        for path in &readonly_paths {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri(path)
                        .header("cookie", &ck)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let st = res.status();
            let raw_bytes = res.into_body().collect().await.unwrap().to_bytes();
            let raw_text = String::from_utf8_lossy(&raw_bytes);

            if path == "/api/backup/export" {
                assert_eq!(st, StatusCode::FORBIDDEN, "export must deny without reauth");
            }
            for secret in &all_secrets {
                assert!(
                    !raw_text.contains(secret),
                    "B14 LEAK on {} (status={}): response contained secret '{}'",
                    path,
                    st,
                    secret
                );
            }
            // For raw base64 previews, decode base64 and assert no secret inside decoded payload either!
            if path.contains("format=raw") && st == StatusCode::OK {
                if let Ok(v) = serde_json::from_str::<Value>(&raw_text) {
                    assert_eq!(v["secrets_redacted"], true);
                    if let Some(b64) = v["content"].as_str() {
                        use base64::Engine as _;
                        let decoded = base64::engine::general_purpose::STANDARD
                            .decode(b64.trim())
                            .unwrap();
                        let dec_str = String::from_utf8_lossy(&decoded);
                        for secret in &all_secrets {
                            assert!(
                                !dec_str.contains(secret),
                                "B14 BASE64 LEAK on {}: decoded preview contained '{}'",
                                path,
                                secret
                            );
                        }
                    }
                }
            }
        }

        // Verify scoped X-Reauth-Token grants raw preview and inbound reveal
        let prev_tok = mint_reauth(
            &app,
            &ck,
            "preview_client_subscription_raw",
            &cid.to_string(),
            &json!({"format": "mihomo"}),
            "",
        )
        .await;
        let (pv_ok, _, pv_val) = send_json(
            app.clone(),
            "GET",
            &format!("/api/subscriptions/clients/{}/preview?format=mihomo", cid),
            Some(&ck),
            &[("x-reauth-token", &prev_tok)],
            None,
        )
        .await;
        assert_eq!(pv_ok, StatusCode::OK);
        assert_eq!(pv_val["secrets_redacted"], false);
        assert!(pv_val["content"]
            .as_str()
            .unwrap()
            .contains(synth_client_vless_uuid));

        // Verify PUT /api/inbounds/:id preserves private_key when `[REDACTED]` is sent back
        let (upd_st, _, _) = send_json(
            app.clone(),
            "PUT",
            &format!("/api/inbounds/{}", vless_ib),
            Some(&ck),
            &[],
            Some(json!({
                "tag": "in-vless-sec",
                "remark": "VLESS-SEC-RENAMED",
                "protocol": "vless-reality",
                "listen": "0.0.0.0",
                "port": 443,
                "enabled": true,
                "version": 1,
                "settings": {
                    "dest": "127.0.0.1:45153",
                    "server_name": "example.com",
                    "private_key": "[REDACTED]",
                    "public_key": "public_key_non_secret",
                    "short_ids": ["1234"]
                }
            })),
        )
        .await;
        assert_eq!(upd_st, StatusCode::OK);
        let ib_after = state.db.find_inbound_by_id(vless_ib).unwrap().unwrap();
        assert!(ib_after.settings_json.contains(synth_reality_priv));

        // Verify POST /api/inbounds/:id/reveal-secrets requires reauth and reveals real key
        let (ib_no, _, _) = send_json(
            app.clone(),
            "POST",
            &format!("/api/inbounds/{}/reveal-secrets", vless_ib),
            Some(&ck),
            &[],
            Some(json!({})),
        )
        .await;
        assert_eq!(ib_no, StatusCode::FORBIDDEN);
        let ib_tok = mint_reauth(
            &app,
            &ck,
            "reveal_inbound_secrets",
            &vless_ib.to_string(),
            &json!({}),
            "",
        )
        .await;
        let (ib_ok, _, ib_rev) = send_json(
            app.clone(),
            "POST",
            &format!("/api/inbounds/{}/reveal-secrets", vless_ib),
            Some(&ck),
            &[("x-reauth-token", &ib_tok)],
            Some(json!({})),
        )
        .await;
        assert_eq!(ib_ok, StatusCode::OK);
        assert_eq!(ib_rev["settings"]["private_key"], synth_reality_priv);
    }

    #[tokio::test]
    async fn test_supervisor_check_004_idempotency_post_commit_apply_failure_and_crash_recovery() {
        let tmp_dir = std::env::temp_dir().join(format!("np_sc004_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let db_path = tmp_dir.join("nodepulse.db");

        let make_state_on_db = |dry_run: bool| -> AdminState {
            let db = Database::open(db_path.to_str().unwrap()).unwrap();
            let mut cfg = AppConfig::default();
            cfg.dry_run = dry_run;
            cfg.data_dir = tmp_dir.to_string_lossy().into_owned();
            cfg.xray_config_path = tmp_dir.join("xray-config.json").to_string_lossy().into_owned();
            cfg.hysteria_config_path = tmp_dir.join("hy2-config.yaml").to_string_lossy().into_owned();
            if !dry_run {
                // Nonexistent xray binary forces apply_from_db to fail deterministically
                // AFTER the business DB transaction commits (never touches real systemd).
                cfg.xray_bin = tmp_dir.join("nonexistent-xray-bin").to_string_lossy().into_owned();
            }
            let _ = db.set_setting("admin_username", "admin");
            let _ = db.set_setting(
                "admin_password_hash",
                &hash_password("TestPass12345").unwrap(),
            );
            AdminState {
                cfg: Arc::new(cfg),
                db,
                telemetry: LiveTelemetry::default(),
                limiter: LoginRateLimiter::default(),
                coordinator: ApplyCoordinator::default(),
            }
        };

        // Bootstrap state (dry_run=true) to seed an enabled VLESS inbound and user
        let seed_state = make_state_on_db(true);
        let seed_app = build_admin_router(seed_state.clone());
        let ck = make_session_cookie(&seed_state.db);

        let vless_ib = seed_state
            .db
            .create_inbound(&Inbound {
                id: 0,
                tag: "in-vless-sc004".into(),
                remark: "VLESS".into(),
                protocol: "vless-reality".into(),
                listen: "0.0.0.0".into(),
                port: 443,
                enabled: true,
                settings_json: json!({
                    "dest": "127.0.0.1:45153",
                    "server_name": "example.com",
                    "private_key": "k_priv_sc004",
                    "public_key": "k_pub_sc004",
                    "short_ids": ["1234"]
                })
                .to_string(),
                total_up: 0,
                total_down: 0,
                version: 1,
            })
            .unwrap();

        let now = Utc::now().timestamp();
        let initial_expire = now + 10 * 86_400;
        let (cr_st, _, cr_body) = send_json(
            seed_app.clone(),
            "POST",
            "/api/users",
            Some(&ck),
            &[("idempotency-key", "idem-create-sc004")],
            Some(json!({
                "name": "sc004-user",
                "quota_bytes": 10_000_000,
                "expire_at": initial_expire,
                "inbound_ids": [vless_ib]
            })),
        )
        .await;
        assert_eq!(cr_st, StatusCode::CREATED, "create user failed: {:?}", cr_body);
        let uid = cr_body["id"].as_i64().unwrap();

        // Seed 5000 up / 8000 down bytes on the user
        seed_state
            .db
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE users SET up_bytes = 5000, down_bytes = 8000 WHERE id = ?1",
                    rusqlite::params![uid],
                )
                .map_err(|e| e.to_string())?;
                Ok(())
            })
            .unwrap();

        // --- Scenario 1: Reset commits -> apply fails -> 55 new bytes arrive -> same key retry ---
        let failing_state = make_state_on_db(false);
        let failing_app = build_admin_router(failing_state.clone());
        let rev_before_reset = failing_state.db.get_desired_revision().unwrap();

        let (rst_fail_st, _, rst_fail_body) = send_json(
            failing_app.clone(),
            "POST",
            &format!("/api/users/{}/reset-traffic", uid),
            Some(&ck),
            &[("idempotency-key", "idem-reset-sc004")],
            None,
        )
        .await;
        assert_eq!(
            rst_fail_st,
            StatusCode::INTERNAL_SERVER_ERROR,
            "expected apply failure 500, got {:?}",
            rst_fail_body
        );
        // Desired revision bumped EXACTLY ONCE (not double-bumped)
        let rev_after_reset = failing_state.db.get_desired_revision().unwrap();
        assert_eq!(
            rev_after_reset,
            rev_before_reset + 1,
            "reset_user_traffic must bump desired_revision exactly once"
        );
        // DB traffic is already zeroed, and idempotency_records is `pending_apply` (NOT deleted!)
        let u_zero = failing_state.db.find_user_by_id(uid).unwrap().unwrap();
        assert_eq!(u_zero.up_bytes, 0);
        assert_eq!(u_zero.down_bytes, 0);
        let idem_state: String = failing_state
            .db
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT state FROM idempotency_records WHERE idem_key = 'idem-reset-sc004'",
                    [],
                    |r| r.get(0),
                )
                .map_err(|e| e.to_string())
            })
            .unwrap();
        assert_eq!(idem_state, "pending_apply");

        // Now 55 new bytes arrive (20 up + 35 down) BEFORE the client retries!
        failing_state
            .db
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE users SET up_bytes = 20, down_bytes = 35 WHERE id = ?1",
                    rusqlite::params![uid],
                )
                .map_err(|e| e.to_string())?;
                Ok(())
            })
            .unwrap();

        // Retry with SAME Idempotency-Key once apply runtime is healthy
        let recovered_state = make_state_on_db(true);
        let recovered_app = build_admin_router(recovered_state.clone());
        let (rst_retry_st, _, rst_retry_body) = send_json(
            recovered_app.clone(),
            "POST",
            &format!("/api/users/{}/reset-traffic", uid),
            Some(&ck),
            &[("idempotency-key", "idem-reset-sc004")],
            None,
        )
        .await;
        assert_eq!(
            rst_retry_st,
            StatusCode::OK,
            "retry apply should succeed: {:?}",
            rst_retry_body
        );
        assert_eq!(rst_retry_body["idempotent_apply_retry"], true);
        assert_eq!(rst_retry_body["prev_up_bytes"], 5000);
        assert_eq!(rst_retry_body["prev_down_bytes"], 8000);
        // CRITICAL: The 55 new bytes MUST NOT be swallowed!
        let u_after_retry = recovered_state.db.find_user_by_id(uid).unwrap().unwrap();
        assert_eq!(u_after_retry.up_bytes, 20);
        assert_eq!(u_after_retry.down_bytes, 35);
        assert_eq!(u_after_retry.up_bytes + u_after_retry.down_bytes, 55);

        // Third call replays completed response without touching traffic
        let (rst_replay_st, _, rst_replay_body) = send_json(
            recovered_app.clone(),
            "POST",
            &format!("/api/users/{}/reset-traffic", uid),
            Some(&ck),
            &[("idempotency-key", "idem-reset-sc004")],
            None,
        )
        .await;
        assert_eq!(rst_replay_st, StatusCode::OK);
        assert_eq!(rst_replay_body["idempotent_replay"], true);
        let u_after_replay = recovered_state.db.find_user_by_id(uid).unwrap().unwrap();
        assert_eq!(u_after_replay.up_bytes + u_after_replay.down_bytes, 55);

        // --- Scenario 2: Relative renew (+30d) commits -> apply fails -> same key retry extends ONCE ---
        let rev_before_renew = failing_state.db.get_desired_revision().unwrap();
        let (rnw_fail_st, _, rnw_fail_body) = send_json(
            failing_app.clone(),
            "POST",
            &format!("/api/users/{}/renew", uid),
            Some(&ck),
            &[("idempotency-key", "idem-renew-sc004")],
            Some(json!({"extend_days": 30})),
        )
        .await;
        assert_eq!(
            rnw_fail_st,
            StatusCode::INTERNAL_SERVER_ERROR,
            "expected renew apply failure 500: {:?}",
            rnw_fail_body
        );
        assert_eq!(
            failing_state.db.get_desired_revision().unwrap(),
            rev_before_renew + 1,
            "renew_user must bump desired_revision exactly once"
        );
        let expected_expire = initial_expire + 30 * 86_400;
        let u_rnw_1 = failing_state.db.find_user_by_id(uid).unwrap().unwrap();
        assert_eq!(u_rnw_1.expire_at, expected_expire);

        let (rnw_retry_st, _, rnw_retry_body) = send_json(
            recovered_app.clone(),
            "POST",
            &format!("/api/users/{}/renew", uid),
            Some(&ck),
            &[("idempotency-key", "idem-renew-sc004")],
            Some(json!({"extend_days": 30})),
        )
        .await;
        assert_eq!(
            rnw_retry_st,
            StatusCode::OK,
            "renew retry should succeed: {:?}",
            rnw_retry_body
        );
        assert_eq!(rnw_retry_body["idempotent_apply_retry"], true);
        let u_rnw_2 = recovered_state.db.find_user_by_id(uid).unwrap().unwrap();
        assert_eq!(
            u_rnw_2.expire_at, expected_expire,
            "relative renew must NOT double-extend on retry after apply failure"
        );

        // --- Scenario 3: Process crash after DB commit + stale pre-commit cleanup on restart ---
        // Simulate a pre-commit crash record (`in_progress`) and a post-commit crash (`pending_apply`)
        let req_hash_crash = canonical_json_hash(&json!({"user_id": uid}));
        recovered_state
            .db
            .claim_idempotency(
                "admin",
                "reset_user_traffic",
                &uid.to_string(),
                "idem-precommit-crash",
                &req_hash_crash,
                "op_precrash",
                now,
                7 * 86_400,
            )
            .unwrap();
        recovered_state
            .db
            .claim_idempotency(
                "admin",
                "reset_user_traffic",
                &uid.to_string(),
                "idem-postcommit-crash",
                &req_hash_crash,
                "op_postcrash",
                now,
                7 * 86_400,
            )
            .unwrap();
        recovered_state
            .db
            .reset_user_traffic_atomic(
                uid,
                Some(crate::db::IdemTxMeta {
                    actor: "admin",
                    action: "reset_user_traffic",
                    object_id: &uid.to_string(),
                    idem_key: "idem-postcommit-crash",
                    operation_id: "op_postcrash",
                    success_status: 200,
                }),
                "admin",
                "req_postcrash",
            )
            .unwrap();
        // Process crashes here BEFORE apply_from_db runs!
        // On restart, reopen DB, run startup cleanup, and accrue 77 new bytes before retry.
        let restarted_state = make_state_on_db(true);
        let cleaned = restarted_state
            .db
            .cleanup_stale_in_progress_idempotency()
            .unwrap();
        assert_eq!(cleaned, 1, "stale pre-commit in_progress slot must be cleaned");
        restarted_state
            .db
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE users SET up_bytes = 30, down_bytes = 47 WHERE id = ?1",
                    rusqlite::params![uid],
                )
                .map_err(|e| e.to_string())?;
                Ok(())
            })
            .unwrap();

        let restarted_app = build_admin_router(restarted_state.clone());
        let (cr_retry_st, _, cr_retry_body) = send_json(
            restarted_app,
            "POST",
            &format!("/api/users/{}/reset-traffic", uid),
            Some(&ck),
            &[("idempotency-key", "idem-postcommit-crash")],
            None,
        )
        .await;
        assert_eq!(cr_retry_st, StatusCode::OK, "post-commit crash retry failed: {:?}", cr_retry_body);
        assert_eq!(cr_retry_body["idempotent_apply_retry"], true);
        let u_postcrash = restarted_state.db.find_user_by_id(uid).unwrap().unwrap();
        assert_eq!(
            u_postcrash.up_bytes + u_postcrash.down_bytes,
            77,
            "post-commit crash retry must NOT re-zero newly accrued 77 bytes"
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn test_supervisor_check_004b_all_client_and_user_writes_single_tx_idem() {
        let tmp_dir = std::env::temp_dir().join(format!("np_sc004b_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let db_path = tmp_dir.join("nodepulse.db");

        let make_state_on_db = |dry_run: bool| -> AdminState {
            let db = Database::open(db_path.to_str().unwrap()).unwrap();
            let mut cfg = AppConfig::default();
            cfg.dry_run = dry_run;
            cfg.data_dir = tmp_dir.to_string_lossy().into_owned();
            cfg.xray_config_path = tmp_dir.join("xray-config.json").to_string_lossy().into_owned();
            cfg.hysteria_config_path = tmp_dir.join("hy2-config.yaml").to_string_lossy().into_owned();
            if !dry_run {
                cfg.xray_bin = tmp_dir.join("nonexistent-xray-bin").to_string_lossy().into_owned();
            }
            let _ = db.set_setting("admin_username", "admin");
            let _ = db.set_setting(
                "admin_password_hash",
                &hash_password("TestPass12345").unwrap(),
            );
            AdminState {
                cfg: Arc::new(cfg),
                db,
                telemetry: LiveTelemetry::default(),
                limiter: LoginRateLimiter::default(),
                coordinator: ApplyCoordinator::default(),
            }
        };

        let seed_state = make_state_on_db(true);
        let ck = make_session_cookie(&seed_state.db);
        let vless_ib = seed_state
            .db
            .create_inbound(&Inbound {
                id: 0,
                tag: "in-vless-sc004b".into(),
                remark: "VLESS".into(),
                protocol: "vless-reality".into(),
                listen: "0.0.0.0".into(),
                port: 443,
                enabled: true,
                settings_json: json!({
                    "dest": "127.0.0.1:45153",
                    "server_name": "example.com",
                    "private_key": "k_priv_sc004b",
                    "public_key": "k_pub_sc004b",
                    "short_ids": ["1234"]
                })
                .to_string(),
                total_up: 0,
                total_down: 0,
                version: 1,
            })
            .unwrap();

        // 1. create_user single-tx: apply fails -> restart cleanup -> retry returns SAME user_id (no duplicate / name conflict!)
        let failing_state = make_state_on_db(false);
        let failing_app = build_admin_router(failing_state.clone());
        let (cu_fail_st, _, _) = send_json(
            failing_app.clone(),
            "POST",
            "/api/users",
            Some(&ck),
            &[("idempotency-key", "idem-cu-004b")],
            Some(json!({
                "name": "sc004b-owner",
                "quota_bytes": 100000,
                "inbound_ids": [vless_ib]
            })),
        )
        .await;
        assert_eq!(cu_fail_st, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(failing_state.db.list_users().unwrap().len(), 1);
        let owner_id = failing_state.db.list_users().unwrap()[0].id;
        // Simulate restart cleanup (must NOT delete committed pending_apply!)
        assert_eq!(failing_state.db.cleanup_stale_in_progress_idempotency().unwrap(), 0);

        let recovered_state = make_state_on_db(true);
        let recovered_app = build_admin_router(recovered_state.clone());
        let (cu_ok_st, _, cu_ok_body) = send_json(
            recovered_app.clone(),
            "POST",
            "/api/users",
            Some(&ck),
            &[("idempotency-key", "idem-cu-004b")],
            Some(json!({
                "name": "sc004b-owner",
                "quota_bytes": 100000,
                "inbound_ids": [vless_ib]
            })),
        )
        .await;
        assert_eq!(cu_ok_st, StatusCode::CREATED, "create_user retry failed: {:?}", cu_ok_body);
        assert_eq!(cu_ok_body["id"], owner_id);
        assert_eq!(cu_ok_body["idempotent_apply_retry"], true);
        assert_eq!(recovered_state.db.list_users().unwrap().len(), 1);

        // 2. create_client single-tx: apply fails -> restart cleanup -> retry MUST NOT create a 2nd client with same name!
        let clients_before = failing_state.db.list_clients_for_user(owner_id, false).unwrap().len();
        let (cc_fail_st, _, _) = send_json(
            failing_app.clone(),
            "POST",
            &format!("/api/users/{}/clients", owner_id),
            Some(&ck),
            &[("idempotency-key", "idem-cc-004b")],
            Some(json!({
                "name": "iphone-dup-guard",
                "protocol": "vless-reality",
                "inbound_ids": [vless_ib]
            })),
        )
        .await;
        assert_eq!(cc_fail_st, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(failing_state.db.cleanup_stale_in_progress_idempotency().unwrap(), 0);
        let clients_after_fail = failing_state.db.list_clients_for_user(owner_id, false).unwrap();
        assert_eq!(clients_after_fail.len(), clients_before + 1);
        let created_cid = clients_after_fail
            .iter()
            .find(|c| c.name == "iphone-dup-guard")
            .unwrap()
            .id;

        let (cc_ok_st, _, cc_ok_body) = send_json(
            recovered_app.clone(),
            "POST",
            &format!("/api/users/{}/clients", owner_id),
            Some(&ck),
            &[("idempotency-key", "idem-cc-004b")],
            Some(json!({
                "name": "iphone-dup-guard",
                "protocol": "vless-reality",
                "inbound_ids": [vless_ib]
            })),
        )
        .await;
        assert_eq!(cc_ok_st, StatusCode::CREATED, "create_client retry failed: {:?}", cc_ok_body);
        assert_eq!(cc_ok_body["id"], created_cid);
        assert_eq!(cc_ok_body["idempotent_apply_retry"], true);
        assert_eq!(
            recovered_state.db.list_clients_for_user(owner_id, false).unwrap().len(),
            clients_before + 1,
            "create_client retry must NOT create a duplicate client!"
        );

        // 3. rotate_client_credentials single-tx: apply fails -> restart cleanup -> retry MUST NOT rotate a 2nd time!
        let (rc_fail_st, _, _) = send_json(
            failing_app.clone(),
            "POST",
            &format!("/api/clients/{}/rotate-credentials", created_cid),
            Some(&ck),
            &[("idempotency-key", "idem-rc-004b")],
            Some(json!({})),
        )
        .await;
        assert_eq!(rc_fail_st, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(failing_state.db.cleanup_stale_in_progress_idempotency().unwrap(), 0);
        let c_rot1 = failing_state.db.find_client_by_id(created_cid).unwrap().unwrap();
        assert_eq!(c_rot1.cred_version, 2);

        let (rc_ok_st, _, rc_ok_body) = send_json(
            recovered_app.clone(),
            "POST",
            &format!("/api/clients/{}/rotate-credentials", created_cid),
            Some(&ck),
            &[("idempotency-key", "idem-rc-004b")],
            Some(json!({})),
        )
        .await;
        assert_eq!(rc_ok_st, StatusCode::OK, "rotate_client_credentials retry failed: {:?}", rc_ok_body);
        assert_eq!(rc_ok_body["cred_version"], 2);
        assert_eq!(rc_ok_body["idempotent_apply_retry"], true);
        let c_rot2 = recovered_state.db.find_client_by_id(created_cid).unwrap().unwrap();
        assert_eq!(c_rot2.cred_version, 2, "must NOT rotate a second time to cred_version 3");
        assert_eq!(c_rot2.vless_uuid, c_rot1.vless_uuid, "UUID must remain identical on retry");

        // 4. Idempotency transition failure MUST roll back the entire business transaction!
        let missing_meta = crate::db::IdemTxMeta {
            actor: "admin",
            action: "create_client",
            object_id: &owner_id.to_string(),
            idem_key: "nonexistent-unclaimed-key",
            operation_id: "op_missing",
            success_status: 201,
        };
        let cnt_before_rb = recovered_state.db.list_clients_for_user(owner_id, false).unwrap().len();
        let rb_create = recovered_state.db.create_client_with_inbounds_atomic_idem(
            owner_id,
            "should-rollback-client",
            "vless-reality",
            None,
            None,
            None,
            None,
            true,
            0,
            "",
            &[vless_ib],
            Some(missing_meta),
            "admin",
            "req_rb_1",
        );
        assert!(rb_create.is_err(), "missing idempotency slot must fail & roll back create_client");
        assert_eq!(
            recovered_state.db.list_clients_for_user(owner_id, false).unwrap().len(),
            cnt_before_rb,
            "rolled-back create_client must leave zero client rows"
        );

        let rb_rot = recovered_state.db.rotate_client_credentials_atomic_idem(
            created_cid,
            None,
            Some(crate::db::IdemTxMeta {
                actor: "admin",
                action: "rotate_client_credentials",
                object_id: &created_cid.to_string(),
                idem_key: "nonexistent-unclaimed-key",
                operation_id: "op_missing_rot",
                success_status: 200,
            }),
            "admin",
            "req_rb_2",
        );
        assert!(rb_rot.is_err(), "missing idempotency slot must fail & roll back rotation");
        let c_after_rb = recovered_state.db.find_client_by_id(created_cid).unwrap().unwrap();
        assert_eq!(c_after_rb.cred_version, 2, "rolled-back rotation must not bump cred_version");
        assert_eq!(c_after_rb.vless_uuid, c_rot1.vless_uuid);

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_mime_for_asset_path_coverage() {
        assert_eq!(
            embedded_dist::mime_for_asset_path("index-abc.js"),
            "application/javascript; charset=utf-8"
        );
        assert_eq!(
            embedded_dist::mime_for_asset_path("chunk.MJS"),
            "application/javascript; charset=utf-8"
        );
        assert_eq!(
            embedded_dist::mime_for_asset_path("style-123.css"),
            "text/css; charset=utf-8"
        );
        assert_eq!(embedded_dist::mime_for_asset_path("icon.svg"), "image/svg+xml");
        assert_eq!(embedded_dist::mime_for_asset_path("logo.png"), "image/png");
        assert_eq!(embedded_dist::mime_for_asset_path("favicon.ico"), "image/x-icon");
        assert_eq!(embedded_dist::mime_for_asset_path("font.woff2"), "font/woff2");
        assert_eq!(
            embedded_dist::mime_for_asset_path("manifest.json"),
            "application/json; charset=utf-8"
        );
        assert_eq!(
            embedded_dist::mime_for_asset_path("unknown.bin"),
            "application/octet-stream"
        );
    }

    #[tokio::test]
    async fn test_embedded_dist_assets_legacy_rollback_and_base_paths() {
        assert!(!embedded_dist::DIST_ASSET_PATHS.is_empty());
        assert!(DIST_INDEX_HTML.contains("__BASE_PATH__/assets/"));
        assert!(DIST_INDEX_HTML.contains("window.__NP_BASE__"));

        let js_asset = embedded_dist::DIST_ASSET_PATHS
            .iter()
            .find(|p| p.ends_with(".js"))
            .expect("expected embedded .js asset in web/dist/assets");
        let css_asset = embedded_dist::DIST_ASSET_PATHS
            .iter()
            .find(|p| p.ends_with(".css"))
            .expect("expected embedded .css asset in web/dist/assets");

        // 1. Hidden prefix `/np-secret42`
        let prefixed = make_test_router("/np-secret42");

        for root_blocked in ["/", &format!("/assets/{}", js_asset), "/legacy", "/legacy/"] {
            let res = prefixed
                .clone()
                .oneshot(Request::builder().uri(root_blocked).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::NOT_FOUND, "must 404 at {}", root_blocked);
        }

        for entry in ["/np-secret42", "/np-secret42/"] {
            let res = prefixed
                .clone()
                .oneshot(Request::builder().uri(entry).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK);
            assert_eq!(res.headers().get("cache-control").unwrap(), "no-store");
            assert_eq!(res.headers().get("x-content-type-options").unwrap(), "nosniff");
            assert_eq!(res.headers().get("x-frame-options").unwrap(), "DENY");
            let ct = res.headers().get("content-type").unwrap().to_str().unwrap();
            assert!(ct.starts_with("text/html"), "unexpected content-type: {}", ct);
            let bytes = res.into_body().collect().await.unwrap().to_bytes();
            let text = String::from_utf8_lossy(&bytes);
            assert!(text.contains(&format!("/np-secret42/assets/{}", js_asset)));
            assert!(text.contains(&format!("/np-secret42/assets/{}", css_asset)));
            assert!(text.contains("const RAW_BASE = \"/np-secret42\";"));
            assert!(!text.contains("__BASE_PATH__"));
        }

        let js_res = prefixed
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&format!("/np-secret42/assets/{}", js_asset))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(js_res.status(), StatusCode::OK);
        assert_eq!(
            js_res.headers().get("content-type").unwrap(),
            "application/javascript; charset=utf-8"
        );
        assert_eq!(js_res.headers().get("x-content-type-options").unwrap(), "nosniff");
        assert_eq!(
            js_res.headers().get("cache-control").unwrap(),
            "public, max-age=31536000, immutable"
        );

        let css_res = prefixed
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&format!("/np-secret42/assets/{}", css_asset))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(css_res.status(), StatusCode::OK);
        assert_eq!(
            css_res.headers().get("content-type").unwrap(),
            "text/css; charset=utf-8"
        );

        for bad_asset in [
            "/np-secret42/assets/nonexistent.js",
            "/np-secret42/assets/../index.html",
            "/np-secret42/assets/..%5Cindex.html",
        ] {
            let res = prefixed
                .clone()
                .oneshot(Request::builder().uri(bad_asset).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::NOT_FOUND, "must 404 on {}", bad_asset);
        }

        for legacy_uri in ["/np-secret42/legacy", "/np-secret42/legacy/"] {
            let res = prefixed
                .clone()
                .oneshot(Request::builder().uri(legacy_uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK);
            assert_eq!(res.headers().get("cache-control").unwrap(), "no-store");
            let bytes = res.into_body().collect().await.unwrap().to_bytes();
            let text = String::from_utf8_lossy(&bytes);
            assert!(text.contains("const RAW_BASE = \"/np-secret42\";"));
            assert!(!text.contains("__BASE_PATH__"));
            assert!(!text.contains("__ACCESS_ANALYTICS_SCRIPT__"));
        }

        // 2. Empty base path `""`
        let root_app = make_test_router("");
        let root_res = root_app
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(root_res.status(), StatusCode::OK);
        let root_body = root_res.into_body().collect().await.unwrap().to_bytes();
        let root_text = String::from_utf8_lossy(&root_body);
        assert!(root_text.contains(&format!("\"/assets/{}\"", js_asset)));
        assert!(root_text.contains("const RAW_BASE = \"\";"));
        assert!(!root_text.contains("__BASE_PATH__"));

        let root_js = root_app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&format!("/assets/{}", js_asset))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(root_js.status(), StatusCode::OK);

        for legacy_uri in ["/legacy", "/legacy/"] {
            let res = root_app
                .clone()
                .oneshot(Request::builder().uri(legacy_uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK);
            let bytes = res.into_body().collect().await.unwrap().to_bytes();
            let text = String::from_utf8_lossy(&bytes);
            assert!(text.contains("const RAW_BASE = \"\";"));
            assert!(!text.contains("__BASE_PATH__"));
        }
    }
}
