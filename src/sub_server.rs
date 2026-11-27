use axum::{
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::any,
    Router,
};
use chrono::Utc;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::config::AppConfig;
use crate::cores::{detect_public_self_ips, AppliedSnapshot};
use crate::db::{Client, Database, Inbound, User};
use crate::policy::{
    build_nodes_for_clients, detect_platform, render_nodes_subscription_with_direct_hosts,
    subscription_userinfo_header_for_client, RoutingTemplateConfig,
};

#[derive(Clone)]
pub struct SubState {
    pub cfg: Arc<AppConfig>,
    pub db: Database,
}

#[derive(Deserialize)]
struct SubQuery {
    format: Option<String>,
}

pub fn build_sub_router(state: SubState) -> Router {
    Router::new()
        .route("/", any(handle_sub))
        .route("/*path", any(handle_sub))
        .with_state(state)
}

enum SubLookupError {
    NotFound,
    Forbidden(User, Option<Client>),
    NotReady,
    StorageError,
}

struct ResolvedSubscription {
    user: User,
    scoped_client: Option<Client>,
    clients: Vec<Client>,
    effective_grants: HashMap<i64, Vec<i64>>,
    inbounds: Vec<Inbound>,
}

fn base_sub_headers() -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(
        "content-type",
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    h.insert("cache-control", HeaderValue::from_static("no-store"));
    h.insert("vary", HeaderValue::from_static("User-Agent"));
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    h.insert("profile-update-interval", HeaderValue::from_static("12"));
    h
}

/// Real-time auth + published snapshot intersection (B04 & B13.7; fixes R04):
/// 1. Authenticate token against LIVE DB FIRST (client-scoped token OR legacy user aggregate token).
///    Deleted users/clients or rotated old tokens IMMEDIATELY return 404 even if present in old snapshot.
/// 2. Check LIVE user & client active/enabled/expiry/quota state -> inactive returns 403 immediately.
/// 3. Load latest successfully APPLIED snapshot. If no applied snapshot exists yet, NEVER fall back
///    to leaking all live inbounds -> return 503 Service Unavailable (retryable).
/// 4. Compute strict intersection:
///    `scoped live active clients ∩ live client_inbounds ∩ applied snapshot clients/grants ∩ enabled inbounds in both`.
fn resolve_published_state(
    db: &Database,
    token: &str,
    now: i64,
) -> Result<ResolvedSubscription, SubLookupError> {
    // 1. Live lookup: client-scoped token first, then legacy user aggregate token.
    let live_client_opt = db
        .find_client_by_token(token)
        .map_err(|_| SubLookupError::StorageError)?;

    let (live_user, scoped_client, live_scope_clients) = if let Some(lc) = live_client_opt {
        let Some(lu) = db
            .find_user_by_id(lc.user_id)
            .map_err(|_| SubLookupError::StorageError)?
        else {
            return Err(SubLookupError::NotFound);
        };
        if !lc.is_effective_active(&lu, now) {
            return Err(SubLookupError::Forbidden(lu, Some(lc)));
        }
        (lu, Some(lc.clone()), vec![lc])
    } else {
        let Some(lu) = db
            .find_user_by_token(token)
            .map_err(|_| SubLookupError::StorageError)?
        else {
            return Err(SubLookupError::NotFound);
        };
        if !lu.is_active(now) {
            return Err(SubLookupError::Forbidden(lu, None));
        }
        let user_clients: Vec<Client> = db
            .list_clients_for_user(lu.id, false)
            .map_err(|_| SubLookupError::StorageError)?
            .into_iter()
            .filter(|c| c.is_effective_active(&lu, now))
            .collect();
        (lu, None, user_clients)
    };

    // 2. Require a successfully applied config snapshot (B04.4: NEVER fall back to unapplied live state!)
    let applied_rec = db
        .get_applied_config_version()
        .map_err(|_| SubLookupError::StorageError)?
        .ok_or(SubLookupError::NotReady)?;

    let snap: AppliedSnapshot = serde_json::from_str(&applied_rec.snapshot_json)
        .map_err(|_| SubLookupError::StorageError)?;
    let snap_has_client_model = snap.uses_client_model();

    // 3. Intersect enabled inbounds between LIVE DB and APPLIED snapshot (B04.3)
    let live_inbounds = db
        .list_inbounds()
        .map_err(|_| SubLookupError::StorageError)?;
    let live_enabled_ib_ids: HashSet<i64> = live_inbounds
        .iter()
        .filter(|ib| ib.enabled)
        .map(|ib| ib.id)
        .collect();
    let effective_inbounds: Vec<Inbound> = snap
        .inbounds
        .into_iter()
        .filter(|ib| ib.enabled && live_enabled_ib_ids.contains(&ib.id))
        .collect();

    // 4. Intersect clients and client_inbounds grants between LIVE DB and APPLIED snapshot
    let live_client_grants = db
        .list_all_client_grants()
        .map_err(|_| SubLookupError::StorageError)?;

    let snap_clients_by_id: HashMap<i64, Client> = snap
        .clients
        .iter()
        .map(|c| (c.id, c.clone()))
        .collect();
    let snap_user_opt = snap.users.iter().find(|u| u.id == live_user.id);

    let mut published_clients = Vec::new();
    let mut effective_grants: HashMap<i64, Vec<i64>> = HashMap::new();

    for lc in live_scope_clients {
        let live_ids: HashSet<i64> = live_client_grants
            .get(&lc.id)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .collect();
        if live_ids.is_empty() {
            continue;
        }

        if snap_has_client_model {
            let Some(sc) = snap_clients_by_id.get(&lc.id) else {
                // Client not yet present in applied snapshot -> do not publish prematurely
                continue;
            };
            if !sc.is_self_active(now) {
                continue;
            }
            let snap_ids: HashSet<i64> = snap
                .client_grants
                .get(&lc.id)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .collect();
            let intersected: Vec<i64> = live_ids
                .intersection(&snap_ids)
                .copied()
                .collect();
            if intersected.is_empty() {
                continue;
            }
            // Use applied snapshot credentials (guaranteed active in running cores)
            published_clients.push(sc.clone());
            effective_grants.insert(sc.id, intersected);
        } else {
            // Transitional compatibility for legacy snapshots created before V5
            let Some(su) = snap_user_opt else {
                continue;
            };
            if !su.enabled {
                continue;
            }
            let snap_user_ids: HashSet<i64> = snap
                .grants
                .get(&live_user.id)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .collect();
            let intersected: Vec<i64> = live_ids
                .intersection(&snap_user_ids)
                .copied()
                .collect();
            if intersected.is_empty() {
                continue;
            }
            published_clients.push(lc.clone());
            effective_grants.insert(lc.id, intersected);
        }
    }

    if published_clients.is_empty() {
        // Distinguish "user/client never published to applied snapshot" (404, B04 / F02)
        // from "published entity exists in snapshot but currently has no authorized active nodes" (403).
        let existed_in_snapshot = if let Some(ref sc) = scoped_client {
            if snap_has_client_model {
                snap_clients_by_id.contains_key(&sc.id)
            } else {
                snap_user_opt.is_some()
            }
        } else {
            snap_user_opt.is_some()
        };
        if !existed_in_snapshot {
            return Err(SubLookupError::NotFound);
        }
    }

    Ok(ResolvedSubscription {
        user: live_user,
        scoped_client,
        clients: published_clients,
        effective_grants,
        inbounds: effective_inbounds,
    })
}

async fn handle_sub(
    State(state): State<SubState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Query(query): Query<SubQuery>,
) -> Response {
    let mut resp_headers = base_sub_headers();
    if method != Method::GET && method != Method::HEAD {
        return (StatusCode::METHOD_NOT_ALLOWED, resp_headers, "").into_response();
    }

    let path = uri.path();
    let raw_prefix = format!("{}/", state.cfg.raw_prefix.trim_end_matches('/'));
    let clash_prefix = format!("{}/", state.cfg.clash_prefix.trim_end_matches('/'));

    let (is_clash, token) = if let Some(rest) = path.strip_prefix(&clash_prefix) {
        (true, rest)
    } else if let Some(rest) = path.strip_prefix(&raw_prefix) {
        (false, rest)
    } else {
        return (StatusCode::NOT_FOUND, resp_headers, "").into_response();
    };

    if token.is_empty()
        || token.len() > 256
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return (StatusCode::NOT_FOUND, resp_headers, "").into_response();
    }

    let now = Utc::now().timestamp();
    let resolved = match resolve_published_state(&state.db, token, now) {
        Ok(v) => v,
        Err(SubLookupError::NotFound) => {
            return (StatusCode::NOT_FOUND, resp_headers, "").into_response();
        }
        Err(SubLookupError::Forbidden(user, client)) => {
            if let Ok(v) =
                HeaderValue::from_str(&subscription_userinfo_header_for_client(&user, client.as_ref()))
            {
                resp_headers.insert("subscription-userinfo", v);
            }
            let body = if method == Method::HEAD {
                ""
            } else {
                "Subscription is inactive or expired.\n"
            };
            return (StatusCode::FORBIDDEN, resp_headers, body).into_response();
        }
        Err(SubLookupError::NotReady) => {
            resp_headers.insert("retry-after", HeaderValue::from_static("5"));
            let body = if method == Method::HEAD {
                ""
            } else {
                "Configuration not yet applied; please retry shortly.\n"
            };
            return (StatusCode::SERVICE_UNAVAILABLE, resp_headers, body).into_response();
        }
        Err(SubLookupError::StorageError) => {
            resp_headers.insert("retry-after", HeaderValue::from_static("5"));
            let body = if method == Method::HEAD {
                ""
            } else {
                "Subscription service temporarily unavailable.\n"
            };
            return (StatusCode::SERVICE_UNAVAILABLE, resp_headers, body).into_response();
        }
    };

    let _ = state.db.touch_user_sub_access(resolved.user.id, now);
    if let Some(ref sc) = resolved.scoped_client {
        let _ = state.db.touch_client_sub_access(sc.id, now);
    }

    if let Ok(v) = HeaderValue::from_str(&subscription_userinfo_header_for_client(
        &resolved.user,
        resolved.scoped_client.as_ref(),
    )) {
        resp_headers.insert("subscription-userinfo", v);
    }

    let active_template: Option<RoutingTemplateConfig> = state
        .db
        .get_active_rule_template()
        .ok()
        .flatten()
        .and_then(|rec| serde_json::from_str::<RoutingTemplateConfig>(&rec.config_json).ok());

    let ua = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let platform = detect_platform(ua, query.format.as_deref(), is_clash);

    let nodes = build_nodes_for_clients(
        &resolved.clients,
        &resolved.effective_grants,
        &resolved.inbounds,
        &state.cfg.public_host,
    );

    let direct_ips = detect_public_self_ips(&state.cfg);
    let (body, filename) = match render_nodes_subscription_with_direct_hosts(
        platform,
        &nodes,
        is_clash,
        active_template.as_ref(),
        &direct_ips,
    ) {
        Ok(res) => res,
        Err(_) => {
            let b = if method == Method::HEAD {
                ""
            } else {
                "Subscription unavailable\n"
            };
            return (StatusCode::FORBIDDEN, resp_headers, b).into_response();
        }
    };

    if let Ok(v) = HeaderValue::from_str(&format!("inline; filename={}", filename)) {
        resp_headers.insert("content-disposition", v);
    }

    if method == Method::HEAD {
        (StatusCode::OK, resp_headers, "").into_response()
    } else {
        (StatusCode::OK, resp_headers, body).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cores::{ApplyCoordinator, MockServiceController};
    use crate::db::{Inbound, User};
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    #[tokio::test]
    async fn test_sub_gateway_headers_and_no_xui_fingerprint() {
        let mut cfg = AppConfig::default();
        cfg.dry_run = true;
        cfg.raw_prefix = "/prefraw/".into();
        cfg.clash_prefix = "/prefclash/".into();
        cfg.self_ips = vec!["203.0.113.10".into(), "172.17.0.1".into()];
        let db = Database::open(":memory:").unwrap();
        let ib_id = db
            .upsert_inbound(&Inbound {
                id: 0,
                tag: "in-443-tcp".into(),
                remark: "Node-VLESS".into(),
                protocol: "vless-reality".into(),
                listen: "0.0.0.0".into(),
                port: 443,
                enabled: true,
                settings_json: serde_json::json!({
                    "server_name": "node.example.com",
                    "public_key": "PubKey123",
                    "short_ids": ["1234"],
                    "fingerprint": "chrome"
                })
                .to_string(),
                total_up: 0,
                total_down: 0,
                version: 1,
            })
            .unwrap();
        let uid = db
            .upsert_user(&User {
                id: 0,
                name: "vless".into(),
                core_id: "vless".into(),
                sub_token: "tok_abc12345".into(),
                vless_uuid: "11111111-2222-3333-4444-555555555555".into(),
                vless_flow: "xtls-rprx-vision".into(),
                hy2_password: "pw".into(),
                enabled: true,
                up_bytes: 100,
                down_bytes: 200,
                quota_bytes: 1000,
                expire_at: 0,
                note: "".into(),
                created_at: 0,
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
        db.set_user_inbounds(uid, &[ib_id]).unwrap();

        let app = build_sub_router(SubState {
            cfg: Arc::new(cfg.clone()),
            db: db.clone(),
        });

        // B04.4: Before any successful apply snapshot exists -> 503 Service Unavailable (never leaks unapplied inbounds)
        let r_unready = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/prefclash/tok_abc12345")
                    .header("user-agent", "ClashMeta/1.18")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_unready.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(r_unready.headers().get("cache-control").unwrap(), "no-store");

        // Apply once so snapshot is published
        let coord = ApplyCoordinator::with_controller(Arc::new(MockServiceController::new()));
        assert!(coord.apply_from_db(&cfg, &db, "test", "req-1", true, false).await.ok);

        // Root / returns 404 with no-store
        let r0 = app
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r0.status(), StatusCode::NOT_FOUND);
        assert_eq!(r0.headers().get("cache-control").unwrap(), "no-store");

        // Valid clash request returns 200 + subscription-userinfo + no x-ui header
        let r1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/prefclash/tok_abc12345")
                    .header("user-agent", "ClashMeta/1.18")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        assert_eq!(
            r1.headers().get("subscription-userinfo").unwrap(),
            "upload=100; download=200; total=1000; expire=0"
        );
        for (k, v) in r1.headers() {
            let ks = k.as_str().to_lowercase();
            let vs = v.to_str().unwrap_or("").to_lowercase();
            assert!(!ks.contains("xui") && !vs.contains("xui"), "leaked header {}: {}", ks, vs);
        }
        let body = r1.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("DOMAIN,node.example.com,DIRECT"));
        assert!(text.contains("IP-CIDR,203.0.113.10/32,DIRECT,no-resolve"));
        assert!(!text.contains("172.17.0.1"));
        assert!(text.contains("MATCH,PROXY"));

        // HEAD returns 200 with empty body and same headers
        let rh = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::HEAD)
                    .uri("/prefclash/tok_abc12345")
                    .header("user-agent", "ClashMeta/1.18")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rh.status(), StatusCode::OK);
        assert!(rh.headers().get("subscription-userinfo").is_some());
        let hbody = rh.into_body().collect().await.unwrap().to_bytes();
        assert!(hbody.is_empty());

        // Disabled user returns 403 and no credentials
        let mut u = db.list_users().unwrap().remove(0);
        u.enabled = false;
        db.upsert_user(&u).unwrap();
        let r_dis = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/prefclash/tok_abc12345")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_dis.status(), StatusCode::FORBIDDEN);
        let dis_body = String::from_utf8_lossy(&r_dis.into_body().collect().await.unwrap().to_bytes()).into_owned();
        assert!(!dis_body.contains("11111111-2222-3333-4444-555555555555"));
    }
}
