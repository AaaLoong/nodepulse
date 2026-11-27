//! Administrator-only adapter to the local access analytics service.
//! The Unix socket and separate database live inside the private data directory.
use crate::{
    admin_api::{json_err, json_ok, new_request_id, require_auth, AdminState},
    config::AppConfig,
};
use axum::{
    extract::{RawQuery, State},
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::get,
    Router,
};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

pub fn router() -> Router<AdminState> {
    Router::new()
        .route("/stats/access-analytics", get(snapshot))
        .route("/stats/access-analytics/applications", get(applications))
}

fn socket_path(cfg: &AppConfig) -> PathBuf {
    Path::new(&cfg.data_dir).join("access-analytics/analytics.sock")
}

pub fn enabled(cfg: &AppConfig) -> bool {
    Path::new(&cfg.data_dir)
        .join("access-analytics/enabled")
        .is_file()
}

/// Reject ordinary cores before a destructive switch while per-source collection is enabled.
pub fn validate_core_candidate(cfg: &AppConfig, candidate: &Path) -> Result<(), String> {
    if !enabled(cfg) {
        return Ok(());
    }
    use std::io::Read;
    let file = std::fs::File::open(candidate).map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    file.take(128 * 1024 * 1024)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if !bytes
        .windows(b"XRAY_ACCESS_STATS_DIR".len())
        .any(|w| w == b"XRAY_ACCESS_STATS_DIR")
    {
        return Err("接入流量已启用，目标内核缺少连接流量采集功能；请先准备带采集补丁的对应版本，当前内核保持运行".into());
    }
    Ok(())
}

#[cfg(unix)]
async fn request(socket: PathBuf, path: &str, query: &str) -> Result<(StatusCode, Value), String> {
    if query.len() > 4096 {
        return Ok((StatusCode::BAD_REQUEST, json!({"error":"筛选条件过长"})));
    }
    let uri = if query.is_empty() {
        path.to_string()
    } else {
        format!("{}?{}", path, query)
    };
    let exchange = async {
        let stream = tokio::net::UnixStream::connect(socket)
            .await
            .map_err(|e| e.to_string())?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| e.to_string())?;
        // Scope the connection task so timeouts cannot leave detached socket work behind.
        let worker = tokio::spawn(async move {
            let _ = conn.await;
        });
        struct AbortOnDrop(tokio::task::JoinHandle<()>);
        impl Drop for AbortOnDrop {
            fn drop(&mut self) {
                self.0.abort();
            }
        }
        let _worker = AbortOnDrop(worker);
        let req = http::Request::builder()
            .method("GET")
            .uri(uri)
            .header("host", "localhost")
            .body(Empty::<Bytes>::new())
            .map_err(|e| e.to_string())?;
        let res = sender.send_request(req).await.map_err(|e| e.to_string())?;
        let status = res.status();
        let bytes = Limited::new(res.into_body(), 8 * 1024 * 1024)
            .collect()
            .await
            .map_err(|e| e.to_string())?
            .to_bytes();
        let body = serde_json::from_slice(&bytes)
            .map_err(|e| format!("invalid analytics response: {}", e))?;
        Ok((status, body))
    };
    tokio::time::timeout(Duration::from_secs(10), exchange)
        .await
        .map_err(|_| "analytics request timed out".to_string())?
}

#[cfg(not(unix))]
async fn request(
    _socket: PathBuf,
    _path: &str,
    _query: &str,
) -> Result<(StatusCode, Value), String> {
    Err("access analytics service requires a Unix socket".into())
}

async fn snapshot(
    State(state): State<AdminState>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    forward(state, headers, query.unwrap_or_default(), false).await
}
async fn applications(
    State(state): State<AdminState>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    forward(state, headers, query.unwrap_or_default(), true).await
}
async fn forward(state: AdminState, headers: HeaderMap, mut query: String, apps: bool) -> Response {
    let req_id = new_request_id();
    if let Err(response) = require_auth(&state, &headers, &req_id) {
        return response;
    }
    let aliases = match state.db.with_conn(|conn| {
        let mut stmt=conn.prepare("SELECT alias,client_id FROM core_identity_aliases WHERE protocol='vless-reality' AND conflict_flagged=0").map_err(|e|e.to_string())?;
        let rows=stmt.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?))).map_err(|e|e.to_string())?;
        rows.collect::<Result<Vec<_>,_>>().map_err(|e|e.to_string())
    }) {
        Ok(rows)=>rows,
        Err(e)=>return json_err(StatusCode::INTERNAL_SERVER_ERROR,&req_id,"DB_ERROR",None,e),
    };
    let clients = state.db.list_clients(true).unwrap_or_default();
    let mut pairs = Vec::new();
    let mut client_id = None;
    for part in query.split('&').filter(|s| !s.is_empty()) {
        let (key, val) = part.split_once('=').unwrap_or((part, ""));
        if key == "client_id" {
            client_id = Some(val.parse::<i64>());
        } else if key != "emails" {
            pairs.push(part.to_string());
        }
    }
    if let Some(id) = client_id {
        let id = match id {
            Ok(id) if id > 0 => id,
            _ => {
                return json_err(
                    StatusCode::BAD_REQUEST,
                    &req_id,
                    "INVALID_ID",
                    None,
                    "客户端编号无效",
                )
            }
        };
        let mut identities: Vec<String> = aliases
            .iter()
            .filter(|(_, cid)| *cid == id)
            .map(|(alias, _)| alias.clone())
            .collect();
        if let Some(client) = clients.iter().find(|c| c.id == id) {
            identities.push(client.core_identity.clone());
        }
        identities.sort();
        identities.dedup();
        if identities.is_empty() {
            identities.push(format!("__missing_client_{}__", id));
        }
        let encoded = serde_json::to_string(&identities).unwrap();
        pairs.push(format!("emails={}", urlencoding::encode(&encoded)));
    }
    query = pairs.join("&");
    let path = if apps { "/applications" } else { "/snapshot" };
    match request(socket_path(&state.cfg), path, &query).await {
        Ok((status, mut body)) => {
            if !status.is_success() {
                return json_err(
                    status,
                    &req_id,
                    "ACCESS_ANALYTICS_QUERY_FAILED",
                    None,
                    body.get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("接入流量查询失败"),
                );
            }
            if !body.is_object() {
                return json_err(
                    StatusCode::BAD_GATEWAY,
                    &req_id,
                    "INVALID_RESPONSE",
                    None,
                    "接入流量服务返回的数据格式不正确",
                );
            }
            if !apps {
                body["inbound_options"]=json!(state.db.list_inbounds().unwrap_or_default().iter().map(|i|json!({"id":i.id,"tag":i.tag,"remark":i.remark,"protocol":i.protocol,"port":i.port})).collect::<Vec<_>>());
                body["client_options"]=json!(clients.iter().map(|c|json!({"id":c.id,"name":c.name,"identity":c.core_identity,"aliases":aliases.iter().filter(|(_,id)|*id==c.id).map(|(alias,_)|alias).collect::<Vec<_>>(),"protocol":c.protocol,"deleted":c.deleted_at>0})).collect::<Vec<_>>());
                body["collector_enabled"] = json!(enabled(&state.cfg));
                body["protocol_note"]=json!("按来源和目标统计代理载荷；最近活跃表示近三十秒有活动。当前采集入口为带补丁的代理内核，独立高速代理的连接字节暂不可用。");
            }
            json_ok(StatusCode::OK, &req_id, body)
        }
        Err(error) => {
            eprintln!("[nodepulse] access analytics request failed: {}", error);
            json_err(
                StatusCode::SERVICE_UNAVAILABLE,
                &req_id,
                "ACCESS_ANALYTICS_UNAVAILABLE",
                None,
                "接入流量采集服务暂不可用，请稍后重试或查看服务日志",
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        auth::LoginRateLimiter, collector::LiveTelemetry, cores::ApplyCoordinator, db::Database,
    };
    use axum::body::Body;
    use std::sync::Arc;
    use tower::ServiceExt;
    #[tokio::test]
    async fn anonymous_queries_are_denied_before_socket_access() {
        let state = AdminState {
            cfg: Arc::new(AppConfig::default()),
            db: Database::open(":memory:").unwrap(),
            telemetry: LiveTelemetry::default(),
            limiter: LoginRateLimiter::default(),
            coordinator: ApplyCoordinator::default(),
        };
        let app = router().with_state(state);
        for route in [
            "/stats/access-analytics",
            "/stats/access-analytics/applications",
        ] {
            let res = app
                .clone()
                .oneshot(
                    http::Request::builder()
                        .uri(route)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(res.headers()["cache-control"], "no-store");
        }
    }
    #[test]
    fn collector_guard_rejects_ordinary_core_only_when_enabled() {
        let root = std::env::temp_dir().join(format!("np-access-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("access-analytics")).unwrap();
        let cfg = AppConfig {
            data_dir: root.to_string_lossy().to_string(),
            ..Default::default()
        };
        let file = root.join("core");
        std::fs::write(&file, b"ordinary core").unwrap();
        assert!(validate_core_candidate(&cfg, &file).is_ok());
        std::fs::write(root.join("access-analytics/enabled"), b"1").unwrap();
        assert!(validate_core_candidate(&cfg, &file).is_err());
        std::fs::write(&file, b"collector XRAY_ACCESS_STATS_DIR").unwrap();
        assert!(validate_core_candidate(&cfg, &file).is_ok());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn authenticated_adapter_forwards_exact_query_and_preserves_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let root = std::env::temp_dir().join(format!("np-access-http-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("access-analytics")).unwrap();
        let cfg = AppConfig {
            data_dir: root.to_string_lossy().to_string(),
            ..Default::default()
        };
        let listener = tokio::net::UnixListener::bind(socket_path(&cfg)).unwrap();
        let worker = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = vec![0u8; 8192];
            let n = stream.read(&mut bytes).await.unwrap();
            let request = String::from_utf8_lossy(&bytes[..n]);
            assert!(request.starts_with("GET /snapshot?email=01&source_ip=203.0.113.8 "));
            assert!(!request.to_ascii_lowercase().contains("cookie:"));
            let body = r#"{"status":"collecting","totals":{"up":150,"down":300},"sources":[]}"#;
            let response=format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",body.len(),body);
            stream.write_all(response.as_bytes()).await.unwrap();
        });
        let db = Database::open(":memory:").unwrap();
        let token = crate::auth::issue_session(&db, "admin").unwrap();
        let state = AdminState {
            cfg: Arc::new(cfg),
            db,
            telemetry: LiveTelemetry::default(),
            limiter: LoginRateLimiter::default(),
            coordinator: ApplyCoordinator::default(),
        };
        let res = router()
            .with_state(state)
            .oneshot(
                http::Request::builder()
                    .uri("/stats/access-analytics?email=01&source_ip=203.0.113.8")
                    .header("cookie", format!("np_session={}", token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body: Value =
            serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(body["totals"]["up"], 150);
        assert!(body["client_options"].is_array());
        worker.await.unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }
}
