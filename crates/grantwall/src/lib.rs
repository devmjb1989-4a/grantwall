pub mod mcp_stdio;

use bytes::Bytes;
use grantwall_core::{
    parse_json_no_duplicate_keys, ActionTier, GrantScope, GrantStore, McpAliasMode, McpBlockReason,
    McpEnforceMode, McpFirewall, McpFirewallConfig, McpPendingCall, McpRequestVerdict,
    McpToolOverride, MokaGrantStore, Principal, TokenAuthority,
};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
pub use mcp_stdio::{run_mcp_stdio_bridge, run_mcp_stdio_child};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;

const MAX_JSON_BODY_BYTES: usize = 2 * 1024 * 1024;
const PENDING_TTL: Duration = Duration::from_secs(300);
const MAX_PENDING_ENTRIES: usize = 10_000;

#[derive(Default)]
pub struct ProxyMetrics {
    pub total_requests: AtomicU64,
    pub auth_blocks: AtomicU64,
    pub epoch_revocations: AtomicU64,
}

pub struct ProxyState {
    pub mcp_upstream_url: String,
    pub mcp_default_principal: Option<Principal>,
    pub trust_gateway_headers: bool,
    pub token_authority: TokenAuthority,
    pub grant_store: Arc<dyn GrantStore>,
    pub mcp_firewall: Arc<McpFirewall>,
    pub metrics: ProxyMetrics,
    filter_pending: Mutex<HashMap<(String, String), (McpPendingCall, Instant)>>,
    client: Client<hyper_util::client::legacy::connect::HttpConnector, Full<Bytes>>,
}

impl ProxyState {
    pub fn new_mcp(
        mcp_upstream_url: String,
        mcp_default_principal: Option<Principal>,
        master_key: [u8; 32],
        token_authority: TokenAuthority,
        trust_gateway_headers: bool,
        mcp_config: McpFirewallConfig,
    ) -> Arc<Self> {
        let client = Client::builder(TokioExecutor::new()).build_http();
        let ttl = Duration::from_secs(mcp_config.grant_ttl_secs.max(60));
        let grant_store: Arc<dyn GrantStore> =
            Arc::new(MokaGrantStore::new(master_key, 1_000_000, ttl));
        let mcp_firewall = Arc::new(McpFirewall::with_grant_store(
            master_key,
            mcp_config,
            Arc::clone(&grant_store),
        ));
        Arc::new(Self {
            mcp_upstream_url,
            mcp_default_principal,
            trust_gateway_headers,
            token_authority,
            grant_store,
            mcp_firewall,
            metrics: ProxyMetrics::default(),
            filter_pending: Mutex::new(HashMap::new()),
            client,
        })
    }
}

pub async fn spawn_proxy_server(
    listener: TcpListener,
    state: Arc<ProxyState>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                break;
            };
            let io = TokioIo::new(stream);
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let svc = service_fn(move |req| {
                    let st = Arc::clone(&st);
                    async move { Ok::<_, std::convert::Infallible>(handle_request(st, req).await) }
                });
                if let Err(err) = http1::Builder::new().serve_connection(io, svc).await {
                    tracing::debug!("proxy connection closed: {err}");
                }
            });
        }
    })
}

fn json_response(status: StatusCode, body: Value) -> Response<Full<Bytes>> {
    let bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(bytes)))
        .unwrap()
}

async fn handle_request(state: Arc<ProxyState>, req: Request<Incoming>) -> Response<Full<Bytes>> {
    state.metrics.total_requests.fetch_add(1, Ordering::Relaxed);

    let method = req.method().clone();
    let path_str = req.uri().path();
    if method == Method::GET && path_str == "/healthz" {
        return json_response(StatusCode::OK, json!({ "status": "ok" }));
    }

    if method == Method::GET && path_str == "/metrics" {
        return handle_metrics(&state);
    }

    if method == Method::POST && path_str == "/v1/mcp/filter" {
        return handle_mcp_filter(state, req).await;
    }

    if method == Method::POST && path_str == "/v1/mcp/seed" {
        return handle_mcp_seed(state, req).await;
    }

    if path_str.starts_with("/__admin/") {
        return handle_admin(state, req).await;
    }

    if path_str == "/mcp" || path_str.starts_with("/mcp/") {
        return handle_mcp_http(state, req).await;
    }

    json_response(
        StatusCode::NOT_FOUND,
        json!({
            "error": "not_found",
            "detail": "grantwall serves /mcp, /v1/mcp/filter, /v1/mcp/seed, /metrics, /healthz, and /__admin/*"
        }),
    )
}

async fn handle_admin(state: Arc<ProxyState>, req: Request<Incoming>) -> Response<Full<Bytes>> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let params: HashMap<&str, &str> = query.split('&').filter_map(|p| p.split_once('=')).collect();

    match (&method, path.as_str()) {
        (&Method::POST, "/__admin/revoke") => {
            let scope = match params.get("scope").copied() {
                Some("tenant") => GrantScope::Tenant,
                _ => GrantScope::User,
            };
            let Some(scope_id) = params.get("scope_id").copied() else {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "missing scope_id" }),
                );
            };
            let new_epoch = state.grant_store.bump_epoch(scope, scope_id);
            state
                .metrics
                .epoch_revocations
                .fetch_add(1, Ordering::Relaxed);
            json_response(
                StatusCode::OK,
                json!({
                    "revoked": true,
                    "scope": format!("{scope:?}"),
                    "scope_id": scope_id,
                    "new_epoch": new_epoch
                }),
            )
        }
        (&Method::GET, "/__admin/mcp/status") => {
            let snap = state.mcp_firewall.status_snapshot();
            json_response(
                StatusCode::OK,
                serde_json::to_value(snap).unwrap_or_else(|_| json!({})),
            )
        }
        (&Method::POST, "/__admin/mcp/mode") => {
            let mode = match params.get("mode").copied() {
                Some("shadow") => McpEnforceMode::Shadow,
                Some("observe") => McpEnforceMode::Observe,
                _ => McpEnforceMode::Enforce,
            };
            let alias = params.get("alias").copied().map(|a| match a {
                "off" => McpAliasMode::Off,
                "siv" => McpAliasMode::StatelessSiv,
                _ => McpAliasMode::SessionShort,
            });
            state.mcp_firewall.set_mode(mode, alias);
            json_response(
                StatusCode::OK,
                json!({ "updated": true, "mode": mode, "alias_mode": alias }),
            )
        }
        (&Method::POST, "/__admin/mcp/approve") => {
            let Ok(collected) = req.into_body().collect().await else {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "body_read_error" }),
                );
            };
            let Ok(body) = serde_json::from_slice::<Value>(&collected.to_bytes()) else {
                return json_response(StatusCode::BAD_REQUEST, json!({ "error": "invalid_json" }));
            };
            let Some(user_id) = body.get("user_id").and_then(|v| v.as_str()) else {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "missing user_id" }),
                );
            };
            let tenant_id = body
                .get("tenant_id")
                .and_then(|v| v.as_str())
                .unwrap_or("default");
            let Some(resource) = body.get("resource").and_then(|v| v.as_str()) else {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "missing resource" }),
                );
            };
            let Some(raw_id) = body.get("raw_id").and_then(|v| v.as_str()) else {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "missing raw_id" }),
                );
            };
            let scope = match body.get("scope").and_then(|v| v.as_str()) {
                Some("Tenant") | Some("tenant") => GrantScope::Tenant,
                _ => GrantScope::User,
            };
            let tier = match body.get("tier").and_then(|v| v.as_str()) {
                Some("Write") | Some("write") => ActionTier::Write,
                Some("Read") | Some("read") => ActionTier::Read,
                _ => ActionTier::Destructive,
            };
            let principal = Principal {
                user_id: user_id.to_string(),
                tenant_id: tenant_id.to_string(),
                role: "member".to_string(),
            };
            state
                .mcp_firewall
                .approve_action(scope, &principal, resource, raw_id, tier);
            json_response(
                StatusCode::OK,
                json!({
                    "approved": true,
                    "user_id": user_id,
                    "tenant_id": tenant_id,
                    "resource": resource,
                    "raw_id": raw_id,
                    "tier": tier,
                }),
            )
        }
        (&Method::POST, "/__admin/mcp/tool-override") => {
            let Ok(collected) = req.into_body().collect().await else {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "body_read_error" }),
                );
            };
            let Ok(body) = serde_json::from_slice::<Value>(&collected.to_bytes()) else {
                return json_response(StatusCode::BAD_REQUEST, json!({ "error": "invalid_json" }));
            };
            let Some(tool_name) = body.get("tool_name").and_then(|v| v.as_str()) else {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "missing tool_name" }),
                );
            };
            let Ok(ov) = serde_json::from_value::<McpToolOverride>(body.clone()) else {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "invalid_override" }),
                );
            };
            state.mcp_firewall.set_tool_override(tool_name, ov);
            json_response(
                StatusCode::OK,
                json!({ "updated": true, "tool_name": tool_name }),
            )
        }
        _ => json_response(
            StatusCode::NOT_FOUND,
            json!({ "error": "unknown_admin_route" }),
        ),
    }
}

fn principal_from_gateway_headers(headers: &HeaderMap) -> Option<Principal> {
    let user_id = headers
        .get("x-verified-user")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();
    let tenant_id = headers
        .get("x-verified-tenant")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("u:{user_id}"));
    let role = headers
        .get("x-verified-role")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("member")
        .to_string();
    Some(Principal {
        user_id,
        tenant_id,
        role,
    })
}

/// Streamable HTTP MCP JSON-RPC 2.0 firewall handler (`/mcp` or `/mcp/*`).
async fn handle_mcp_http(state: Arc<ProxyState>, req: Request<Incoming>) -> Response<Full<Bytes>> {
    let principal = if state.trust_gateway_headers {
        match principal_from_gateway_headers(req.headers())
            .or_else(|| state.mcp_default_principal.clone())
        {
            Some(p) => p,
            None => {
                state.metrics.auth_blocks.fetch_add(1, Ordering::Relaxed);
                return json_response(
                    StatusCode::UNAUTHORIZED,
                    json!({ "error": "mcp_auth_required", "detail": "missing x-verified-user gateway header" }),
                );
            }
        }
    } else {
        let auth_header = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        match state.token_authority.verify_bearer(auth_header.as_deref()) {
            Ok(id) => match id
                .principal()
                .cloned()
                .or_else(|| state.mcp_default_principal.clone())
            {
                Some(p) => p,
                None => {
                    state.metrics.auth_blocks.fetch_add(1, Ordering::Relaxed);
                    return json_response(
                        StatusCode::UNAUTHORIZED,
                        json!({ "error": "mcp_auth_required", "detail": "missing Bearer principal" }),
                    );
                }
            },
            Err(e) => {
                state.metrics.auth_blocks.fetch_add(1, Ordering::Relaxed);
                return json_response(
                    StatusCode::UNAUTHORIZED,
                    json!({ "error": "invalid_identity", "detail": e.to_string() }),
                );
            }
        }
    };

    let session_id = req
        .headers()
        .get("mcp-session-id")
        .or_else(|| req.headers().get("x-session-id"))
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .unwrap_or_else(|| format!("{}:{}", principal.tenant_id, principal.user_id));

    let req_query = req.uri().query().map(str::to_string);
    let method = req.method().clone();
    let (mut parts, body) = req.into_parts();

    let body_bytes = match body.collect().await {
        Ok(c) => c.to_bytes(),
        Err(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "body_read_error" }),
            );
        }
    };
    if body_bytes.len() > MAX_JSON_BODY_BYTES {
        return json_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            json!({ "error": "mcp_body_too_large" }),
        );
    }

    // Inspect JSON-RPC POST requests through McpFirewall
    let (forward_bytes, pending_call) = if method == Method::POST && !body_bytes.is_empty() {
        match state.mcp_firewall.inspect_request_bytes(
            "mcp-http",
            &session_id,
            &principal,
            &body_bytes,
        ) {
            McpRequestVerdict::Block {
                response_bytes,
                reason,
                detail,
                overhead_us,
            } => {
                tracing::warn!(
                    target: "grantwall::security",
                    event = "mcp_blocked",
                    transport = "http",
                    user = %principal.user_id,
                    tenant = %principal.tenant_id,
                    session_id = %session_id,
                    reason = ?reason,
                    overhead_us = overhead_us,
                    detail = %detail
                );
                let status = if reason == McpBlockReason::CanonicalViolation {
                    StatusCode::BAD_REQUEST
                } else {
                    StatusCode::OK
                };
                return Response::builder()
                    .status(status)
                    .header("content-type", "application/json")
                    .header("x-grantwall-blocked", "true")
                    .header("x-grantwall-reason", format!("{reason:?}"))
                    .body(Full::new(Bytes::from(response_bytes)))
                    .unwrap();
            }
            McpRequestVerdict::Forward {
                forward_bytes,
                pending,
                overhead_us,
            } => {
                if pending.had_shadow_violation {
                    tracing::warn!(
                        target: "grantwall::security",
                        event = "mcp_shadow_flagged",
                        transport = "http",
                        user = %principal.user_id,
                        tenant = %principal.tenant_id,
                        session_id = %session_id,
                        tool = ?pending.tool_name,
                        overhead_us = overhead_us
                    );
                }
                (Bytes::from(forward_bytes), Some(pending))
            }
        }
    } else {
        (body_bytes, None)
    };

    let target_url = match req_query {
        Some(q) => format!("{}?{}", state.mcp_upstream_url, q),
        None => state.mcp_upstream_url.clone(),
    };

    let Ok(upstream_uri) = target_url.parse::<Uri>() else {
        return json_response(
            StatusCode::BAD_GATEWAY,
            json!({ "error": "invalid_mcp_upstream_uri" }),
        );
    };

    // Strip spoofable identity headers and pin verified caller identity
    parts.headers.remove("x-verified-user");
    parts.headers.remove("x-verified-tenant");
    parts.headers.remove("x-verified-role");
    parts.headers.remove("host");
    parts.headers.remove("content-length");
    parts.headers.remove("accept-encoding");

    if let Ok(v) = HeaderValue::from_str(&principal.user_id) {
        parts.headers.insert("x-verified-user", v);
    }
    if let Ok(v) = HeaderValue::from_str(&principal.tenant_id) {
        parts.headers.insert("x-verified-tenant", v);
    }
    if let Ok(v) = HeaderValue::from_str(&principal.role) {
        parts.headers.insert("x-verified-role", v);
    }

    let mut fwd_builder = Request::builder().method(method).uri(upstream_uri);
    for (k, v) in &parts.headers {
        fwd_builder = fwd_builder.header(k, v);
    }
    let fwd_req = match fwd_builder.body(Full::new(forward_bytes)) {
        Ok(r) => r,
        Err(_) => {
            return json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": "mcp_forward_build_error" }),
            );
        }
    };

    let upstream_resp = match state.client.request(fwd_req).await {
        Ok(r) => r,
        Err(e) => {
            return json_response(
                StatusCode::BAD_GATEWAY,
                json!({ "error": "mcp_upstream_unreachable", "detail": e.to_string() }),
            );
        }
    };

    let (resp_parts, resp_body) = upstream_resp.into_parts();
    let resp_bytes = match resp_body.collect().await {
        Ok(c) => c.to_bytes(),
        Err(_) => {
            return json_response(
                StatusCode::BAD_GATEWAY,
                json!({ "error": "mcp_upstream_body_error" }),
            );
        }
    };

    let content_type = resp_parts
        .headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    let final_bytes = if let Some(pending) = &pending_call {
        if content_type.contains("text/event-stream") {
            Bytes::from(inspect_sse_mcp_payload(
                &state.mcp_firewall,
                pending,
                &resp_bytes,
            ))
        } else {
            Bytes::from(
                state
                    .mcp_firewall
                    .inspect_response_bytes(pending, &resp_bytes),
            )
        }
    } else {
        resp_bytes
    };

    let mut resp_builder = Response::builder().status(resp_parts.status);
    for (k, v) in &resp_parts.headers {
        if k.as_str().eq_ignore_ascii_case("content-length") {
            continue;
        }
        resp_builder = resp_builder.header(k, v);
    }
    resp_builder
        .body(Full::new(final_bytes))
        .unwrap_or_else(|_| {
            json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": "mcp_resp_build_error" }),
            )
        })
}

/// Inspects `text/event-stream` SSE responses emitted by Streamable HTTP MCP servers, rewriting
/// each `data: {...}` JSON-RPC frame through `McpFirewall::inspect_response_bytes`.
fn inspect_sse_mcp_payload(
    firewall: &McpFirewall,
    pending: &grantwall_core::McpPendingCall,
    raw: &[u8],
) -> Vec<u8> {
    let Ok(text) = std::str::from_utf8(raw) else {
        return raw.to_vec();
    };
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let stripped_nl = line.trim_end_matches(['\r', '\n']);
        let nl = &line[stripped_nl.len()..];
        if let Some(json_part) = stripped_nl.strip_prefix("data:") {
            let trimmed = json_part.trim();
            if trimmed.starts_with('{') {
                let rewritten = firewall.inspect_response_bytes(pending, trimmed.as_bytes());
                if let Ok(rewritten_str) = String::from_utf8(rewritten) {
                    out.push_str("data: ");
                    out.push_str(&rewritten_str);
                    out.push_str(nl);
                    continue;
                }
            }
        }
        out.push_str(line);
    }
    out.into_bytes()
}

fn parse_principal_json(val: Option<&Value>) -> Option<Principal> {
    let obj = val?.as_object()?;
    let user_id = obj
        .get("user_id")
        .or_else(|| obj.get("user"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();
    let tenant_id = obj
        .get("tenant_id")
        .or_else(|| obj.get("tenant"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("u:{user_id}"));
    let role = obj
        .get("role")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("member")
        .to_string();
    Some(Principal {
        user_id,
        tenant_id,
        role,
    })
}

fn resolve_request_principal(
    state: &ProxyState,
    headers: &HeaderMap,
    body_principal: Option<&Value>,
) -> Result<Principal, (StatusCode, Value)> {
    if state.trust_gateway_headers {
        if let Some(p) = principal_from_gateway_headers(headers)
            .or_else(|| parse_principal_json(body_principal))
            .or_else(|| state.mcp_default_principal.clone())
        {
            Ok(p)
        } else {
            state.metrics.auth_blocks.fetch_add(1, Ordering::Relaxed);
            Err((
                StatusCode::UNAUTHORIZED,
                json!({
                    "error": "mcp_auth_required",
                    "detail": "missing x-verified-user gateway header or principal object"
                }),
            ))
        }
    } else {
        let auth_header = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        match state.token_authority.verify_bearer(auth_header.as_deref()) {
            Ok(id) => match id
                .principal()
                .cloned()
                .or_else(|| state.mcp_default_principal.clone())
            {
                Some(p) => Ok(p),
                None => {
                    state.metrics.auth_blocks.fetch_add(1, Ordering::Relaxed);
                    Err((
                        StatusCode::UNAUTHORIZED,
                        json!({
                            "error": "mcp_auth_required",
                            "detail": "missing Bearer principal"
                        }),
                    ))
                }
            },
            Err(e) => {
                state.metrics.auth_blocks.fetch_add(1, Ordering::Relaxed);
                Err((
                    StatusCode::UNAUTHORIZED,
                    json!({ "error": "invalid_identity", "detail": e.to_string() }),
                ))
            }
        }
    }
}

fn parse_grant_scope(raw: Option<&str>) -> GrantScope {
    match raw.map(str::to_ascii_lowercase).as_deref() {
        Some("tenant") => GrantScope::Tenant,
        Some("global") => GrantScope::Global,
        _ => GrantScope::User,
    }
}

fn parse_action_tier(raw: Option<&str>, default: ActionTier) -> ActionTier {
    match raw.map(str::to_ascii_lowercase).as_deref() {
        Some("read") => ActionTier::Read,
        Some("write") => ActionTier::Write,
        Some("destructive") => ActionTier::Destructive,
        _ => default,
    }
}

fn apply_seed_entries(
    firewall: &McpFirewall,
    principal: &Principal,
    seeds: &Value,
    default_scope: GrantScope,
    default_tier: ActionTier,
) -> usize {
    let Some(items) = seeds.as_array() else {
        return 0;
    };
    let mut seeded = 0usize;
    for item in items {
        match item {
            Value::String(raw_id) => {
                let trimmed = raw_id.trim();
                if !trimmed.is_empty() {
                    firewall.seed_user_id(default_scope, principal, None, trimmed, default_tier);
                    seeded += 1;
                }
            }
            Value::Object(map) => {
                let Some(raw_id) = map
                    .get("raw_id")
                    .or_else(|| map.get("id"))
                    .and_then(Value::as_str)
                else {
                    continue;
                };
                let trimmed = raw_id.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let resource = map.get("resource").and_then(Value::as_str);
                let scope = map
                    .get("scope")
                    .and_then(Value::as_str)
                    .map(|s| parse_grant_scope(Some(s)))
                    .unwrap_or(default_scope);
                let tier = map
                    .get("tier")
                    .and_then(Value::as_str)
                    .map(|t| parse_action_tier(Some(t), default_tier))
                    .unwrap_or(default_tier);
                firewall.seed_user_id(scope, principal, resource, trimmed, tier);
                seeded += 1;
            }
            _ => {}
        }
    }
    seeded
}

/// HTTP Filter Webhook (`POST /v1/mcp/filter`) for Obot, IBM ContextForge, and custom agent loops.
async fn handle_mcp_filter(
    state: Arc<ProxyState>,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    let (parts, body) = req.into_parts();
    let body_bytes = match body.collect().await {
        Ok(c) => c.to_bytes(),
        Err(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "body_read_error" }),
            );
        }
    };
    if body_bytes.len() > MAX_JSON_BODY_BYTES {
        return json_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            json!({ "error": "mcp_body_too_large" }),
        );
    }

    let body_val = match parse_json_no_duplicate_keys(&body_bytes) {
        Ok(v) => v,
        Err(e) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid_json", "detail": e.to_string() }),
            );
        }
    };

    let principal =
        match resolve_request_principal(&state, &parts.headers, body_val.get("principal")) {
            Ok(p) => p,
            Err((status, err_body)) => return json_response(status, err_body),
        };

    let session_id = body_val
        .get("session_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            parts
                .headers
                .get("mcp-session-id")
                .or_else(|| parts.headers.get("x-session-id"))
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .unwrap_or_else(|| format!("{}:{}", principal.tenant_id, principal.user_id));

    let server = body_val
        .get("server")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("mcp-filter");

    if let Some(seeds) = body_val.get("seed_ids") {
        apply_seed_entries(
            &state.mcp_firewall,
            &principal,
            seeds,
            GrantScope::User,
            ActionTier::Write,
        );
    }

    let direction = body_val
        .get("direction")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();

    let (raw_payload_bytes, orig_payload_val): (Vec<u8>, Option<Value>) =
        match body_val.get("jsonrpc_payload") {
            Some(Value::String(s)) => {
                let bytes = s.as_bytes().to_vec();
                let parsed = parse_json_no_duplicate_keys(&bytes).ok();
                (bytes, parsed)
            }
            Some(obj @ Value::Object(_)) => {
                let bytes = serde_json::to_vec(obj).unwrap_or_default();
                (bytes, Some(obj.clone()))
            }
            _ => {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({
                        "error": "missing_jsonrpc_payload",
                        "detail": "jsonrpc_payload must be a JSON-RPC 2.0 object or raw JSON string"
                    }),
                );
            }
        };

    let req_id_key = orig_payload_val
        .as_ref()
        .and_then(|v| v.get("id"))
        .filter(|id| !id.is_null())
        .map(Value::to_string);

    match direction.as_str() {
        "request" => {
            match state.mcp_firewall.inspect_request_bytes(
                server,
                &session_id,
                &principal,
                &raw_payload_bytes,
            ) {
                McpRequestVerdict::Block {
                    response_bytes,
                    reason,
                    detail,
                    overhead_us,
                } => {
                    tracing::warn!(
                        target: "grantwall::security",
                        event = "mcp_blocked",
                        transport = "filter_webhook",
                        server = %server,
                        user = %principal.user_id,
                        tenant = %principal.tenant_id,
                        session_id = %session_id,
                        reason = ?reason,
                        overhead_us = overhead_us,
                        detail = %detail
                    );
                    let err_payload: Value = serde_json::from_slice(&response_bytes)
                        .unwrap_or_else(|_| {
                            Value::String(String::from_utf8_lossy(&response_bytes).to_string())
                        });
                    json_response(
                        StatusCode::OK,
                        json!({
                            "decision": "deny",
                            "mutated": false,
                            "reason": reason,
                            "detail": detail,
                            "overhead_us": overhead_us,
                            "jsonrpc_payload": err_payload
                        }),
                    )
                }
                McpRequestVerdict::Forward {
                    forward_bytes,
                    pending,
                    overhead_us,
                } => {
                    if pending.had_shadow_violation {
                        tracing::warn!(
                            target: "grantwall::security",
                            event = "mcp_shadow_flagged",
                            transport = "filter_webhook",
                            server = %server,
                            user = %principal.user_id,
                            tenant = %principal.tenant_id,
                            session_id = %session_id,
                            tool = ?pending.tool_name,
                            overhead_us = overhead_us
                        );
                    }
                    let shadow_flagged = pending.had_shadow_violation;
                    if let Some(id_key) = req_id_key {
                        let mut map = state.filter_pending.lock().expect("filter pending lock");
                        if map.len() >= MAX_PENDING_ENTRIES / 2 {
                            let now = Instant::now();
                            map.retain(|_, (_, ts)| now.duration_since(*ts) < PENDING_TTL);
                        }
                        if map.len() < MAX_PENDING_ENTRIES {
                            map.insert((session_id.clone(), id_key), (pending, Instant::now()));
                        }
                    }
                    let out_payload: Value =
                        serde_json::from_slice(&forward_bytes).unwrap_or_else(|_| {
                            Value::String(String::from_utf8_lossy(&forward_bytes).to_string())
                        });
                    let mutated = orig_payload_val.as_ref() != Some(&out_payload);
                    json_response(
                        StatusCode::OK,
                        json!({
                            "decision": if mutated { "mutate" } else { "allow" },
                            "mutated": mutated,
                            "shadow_flagged": shadow_flagged,
                            "overhead_us": overhead_us,
                            "jsonrpc_payload": out_payload
                        }),
                    )
                }
            }
        }
        "response" => {
            let stored_pending = req_id_key.and_then(|id_key| {
                state
                    .filter_pending
                    .lock()
                    .expect("filter pending lock")
                    .remove(&(session_id.clone(), id_key))
                    .map(|(p, _)| p)
            });

            let pending = stored_pending.unwrap_or_else(|| {
                let explicit_tool = body_val
                    .get("tool_name")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let inferred_method = body_val
                    .get("method")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| {
                        if orig_payload_val
                            .as_ref()
                            .and_then(|v| v.get("result"))
                            .and_then(|r| r.get("tools"))
                            .is_some()
                        {
                            "tools/list".to_string()
                        } else if explicit_tool.is_some() {
                            "tools/call".to_string()
                        } else {
                            String::new()
                        }
                    });
                McpPendingCall {
                    method: inferred_method,
                    tool_name: explicit_tool,
                    server: server.to_string(),
                    session_id: session_id.clone(),
                    principal: principal.clone(),
                    had_shadow_violation: false,
                }
            });

            let out_bytes = state
                .mcp_firewall
                .inspect_response_bytes(&pending, &raw_payload_bytes);
            let out_payload: Value = serde_json::from_slice(&out_bytes)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&out_bytes).to_string()));
            let mutated = orig_payload_val.as_ref() != Some(&out_payload);

            json_response(
                StatusCode::OK,
                json!({
                    "decision": if mutated { "mutate" } else { "allow" },
                    "mutated": mutated,
                    "jsonrpc_payload": out_payload
                }),
            )
        }
        _ => json_response(
            StatusCode::BAD_REQUEST,
            json!({
                "error": "invalid_direction",
                "detail": "direction must be \"request\" or \"response\""
            }),
        ),
    }
}

/// User-turn seeding hook (`POST /v1/mcp/seed`) for orchestrators seeding explicit user-prompt IDs.
async fn handle_mcp_seed(state: Arc<ProxyState>, req: Request<Incoming>) -> Response<Full<Bytes>> {
    let (parts, body) = req.into_parts();
    let body_bytes = match body.collect().await {
        Ok(c) => c.to_bytes(),
        Err(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "body_read_error" }),
            );
        }
    };
    if body_bytes.len() > MAX_JSON_BODY_BYTES {
        return json_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            json!({ "error": "mcp_body_too_large" }),
        );
    }
    let body_val = match parse_json_no_duplicate_keys(&body_bytes) {
        Ok(v) => v,
        Err(e) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid_json", "detail": e.to_string() }),
            );
        }
    };

    let principal =
        match resolve_request_principal(&state, &parts.headers, body_val.get("principal")) {
            Ok(p) => p,
            Err((status, err_body)) => return json_response(status, err_body),
        };

    let default_scope = parse_grant_scope(body_val.get("scope").and_then(Value::as_str));
    let default_tier = parse_action_tier(
        body_val.get("tier").and_then(Value::as_str),
        ActionTier::Write,
    );

    let mut seeded = 0usize;
    if let Some(arr) = body_val.get("ids").or_else(|| body_val.get("seed_ids")) {
        seeded += apply_seed_entries(
            &state.mcp_firewall,
            &principal,
            arr,
            default_scope,
            default_tier,
        );
    }
    if let Some(raw_id) = body_val.get("raw_id").and_then(Value::as_str) {
        let resource = body_val.get("resource").and_then(Value::as_str);
        if !raw_id.trim().is_empty() {
            state.mcp_firewall.seed_user_id(
                default_scope,
                &principal,
                resource,
                raw_id,
                default_tier,
            );
            seeded += 1;
        }
    }

    if seeded == 0 {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({
                "error": "missing_seed_ids",
                "detail": "provide non-empty `ids`/`seed_ids` array or `raw_id`"
            }),
        );
    }

    json_response(
        StatusCode::OK,
        json!({
            "seeded": seeded,
            "user_id": principal.user_id,
            "tenant_id": principal.tenant_id,
            "scope": format!("{default_scope:?}"),
            "tier": format!("{default_tier:?}"),
        }),
    )
}

/// Prometheus text exposition endpoint (`GET /metrics`).
fn handle_metrics(state: &ProxyState) -> Response<Full<Bytes>> {
    let snap = state.mcp_firewall.status_snapshot();
    let http_requests = state.metrics.total_requests.load(Ordering::Relaxed);
    let auth_blocks = state.metrics.auth_blocks.load(Ordering::Relaxed);
    let epoch_revocations = state.metrics.epoch_revocations.load(Ordering::Relaxed);

    let body = format!(
        "# HELP grantwall_http_requests_total Total HTTP requests handled by grantwall.\n\
         # TYPE grantwall_http_requests_total counter\n\
         grantwall_http_requests_total {http_requests}\n\
         # HELP grantwall_auth_blocks_total Requests rejected due to missing or invalid identity.\n\
         # TYPE grantwall_auth_blocks_total counter\n\
         grantwall_auth_blocks_total {auth_blocks}\n\
         # HELP grantwall_epoch_revocations_total Principal/tenant O(1) epoch revocations.\n\
         # TYPE grantwall_epoch_revocations_total counter\n\
         grantwall_epoch_revocations_total {epoch_revocations}\n\
         # HELP grantwall_mcp_requests_total Total JSON-RPC frames inspected by McpFirewall.\n\
         # TYPE grantwall_mcp_requests_total counter\n\
         grantwall_mcp_requests_total {}\n\
         # HELP grantwall_mcp_tool_calls_inspected_total Total MCP tools/call requests inspected.\n\
         # TYPE grantwall_mcp_tool_calls_inspected_total counter\n\
         grantwall_mcp_tool_calls_inspected_total {}\n\
         # HELP grantwall_mcp_allowed_calls_total MCP tool calls allowed.\n\
         # TYPE grantwall_mcp_allowed_calls_total counter\n\
         grantwall_mcp_allowed_calls_total {}\n\
         # HELP grantwall_mcp_blocked_calls_total MCP tool calls blocked.\n\
         # TYPE grantwall_mcp_blocked_calls_total counter\n\
         grantwall_mcp_blocked_calls_total {}\n\
         # HELP grantwall_mcp_blocks_by_reason_total MCP tool calls blocked broken down by block reason.\n\
         # TYPE grantwall_mcp_blocks_by_reason_total counter\n\
         grantwall_mcp_blocks_by_reason_total{{reason=\"TaintedUntrustedId\"}} {}\n\
         grantwall_mcp_blocks_by_reason_total{{reason=\"ActionTierEscalation\"}} {}\n\
         grantwall_mcp_blocks_by_reason_total{{reason=\"MissingGrant\"}} {}\n\
         grantwall_mcp_blocks_by_reason_total{{reason=\"InvalidCapabilityAlias\"}} {}\n\
         grantwall_mcp_blocks_by_reason_total{{reason=\"CanonicalViolation\"}} {}\n\
         # HELP grantwall_mcp_shadow_flagged_calls_total Calls flagged in Shadow Mode.\n\
         # TYPE grantwall_mcp_shadow_flagged_calls_total counter\n\
         grantwall_mcp_shadow_flagged_calls_total {}\n\
         # HELP grantwall_mcp_grants_minted_total Object grants minted in session ledger.\n\
         # TYPE grantwall_mcp_grants_minted_total counter\n\
         grantwall_mcp_grants_minted_total {}\n\
         # HELP grantwall_mcp_aliases_rewritten_total Object IDs rewritten to session aliases or SIV tokens.\n\
         # TYPE grantwall_mcp_aliases_rewritten_total counter\n\
         grantwall_mcp_aliases_rewritten_total {}\n\
         # HELP grantwall_mcp_tainted_ids_recorded_total IDs recorded from untrusted tool outputs.\n\
         # TYPE grantwall_mcp_tainted_ids_recorded_total counter\n\
         grantwall_mcp_tainted_ids_recorded_total {}\n\
         # HELP grantwall_mcp_overhead_microseconds_avg Average firewall inspection overhead in microseconds.\n\
         # TYPE grantwall_mcp_overhead_microseconds_avg gauge\n\
         grantwall_mcp_overhead_microseconds_avg {:.3}\n\
         # HELP grantwall_mcp_overhead_microseconds_max Maximum firewall inspection overhead in microseconds.\n\
         # TYPE grantwall_mcp_overhead_microseconds_max gauge\n\
         grantwall_mcp_overhead_microseconds_max {}\n",
        snap.total_requests,
        snap.tool_calls_inspected,
        snap.allowed_calls,
        snap.blocked_calls,
        snap.tainted_injection_blocks,
        snap.action_escalation_blocks,
        snap.missing_grant_blocks,
        snap.invalid_alias_blocks,
        snap.canonical_blocks,
        snap.shadow_flagged_calls,
        snap.grants_minted,
        snap.aliases_rewritten,
        snap.tainted_ids_recorded,
        snap.avg_overhead_us,
        snap.max_overhead_us,
    );

    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/plain; version=0.0.4; charset=utf-8")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

pub fn bind_addr_str(addr: SocketAddr) -> String {
    format!("http://{addr}")
}
