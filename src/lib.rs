use axum::{
    extract::{Query, Request, State},
    http::{
        header::{COOKIE, LOCATION, SET_COOKIE},
        HeaderMap, HeaderValue, StatusCode,
    },
    middleware::{self, Next},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
    Json, Router,
};
use base64::Engine;
use openidconnect::{
    core::{CoreAuthenticationFlow, CoreClient, CoreProviderMetadata},
    AuthorizationCode, ClientId, ClientSecret, CsrfToken, EndpointMaybeSet, EndpointNotSet,
    EndpointSet, IssuerUrl, Nonce, OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier,
    RedirectUrl, Scope, TokenResponse,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const LOGIN_TTL: Duration = Duration::from_secs(300);
const SESSION_TTL: Duration = Duration::from_secs(8 * 3600);

type OidcClient = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

#[derive(Clone, Debug)]
pub struct AuthConfig {
    /// Environment variable prefix, e.g. `"BIG_BOOKMARKS"`.
    pub env_prefix: &'static str,
    /// Audit service slug, e.g. `"big-bookmarks"`.
    pub service_name: &'static str,
    /// Human-readable app name, e.g. `"Big Bookmarks"`.
    pub display_name: &'static str,
    /// Default dev origin when `<PREFIX>_OIDC_ORIGIN` is unset.
    pub default_origin: &'static str,
}

#[derive(Clone, Debug)]
pub struct AuthenticatedUser {
    pub sub: String,
    pub username: String,
    pub is_admin: bool,
    pub group_id: Option<i64>,
}

#[derive(Clone)]
pub struct AuthState {
    client: Option<Arc<OidcClient>>,
    client_id: String,
    service_name: &'static str,
    login_cookie_base: String,
    session_cookie_base: String,
    http: reqwest::Client,
    origin: String,
    account_url: Option<String>,
    logout_url: String,
    admin_role: String,
    secure_cookies: bool,
    logins: Arc<Mutex<HashMap<String, PendingLogin>>>,
    sessions: Arc<Mutex<HashMap<String, Session>>>,
    internal_mcp_key: Option<String>,
}

struct PendingLogin {
    csrf: String,
    nonce: Nonce,
    pkce_verifier: String,
    expires_at: Instant,
}

#[derive(Clone)]
struct Session {
    sub: String,
    username: String,
    is_admin: bool,
    expires_at: Instant,
}

#[derive(Serialize)]
struct SessionInfo {
    enabled: bool,
    username: Option<String>,
    is_admin: bool,
    account_url: Option<String>,
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: String,
    state: String,
}

pub async fn configure(protected: Router, cfg: AuthConfig) -> Router {
    let prefix = cfg.env_prefix;
    let issuer = env_opt(&format!("{prefix}_OIDC_ISSUER"));
    let client_id = env_opt(&format!("{prefix}_OIDC_CLIENT_ID"));
    let client_secret = env_opt(&format!("{prefix}_OIDC_CLIENT_SECRET"));
    let origin = env_opt(&format!("{prefix}_OIDC_ORIGIN"))
        .unwrap_or_else(|| cfg.default_origin.to_string())
        .trim_end_matches('/')
        .to_string();
    let admin_role =
        env_opt(&format!("{prefix}_OIDC_ADMIN_ROLE")).unwrap_or_else(|| "Admin".to_string());

    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .expect("Failed to build OIDC HTTP client");

    let (client, client_id_str, account_url, logout_url) = match (issuer, client_id) {
        (Some(iss), Some(cid)) => {
            let issuer_url =
                IssuerUrl::new(iss.clone()).unwrap_or_else(|e| panic!("Invalid {prefix}_OIDC_ISSUER: {e}"));
            let meta = CoreProviderMetadata::discover_async(issuer_url, &http)
                .await
                .expect("Failed to discover OIDC provider metadata");
            let redirect = RedirectUrl::new(format!("{origin}/api/auth/callback"))
                .expect("Invalid redirect URL");
            let mut c = CoreClient::from_provider_metadata(
                meta,
                ClientId::new(cid.clone()),
                client_secret.map(ClientSecret::new),
            );
            c = c.set_redirect_uri(redirect);
            let iss_trimmed = iss.trim_end_matches('/');
            let acct = format!("{iss_trimmed}/account");
            let mut lo = url::Url::parse(&format!("{iss_trimmed}/protocol/openid-connect/logout"))
                .expect("Invalid logout URL");
            lo.query_pairs_mut()
                .append_pair("client_id", &cid)
                .append_pair("post_logout_redirect_uri", &format!("{origin}/"));
            tracing::info!(issuer = %iss, origin = %origin, app = cfg.display_name, "Keycloak OIDC enabled");
            (Some(Arc::new(c)), cid, Some(acct), lo.to_string())
        }
        _ => {
            if !auth_disabled_for_dev(prefix) {
                panic!(
                    "{prefix}_OIDC_ISSUER and {prefix}_OIDC_CLIENT_ID must be set. \
                     For local development without sign-in, set {prefix}_ALLOW_NO_AUTH=true"
                );
            }
            tracing::warn!(
                "{prefix}_ALLOW_NO_AUTH is set: sign-in is DISABLED, everyone is 'local-dev' admin"
            );
            (None, String::new(), None, "/".to_string())
        }
    };

    let state = AuthState {
        client,
        client_id: client_id_str,
        service_name: cfg.service_name,
        login_cookie_base: format!("{prefix}_login"),
        session_cookie_base: format!("{prefix}_session"),
        http,
        secure_cookies: origin.starts_with("https://"),
        origin,
        account_url,
        logout_url,
        admin_role,
        logins: Arc::new(Mutex::new(HashMap::new())),
        sessions: Arc::new(Mutex::new(HashMap::new())),
        internal_mcp_key: env_opt("BFC_INTERNAL_MCP_KEY"),
    };

    let auth_routes = Router::new()
        .route("/api/auth/session", get(session_info))
        .route("/api/auth/login", get(login))
        .route("/api/auth/callback", get(callback))
        .route("/api/auth/logout", post(logout))
        .with_state(state.clone());

    let guarded = protected.layer(middleware::from_fn_with_state(state, require_auth));
    auth_routes.merge(guarded)
}

async fn require_auth(
    State(state): State<AuthState>,
    mut req: Request,
    next: Next,
) -> Response {
    if state.client.is_none() {
        req.extensions_mut().insert(AuthenticatedUser {
            sub: "local-dev".to_string(),
            username: "Local Dev".to_string(),
            is_admin: true,
            group_id: None,
        });
        return next.run(req).await;
    }

    if let Some(u) = internal_mcp_user(&state, req.headers()) {
        req.extensions_mut().insert(u);
        return next.run(req).await;
    }

    if let Some(s) = current_session(&state, req.headers()) {
        if !valid_origin(&state.origin, req.method(), req.headers()) {
            return StatusCode::FORBIDDEN.into_response();
        }
        req.extensions_mut().insert(AuthenticatedUser {
            sub: s.sub,
            username: s.username,
            is_admin: s.is_admin,
            group_id: None,
        });
        next.run(req).await
    } else {
        (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "Sign-in required" })),
        )
            .into_response()
    }
}

async fn session_info(State(state): State<AuthState>, headers: HeaderMap) -> Json<SessionInfo> {
    if state.client.is_none() {
        return Json(SessionInfo {
            enabled: false,
            username: Some("Local Dev".to_string()),
            is_admin: true,
            account_url: None,
        });
    }
    let s = current_session(&state, &headers);
    Json(SessionInfo {
        enabled: true,
        username: s.as_ref().map(|x| x.username.clone()),
        is_admin: s.as_ref().is_some_and(|x| x.is_admin),
        account_url: state.account_url.clone(),
    })
}

async fn login(State(state): State<AuthState>) -> Response {
    let Some(client) = &state.client else {
        return Redirect::to("/").into_response();
    };
    let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
    let (auth_url, csrf_token, nonce) = client
        .authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        )
        .add_scope(Scope::new("profile".to_string()))
        .add_scope(Scope::new("email".to_string()))
        .set_pkce_challenge(pkce_challenge)
        .url();

    let cookie_id = random_token();
    {
        let mut map = state.logins.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        map.retain(|_, v| v.expires_at > now);
        map.insert(
            cookie_id.clone(),
            PendingLogin {
                csrf: csrf_token.secret().clone(),
                nonce,
                pkce_verifier: pkce_verifier.secret().clone(),
                expires_at: now + LOGIN_TTL,
            },
        );
    }

    let mut res = (StatusCode::SEE_OTHER, [(LOCATION, auth_url.as_str())]).into_response();
    let cookie = build_cookie(
        &cookie_name(&state.login_cookie_base, state.secure_cookies),
        &cookie_id,
        LOGIN_TTL.as_secs(),
        state.secure_cookies,
    );
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        res.headers_mut().append(SET_COOKIE, hv);
    }
    res
}

async fn callback(
    State(state): State<AuthState>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let Some(client) = &state.client else {
        return Redirect::to("/").into_response();
    };
    let ip = audit_client_ip(&headers);
    let login_cookie_name = cookie_name(&state.login_cookie_base, state.secure_cookies);
    let Some(cookie_id) = read_cookie(&headers, &login_cookie_name) else {
        emit_auth_audit(&state.http, state.service_name, "", "unknown", "", "auth.failed", "warning", "denied", &ip, "Missing login cookie", serde_json::json!({ "client_id": state.client_id }));
        return Redirect::to("/?auth=failed").into_response();
    };
    let pending = {
        let mut map = state.logins.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&cookie_id)
    };
    let Some(pending) = pending.filter(|p| p.expires_at > Instant::now() && p.csrf == q.state)
    else {
        emit_auth_audit(&state.http, state.service_name, "", "unknown", "", "auth.failed", "warning", "denied", &ip, "Invalid or expired login state", serde_json::json!({ "client_id": state.client_id }));
        return Redirect::to("/?auth=failed").into_response();
    };

    let token_res = match client.exchange_code(AuthorizationCode::new(q.code)) {
        Ok(req) => req
            .set_pkce_verifier(PkceCodeVerifier::new(pending.pkce_verifier))
            .request_async(&state.http)
            .await,
        Err(_) => {
            emit_auth_audit(&state.http, state.service_name, "", "unknown", "", "auth.failed", "warning", "denied", &ip, "OIDC code exchange setup error", serde_json::json!({ "client_id": state.client_id }));
            return Redirect::to("/?auth=failed").into_response();
        }
    };
    let Ok(tokens) = token_res else {
        emit_auth_audit(&state.http, state.service_name, "", "unknown", "", "auth.failed", "warning", "denied", &ip, "OIDC token exchange error", serde_json::json!({ "client_id": state.client_id }));
        return Redirect::to("/?auth=failed").into_response();
    };
    let Some(id_token) = tokens.id_token() else {
        emit_auth_audit(&state.http, state.service_name, "", "unknown", "", "auth.failed", "warning", "denied", &ip, "Missing ID token", serde_json::json!({ "client_id": state.client_id }));
        return Redirect::to("/?auth=failed").into_response();
    };
    let Ok(claims) = id_token.claims(&client.id_token_verifier(), &pending.nonce) else {
        emit_auth_audit(&state.http, state.service_name, "", "unknown", "", "auth.failed", "warning", "denied", &ip, "ID token verification failed", serde_json::json!({ "client_id": state.client_id }));
        return Redirect::to("/?auth=failed").into_response();
    };

    let sub = claims.subject().to_string();
    let full_name = claims
        .name()
        .and_then(|n| n.get(None))
        .map(|s| s.to_string())
        .or_else(|| {
            let g = claims.given_name().and_then(|n| n.get(None)).map(|s| s.as_str()).unwrap_or("");
            let f = claims.family_name().and_then(|n| n.get(None)).map(|s| s.as_str()).unwrap_or("");
            let joined = format!("{g} {f}").trim().to_string();
            if joined.is_empty() { None } else { Some(joined) }
        })
        .or_else(|| claims.preferred_username().map(|u| u.to_string()))
        .unwrap_or_else(|| sub.clone());

    let mut roles = extract_jwt_roles(&id_token.to_string(), &state.client_id);
    roles.extend(extract_jwt_roles(tokens.access_token().secret(), &state.client_id));
    let is_admin = roles.iter().any(|r| r.eq_ignore_ascii_case(&state.admin_role));

    let sid = random_token();
    emit_auth_audit(
        &state.http,
        state.service_name,
        &sub,
        &full_name,
        &sid[..sid.len().min(12)],
        "auth.login",
        "info",
        "ok",
        &ip,
        "Signed in via Keycloak SSO",
        serde_json::json!({ "is_admin": is_admin, "client_id": state.client_id }),
    );
    {
        let mut map = state.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        map.retain(|_, v| v.expires_at > now);
        map.insert(
            sid.clone(),
            Session {
                sub,
                username: full_name,
                is_admin,
                expires_at: now + SESSION_TTL,
            },
        );
    }

    let mut res = Redirect::to("/").into_response();
    let clear_login = build_cookie(&login_cookie_name, "", 0, state.secure_cookies);
    let sess_cookie = build_cookie(
        &cookie_name(&state.session_cookie_base, state.secure_cookies),
        &sid,
        SESSION_TTL.as_secs(),
        state.secure_cookies,
    );
    if let Ok(hv) = HeaderValue::from_str(&clear_login) {
        res.headers_mut().append(SET_COOKIE, hv);
    }
    if let Ok(hv) = HeaderValue::from_str(&sess_cookie) {
        res.headers_mut().append(SET_COOKIE, hv);
    }
    res
}

async fn logout(State(state): State<AuthState>, headers: HeaderMap) -> Response {
    let ip = audit_client_ip(&headers);
    let sess_name = cookie_name(&state.session_cookie_base, state.secure_cookies);
    if let Some(sid) = read_cookie(&headers, &sess_name) {
        let removed = state.sessions.lock().unwrap_or_else(|e| e.into_inner()).remove(&sid);
        if let Some(sess) = removed {
            emit_auth_audit(
                &state.http,
                state.service_name,
                &sess.sub,
                &sess.username,
                &sid[..sid.len().min(12)],
                "auth.logout",
                "info",
                "ok",
                &ip,
                "Signed out",
                serde_json::json!({ "client_id": state.client_id }),
            );
        }
    }
    let mut res = Redirect::to(&state.logout_url).into_response();
    let clear = build_cookie(&sess_name, "", 0, state.secure_cookies);
    if let Ok(hv) = HeaderValue::from_str(&clear) {
        res.headers_mut().append(SET_COOKIE, hv);
    }
    res
}

pub fn valid_origin(expected_origin: &str, method: &axum::http::Method, headers: &HeaderMap) -> bool {
    matches!(
        *method,
        axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS
    ) || headers
        .get(axum::http::header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        == Some(expected_origin)
}

fn current_session(state: &AuthState, headers: &HeaderMap) -> Option<Session> {
    let name = cookie_name(&state.session_cookie_base, state.secure_cookies);
    let sid = read_cookie(headers, &name)?;
    let map = state.sessions.lock().unwrap_or_else(|e| e.into_inner());
    let s = map.get(&sid)?;
    if s.expires_at > Instant::now() {
        Some(s.clone())
    } else {
        None
    }
}

pub fn extract_jwt_roles(jwt: &str, client_id: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    let Some(payload) = jwt.split('.').nth(1) else {
        return out;
    };
    let Ok(bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload) else {
        return out;
    };
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return out;
    };
    if let Some(arr) = val
        .get("realm_access")
        .and_then(|r| r.get("roles"))
        .and_then(|r| r.as_array())
    {
        for r in arr.iter().filter_map(|v| v.as_str()) {
            out.insert(r.to_string());
        }
    }
    if !client_id.is_empty() {
        if let Some(arr) = val
            .get("resource_access")
            .and_then(|r| r.get(client_id))
            .and_then(|r| r.get("roles"))
            .and_then(|r| r.as_array())
        {
            for r in arr.iter().filter_map(|v| v.as_str()) {
                out.insert(r.to_string());
            }
        }
    }
    for key in ["roles", "groups"] {
        if let Some(arr) = val.get(key).and_then(|r| r.as_array()) {
            for r in arr.iter().filter_map(|v| v.as_str()) {
                out.insert(r.trim_start_matches('/').to_string());
            }
        }
    }
    out
}

pub fn cookie_name(base: &str, secure: bool) -> String {
    if secure {
        format!("__Host-{base}")
    } else {
        base.to_string()
    }
}

pub fn build_cookie(name: &str, value: &str, max_age: u64, secure: bool) -> String {
    let sec = if secure { "; Secure" } else { "" };
    format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{sec}")
}

pub fn read_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(COOKIE) {
        let Ok(s) = val.to_str() else { continue };
        for part in s.split(';') {
            let trimmed = part.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim() == name {
                    return Some(v.trim().to_string());
                }
            }
        }
    }
    None
}

pub fn random_token() -> String {
    CsrfToken::new_random().secret().clone()
}

pub fn auth_disabled_for_dev(prefix: &str) -> bool {
    env_opt(&format!("{prefix}_ALLOW_NO_AUTH"))
        .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
}

fn env_opt(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn internal_mcp_user(state: &AuthState, headers: &HeaderMap) -> Option<AuthenticatedUser> {
    let expected = state.internal_mcp_key.as_deref()?;
    if expected.is_empty() {
        return None;
    }
    let provided = headers
        .get("x-bfc-internal-key")
        .and_then(|v| v.to_str().ok())?;
    if !constant_time_eq(expected.as_bytes(), provided.as_bytes()) {
        return None;
    }
    let sub = headers
        .get("x-bfc-user-sub")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();
    let username = headers
        .get("x-bfc-user-name")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("mcp")
        .to_string();
    let is_admin = headers
        .get("x-bfc-user-admin")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    Some(AuthenticatedUser {
        sub,
        username,
        is_admin,
        group_id: None,
    })
}

fn audit_client_ip(headers: &HeaderMap) -> String {
    if let Some(ip) = headers
        .get("cf-connecting-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return ip.to_string();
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
    headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("")
        .to_string()
}

#[allow(clippy::too_many_arguments)]
fn emit_auth_audit(
    http: &reqwest::Client,
    app: &'static str,
    actor_id: &str,
    actor_name: &str,
    session_id: &str,
    action: &str,
    severity: &str,
    status: &str,
    ip: &str,
    summary: &str,
    metadata: serde_json::Value,
) {
    let key = std::env::var("BFC_INTERNAL_MCP_KEY").unwrap_or_default();
    if key.trim().is_empty() {
        return;
    }
    let base = std::env::var("BIG_AUDIT_URL")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "http://big-audit-backend:3017".to_string());
    let url = format!("{base}/api/ingest");
    let body = serde_json::json!({
        "app": app,
        "actor_type": "user",
        "actor_id": actor_id,
        "actor_name": actor_name,
        "session_id": session_id,
        "action": action,
        "resource_type": "session",
        "resource_id": session_id,
        "summary": summary,
        "severity": severity,
        "status": status,
        "ip": ip,
        "metadata": metadata,
    })
    .to_string();
    let client = http.clone();
    tokio::spawn(async move {
        let _ = client
            .post(url)
            .header("X-BFC-Internal-Key", key)
            .header("Content-Type", "application/json")
            .timeout(Duration::from_secs(3))
            .body(body)
            .send()
            .await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Method;

    #[test]
    fn cookie_hardening_uses_host_prefix_on_https() {
        assert_eq!(cookie_name("BIG_NOTES_session", true), "__Host-BIG_NOTES_session");
        assert_eq!(cookie_name("BIG_NOTES_session", false), "BIG_NOTES_session");
        let c = build_cookie("__Host-BIG_NOTES_session", "abc", 3600, true);
        assert!(c.contains("HttpOnly"));
        assert!(c.contains("SameSite=Lax"));
        assert!(c.contains("Secure"));
        assert!(c.contains("Path=/"));
    }

    #[test]
    fn origin_csrf_allows_safe_methods_and_blocks_cross_origin_writes() {
        let mut h = HeaderMap::new();
        assert!(valid_origin("https://notes.bigfriendlycompany.eu", &Method::GET, &h));
        assert!(!valid_origin("https://notes.bigfriendlycompany.eu", &Method::POST, &h));
        h.insert(axum::http::header::ORIGIN, HeaderValue::from_static("https://evil.example"));
        assert!(!valid_origin("https://notes.bigfriendlycompany.eu", &Method::POST, &h));
        h.insert(axum::http::header::ORIGIN, HeaderValue::from_static("https://notes.bigfriendlycompany.eu"));
        assert!(valid_origin("https://notes.bigfriendlycompany.eu", &Method::POST, &h));
    }

    #[test]
    fn constant_time_equality_works() {
        assert!(constant_time_eq(b"secret-key", b"secret-key"));
        assert!(!constant_time_eq(b"secret-key", b"secret-kez"));
        assert!(!constant_time_eq(b"short", b"longer"));
    }

    #[test]
    fn jwt_roles_extracted_from_realm_and_client() {
        let payload = serde_json::json!({
            "realm_access": { "roles": ["Admin", "user"] },
            "resource_access": { "big-notes": { "roles": ["editor"] } },
            "groups": ["/staff"]
        });
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.to_string());
        let jwt = format!("hdr.{b64}.sig");
        let roles = extract_jwt_roles(&jwt, "big-notes");
        assert!(roles.contains("Admin"));
        assert!(roles.contains("editor"));
        assert!(roles.contains("staff"));
    }
}
