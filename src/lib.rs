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
    RedirectUrl, RefreshToken, Scope, TokenResponse,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const LOGIN_TTL: Duration = Duration::from_secs(300);
/// Upper bound only: Keycloak decides when a sign-in ends, via revalidation.
const SESSION_TTL: Duration = Duration::from_secs(24 * 3600);
/// Longer ID tokens are left out of the sign-out URL so it fits proxy header buffers.
const MAX_ID_TOKEN_HINT: usize = 3500;
/// How often a browser session's claims are revalidated with the IdP (FLEET-SESSION).
const REVALIDATE_INTERVAL: Duration = Duration::from_secs(300);
const BEARER_CACHE_TTL: Duration = Duration::from_secs(60);

fn hash_session_id(sid: &str) -> String {
    hex::encode(Sha256::digest(sid.as_bytes()))
}

type OidcClient = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

#[derive(Clone, Debug)]
pub struct AuditEvent {
    pub app: &'static str,
    pub actor_id: String,
    pub actor_name: String,
    pub session_id: String,
    pub action: String,
    pub severity: String,
    pub status: String,
    pub ip: String,
    pub summary: String,
    pub metadata: serde_json::Value,
}

pub type AuditSink = Arc<dyn Fn(AuditEvent) + Send + Sync>;

#[derive(Clone)]
pub struct AuthConfig {
    /// Environment variable prefix, e.g. `"BIG_BOOKMARKS"`.
    pub env_prefix: &'static str,
    /// Audit service slug, e.g. `"big-bookmarks"`.
    pub service_name: &'static str,
    /// Human-readable app name, e.g. `"Big Bookmarks"`.
    pub display_name: &'static str,
    /// Default dev origin when `<PREFIX>_OIDC_ORIGIN` is unset.
    pub default_origin: &'static str,
    /// Whether `x-bfc-internal-key` + `x-bfc-user-*` headers are accepted (default: true).
    pub allow_internal_headers: bool,
    /// Whether `Authorization: Bearer <token>` is validated via OIDC `/userinfo`
    /// (for native desktop clients like Big Office Suite; default: false).
    pub allow_bearer_auth: bool,
    /// Whether accounts that only have the `clients` realm role may sign in (default: false).
    pub admit_clients: bool,
    /// Optional local audit sink (used by `big-audit` to record events directly in its own DB).
    pub audit_sink: Option<AuditSink>,
}

impl AuthConfig {
    pub fn new(
        env_prefix: &'static str,
        service_name: &'static str,
        display_name: &'static str,
        default_origin: &'static str,
    ) -> Self {
        Self {
            env_prefix,
            service_name,
            display_name,
            default_origin,
            allow_internal_headers: true,
            allow_bearer_auth: false,
            admit_clients: false,
            audit_sink: None,
        }
    }

    pub fn without_internal_headers(mut self) -> Self {
        self.allow_internal_headers = false;
        self
    }

    pub fn with_bearer_auth(mut self) -> Self {
        self.allow_bearer_auth = true;
        self
    }

    /// Lets client accounts in; the app must then limit what `is_client` users can do.
    pub fn admitting_clients(mut self) -> Self {
        self.admit_clients = true;
        self
    }

    pub fn with_audit_sink(mut self, sink: AuditSink) -> Self {
        self.audit_sink = Some(sink);
        self
    }
}

#[derive(Clone, Debug)]
pub struct AuthenticatedUser {
    pub sub: String,
    pub username: String,
    pub is_admin: bool,
    pub group_id: Option<i64>,
    /// For a client account: only set when Keycloak marks the address as verified.
    pub email: Option<String>,
    /// An outside client: has `clients`, neither `user` nor the admin role.
    pub is_client: bool,
}

#[derive(Clone)]
struct CachedBearer {
    user: AuthenticatedUser,
    expires_at: Instant,
}

#[derive(Clone)]
pub struct AuthState {
    admits_clients: bool,
    display_name: &'static str,
    client: Option<Arc<OidcClient>>,
    client_id: String,
    service_name: &'static str,
    login_cookie_base: String,
    session_cookie_base: String,
    http: reqwest::Client,
    origin: String,
    account_url: Option<String>,
    userinfo_url: Option<String>,
    logout_url: String,
    admin_role: String,
    secure_cookies: bool,
    allow_internal_headers: bool,
    allow_bearer_auth: bool,
    logins: Arc<Mutex<HashMap<String, PendingLogin>>>,
    sessions: Arc<Mutex<HashMap<String, Session>>>,
    bearer_cache: Arc<Mutex<HashMap<String, CachedBearer>>>,
    audit_sink: Option<AuditSink>,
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
    is_client: bool,
    email: Option<String>,
    expires_at: Instant,
    /// Sent back to Keycloak on sign-out so it does not ask for confirmation.
    id_token: Option<String>,
    /// Refresh token from the token endpoint; never sent to the browser.
    refresh_token: Option<String>,
    /// When the IdP last revalidated this session's claims.
    validated_at: Instant,
    /// Serializes refresh-grant rotation so concurrent requests cannot race it.
    refresh_lock: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Serialize)]
struct SessionInfo {
    enabled: bool,
    sub: Option<String>,
    username: Option<String>,
    is_admin: bool,
    is_client: bool,
    account_url: Option<String>,
}

#[derive(Deserialize)]
struct CallbackQuery {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

pub async fn configure(protected: Router, cfg: AuthConfig) -> Router {
    let state = build_state(cfg).await;
    configure_with_state(state, protected)
}

pub async fn build_state(cfg: AuthConfig) -> AuthState {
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

    let (client, client_id_str, account_url, userinfo_url, logout_url) = match (issuer, client_id) {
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
            let userinfo = format!("{iss_trimmed}/protocol/openid-connect/userinfo");
            let mut lo = url::Url::parse(&format!("{iss_trimmed}/protocol/openid-connect/logout"))
                .expect("Invalid logout URL");
            lo.query_pairs_mut()
                .append_pair("client_id", &cid)
                .append_pair("post_logout_redirect_uri", &format!("{origin}/"));
            tracing::info!(issuer = %iss, origin = %origin, app = cfg.display_name, "Keycloak OIDC enabled");
            (Some(Arc::new(c)), cid, Some(acct), Some(userinfo), lo.to_string())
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
            (None, String::new(), None, None, "/".to_string())
        }
    };

    AuthState {
        admits_clients: cfg.admit_clients,
        display_name: cfg.display_name,
        client,
        client_id: client_id_str,
        service_name: cfg.service_name,
        login_cookie_base: format!("{prefix}_login"),
        session_cookie_base: format!("{prefix}_session"),
        http,
        secure_cookies: origin.starts_with("https://"),
        origin,
        account_url,
        userinfo_url,
        logout_url,
        admin_role,
        allow_internal_headers: cfg.allow_internal_headers,
        allow_bearer_auth: cfg.allow_bearer_auth,
        logins: Arc::new(Mutex::new(HashMap::new())),
        sessions: Arc::new(Mutex::new(HashMap::new())),
        bearer_cache: Arc::new(Mutex::new(HashMap::new())),
        audit_sink: cfg.audit_sink,
        internal_mcp_key: env_opt("BFC_INTERNAL_MCP_KEY"),
    }
}

pub fn configure_with_state(state: AuthState, protected: Router) -> Router {
    let auth_routes = Router::new()
        .route("/api/auth/session", get(session_info))
        .route("/api/auth/login", get(login))
        .route("/api/auth/callback", get(callback))
        .route("/api/auth/logout", post(logout))
        .with_state(state.clone());

    let guarded = protected.layer(middleware::from_fn_with_state(state, require_auth));
    auth_routes.merge(guarded)
}

/// Guards `management` routes with admin-only auth and `authed_routes` with any-user auth,
/// adding `Cache-Control: no-store` to responses (used by Big Search).
pub fn configure_admin_and_authed(
    state: AuthState,
    management: Router,
    authed_routes: Router,
) -> Router {
    let auth_routes = Router::new()
        .route("/api/auth/session", get(session_info))
        .route("/api/auth/login", get(login))
        .route("/api/auth/callback", get(callback))
        .route("/api/auth/logout", post(logout))
        .with_state(state.clone());
    let authed = authed_routes.route_layer(middleware::from_fn_with_state(
        state.clone(),
        require_auth,
    ));
    let admin = management.route_layer(middleware::from_fn_with_state(state, require_admin));
    admin
        .merge(authed)
        .merge(auth_routes)
        .layer(middleware::map_response(|mut res: Response| async move {
            res.headers_mut().insert(
                axum::http::header::CACHE_CONTROL,
                HeaderValue::from_static("no-store"),
            );
            res
        }))
}

async fn require_admin(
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
            email: None,
            is_client: false,
        });
        return next.run(req).await;
    }
    match resolve_request_user(&state, req.method(), req.headers()).await {
        Some(Ok(user)) if user.is_admin => {
            req.extensions_mut().insert(user);
            next.run(req).await
        }
        Some(Ok(_)) => (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Admin role required" })),
        )
            .into_response(),
        Some(Err(status)) => status.into_response(),
        None => (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "Sign-in required" })),
        )
            .into_response(),
    }
}

async fn resolve_request_user(
    state: &AuthState,
    method: &axum::http::Method,
    headers: &HeaderMap,
) -> Option<Result<AuthenticatedUser, StatusCode>> {
    if state.allow_internal_headers {
        if let Some(u) = internal_mcp_user(state, headers) {
            return Some(Ok(u));
        }
    }
    if state.allow_bearer_auth {
        if let Some(u) = bearer_user(state, headers).await {
            return Some(Ok(u));
        }
    }
    let s = authenticated_session(state, headers).await?;
    if !valid_origin(&state.origin, method, headers) {
        return Some(Err(StatusCode::FORBIDDEN));
    }
    Some(Ok(AuthenticatedUser {
        sub: s.sub,
        username: s.username,
        is_admin: s.is_admin,
        group_id: None,
        email: s.email,
        is_client: s.is_client,
    }))
}

pub async fn resolve_optional_user(
    state: &AuthState,
    headers: &HeaderMap,
) -> Option<AuthenticatedUser> {
    if state.client.is_none() {
        return Some(AuthenticatedUser {
            sub: "local-dev".to_string(),
            username: "Local Dev".to_string(),
            is_admin: true,
            group_id: None,
            email: None,
            is_client: false,
        });
    }
    if state.allow_internal_headers {
        if let Some(u) = internal_mcp_user(state, headers) {
            return Some(u);
        }
    }
    if state.allow_bearer_auth {
        if let Some(u) = bearer_user(state, headers).await {
            return Some(u);
        }
    }
    authenticated_session(state, headers).await.map(|s| AuthenticatedUser {
        sub: s.sub,
        username: s.username,
        is_admin: s.is_admin,
        group_id: None,
        email: s.email,
        is_client: s.is_client,
    })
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
            email: None,
            is_client: false,
        });
        return next.run(req).await;
    }

    match resolve_request_user(&state, req.method(), req.headers()).await {
        Some(Ok(u)) => {
            req.extensions_mut().insert(u);
            next.run(req).await
        }
        Some(Err(status)) => status.into_response(),
        None => (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "Sign-in required" })),
        )
            .into_response(),
    }
}

async fn session_info(State(state): State<AuthState>, headers: HeaderMap) -> Json<SessionInfo> {
    if state.client.is_none() {
        return Json(SessionInfo {
            enabled: false,
            sub: Some("local-dev".to_string()),
            username: Some("Local Dev".to_string()),
            is_admin: true,
            is_client: false,
            account_url: None,
        });
    }
    if state.allow_bearer_auth {
        if let Some(u) = bearer_user(&state, &headers).await {
            return Json(SessionInfo {
                enabled: true,
                sub: Some(u.sub),
                username: Some(u.username),
                is_admin: u.is_admin,
                is_client: u.is_client,
                account_url: state.account_url.clone(),
            });
        }
    }
    let s = authenticated_session(&state, &headers).await;
    Json(SessionInfo {
        enabled: true,
        sub: s.as_ref().map(|x| x.sub.clone()),
        username: s.as_ref().map(|x| x.username.clone()),
        is_admin: s.as_ref().is_some_and(|x| x.is_admin),
        is_client: s.as_ref().is_some_and(|x| x.is_client),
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
    if let Some(err_code) = q.error.as_deref() {
        let desc = q.error_description.as_deref().unwrap_or("");
        tracing::warn!(error = %err_code, description = %desc, "OIDC provider returned callback error");
        emit_auth_audit(
            &state,
            "",
            "unknown",
            "",
            "auth.failed",
            "warning",
            "denied",
            &ip,
            "OIDC provider returned error",
            serde_json::json!({ "client_id": state.client_id, "error": err_code, "description": desc }),
        );
        return Redirect::to("/?auth=failed").into_response();
    }
    let (Some(code), Some(q_state)) = (q.code, q.state) else {
        emit_auth_audit(&state, "", "unknown", "", "auth.failed", "warning", "denied", &ip, "Missing OIDC code or state", serde_json::json!({ "client_id": state.client_id }));
        return Redirect::to("/?auth=failed").into_response();
    };
    let login_cookie_name = cookie_name(&state.login_cookie_base, state.secure_cookies);
    let Some(cookie_id) = read_cookie(&headers, &login_cookie_name) else {
        emit_auth_audit(&state, "", "unknown", "", "auth.failed", "warning", "denied", &ip, "Missing login cookie", serde_json::json!({ "client_id": state.client_id }));
        return Redirect::to("/?auth=failed").into_response();
    };
    let pending = {
        let mut map = state.logins.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&cookie_id)
    };
    let Some(pending) = pending.filter(|p| p.expires_at > Instant::now() && p.csrf == q_state)
    else {
        emit_auth_audit(&state, "", "unknown", "", "auth.failed", "warning", "denied", &ip, "Invalid or expired login state", serde_json::json!({ "client_id": state.client_id }));
        return Redirect::to("/?auth=failed").into_response();
    };

    let token_res = match client.exchange_code(AuthorizationCode::new(code)) {
        Ok(req) => req
            .set_pkce_verifier(PkceCodeVerifier::new(pending.pkce_verifier))
            .request_async(&state.http)
            .await,
        Err(_) => {
            emit_auth_audit(&state, "", "unknown", "", "auth.failed", "warning", "denied", &ip, "OIDC code exchange setup error", serde_json::json!({ "client_id": state.client_id }));
            return Redirect::to("/?auth=failed").into_response();
        }
    };
    let Ok(tokens) = token_res else {
        emit_auth_audit(&state, "", "unknown", "", "auth.failed", "warning", "denied", &ip, "OIDC token exchange error", serde_json::json!({ "client_id": state.client_id }));
        return Redirect::to("/?auth=failed").into_response();
    };
    // FLEET-SESSION: retain the refresh token memory-only for periodic revalidation.
    let refresh_token = tokens.refresh_token().map(|t| t.secret().clone());
    let Some(id_token) = tokens.id_token() else {
        emit_auth_audit(&state, "", "unknown", "", "auth.failed", "warning", "denied", &ip, "Missing ID token", serde_json::json!({ "client_id": state.client_id }));
        return Redirect::to("/?auth=failed").into_response();
    };
    let Ok(claims) = id_token.claims(&client.id_token_verifier(), &pending.nonce) else {
        emit_auth_audit(&state, "", "unknown", "", "auth.failed", "warning", "denied", &ip, "ID token verification failed", serde_json::json!({ "client_id": state.client_id }));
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

    let mut realm = realm_roles(&id_token.to_string());
    realm.extend(realm_roles(tokens.access_token().secret()));
    let mut roles = extract_jwt_roles(&id_token.to_string(), &state.client_id);
    roles.extend(extract_jwt_roles(tokens.access_token().secret(), &state.client_id));
    let is_admin = roles.iter().any(|r| r.eq_ignore_ascii_case(&state.admin_role));
    let Some(is_client) = admission(is_admin, &realm, state.admits_clients) else {
        emit_auth_audit(&state, &sub, &full_name, "", "auth.denied", "warning", "denied", &ip, "Account has no role for this app", serde_json::json!({ "client_id": state.client_id }));
        return no_access(&state, &id_token.to_string());
    };
    let email = claims
        .email()
        .map(|e| e.trim().to_string())
        .filter(|e| !e.is_empty())
        .filter(|_| !is_client || claims.email_verified() == Some(true));

    let sid = random_token();
    let sid_hash = hash_session_id(&sid);
    emit_auth_audit(
        &state,
        &sub,
        &full_name,
        &sid_hash[..12],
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
            sid_hash,
            Session {
                sub,
                username: full_name,
                is_admin,
                is_client,
                email,
                expires_at: now + SESSION_TTL,
                id_token: Some(id_token.to_string()),
                refresh_token,
                validated_at: now,
                refresh_lock: Arc::new(tokio::sync::Mutex::new(())),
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
    let mut target = state.logout_url.clone();
    if let Some(sid) = read_cookie(&headers, &sess_name) {
        let sid_hash = hash_session_id(&sid);
        let removed = {
            let mut map = state.sessions.lock().unwrap_or_else(|e| e.into_inner());
            map.remove(&sid_hash).or_else(|| map.remove(&sid))
        };
        if let Some(sess) = removed {
            if let Some(hint) = sess.id_token.as_deref().filter(|t| t.len() <= MAX_ID_TOKEN_HINT) {
                // A JWT is URL-safe, so it needs no encoding.
                target = format!("{target}&id_token_hint={hint}");
            }
            emit_auth_audit(
                &state,
                &sess.sub,
                &sess.username,
                &sid_hash[..12],
                "auth.logout",
                "info",
                "ok",
                &ip,
                "Signed out",
                serde_json::json!({ "client_id": state.client_id }),
            );
        }
    }
    let mut res = Redirect::to(&target).into_response();
    let clear = build_cookie(&sess_name, "", 0, state.secure_cookies);
    if let Ok(hv) = HeaderValue::from_str(&clear) {
        res.headers_mut().append(SET_COOKIE, hv);
    }
    res
}

/// Who may sign in: staff (`user` or admin), and `clients` where the app admits them.
/// Returns whether the account is a client one, or `None` to refuse it.
fn admission(is_admin: bool, realm_roles: &HashSet<String>, admits_clients: bool) -> Option<bool> {
    let has = |name: &str| realm_roles.iter().any(|r| r.eq_ignore_ascii_case(name));
    if is_admin || has("user") {
        Some(false)
    } else if admits_clients && has("clients") {
        Some(true)
    } else {
        None
    }
}

fn realm_roles(jwt: &str) -> HashSet<String> {
    let claims = decode_jwt_payload(jwt).unwrap_or_default();
    let roles = claims.get("realm_access").and_then(|r| r.get("roles")).and_then(|r| r.as_array());
    roles.into_iter().flatten().filter_map(|v| v.as_str()).map(str::to_string).collect()
}

fn no_access(state: &AuthState, id_token: &str) -> Response {
    let mut sign_out = state.logout_url.clone();
    if id_token.len() <= MAX_ID_TOKEN_HINT {
        sign_out = format!("{sign_out}&id_token_hint={id_token}");
    }
    let sign_out = sign_out.replace('&', "&amp;").replace('"', "&quot;");
    let page = format!(
        "<!doctype html><meta charset=\"utf-8\"><title>No access</title>\
         <p>This account has no access to {}.</p><p><a href=\"{sign_out}\">Sign out</a></p>",
        state.display_name
    );
    (StatusCode::FORBIDDEN, axum::response::Html(page)).into_response()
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

fn read_session_id(state: &AuthState, headers: &HeaderMap) -> Option<String> {
    let name = cookie_name(&state.session_cookie_base, state.secure_cookies);
    read_cookie(headers, &name)
}

fn lookup_session_key(map: &HashMap<String, Session>, sid: &str) -> Option<String> {
    let hashed = hash_session_id(sid);
    if map.contains_key(&hashed) {
        Some(hashed)
    } else if map.contains_key(sid) {
        Some(sid.to_string())
    } else {
        None
    }
}

fn current_session(state: &AuthState, sid: &str) -> Option<Session> {
    let map = state.sessions.lock().unwrap_or_else(|e| e.into_inner());
    let key = lookup_session_key(&map, sid)?;
    let s = map.get(&key)?;
    if s.expires_at > Instant::now() {
        Some(s.clone())
    } else {
        None
    }
}

/// True when the session's claims were revalidated with the IdP recently enough.
fn session_validation_fresh(s: &Session) -> bool {
    s.validated_at + REVALIDATE_INTERVAL > Instant::now()
}

/// Resolves the browser session for a request, revalidating stale claims with
/// the IdP first (FLEET-SESSION). Fail closed: a session whose revalidation
/// fails is never accepted, though the stale entry remains stored for retry.
async fn authenticated_session(state: &AuthState, headers: &HeaderMap) -> Option<Session> {
    let sid = read_session_id(state, headers)?;
    match current_session(state, &sid) {
        Some(s) if session_validation_fresh(&s) => Some(s),
        Some(_) => revalidate_session(state, &sid).await,
        None => None,
    }
}

/// Decodes a JWT payload segment without verifying its signature. Only used for
/// tokens received directly from the token endpoint over the back channel;
/// parsing fails closed, mirroring `extract_jwt_roles`.
fn decode_jwt_payload(jwt: &str) -> Option<serde_json::Value> {
    let payload = jwt.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    serde_json::from_slice::<serde_json::Value>(&bytes).ok()
}

struct FreshClaims {
    username: String,
    is_admin: bool,
    is_client: bool,
}

/// Validates a fresh access token from a refresh grant against the stored
/// session subject, deriving name/roles with the existing `extract_jwt_roles`
/// pattern. Returns None (fail closed) on any parse, claim, or subject failure.
fn validate_refreshed_claims(
    access_token: &str,
    id_token: Option<&str>,
    client_id: &str,
    admin_role: &str,
    session_sub: &str,
    admits_clients: bool,
) -> Option<FreshClaims> {
    let claims = decode_jwt_payload(access_token)?;
    // Keycloak only puts `sub` in the access token when the client has its `basic` scope,
    // so the ID token counts too. Every subject present must be the signed-in one.
    let id_claims = id_token.and_then(decode_jwt_payload);
    let subjects: Vec<&str> = [Some(&claims), id_claims.as_ref()]
        .into_iter()
        .flatten()
        .filter_map(|c| c.get("sub").and_then(|v| v.as_str()).map(str::trim))
        .filter(|s| !s.is_empty())
        .collect();
    if subjects.is_empty() || subjects.iter().any(|s| *s != session_sub) {
        return None;
    }
    let username = claims
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .or_else(|| {
            let g = claims.get("given_name").and_then(|v| v.as_str()).unwrap_or("");
            let f = claims
                .get("family_name")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let joined = format!("{g} {f}").trim().to_string();
            if joined.is_empty() {
                None
            } else {
                Some(joined)
            }
        })
        .or_else(|| {
            claims
                .get("preferred_username")
                .and_then(|v| v.as_str())
                .map(str::to_string)
        })
        .unwrap_or_else(|| session_sub.to_string());
    let mut roles = extract_jwt_roles(access_token, client_id);
    let mut realm = realm_roles(access_token);
    if let Some(id) = id_token {
        roles.extend(extract_jwt_roles(id, client_id));
        realm.extend(realm_roles(id));
    }
    let is_admin = roles.iter().any(|r| r.eq_ignore_ascii_case(admin_role));
    let is_client = admission(is_admin, &realm, admits_clients)?;
    Some(FreshClaims { username, is_admin, is_client })
}

/// Applies revalidated claims and a possibly rotated refresh token to the
/// stored session. When the grant returns no rotated token the current one is
/// retained.
fn apply_refresh_outcome(
    session: &mut Session,
    fresh: FreshClaims,
    rotated_refresh_token: Option<String>,
) {
    session.username = fresh.username;
    session.is_admin = fresh.is_admin;
    session.is_client = fresh.is_client;
    session.validated_at = Instant::now();
    if let Some(rt) = rotated_refresh_token {
        session.refresh_token = Some(rt);
    }
}

/// Returns true only when the stored session is still the generation used for
/// the refresh and has not expired while the network request was in flight.
fn refresh_commit_allowed(existing: &Session, current: &Session, now: Instant) -> bool {
    existing.sub == current.sub
        && existing.validated_at == current.validated_at
        && existing.refresh_token == current.refresh_token
        && existing.expires_at > now
}

/// Revalidates a stale session with the IdP using a refresh grant
/// (FLEET-SESSION). The refresh token stays memory-only, rotation is serialized
/// per session, and any refresh/claim/subject failure fails closed: the stale
/// entry may remain for retry but is never accepted while validation fails.
async fn revalidate_session(state: &AuthState, sid: &str) -> Option<Session> {
    let (key, lock) = {
        let map = state.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let key = lookup_session_key(&map, sid)?;
        let s = map.get(&key)?;
        if s.expires_at <= Instant::now() {
            return None;
        }
        (key, s.refresh_lock.clone())
    };
    // Serialize concurrent revalidation/rotation for this session.
    let _guard = lock.lock().await;
    // Re-read after taking the lock: a concurrent request may already have
    // revalidated this session.
    let current = {
        let map = state.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let s = map.get(&key)?;
        if s.expires_at <= Instant::now() {
            return None;
        }
        s.clone()
    };
    if session_validation_fresh(&current) {
        return Some(current);
    }
    // Fail closed when there is no refresh token to revalidate with or no OIDC
    // client configured.
    let refresh_token = current.refresh_token.clone()?;
    let client = state.client.as_ref()?;
    let refresh = RefreshToken::new(refresh_token);
    let token_res = match client.exchange_refresh_token(&refresh) {
        Ok(req) => req.request_async(&state.http).await,
        Err(_) => return None,
    };
    let Ok(tokens) = token_res else {
        // Refresh failed (revoked, expired, or network error): fail closed.
        tracing::warn!("session revalidation: the provider refused the refresh");
        return None;
    };
    let access_token = tokens.access_token().secret().clone();
    let id_token = tokens.id_token().map(|t| t.to_string());
    let Some(fresh) = validate_refreshed_claims(
        &access_token,
        id_token.as_deref(),
        &state.client_id,
        &state.admin_role,
        &current.sub,
        state.admits_clients,
    ) else {
        tracing::warn!("session revalidation: the refreshed tokens do not match this user");
        return None;
    };
    // Turning into a client account needs a new sign-in, which applies the client rules.
    if fresh.is_client && !current.is_client {
        return None;
    }
    let rotated = tokens.refresh_token().map(|t| t.secret().clone());
    let updated = {
        let mut map = state.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let s = map.get_mut(&key)?;
        if !refresh_commit_allowed(s, &current, Instant::now()) {
            return None;
        }
        apply_refresh_outcome(s, fresh, rotated);
        s.clone()
    };
    Some(updated)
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

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(axum::http::header::AUTHORIZATION)?.to_str().ok()?;
    let trimmed = raw.trim();
    if trimmed.len() <= 7 || !trimmed[..7].eq_ignore_ascii_case("bearer ") {
        return None;
    }
    let tok = trimmed[7..].trim();
    if tok.is_empty() { None } else { Some(tok) }
}

async fn bearer_user(state: &AuthState, headers: &HeaderMap) -> Option<AuthenticatedUser> {
    let userinfo_url = state.userinfo_url.as_deref()?;
    let token = extract_bearer_token(headers)?;
    let key = hash_session_id(token);
    let now = Instant::now();
    {
        let mut cache = state.bearer_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.retain(|_, v| v.expires_at > now);
        if let Some(hit) = cache.get(&key) {
            return Some(hit.user.clone());
        }
    }

    let res = state.http.get(userinfo_url).bearer_auth(token).send().await.ok()?;
    if !res.status().is_success() {
        return None;
    }
    let body = res.bytes().await.ok()?;
    let info: serde_json::Value = serde_json::from_slice(&body).ok()?;
    let sub = info.get("sub")?.as_str()?.trim().to_string();
    if sub.is_empty() {
        return None;
    }
    let username = info
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            info.get("preferred_username")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or(&sub)
        .to_string();
    let roles = extract_jwt_roles(token, &state.client_id);
    let is_admin = roles.iter().any(|r| r.eq_ignore_ascii_case(&state.admin_role));
    let is_client = admission(is_admin, &realm_roles(token), state.admits_clients)?;
    let verified = info.get("email_verified").and_then(|v| v.as_bool()) == Some(true);
    let email = info
        .get("email")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && (!is_client || verified))
        .map(str::to_string);
    let user = AuthenticatedUser {
        sub,
        username,
        is_admin,
        group_id: None,
        email,
        is_client,
    };
    {
        let mut cache = state.bearer_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.insert(
            key,
            CachedBearer {
                user: user.clone(),
                expires_at: Instant::now() + BEARER_CACHE_TTL,
            },
        );
    }
    Some(user)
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
        email: None,
        is_client: false,
    })
}

fn audit_client_ip(headers: &HeaderMap) -> String {
    // FLEET-IP: trust only the proxy-set X-Real-IP. Client-supplied
    // Cf-Connecting-Ip and X-Forwarded-For values are spoofable and ignored.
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
    state: &AuthState,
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
    if let Some(ref sink) = state.audit_sink {
        sink(AuditEvent {
            app: state.service_name,
            actor_id: actor_id.to_string(),
            actor_name: actor_name.to_string(),
            session_id: session_id.to_string(),
            action: action.to_string(),
            severity: severity.to_string(),
            status: status.to_string(),
            ip: ip.to_string(),
            summary: summary.to_string(),
            metadata,
        });
        return;
    }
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
        "app": state.service_name,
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
    let client = state.http.clone();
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

pub mod testing {
    use super::*;
    use openidconnect::{
        core::{CoreJwsSigningAlgorithm, CoreResponseType, CoreSubjectIdentifierType},
        AuthUrl, EmptyAdditionalProviderMetadata, JsonWebKeySetUrl, ResponseTypes,
    };

    pub struct TestUser {
        pub sub: &'static str,
        pub is_admin: bool,
        pub email: Option<&'static str>,
    }

    /// Auth state with sign-in enabled and one live session per user; the session cookie value is `sub`.
    pub fn state_with_sessions(
        env_prefix: &'static str,
        service_name: &'static str,
        origin: &str,
        users: &[TestUser],
    ) -> AuthState {
        let meta = CoreProviderMetadata::new(
            IssuerUrl::new("http://issuer.test".to_string()).unwrap(),
            AuthUrl::new("http://issuer.test/auth".to_string()).unwrap(),
            JsonWebKeySetUrl::new("http://issuer.test/jwks".to_string()).unwrap(),
            vec![ResponseTypes::new(vec![CoreResponseType::Code])],
            vec![CoreSubjectIdentifierType::Public],
            vec![CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256],
            EmptyAdditionalProviderMetadata {},
        );
        let client =
            CoreClient::from_provider_metadata(meta, ClientId::new(service_name.to_string()), None);
        let now = Instant::now();
        let sessions = users
            .iter()
            .map(|u| {
                (
                    u.sub.to_string(),
                    Session {
                        sub: u.sub.to_string(),
                        username: u.sub.to_string(),
                        is_admin: u.is_admin,
                        is_client: false,
                        email: u.email.map(str::to_string),
                        expires_at: now + SESSION_TTL,
                        id_token: None,
                        refresh_token: None,
                        validated_at: now,
                        refresh_lock: Arc::new(tokio::sync::Mutex::new(())),
                    },
                )
            })
            .collect();
        AuthState {
            admits_clients: false,
            display_name: "Test App",
            client: Some(Arc::new(client)),
            client_id: service_name.to_string(),
            service_name,
            login_cookie_base: format!("{env_prefix}_login"),
            session_cookie_base: format!("{env_prefix}_session"),
            http: reqwest::Client::new(),
            origin: origin.to_string(),
            account_url: None,
            userinfo_url: None,
            logout_url: "/".to_string(),
            admin_role: "Admin".to_string(),
            secure_cookies: false,
            allow_internal_headers: true,
            allow_bearer_auth: false,
            logins: Arc::new(Mutex::new(HashMap::new())),
            sessions: Arc::new(Mutex::new(sessions)),
            bearer_cache: Arc::new(Mutex::new(HashMap::new())),
            audit_sink: None,
            internal_mcp_key: None,
        }
    }

    /// As [`state_with_sessions`], with the named users signed in as client accounts.
    pub fn state_with_client_sessions(
        env_prefix: &'static str,
        service_name: &'static str,
        origin: &str,
        users: &[TestUser],
        clients: &[&str],
    ) -> AuthState {
        let mut state = state_with_sessions(env_prefix, service_name, origin, users);
        state.admits_clients = true;
        for (sid, session) in state.sessions.lock().unwrap().iter_mut() {
            session.is_client = clients.contains(&sid.as_str());
        }
        state
    }

    /// Sign-in enabled router with one live session per `(sub, is_admin)` pair.
    pub fn guarded(
        env_prefix: &'static str,
        service_name: &'static str,
        origin: &str,
        protected: Router,
        users: &[(&'static str, bool)],
    ) -> Router {
        let test_users: Vec<TestUser> = users
            .iter()
            .map(|&(sub, is_admin)| TestUser {
                sub,
                is_admin,
                email: None,
            })
            .collect();
        let state = state_with_sessions(env_prefix, service_name, origin, &test_users);
        configure_with_state(state, protected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderName, Method};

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

    fn headers_with(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for &(k, v) in pairs {
            h.insert(HeaderName::from_static(k), HeaderValue::from_static(v));
        }
        h
    }

    fn make_session(sub: &str, refresh_token: Option<&str>, validated_at: Instant) -> Session {
        Session {
            is_client: false,
            sub: sub.to_string(),
            username: "User".to_string(),
            is_admin: false,
            email: None,
            expires_at: Instant::now() + SESSION_TTL,
            id_token: None,
            refresh_token: refresh_token.map(str::to_string),
            validated_at,
            refresh_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    fn craft_jwt(payload: serde_json::Value) -> String {
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.to_string());
        format!("hdr.{b64}.sig")
    }

    fn test_auth_state(sessions: HashMap<String, Session>) -> AuthState {
        AuthState {
            admits_clients: false,
            display_name: "Test App",
            client: None,
            client_id: "big-notes".to_string(),
            service_name: "big-notes",
            login_cookie_base: "BIG_NOTES_login".to_string(),
            session_cookie_base: "BIG_NOTES_session".to_string(),
            http: reqwest::Client::builder()
                .build()
                .expect("failed to build test HTTP client"),
            origin: "http://localhost:5180".to_string(),
            account_url: None,
            userinfo_url: None,
            logout_url: "/".to_string(),
            admin_role: "Admin".to_string(),
            secure_cookies: false,
            allow_internal_headers: true,
            allow_bearer_auth: false,
            logins: Arc::new(Mutex::new(HashMap::new())),
            sessions: Arc::new(Mutex::new(sessions)),
            bearer_cache: Arc::new(Mutex::new(HashMap::new())),
            audit_sink: None,
            internal_mcp_key: None,
        }
    }

    // FLEET-IP regressions: only the proxy-set X-Real-IP may attribute audit IPs.

    #[test]
    fn audit_ip_uses_only_proxy_set_x_real_ip() {
        let h = headers_with(&[
            ("cf-connecting-ip", "203.0.113.7"),
            ("x-forwarded-for", "198.51.100.9, 10.0.0.1"),
            ("x-real-ip", "192.0.2.55"),
        ]);
        assert_eq!(audit_client_ip(&h), "192.0.2.55");
    }

    #[test]
    fn audit_ip_ignores_spoofed_cf_and_xff_when_x_real_ip_missing() {
        let h = headers_with(&[
            ("cf-connecting-ip", "203.0.113.7"),
            ("x-forwarded-for", "198.51.100.9"),
        ]);
        assert_eq!(audit_client_ip(&h), "");
    }

    #[test]
    fn audit_ip_trims_x_real_ip_and_rejects_blank() {
        let h = headers_with(&[("x-real-ip", "  192.0.2.55  ")]);
        assert_eq!(audit_client_ip(&h), "192.0.2.55");
        let blank = headers_with(&[("x-real-ip", "   ")]);
        assert_eq!(audit_client_ip(&blank), "");
    }

    // FLEET-SESSION regressions: 300s revalidation, fail-closed, rotation.

    #[test]
    fn session_validation_fresh_only_within_revalidate_interval() {
        let fresh = make_session("user-1", Some("rt"), Instant::now());
        assert!(session_validation_fresh(&fresh));
        let stale = make_session(
            "user-1",
            Some("rt"),
            Instant::now() - REVALIDATE_INTERVAL - Duration::from_secs(1),
        );
        assert!(!session_validation_fresh(&stale));
    }

    #[test]
    fn refreshed_claims_derive_name_and_admin_from_fresh_access_token() {
        let jwt = craft_jwt(serde_json::json!({
            "sub": "user-1",
            "name": "Alice Admin",
            "realm_access": { "roles": ["Admin", "user"] }
        }));
        let fresh =
            validate_refreshed_claims(&jwt, None, "big-notes", "Admin", "user-1", false).expect("valid claims");
        assert_eq!(fresh.username, "Alice Admin");
        assert!(fresh.is_admin);
    }

    #[test]
    fn refreshed_claims_non_admin_roles_stay_non_admin() {
        let jwt = craft_jwt(serde_json::json!({
            "sub": "user-2",
            "preferred_username": "bob",
            "realm_access": { "roles": ["user"] }
        }));
        let fresh =
            validate_refreshed_claims(&jwt, None, "big-notes", "Admin", "user-2", false).expect("valid claims");
        assert_eq!(fresh.username, "bob");
        assert!(!fresh.is_admin);
    }

    #[test]
    fn refreshed_claims_fail_closed_on_subject_mismatch() {
        let jwt = craft_jwt(serde_json::json!({ "sub": "attacker", "name": "Mallory" }));
        assert!(validate_refreshed_claims(&jwt, None, "big-notes", "Admin", "user-1", false).is_none());
    }

    #[test]
    fn refreshed_claims_fail_closed_on_garbage_or_missing_sub() {
        assert!(validate_refreshed_claims("not-a-jwt", None, "big-notes", "Admin", "user-1", false).is_none());
        assert!(
            validate_refreshed_claims("hdr.!!!.sig", None, "big-notes", "Admin", "user-1", false).is_none()
        );
        let no_sub = craft_jwt(serde_json::json!({ "name": "No Sub" }));
        assert!(validate_refreshed_claims(&no_sub, None, "big-notes", "Admin", "user-1", false).is_none());
        let blank_sub = craft_jwt(serde_json::json!({ "sub": "   " }));
        assert!(validate_refreshed_claims(&blank_sub, None, "big-notes", "Admin", "user-1", false).is_none());
    }

    #[test]
    fn refreshed_claims_take_the_subject_from_the_id_token() {
        // Some providers leave `sub` out of the access token; the ID token always has it.
        let access = craft_jwt(serde_json::json!({ "name": "Alice", "realm_access": { "roles": ["user"] } }));
        let id = craft_jwt(serde_json::json!({ "sub": "user-1" }));
        let fresh = validate_refreshed_claims(&access, Some(&id), "big-notes", "Admin", "user-1", false)
            .expect("ID token subject accepted");
        assert_eq!(fresh.username, "Alice");
        assert!(validate_refreshed_claims(&access, Some(&id), "big-notes", "Admin", "user-2", false).is_none());
    }

    #[test]
    fn refreshed_claims_reject_any_token_with_another_subject() {
        let access = craft_jwt(serde_json::json!({ "sub": "user-1" }));
        let other = craft_jwt(serde_json::json!({ "sub": "user-2" }));
        assert!(validate_refreshed_claims(&access, Some(&other), "big-notes", "Admin", "user-1", false).is_none());
        assert!(validate_refreshed_claims(&other, Some(&access), "big-notes", "Admin", "user-1", false).is_none());
    }

    #[test]
    fn refresh_commit_rejects_expiry_and_generation_changes() {
        let now = Instant::now();
        let current = make_session("user-1", Some("old-rt"), now);
        let mut existing = current.clone();
        assert!(refresh_commit_allowed(&existing, &current, now));

        existing.expires_at = now;
        assert!(!refresh_commit_allowed(
            &existing,
            &current,
            now + Duration::from_millis(1),
        ));

        let mut changed = current.clone();
        changed.refresh_token = Some("new-rt".to_string());
        assert!(!refresh_commit_allowed(&changed, &current, now));

        let mut changed = current.clone();
        changed.validated_at = now + Duration::from_secs(1);
        assert!(!refresh_commit_allowed(&changed, &current, now));
    }

    #[test]
    fn refresh_outcome_retains_token_when_not_rotated_and_stores_rotation() {
        let mut s = make_session(
            "user-1",
            Some("old-rt"),
            Instant::now() - REVALIDATE_INTERVAL - Duration::from_secs(1),
        );
        assert!(!session_validation_fresh(&s));
        let fresh = FreshClaims {
            username: "New Name".to_string(),
            is_admin: true,
            is_client: false,
        };
        apply_refresh_outcome(&mut s, fresh, None);
        assert_eq!(s.refresh_token.as_deref(), Some("old-rt"));
        assert_eq!(s.username, "New Name");
        assert!(s.is_admin);
        assert!(session_validation_fresh(&s));

        let fresh2 = FreshClaims {
            username: "New Name".to_string(),
            is_admin: true,
            is_client: false,
        };
        apply_refresh_outcome(&mut s, fresh2, Some("new-rt".to_string()));
        assert_eq!(s.refresh_token.as_deref(), Some("new-rt"));
    }

    #[test]
    fn session_clone_shares_per_session_refresh_lock() {
        let s = make_session("user-1", Some("rt"), Instant::now());
        let clone = s.clone();
        assert!(Arc::ptr_eq(&s.refresh_lock, &clone.refresh_lock));
        let other = make_session("user-2", Some("rt"), Instant::now());
        assert!(!Arc::ptr_eq(&s.refresh_lock, &other.refresh_lock));
    }

    #[tokio::test]
    async fn revalidate_fails_closed_without_oidc_client() {
        let mut sessions = HashMap::new();
        sessions.insert(
            "sid-1".to_string(),
            make_session(
                "user-1",
                Some("rt"),
                Instant::now() - REVALIDATE_INTERVAL - Duration::from_secs(1),
            ),
        );
        let state = test_auth_state(sessions);
        assert!(revalidate_session(&state, "sid-1").await.is_none());
    }

    #[tokio::test]
    async fn revalidate_fails_closed_without_refresh_token() {
        let mut sessions = HashMap::new();
        sessions.insert(
            "sid-1".to_string(),
            make_session(
                "user-1",
                None,
                Instant::now() - REVALIDATE_INTERVAL - Duration::from_secs(1),
            ),
        );
        let state = test_auth_state(sessions);
        assert!(revalidate_session(&state, "sid-1").await.is_none());
    }

    #[tokio::test]
    async fn revalidate_fails_closed_for_unknown_and_expired_sessions() {
        let mut sessions = HashMap::new();
        let mut expired = make_session(
            "user-1",
            Some("rt"),
            Instant::now() - REVALIDATE_INTERVAL - Duration::from_secs(1),
        );
        expired.expires_at = Instant::now() - Duration::from_secs(1);
        sessions.insert("sid-expired".to_string(), expired);
        let state = test_auth_state(sessions);
        assert!(revalidate_session(&state, "sid-unknown").await.is_none());
        assert!(revalidate_session(&state, "sid-expired").await.is_none());
    }

    #[tokio::test]
    async fn authenticated_session_accepts_fresh_session_without_revalidation() {
        let mut sessions = HashMap::new();
        sessions.insert(
            "sid-1".to_string(),
            make_session("user-1", Some("rt"), Instant::now()),
        );
        let state = test_auth_state(sessions);
        let h = headers_with(&[("cookie", "BIG_NOTES_session=sid-1")]);
        let s = authenticated_session(&state, &h)
            .await
            .expect("fresh session accepted");
        assert_eq!(s.sub, "user-1");
    }

    #[tokio::test]
    async fn authenticated_session_rejects_stale_session_when_revalidation_fails_closed() {
        let mut sessions = HashMap::new();
        sessions.insert(
            "sid-1".to_string(),
            make_session(
                "user-1",
                Some("rt"),
                Instant::now() - REVALIDATE_INTERVAL - Duration::from_secs(1),
            ),
        );
        let state = test_auth_state(sessions);
        let h = headers_with(&[("cookie", "BIG_NOTES_session=sid-1")]);
        assert!(authenticated_session(&state, &h).await.is_none());
    }

    #[tokio::test]
    async fn callback_handles_provider_error_without_code_gracefully() {
        use axum::body::Body;
        use openidconnect::{
            core::{CoreJwsSigningAlgorithm, CoreResponseType, CoreSubjectIdentifierType},
            AuthUrl, EmptyAdditionalProviderMetadata, JsonWebKeySetUrl, ResponseTypes,
        };
        use tower::ServiceExt;

        let meta = CoreProviderMetadata::new(
            IssuerUrl::new("http://issuer.test".to_string()).unwrap(),
            AuthUrl::new("http://issuer.test/auth".to_string()).unwrap(),
            JsonWebKeySetUrl::new("http://issuer.test/jwks".to_string()).unwrap(),
            vec![ResponseTypes::new(vec![CoreResponseType::Code])],
            vec![CoreSubjectIdentifierType::Public],
            vec![CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256],
            EmptyAdditionalProviderMetadata {},
        );
        let client = CoreClient::from_provider_metadata(meta, ClientId::new("big-home".into()), None)
            .set_redirect_uri(RedirectUrl::new("http://home.test/api/auth/callback".into()).unwrap());
        let mut state = test_auth_state(HashMap::new());
        state.client = Some(Arc::new(client));

        let app = Router::new()
            .route("/api/auth/callback", get(callback))
            .with_state(state);
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/api/auth/callback?error=invalid_scope&error_description=bad&state=abc")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            res.headers().get(LOCATION).and_then(|v| v.to_str().ok()),
            Some("/?auth=failed")
        );
    }

    #[test]
    fn session_lasts_one_day() {
        assert_eq!(SESSION_TTL, Duration::from_secs(24 * 3600));
    }

    async fn location_of(state: AuthState, method: Method, uri: &str, sid: Option<&str>) -> String {
        use tower::ServiceExt;
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header(axum::http::header::ORIGIN, "http://sheets.test");
        if let Some(sid) = sid {
            req = req.header(axum::http::header::COOKIE, format!("BIG_SHEETS_session={sid}"));
        }
        let res = configure_with_state(state, Router::new())
            .oneshot(req.body(axum::body::Body::empty()).unwrap())
            .await
            .unwrap();
        res.headers()[LOCATION].to_str().unwrap().to_string()
    }

    fn signed_in_state(id_token: Option<String>) -> AuthState {
        let user = testing::TestUser { sub: "u1", is_admin: false, email: None };
        let state =
            testing::state_with_sessions("BIG_SHEETS", "big-sheets", "http://sheets.test", &[user]);
        state.sessions.lock().unwrap().get_mut("u1").unwrap().id_token = id_token;
        AuthState { logout_url: "https://idp.test/logout?client_id=big-sheets".into(), ..state }
    }

    #[tokio::test]
    async fn login_never_asks_for_offline_access() {
        std::env::set_var("BIG_SHEETS_OIDC_OFFLINE_ACCESS", "true");
        let to = location_of(signed_in_state(None), Method::GET, "/api/auth/login", None).await;
        assert!(to.contains("scope=openid"), "{to}");
        assert!(!to.contains("offline_access"), "{to}");
    }

    #[tokio::test]
    async fn logout_sends_id_token_hint() {
        let state = signed_in_state(Some("head.body.sig".into()));
        let to = location_of(state, Method::POST, "/api/auth/logout", Some("u1")).await;
        assert!(to.contains("client_id=big-sheets"), "{to}");
        assert!(to.ends_with("&id_token_hint=head.body.sig"), "{to}");
    }

    #[tokio::test]
    async fn logout_without_id_token_still_signs_out() {
        let to = location_of(signed_in_state(None), Method::POST, "/api/auth/logout", Some("u1")).await;
        assert_eq!(to, "https://idp.test/logout?client_id=big-sheets");
    }

    #[tokio::test]
    async fn logout_omits_oversized_id_token_hint() {
        let state = signed_in_state(Some("a".repeat(4000)));
        let to = location_of(state, Method::POST, "/api/auth/logout", Some("u1")).await;
        assert!(!to.contains("id_token_hint"), "{}", to.len());
    }

    fn roles(names: &[&str]) -> HashSet<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn admission_by_role() {
        assert_eq!(admission(true, &roles(&[]), false), Some(false));
        assert_eq!(admission(false, &roles(&["User"]), false), Some(false));
        assert_eq!(admission(false, &roles(&["clients"]), false), None);
        assert_eq!(admission(false, &roles(&["clients"]), true), Some(true));
        assert_eq!(admission(false, &roles(&["clients", "user"]), true), Some(false));
        assert_eq!(admission(false, &roles(&[]), true), None);
    }

    fn with_realm_roles(names: &[&str]) -> String {
        craft_jwt(serde_json::json!({ "sub": "user-1", "realm_access": { "roles": names } }))
    }

    #[test]
    fn refresh_drops_an_account_that_lost_its_role() {
        let jwt = with_realm_roles(&["clients"]);
        assert!(validate_refreshed_claims(&jwt, None, "app", "Admin", "user-1", false).is_none());
        let fresh = validate_refreshed_claims(&jwt, None, "app", "Admin", "user-1", true).expect("admitted");
        assert!(fresh.is_client);
        assert!(validate_refreshed_claims(&with_realm_roles(&[]), None, "app", "Admin", "user-1", true).is_none());
    }

    #[test]
    fn refresh_reads_roles_from_the_id_token_too() {
        let access = craft_jwt(serde_json::json!({ "sub": "user-1" }));
        let id = with_realm_roles(&["user"]);
        let fresh = validate_refreshed_claims(&access, Some(&id), "app", "Admin", "user-1", false);
        assert!(fresh.is_some_and(|f| !f.is_client));
    }

    async fn userinfo_server() -> String {
        let app = Router::new().route(
            "/userinfo",
            get(|| async { Json(serde_json::json!({ "sub": "c1", "email": "c@x.test", "email_verified": false })) }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}/userinfo")
    }

    #[tokio::test]
    async fn bearer_token_needs_a_role() {
        let mut state = test_auth_state(HashMap::new());
        state.userinfo_url = Some(userinfo_server().await);
        state.allow_bearer_auth = true;
        let mut headers = HeaderMap::new();
        let value = format!("Bearer {}", with_realm_roles(&["clients"]));
        headers.insert("authorization", HeaderValue::from_str(&value).unwrap());
        assert!(bearer_user(&state, &headers).await.is_none());

        state.admits_clients = true;
        let user = bearer_user(&state, &headers).await.expect("admitted");
        assert!(user.is_client);
        assert_eq!(user.email, None);
    }

    #[tokio::test]
    async fn client_session_is_reported() {
        let users = [testing::TestUser { sub: "c1", is_admin: false, email: None }];
        let state = testing::state_with_client_sessions("APP", "app", "http://app.test", &users, &["c1"]);
        let mut headers = HeaderMap::new();
        headers.insert("cookie", HeaderValue::from_static("APP_session=c1"));
        let Json(info) = session_info(State(state), headers).await;
        assert!(info.is_client);
        assert_eq!(info.sub.as_deref(), Some("c1"));
    }
}
