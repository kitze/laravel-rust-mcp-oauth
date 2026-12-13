use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use laravel::config::Section;
use laravel::container::Inject;
use laravel::crypt;
use laravel::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::config::McpConfig;
use crate::registry::{McpCaller, McpRegistry, RegisteredClient};

pub const ACCESS_TOKEN_PREFIX: &str = "mcp_at_";
pub const AUTH_CODE_PREFIX: &str = "mcp_code_";
const SEALED_CODE_TYPE: &str = "mcp_code_v1";
const SEALED_AT_TYPE: &str = "mcp_at_v1";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SealedCode {
    pub typ: String,
    pub iss: String,
    pub jti: String,
    pub api_key: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub scope: String,
    pub exp: i64,
}

impl fmt::Debug for SealedCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedCode")
            .field("typ", &self.typ)
            .field("jti", &self.jti)
            .field("client_id", &self.client_id)
            .field("scope", &self.scope)
            .field("api_key", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedAccessToken {
    pub typ: String,
    pub iss: String,
    pub api_key: String,
    pub client_id: String,
    pub scope: String,
    pub exp: i64,
}

impl fmt::Debug for SealedAccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedAccessToken")
            .field("typ", &self.typ)
            .field("iss", &self.iss)
            .field("client_id", &self.client_id)
            .field("scope", &self.scope)
            .field("api_key", &"[REDACTED]")
            .finish()
    }
}

pub(crate) fn seal_access_token(
    issuer: &str,
    api_key: String,
    client_id: String,
    scope: String,
    exp: i64,
) -> laravel::Result<String> {
    let payload = SealedAccessToken {
        typ: SEALED_AT_TYPE.into(),
        iss: issuer.to_owned(),
        api_key,
        client_id,
        scope,
        exp,
    };
    let encrypted = crypt::encrypt(&payload)?;
    Ok(format!("{ACCESS_TOKEN_PREFIX}{encrypted}"))
}

pub fn unseal_access_token(token: &str, expected_issuer: &str) -> Option<SealedAccessToken> {
    let raw = token.strip_prefix(ACCESS_TOKEN_PREFIX)?;
    let decoded: SealedAccessToken = crypt::decrypt(raw).ok()?;
    if decoded.typ != SEALED_AT_TYPE || decoded.iss != expected_issuer {
        return None;
    }
    let now = laravel::now().timestamp().as_second();
    if decoded.exp <= now {
        return None;
    }
    Some(decoded)
}

pub fn is_reserved_oauth_token(token: &str) -> bool {
    token.starts_with(ACCESS_TOKEN_PREFIX) || token.starts_with(AUTH_CODE_PREFIX)
}

fn is_valid_pkce_verifier(verifier: &str) -> bool {
    (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

fn is_valid_pkce_challenge(challenge: &str) -> bool {
    challenge.len() == 43
        && URL_SAFE_NO_PAD
            .decode(challenge)
            .map(|bytes| bytes.len() == 32 && URL_SAFE_NO_PAD.encode(&bytes) == challenge)
            .unwrap_or(false)
}

fn cors_headers() -> [(&'static str, &'static str); 4] {
    [
        ("access-control-allow-origin", "*"),
        ("access-control-allow-methods", "GET, POST, OPTIONS"),
        (
            "access-control-allow-headers",
            "authorization, content-type, x-api-key, mcp-protocol-version, mcp-session-id",
        ),
        ("cache-control", "no-store"),
    ]
}

fn html_security_headers() -> [(&'static str, &'static str); 4] {
    [
        (
            "content-security-policy",
            "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'",
        ),
        ("referrer-policy", "no-referrer"),
        ("x-frame-options", "DENY"),
        ("cache-control", "no-store"),
    ]
}

fn normalize_configured_origin(raw: &str) -> laravel::Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed = url::Url::parse(trimmed).map_err(|_| {
        tracing::error!("Configured MCP_BASE_URL / APP_URL is not a valid URL");
        laravel::abort_with(
            503,
            "MCP_BASE_URL or APP_URL is invalid; OAuth endpoints are unavailable.",
        )
    })?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        tracing::error!("Configured MCP_BASE_URL / APP_URL must use http:// or https://");
        return Err(laravel::abort_with(
            503,
            "MCP_BASE_URL or APP_URL is invalid; OAuth endpoints are unavailable.",
        ));
    }
    Ok(trimmed.to_owned())
}

/// Resolves the canonical public origin from trusted config (`MCP_BASE_URL` or `APP_URL`),
/// never from untrusted `X-Forwarded-*` headers.
///
/// Fails closed with HTTP `503 Service Unavailable` when unconfigured so the server never
/// silently mints tokens or advertises metadata with `iss = "http://localhost"`.
pub fn canonical_origin(config: &McpConfig, _request: &Request) -> laravel::Result<String> {
    let configured = config.base_url.trim();
    if !configured.is_empty() {
        return normalize_configured_origin(configured);
    }
    let app_cfg = laravel::config();
    let app_url = app_cfg.app.url.trim();
    // Laravel's `app.url` defaults to `"http://localhost"` when `APP_URL` is unset/empty;
    // ignore that framework fallback so unconfigured deployments fail closed instead of
    // silently minting tokens with `iss = "http://localhost"`.
    if !app_url.is_empty() && !app_url.eq_ignore_ascii_case("http://localhost") {
        return normalize_configured_origin(app_url);
    }
    tracing::error!(
        "MCP_BASE_URL and APP_URL are both unconfigured; refusing to serve MCP OAuth endpoints without an explicit origin"
    );
    Err(laravel::abort_with(
        503,
        "MCP_BASE_URL or APP_URL must be configured before serving MCP OAuth endpoints.",
    ))
}

/// Parses and narrows requested scopes strictly against allowed server scopes (`{read, write}`)
/// and the caller's actual API key scopes. Defaults to least-privilege `read_scope` when omitted.
fn resolve_granted_scopes(
    config: &McpConfig,
    requested_raw: &str,
    caller: &McpCaller,
) -> Result<String, &'static str> {
    let mut granted = Vec::new();
    let trimmed = requested_raw.trim();

    if trimmed.is_empty() {
        if caller.has_scope(&config.read_scope) {
            return Ok(config.read_scope.clone());
        }
        return Err("invalid_scope");
    }

    for token in trimmed.split_whitespace() {
        // Explicitly reject wildcards and unknown scopes.
        if token != config.read_scope && token != config.write_scope {
            return Err("invalid_scope");
        }
        if !caller.has_scope(token) {
            return Err("invalid_scope");
        }
        if !granted.iter().any(|existing: &String| existing == token) {
            granted.push(token.to_owned());
        }
    }

    if granted.is_empty() {
        return Err("invalid_scope");
    }
    Ok(granted.join(" "))
}

pub async fn preflight() -> Response {
    "".with_status(StatusCode::NO_CONTENT)
        .with_headers(cors_headers())
}

pub async fn authorization_server_metadata(
    config: Section<McpConfig>,
    request: Request,
) -> laravel::Result<Response> {
    let origin = canonical_origin(&config, &request)?;
    let mut meta = json!({
        "issuer": origin,
        "authorization_endpoint": format!("{origin}/oauth/authorize"),
        "token_endpoint": format!("{origin}/oauth/token"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
        "scopes_supported": [config.read_scope, config.write_scope],
    });
    if config.allow_dynamic_registration {
        meta["registration_endpoint"] = json!(format!("{origin}/oauth/register"));
    }
    Ok(Json(meta).with_headers(cors_headers()))
}

pub async fn protected_resource_metadata(
    config: Section<McpConfig>,
    request: Request,
) -> laravel::Result<Response> {
    let origin = canonical_origin(&config, &request)?;
    let mcp_path = config.normalized_mcp_path();
    Ok(Json(json!({
        "resource": format!("{origin}{mcp_path}"),
        "authorization_servers": [origin],
        "scopes_supported": [config.read_scope, config.write_scope],
        "bearer_methods_supported": ["header"],
    }))
    .with_headers(cors_headers()))
}

pub async fn register_client(
    config: Section<McpConfig>,
    registry: Inject<McpRegistry>,
    request: Request,
) -> laravel::Result<Response> {
    if !config.allow_dynamic_registration {
        return Ok((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "access_denied", "error_description": "Dynamic client registration is disabled." })),
        )
            .with_headers(cors_headers()));
    }

    let body: Value = match request
        .content()
        .and_then(|bytes| serde_json::from_slice(bytes.as_ref()).ok())
    {
        Some(value) => value,
        None => {
            return Ok((
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid_client_metadata" })),
            )
                .with_headers(cors_headers()));
        }
    };

    let Some(redirect_array) = body.get("redirect_uris").and_then(Value::as_array) else {
        return Ok((
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid_redirect_uri" })),
        )
            .with_headers(cors_headers()));
    };

    if redirect_array.is_empty() || redirect_array.len() > 10 {
        return Ok((
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid_redirect_uri" })),
        )
            .with_headers(cors_headers()));
    }

    let mut redirect_uris = Vec::with_capacity(redirect_array.len());
    for entry in redirect_array {
        let Some(uri) = entry.as_str() else {
            return Ok((
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid_redirect_uri" })),
            )
                .with_headers(cors_headers()));
        };
        if !config.is_redirect_allowed(uri) {
            return Ok((
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid_redirect_uri" })),
            )
                .with_headers(cors_headers()));
        }
        redirect_uris.push(uri.to_owned());
    }

    let auth_method = match body.get("token_endpoint_auth_method") {
        None => "none".to_owned(),
        Some(val) => match val.as_str() {
            Some(m @ ("none" | "client_secret_post" | "client_secret_basic")) => m.to_owned(),
            _ => {
                return Ok((
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "invalid_client_metadata" })),
                )
                    .with_headers(cors_headers()));
            }
        },
    };

    let client_id = format!("mcp_client_{}", laravel::str::random(24));
    let client_secret = if auth_method == "none" {
        None
    } else {
        Some(format!("mcp_sec_{}", laravel::str::random(32)))
    };

    let client = RegisteredClient {
        client_id: client_id.clone(),
        client_secret: client_secret.clone(),
        redirect_uris: redirect_uris.clone(),
        token_endpoint_auth_method: auth_method.clone(),
    };
    registry
        .register_client(client, config.effective_client_ttl_secs())
        .await?;

    let mut response = json!({
        "client_id": client_id,
        "redirect_uris": redirect_uris,
        "token_endpoint_auth_method": auth_method,
        "grant_types": ["authorization_code"],
        "response_types": ["code"],
    });
    if let Some(secret) = client_secret {
        response["client_secret"] = json!(secret);
        response["client_secret_expires_at"] = json!(0);
    }

    Ok((StatusCode::CREATED, Json(response)).with_headers(cors_headers()))
}

#[laravel::query]
pub struct AuthorizeQuery {
    pub client_id: String,
    pub redirect_uri: String,
    #[default]
    pub response_type: String,
    pub code_challenge: String,
    #[default]
    pub code_challenge_method: String,
    #[default]
    pub state: String,
    #[default]
    pub scope: String,
}

async fn resolve_registered_client(
    config: &McpConfig,
    registry: &McpRegistry,
    client_id: &str,
    redirect_uri: &str,
) -> laravel::Result<Option<RegisteredClient>> {
    if !config.is_redirect_allowed(redirect_uri) {
        return Ok(None);
    }
    let Some(client) = registry.get_client(client_id).await? else {
        return Ok(None);
    };
    if client.redirect_uris.iter().any(|u| u == redirect_uri) {
        Ok(Some(client))
    } else {
        Ok(None)
    }
}

fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub async fn authorize_form(
    config: Section<McpConfig>,
    registry: Inject<McpRegistry>,
    Query(query): Query<AuthorizeQuery>,
) -> laravel::Result<Response> {
    if query.response_type != "code"
        || query.code_challenge_method != "S256"
        || !is_valid_pkce_challenge(&query.code_challenge)
    {
        return Ok((
            StatusCode::BAD_REQUEST,
            "Unsupported response_type or invalid PKCE code_challenge",
        )
            .with_headers(html_security_headers()));
    }

    if resolve_registered_client(&config, &registry, &query.client_id, &query.redirect_uri)
        .await?
        .is_none()
    {
        return Ok((StatusCode::BAD_REQUEST, "Unknown client or redirect_uri")
            .with_headers(html_security_headers()));
    }

    let redirect_host = url::Url::parse(&query.redirect_uri)
        .ok()
        .and_then(|u| u.host_str().map(ToOwned::to_owned))
        .unwrap_or_else(|| "unknown".into());
    let requested_scope = if query.scope.trim().is_empty() {
        config.read_scope.clone()
    } else {
        query.scope.trim().to_owned()
    };

    let html = format!(
        r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Connect {app}</title></head>
<body style="font-family:system-ui,sans-serif;max-width:460px;margin:64px auto;padding:24px;background:#0a0a0a;color:#fafafa">
<h1 style="font-size:20px;margin-bottom:8px">Authorize {app} MCP</h1>
<p style="color:#a1a1aa;font-size:14px">Client <code>{client_id}</code> (redirecting to <strong>{redirect_host}</strong>) requests scopes <code>{scope}</code>.</p>
<p style="color:#a1a1aa;font-size:13px">Paste an API key from <a href="{keys_path}" style="color:#fff">your settings</a>.</p>
<form method="POST" action="/oauth/authorize" style="display:flex;flex-direction:column;gap:12px;margin-top:20px">
  <input type="hidden" name="client_id" value="{client_id}">
  <input type="hidden" name="redirect_uri" value="{redirect_uri}">
  <input type="hidden" name="code_challenge" value="{code_challenge}">
  <input type="hidden" name="state" value="{state}">
  <input type="hidden" name="scope" value="{scope}">
  <input type="password" name="api_key" placeholder="API key" required autocomplete="off" style="padding:10px;border-radius:8px;border:1px solid #27272a;background:#18181b;color:#fff">
  <button type="submit" style="padding:10px 16px;border-radius:8px;border:0;background:#fff;color:#0a0a0a;font-weight:600;cursor:pointer">Authorize</button>
</form>
</body></html>"#,
        app = html_escape(&config.app_name),
        keys_path = html_escape(&config.api_keys_path),
        scope = html_escape(&requested_scope),
        client_id = html_escape(&query.client_id),
        redirect_host = html_escape(&redirect_host),
        redirect_uri = html_escape(&query.redirect_uri),
        code_challenge = html_escape(&query.code_challenge),
        state = html_escape(&query.state),
    );

    Ok(html
        .with_header("content-type", "text/html; charset=utf-8")
        .with_headers(html_security_headers()))
}

#[laravel::input]
struct AuthorizeSubmit {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    scope: String,
    api_key: String,
}

pub async fn authorize_submit(
    config: Section<McpConfig>,
    registry: Inject<McpRegistry>,
    request: Request,
) -> laravel::Result<Response> {
    let origin = canonical_origin(&config, &request)?;
    let form: AuthorizeSubmit = match request.parse() {
        Ok(parsed) => parsed,
        Err(_) => {
            return Ok((StatusCode::BAD_REQUEST, "Invalid authorization request")
                .with_headers(html_security_headers()));
        }
    };

    if !is_valid_pkce_challenge(&form.code_challenge) {
        return Ok((StatusCode::BAD_REQUEST, "Invalid PKCE code_challenge")
            .with_headers(html_security_headers()));
    }

    if resolve_registered_client(&config, &registry, &form.client_id, &form.redirect_uri)
        .await?
        .is_none()
    {
        return Ok((StatusCode::BAD_REQUEST, "Unknown client or redirect_uri")
            .with_headers(html_security_headers()));
    }

    let trimmed_key = form.api_key.trim();
    let raw_key = match trimmed_key.get(..7) {
        Some(prefix) if prefix.eq_ignore_ascii_case("bearer ") => trimmed_key[7..].trim(),
        _ => trimmed_key,
    };

    if is_reserved_oauth_token(raw_key) {
        return Ok((StatusCode::UNAUTHORIZED, "Invalid or inactive API key")
            .with_headers(html_security_headers()));
    }

    let Some(caller) = registry.verify_api_key(raw_key).await? else {
        return Ok((StatusCode::UNAUTHORIZED, "Invalid or inactive API key")
            .with_headers(html_security_headers()));
    };

    // Enforce scope non-amplification: reject unknown/wildcard scopes or scopes caller lacks.
    let granted_scope = match resolve_granted_scopes(&config, &form.scope, &caller) {
        Ok(scope) => scope,
        Err(code) => {
            return Ok((
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": code, "error_description": "Requested scope exceeds key permissions." })),
            )
                .with_headers(html_security_headers()));
        }
    };

    let now = laravel::now().timestamp().as_second();
    let ttl = i64::try_from(config.effective_code_ttl_secs()).unwrap_or(300);
    let exp = now.checked_add(ttl).unwrap_or(now);

    let jti = laravel::str::random(24);
    registry
        .issue_code(&jti, config.effective_code_ttl_secs())
        .await?;

    let sealed = SealedCode {
        typ: SEALED_CODE_TYPE.into(),
        iss: origin,
        jti,
        api_key: raw_key.to_owned(),
        client_id: form.client_id,
        redirect_uri: form.redirect_uri.clone(),
        code_challenge: form.code_challenge,
        scope: granted_scope,
        exp,
    };

    let code = format!("{AUTH_CODE_PREFIX}{}", crypt::encrypt(&sealed)?);
    let mut redirect_url = url::Url::parse(&form.redirect_uri)
        .map_err(|_| laravel::abort_with(400, "Invalid redirect_uri"))?;
    {
        let mut pairs = redirect_url.query_pairs_mut();
        pairs.append_pair("code", &code);
        if !form.state.is_empty() {
            pairs.append_pair("state", &form.state);
        }
    }

    // 303 See Other ensures browsers switch POST -> GET and never resend api_key.
    Ok(""
        .with_status(StatusCode::SEE_OTHER)
        .with_header("location", redirect_url.as_str())
        .with_headers(html_security_headers()))
}

#[laravel::input]
struct TokenRequest {
    grant_type: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    code_verifier: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
}

fn parse_basic_auth(request: &Request) -> Option<(String, String)> {
    let header = request.header("authorization")?.trim();
    if !header
        .get(..6)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("basic "))
    {
        return None;
    }
    let decoded = STANDARD.decode(header[6..].trim()).ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (id, secret) = text.split_once(':')?;
    Some((id.to_owned(), secret.to_owned()))
}

fn oauth_error(status: StatusCode, error: &'static str) -> Response {
    (status, Json(json!({ "error": error }))).with_headers(cors_headers())
}

pub async fn token(
    config: Section<McpConfig>,
    registry: Inject<McpRegistry>,
    request: Request,
) -> laravel::Result<Response> {
    let origin = canonical_origin(&config, &request)?;
    let basic_creds = parse_basic_auth(&request);

    let payload: TokenRequest = match request.parse() {
        Ok(parsed) => parsed,
        Err(_) => return Ok(oauth_error(StatusCode::BAD_REQUEST, "invalid_request")),
    };

    if payload.grant_type != "authorization_code" {
        return Ok(oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
        ));
    }

    let (Some(code), Some(redirect_uri), Some(code_verifier)) = (
        payload.code.as_deref(),
        payload.redirect_uri.as_deref(),
        payload.code_verifier.as_deref(),
    ) else {
        return Ok(oauth_error(StatusCode::BAD_REQUEST, "invalid_request"));
    };

    if !is_valid_pkce_verifier(code_verifier) {
        return Ok(oauth_error(StatusCode::BAD_REQUEST, "invalid_grant"));
    }

    let Some(encrypted_code) = code.strip_prefix(AUTH_CODE_PREFIX) else {
        return Ok(oauth_error(StatusCode::BAD_REQUEST, "invalid_grant"));
    };

    let Ok(sealed_code): Result<SealedCode, _> = crypt::decrypt(encrypted_code) else {
        return Ok(oauth_error(StatusCode::BAD_REQUEST, "invalid_grant"));
    };

    if sealed_code.typ != SEALED_CODE_TYPE || sealed_code.iss != origin {
        return Ok(oauth_error(StatusCode::BAD_REQUEST, "invalid_grant"));
    }

    let now = laravel::now().timestamp().as_second();
    if sealed_code.exp <= now {
        return Ok(oauth_error(StatusCode::BAD_REQUEST, "invalid_grant"));
    }

    // Reject conflicting client_id between Basic header and form body.
    if let (Some((basic_id, _)), Some(body_id)) = (&basic_creds, &payload.client_id)
        && basic_id != body_id
    {
        return Ok(oauth_error(StatusCode::UNAUTHORIZED, "invalid_client"));
    }

    // Require explicit client_id matching the code (never skip client binding).
    let Some(request_client_id) = basic_creds
        .as_ref()
        .map(|(id, _)| id.as_str())
        .or(payload.client_id.as_deref())
    else {
        return Ok(oauth_error(StatusCode::UNAUTHORIZED, "invalid_client"));
    };

    if request_client_id != sealed_code.client_id {
        return Ok(oauth_error(StatusCode::UNAUTHORIZED, "invalid_client"));
    }

    // Fail closed if registration is missing (never skip secret verification).
    let Some(client) = registry.get_client(&sealed_code.client_id).await? else {
        return Ok(oauth_error(StatusCode::UNAUTHORIZED, "invalid_client"));
    };

    match client.token_endpoint_auth_method.as_str() {
        "none" => {
            if basic_creds.is_some() || payload.client_secret.is_some() {
                return Ok(oauth_error(StatusCode::UNAUTHORIZED, "invalid_client"));
            }
        }
        "client_secret_basic" => {
            let Some((_, ref provided_secret)) = basic_creds else {
                return Ok(oauth_error(StatusCode::UNAUTHORIZED, "invalid_client")
                    .with_header("www-authenticate", "Basic realm=\"mcp-oauth\""));
            };
            let Some(ref expected_secret) = client.client_secret else {
                return Ok(oauth_error(StatusCode::UNAUTHORIZED, "invalid_client"));
            };
            if provided_secret.len() != expected_secret.len()
                || !bool::from(provided_secret.as_bytes().ct_eq(expected_secret.as_bytes()))
            {
                return Ok(oauth_error(StatusCode::UNAUTHORIZED, "invalid_client")
                    .with_header("www-authenticate", "Basic realm=\"mcp-oauth\""));
            }
        }
        "client_secret_post" => {
            let Some(ref provided_secret) = payload.client_secret else {
                return Ok(oauth_error(StatusCode::UNAUTHORIZED, "invalid_client"));
            };
            let Some(ref expected_secret) = client.client_secret else {
                return Ok(oauth_error(StatusCode::UNAUTHORIZED, "invalid_client"));
            };
            if provided_secret.len() != expected_secret.len()
                || !bool::from(provided_secret.as_bytes().ct_eq(expected_secret.as_bytes()))
            {
                return Ok(oauth_error(StatusCode::UNAUTHORIZED, "invalid_client"));
            }
        }
        _ => return Ok(oauth_error(StatusCode::UNAUTHORIZED, "invalid_client")),
    }

    if redirect_uri != sealed_code.redirect_uri {
        return Ok(oauth_error(StatusCode::BAD_REQUEST, "invalid_grant"));
    }

    let computed_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));
    let pkce_ok = computed_challenge.len() == sealed_code.code_challenge.len()
        && bool::from(
            computed_challenge
                .as_bytes()
                .ct_eq(sealed_code.code_challenge.as_bytes()),
        );
    if !pkce_ok {
        return Ok(oauth_error(StatusCode::BAD_REQUEST, "invalid_grant"));
    }

    // All credentials and bindings have been verified. Seal the token before
    // consuming the single-use code so a sealing failure remains retryable.
    let token_ttl = config.effective_token_ttl_secs();
    let issued_at = laravel::now().timestamp().as_second();
    let token_exp = issued_at
        .checked_add(i64::try_from(token_ttl).unwrap_or(28_800))
        .unwrap_or(issued_at);

    let access_token = seal_access_token(
        &origin,
        sealed_code.api_key,
        sealed_code.client_id,
        sealed_code.scope.clone(),
        token_exp,
    )?;

    // Only the request that atomically consumes the code may return its token.
    let remaining_ttl = u64::try_from(sealed_code.exp.saturating_sub(now)).unwrap_or(1);
    if !registry
        .consume_code(&sealed_code.jti, remaining_ttl)
        .await?
    {
        return Ok(oauth_error(StatusCode::BAD_REQUEST, "invalid_grant"));
    }

    let expires_in =
        u64::try_from(token_exp.saturating_sub(laravel::now().timestamp().as_second()))
            .unwrap_or(0);

    Ok(Json(json!({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": expires_in,
        "scope": sealed_code.scope,
    }))
    .with_headers(cors_headers()))
}
