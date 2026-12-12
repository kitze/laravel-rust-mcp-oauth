use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use laravel::foundation::ApplicationBuilder;
use laravel::prelude::*;
use laravel::testing::prelude::*;
use laravel_rust_mcp_oauth::{
    ACCESS_TOKEN_PREFIX, AUTH_CODE_PREFIX, McpCaller, McpConfig, McpOAuthServiceProvider,
    McpRegistry,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn configure() -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("CACHE_STORE", "memory"),
            ("APP_URL", "https://api.example.test"),
            ("MCP_BASE_URL", "https://api.example.test"),
            ("MCP_APP_NAME", "DemoApp"),
            ("MCP_SERVER_VERSION", "2.4.0"),
            ("MCP_READ_SCOPE", "demo:read"),
            ("MCP_WRITE_SCOPE", "demo:write"),
        ])
        .with_providers(|providers| {
            providers.add(McpOAuthServiceProvider);
        })
}

fn create() -> Application {
    configure().create()
}

fn register_test_tools(registry: &McpRegistry) {
    registry.set_key_verifier(|key| async move {
        match key.as_str() {
            "rw_key_123" => Ok(Some(McpCaller {
                user_id: "1".into(),
                scopes: vec!["demo:read".into(), "demo:write".into()],
                api_key_id: Some(1),
                is_pro: true,
                is_admin: false,
            })),
            "ro_key_123" => Ok(Some(McpCaller {
                user_id: "2".into(),
                scopes: vec!["demo:read".into()],
                api_key_id: Some(2),
                is_pro: false,
                is_admin: false,
            })),
            "empty_scope_key" => Ok(Some(McpCaller {
                user_id: "3".into(),
                scopes: vec![],
                api_key_id: Some(3),
                is_pro: false,
                is_admin: false,
            })),
            _ => Ok(None),
        }
    });

    registry.register_tool(
        "list_items",
        "List items",
        true,
        json!({ "type": "object", "properties": {} }),
        Some("GET /api/rest/items".into()),
        |_caller, _args| async move { Ok(json!({ "items": ["a", "b"] })) },
    );

    // Deliberately named `get_*` with `is_query = false` to prove name heuristics never override auth.
    registry.register_tool(
        "get_or_create_secret",
        "Mutating tool with get_ prefix",
        false,
        json!({ "type": "object", "properties": {} }),
        None,
        |_caller, _args| async move { Ok(json!({ "created": true })) },
    );

    registry.register_tool(
        "failing_tool",
        "Always returns an internal DB error",
        true,
        json!({ "type": "object", "properties": {} }),
        None,
        |_caller, _args| async move {
            Err(laravel::Error::msg(
                "SQLSTATE 42P01 secret_internal_table missing",
            ))
        },
    );
}

#[laravel::test(app = create)]
async fn redirect_allowlist_blocks_authority_and_path_traversal_bypasses(
    app: Application,
) -> laravel::Result<()> {
    let cfg = app.config().section::<McpConfig>();

    // Allowed callbacks
    assert!(cfg.is_redirect_allowed("https://claude.ai/api/mcp/auth_callback"));
    assert!(cfg.is_redirect_allowed("https://chatgpt.com/connector/oauth/abc123"));
    assert!(cfg.is_redirect_allowed("http://127.0.0.1:41234/callback"));
    assert!(cfg.is_redirect_allowed("http://localhost:8080/cb"));

    // Blocked bypasses caught by Fable 5.2 + Astra 6.2
    assert!(!cfg.is_redirect_allowed("http://localhost@evil.com/cb"));
    assert!(!cfg.is_redirect_allowed("http://localhost.evil.com/cb"));
    assert!(!cfg.is_redirect_allowed("http://127.0.0.1.evil.com/cb"));
    assert!(!cfg.is_redirect_allowed("https://claude.ai/api/mcp/auth_callbackEVIL"));
    assert!(!cfg.is_redirect_allowed("https://chatgpt.com/connector/oauth/../../evil"));
    assert!(!cfg.is_redirect_allowed("https://claude.ai/api/mcp/auth_callback#frag"));
    assert!(!cfg.is_redirect_allowed("https://evil.example/cb"));
    Ok(())
}

#[laravel::test(app = create)]
async fn enforces_token_type_separation_scope_non_amplification_and_pkce(
    app: Application,
) -> laravel::Result<()> {
    let registry = app.resolve::<McpRegistry>().await;
    register_test_tools(&registry);

    // Spoofed X-Forwarded-Host must NOT poison /llms.txt or OAuth metadata.
    let llms = app
        .get("/llms.txt")
        .header("x-forwarded-host", "evil.attacker.com")
        .header("x-forwarded-proto", "http")
        .await;
    llms.assert_ok()
        .assert_see("https://api.example.test/api/mcp");
    assert!(!llms.text().contains("evil.attacker.com"));

    // Empty-scope caller fails closed.
    let empty_call = app
        .post("/api/mcp")
        .token("empty_scope_key")
        .json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "list_items", "arguments": {} }
        }))
        .await;
    empty_call.assert_ok();
    assert_eq!(empty_call.json()["result"]["isError"], true);

    // Notification (no `id`) returns 202 Accepted with empty body.
    app.post("/api/mcp")
        .token("ro_key_123")
        .json(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
        .await
        .assert_status(202);

    // Internal tool errors are sanitized (never leak SQL table names).
    let err_res = app
        .post("/api/mcp")
        .token("ro_key_123")
        .json(json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": { "name": "failing_tool", "arguments": {} }
        }))
        .await;
    err_res.assert_ok();
    assert!(!err_res.text().contains("secret_internal_table"));

    // Dynamic registration of a confidential client using client_secret_basic.
    let reg = app
        .post("/oauth/register")
        .json(json!({
            "redirect_uris": ["http://127.0.0.1:41234/cb"],
            "token_endpoint_auth_method": "client_secret_basic"
        }))
        .await;
    reg.assert_status(201);
    let reg_json: Value = reg.json();
    let client_id = reg_json["client_id"].as_str().unwrap().to_owned();
    let client_secret = reg_json["client_secret"].as_str().unwrap().to_owned();
    assert_eq!(reg_json["client_secret_expires_at"], 0);

    // Valid RFC 7636 PKCE verifier (43+ chars).
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));

    // C2: Read-only key requesting write scope or `*` must be rejected with 400 invalid_scope!
    app.post("/oauth/authorize")
        .form(json!({
            "client_id": client_id,
            "redirect_uri": "http://127.0.0.1:41234/cb",
            "code_challenge": challenge,
            "scope": "demo:write",
            "api_key": "ro_key_123"
        }))
        .await
        .assert_status(400)
        .assert_see("invalid_scope");

    app.post("/oauth/authorize")
        .form(json!({
            "client_id": client_id,
            "redirect_uri": "http://127.0.0.1:41234/cb",
            "code_challenge": challenge,
            "scope": "*",
            "api_key": "ro_key_123"
        }))
        .await
        .assert_status(400)
        .assert_see("invalid_scope");

    // Valid authorization for read-only key returns 303 See Other with code.
    let auth_res = app
        .post("/oauth/authorize")
        .form(json!({
            "client_id": client_id,
            "redirect_uri": "http://127.0.0.1:41234/cb",
            "code_challenge": challenge,
            "state": "st_1",
            "scope": "demo:read",
            "api_key": "ro_key_123"
        }))
        .await;
    auth_res.assert_status(303);
    let location = auth_res.header("location").expect("redirect location");
    let code = url::Url::parse(location)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();
    assert!(code.starts_with(AUTH_CODE_PREFIX));

    // C1: Re-prefixing an auth code as an access token MUST be rejected with 401!
    let forged_at = format!(
        "{ACCESS_TOKEN_PREFIX}{}",
        code.strip_prefix(AUTH_CODE_PREFIX).unwrap()
    );
    app.post("/api/mcp")
        .token(&forged_at)
        .json(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
        .await
        .assert_unauthorized();

    // Wrong verifier fails with 400 and does NOT consume the valid code.
    let basic_header = format!(
        "Basic {}",
        STANDARD.encode(format!("{client_id}:{client_secret}"))
    );
    app.post("/oauth/token")
        .header("authorization", &basic_header)
        .form(json!({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://127.0.0.1:41234/cb",
            "code_verifier": "WRONG_VERIFIER_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        }))
        .await
        .assert_status(400);

    // Valid Basic auth + valid PKCE verifier exchanges code for access token.
    let tok_res = app
        .post("/oauth/token")
        .header("authorization", &basic_header)
        .form(json!({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://127.0.0.1:41234/cb",
            "code_verifier": verifier
        }))
        .await;
    tok_res.assert_ok();
    let access_token = tok_res.json()["access_token"].as_str().unwrap().to_owned();

    // Replaying the same code fails with 400 invalid_grant.
    app.post("/oauth/token")
        .header("authorization", &basic_header)
        .form(json!({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://127.0.0.1:41234/cb",
            "code_verifier": verifier
        }))
        .await
        .assert_status(400);

    // Read-only access token CAN call read tool...
    app.post("/api/mcp")
        .token(&access_token)
        .json(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "list_items", "arguments": {} }
        }))
        .await
        .assert_ok()
        .assert_see("items");

    // ...and CANNOT call mutating `get_or_create_secret` (even though its name starts with `get_`).
    let denied = app
        .post("/api/mcp")
        .token(&access_token)
        .json(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "get_or_create_secret", "arguments": {} }
        }))
        .await;
    denied.assert_ok();
    assert_eq!(denied.json()["result"]["isError"], true);
    denied.assert_see("insufficient_scope");

    Ok(())
}

#[laravel::test(app = create)]
async fn multibyte_api_key_does_not_panic_and_cache_eviction_fails_closed(
    app: Application,
) -> laravel::Result<()> {
    let registry = app.resolve::<McpRegistry>().await;
    register_test_tools(&registry);

    let reg = app
        .post("/oauth/register")
        .json(json!({
            "redirect_uris": ["http://127.0.0.1:41234/cb"],
            "token_endpoint_auth_method": "none"
        }))
        .await;
    reg.assert_status(201);
    let client_id = reg.json()["client_id"].as_str().unwrap().to_owned();

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));

    // Non-ASCII UTF-8 spanning byte index 7 must return 401 (never panic on byte slicing).
    app.post("/oauth/authorize")
        .form(json!({
            "client_id": client_id,
            "redirect_uri": "http://127.0.0.1:41234/cb",
            "code_challenge": challenge,
            "scope": "demo:read",
            "api_key": "éééé"
        }))
        .await
        .assert_status(401);

    // Issue a valid auth code, then simulate cache flush: client lookup & code redemption must fail closed.
    let auth_res = app
        .post("/oauth/authorize")
        .form(json!({
            "client_id": client_id,
            "redirect_uri": "http://127.0.0.1:41234/cb",
            "code_challenge": challenge,
            "scope": "demo:read",
            "api_key": "ro_key_123"
        }))
        .await;
    auth_res.assert_status(303);
    let location = auth_res.header("location").expect("redirect location");
    let code = url::Url::parse(location)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();

    // Flushing cache must revoke client (no stale non-expiring mirror resurrection) AND invalidate code.
    laravel::cache::flush().await?;
    assert!(registry.get_client(&client_id).await?.is_none());

    // Even if client is re-registered, a code whose pending entry was flushed fails closed.
    let _ = registry.consume_code("nonexistent_flushed_jti", 60).await?;
    assert!(!registry.consume_code("nonexistent_flushed_jti", 60).await?);

    // Verify original code cannot be exchanged after flush.
    app.post("/oauth/token")
        .form(json!({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://127.0.0.1:41234/cb",
            "code_verifier": verifier,
            "client_id": client_id
        }))
        .await
        .assert_status(401);

    Ok(())
}

fn configure_empty_origin() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("CACHE_STORE", "memory"),
            ("APP_URL", ""),
            ("MCP_BASE_URL", ""),
        ])
        .with_providers(|providers| {
            providers.add(McpOAuthServiceProvider);
        })
        .create()
}

#[laravel::test(app = configure_empty_origin)]
async fn empty_base_and_app_url_fails_closed_with_503_instead_of_localhost(
    app: Application,
) -> laravel::Result<()> {
    let meta = app
        .get("/.well-known/oauth-authorization-server")
        .header("accept", "application/json")
        .header("host", "evil.attacker.example")
        .header("x-forwarded-host", "evil.attacker.example")
        .await;
    meta.assert_status(503);
    assert!(!meta.text().contains("http://localhost"));
    assert!(!meta.text().contains("evil.attacker.example"));

    app.get("/.well-known/oauth-protected-resource")
        .await
        .assert_status(503);

    app.get("/llms.txt").await.assert_status(503);

    app.post("/oauth/authorize")
        .form(json!({
            "client_id": "mcp_client_1",
            "redirect_uri": "http://127.0.0.1:41234/cb",
            "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            "scope": "demo:read",
            "api_key": "ro_key_123"
        }))
        .await
        .assert_status(503);

    app.post("/oauth/token")
        .form(json!({
            "grant_type": "authorization_code",
            "code": "mcp_code_fake",
            "redirect_uri": "http://127.0.0.1:41234/cb",
            "code_verifier": "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            "client_id": "mcp_client_1"
        }))
        .await
        .assert_status(503);

    app.post("/api/mcp")
        .json(json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }))
        .await
        .assert_status(503);

    Ok(())
}

fn configure_app_url_only() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("CACHE_STORE", "memory"),
            ("APP_URL", "https://only-app.example.test/"),
            ("MCP_BASE_URL", ""),
        ])
        .with_providers(|providers| {
            providers.add(McpOAuthServiceProvider);
        })
        .create()
}

#[laravel::test(app = configure_app_url_only)]
async fn app_url_fallback_still_works_when_explicitly_configured(
    app: Application,
) -> laravel::Result<()> {
    let meta = app.get("/.well-known/oauth-authorization-server").await;
    meta.assert_ok();
    assert_eq!(meta.json()["issuer"], "https://only-app.example.test");
    Ok(())
}

#[laravel::test(app = create)]
async fn unauthorized_mcp_post_exposes_www_authenticate_for_browser_clients(
    app: Application,
) -> laravel::Result<()> {
    let registry = app.resolve::<McpRegistry>().await;
    register_test_tools(&registry);

    let res = app
        .post("/api/mcp")
        .header("origin", "https://browser.example")
        .json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {}
        }))
        .await;

    res.assert_status(401);
    let challenge = res
        .header("www-authenticate")
        .expect("401 MCP response must include WWW-Authenticate");
    assert!(challenge.starts_with("Bearer "));
    assert!(challenge.contains("error=\"invalid_token\""));
    assert!(challenge.contains("/.well-known/oauth-protected-resource/api/mcp"));

    let exposed = res
        .header("access-control-expose-headers")
        .expect("401 MCP response must include Access-Control-Expose-Headers");
    for expected in ["mcp-session-id", "mcp-protocol-version", "www-authenticate"] {
        assert!(
            exposed
                .split(',')
                .map(str::trim)
                .any(|name| name.eq_ignore_ascii_case(expected)),
            "missing exposed header {expected}; got {exposed:?}"
        );
    }

    assert_eq!(res.header("access-control-allow-origin"), Some("*"));
    assert_eq!(res.header("cache-control"), Some("no-store"));
    Ok(())
}

#[laravel::test(app = create)]
async fn oauth_code_exchange_returns_bounded_expires_in_and_rejects_replay(
    app: Application,
) -> laravel::Result<()> {
    let registry = app.resolve::<McpRegistry>().await;
    register_test_tools(&registry);
    let configured_ttl = app
        .config()
        .section::<McpConfig>()
        .effective_token_ttl_secs();

    let reg = app
        .post("/oauth/register")
        .json(json!({
            "client_name": "Astra63 Regression Client",
            "redirect_uris": ["http://127.0.0.1:41234/cb"],
            "token_endpoint_auth_method": "none"
        }))
        .await;
    reg.assert_status(201);
    let client_id = reg.json()["client_id"]
        .as_str()
        .expect("client_id")
        .to_owned();

    let verifier = "astra63_pkce_verifier_1234567890_abcdefghijklmnopqrstuvwxyz";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));

    let auth_res = app
        .post("/oauth/authorize")
        .form(json!({
            "client_id": client_id,
            "redirect_uri": "http://127.0.0.1:41234/cb",
            "code_challenge": challenge,
            "scope": "demo:read",
            "api_key": "ro_key_123"
        }))
        .await;
    auth_res.assert_status(303);
    let location = auth_res.header("location").expect("redirect location");
    let code = url::Url::parse(location)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();

    let exchange = app
        .post("/oauth/token")
        .form(json!({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://127.0.0.1:41234/cb",
            "code_verifier": verifier,
            "client_id": client_id
        }))
        .await;
    exchange.assert_ok();
    let body = exchange.json();
    let token = body["access_token"].as_str().expect("access_token");
    assert!(token.starts_with(ACCESS_TOKEN_PREFIX));
    assert_eq!(body["token_type"], "Bearer");
    let expires_in = body["expires_in"].as_u64().expect("expires_in");
    assert!(expires_in > 0 && expires_in <= configured_ttl);

    // Replaying the exact same authorization code MUST return 400 invalid_grant without a token.
    let replay = app
        .post("/oauth/token")
        .form(json!({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://127.0.0.1:41234/cb",
            "code_verifier": verifier,
            "client_id": client_id
        }))
        .await;
    replay.assert_status(400);
    let replay_body = replay.json();
    assert_eq!(replay_body["error"], "invalid_grant");
    assert!(replay_body.get("access_token").is_none());

    Ok(())
}
