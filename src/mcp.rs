use laravel::config::Section;
use laravel::container::Inject;
use laravel::prelude::*;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::config::McpConfig;
use crate::oauth::{canonical_origin, is_reserved_oauth_token, unseal_access_token};
use crate::registry::{McpCaller, McpRegistry};

fn mcp_headers() -> [(&'static str, &'static str); 5] {
    [
        ("access-control-allow-origin", "*"),
        ("access-control-allow-methods", "POST, OPTIONS"),
        (
            "access-control-allow-headers",
            "authorization, content-type, x-api-key, mcp-protocol-version, mcp-session-id",
        ),
        (
            "access-control-expose-headers",
            "mcp-session-id, mcp-protocol-version, www-authenticate",
        ),
        ("cache-control", "no-store"),
    ]
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    jsonrpc: Option<String>,
    #[serde(default)]
    id: Option<Value>,
    method: Option<String>,
    #[serde(default)]
    params: Value,
}

async fn resolve_caller(
    config: &McpConfig,
    registry: &McpRegistry,
    request: &Request,
    origin: &str,
) -> laravel::Result<Option<McpCaller>> {
    let raw_token = request
        .bearer_token()
        .or_else(|| request.header("x-api-key"))
        .map(str::trim)
        .filter(|value| !value.is_empty());

    let Some(token) = raw_token else {
        return Ok(None);
    };

    // Reserved OAuth namespaces fail closed — never fall back to raw API key verification.
    if is_reserved_oauth_token(token) {
        let Some(sealed) = unseal_access_token(token, origin) else {
            return Ok(None);
        };
        let Some(mut caller) = registry.verify_api_key(&sealed.api_key).await? else {
            return Ok(None);
        };
        // Intersect live API key scopes with sealed grant scopes so down-scoping propagates immediately.
        let allowed_grant: Vec<String> = sealed
            .scope
            .split_whitespace()
            .filter(|scope| {
                (*scope == config.read_scope || *scope == config.write_scope)
                    && caller.has_scope(scope)
            })
            .map(ToOwned::to_owned)
            .collect();
        caller.scopes = allowed_grant;
        return Ok(Some(caller));
    }

    registry.verify_api_key(token).await
}

pub async fn handle_options() -> Response {
    "".with_status(StatusCode::NO_CONTENT)
        .with_headers(mcp_headers())
}

pub async fn handle_method_not_allowed() -> Response {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        Json(json!({ "error": "Stateless MCP endpoint accepts POST and OPTIONS only." })),
    )
        .with_header("allow", "OPTIONS, POST")
        .with_headers(mcp_headers())
}

pub async fn handle_mcp_hint(config: Section<McpConfig>) -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "error": format!("MCP is available at {}", config.normalized_mcp_path()) })),
    )
        .with_headers(mcp_headers())
}

pub async fn llms_txt(
    config: Section<McpConfig>,
    registry: Inject<McpRegistry>,
    request: Request,
) -> laravel::Result<Response> {
    let origin = canonical_origin(&config, &request)?;
    let body = registry.render_llms_txt(&config, &origin);
    Ok(body.with_headers([
        ("content-type", "text/plain; charset=utf-8"),
        ("cache-control", "public, max-age=300"),
    ]))
}

pub async fn handle_post(
    config: Section<McpConfig>,
    registry: Inject<McpRegistry>,
    request: Request,
) -> laravel::Result<Response> {
    let origin = canonical_origin(&config, &request)?;
    let mcp_path = config.normalized_mcp_path();

    let caller = resolve_caller(&config, &registry, &request, &origin).await?;
    let Some(caller) = caller else {
        let challenge = format!(
            "Bearer error=\"invalid_token\", resource_metadata=\"{origin}/.well-known/oauth-protected-resource{mcp_path}\""
        );
        return Ok((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Unauthorized" })),
        )
            .with_header("www-authenticate", challenge)
            .with_headers(mcp_headers()));
    };

    let Some(raw_body) = request.content() else {
        return Ok((
            StatusCode::BAD_REQUEST,
            Json(json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32700, "message": "Parse error" }
            })),
        )
            .with_headers(mcp_headers()));
    };

    let raw_json: Value = match serde_json::from_slice(raw_body.as_ref()) {
        Ok(value) => value,
        Err(_) => {
            return Ok((
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": "Parse error" }
                })),
            )
                .with_headers(mcp_headers()));
        }
    };

    if !raw_json.is_object() {
        return Ok((
            StatusCode::BAD_REQUEST,
            Json(json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32600, "message": "Invalid Request" }
            })),
        )
            .with_headers(mcp_headers()));
    }

    let rpc: JsonRpcRequest = match serde_json::from_value(raw_json) {
        Ok(parsed) => parsed,
        Err(_) => {
            return Ok((
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32600, "message": "Invalid Request" }
                })),
            )
                .with_headers(mcp_headers()));
        }
    };

    let method = match (rpc.jsonrpc.as_deref(), rpc.method.as_deref()) {
        (Some("2.0"), Some(m)) if !m.is_empty() => m,
        _ => {
            return Ok((
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": rpc.id.unwrap_or(Value::Null),
                    "error": { "code": -32600, "message": "Invalid Request" }
                })),
            )
                .with_headers(mcp_headers()));
        }
    };

    // JSON-RPC notifications (no `id`) receive 202 Accepted with an empty body per MCP Streamable HTTP.
    if rpc.id.is_none() {
        return Ok(""
            .with_status(StatusCode::ACCEPTED)
            .with_headers(mcp_headers()));
    }
    let id = rpc.id.unwrap_or(Value::Null);

    match method {
        "initialize" => Ok(Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2025-03-26",
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": {
                    "name": config.app_name,
                    "version": config.server_version
                }
            }
        }))
        .with_headers(mcp_headers())),
        "ping" => Ok(Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        }))
        .with_headers(mcp_headers())),
        "tools/list" => Ok(Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": registry.tools_list_json(&config)
            }
        }))
        .with_headers(mcp_headers())),
        "tools/call" => {
            let name = rpc
                .params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let arguments = rpc
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            let Some(tool) = registry.find_tool(name) else {
                return Ok(Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32602, "message": format!("Unknown tool: {name}") }
                }))
                .with_headers(mcp_headers()));
            };

            // Authorization policy comes strictly from explicit `tool.is_query`, never naming heuristics.
            let required_scope = if tool.is_query {
                &config.read_scope
            } else {
                &config.write_scope
            };

            if !caller.has_scope(required_scope) {
                let challenge = format!(
                    "Bearer error=\"insufficient_scope\", scope=\"{required_scope}\", resource_metadata=\"{origin}/.well-known/oauth-protected-resource{mcp_path}\""
                );
                return Ok(Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "isError": true,
                        "content": [{ "type": "text", "text": format!("Insufficient scope: requires {required_scope}") }],
                        "_meta": { "mcp/www_authenticate": [challenge] }
                    }
                }))
                .with_headers(mcp_headers()));
            }

            match (tool.handler)(caller, arguments).await {
                Ok(result) => Ok(Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{
                            "type": "text",
                            "text": serde_json::to_string(&result).unwrap_or_else(|_| result.to_string())
                        }]
                    }
                }))
                .with_headers(mcp_headers())),
                Err(error) => {
                    tracing::error!(tool = %tool.name, error = %error, "MCP tool handler failed");
                    Ok(Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "isError": true,
                            "content": [{ "type": "text", "text": "Tool execution failed." }]
                        }
                    }))
                    .with_headers(mcp_headers()))
                }
            }
        }
        other => Ok(Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("Method not found: {other}") }
        }))
        .with_headers(mcp_headers())),
    }
}

#[cfg(test)]
mod header_regression_tests {
    use super::mcp_headers;

    #[test]
    fn mcp_cors_exposes_www_authenticate_and_existing_mcp_headers() {
        let headers = mcp_headers();

        let exposed = headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("access-control-expose-headers"))
            .map(|(_, value)| *value)
            .expect("MCP responses must include access-control-expose-headers");

        for expected in ["mcp-session-id", "mcp-protocol-version", "www-authenticate"] {
            assert!(
                exposed
                    .split(',')
                    .map(str::trim)
                    .any(|header| header.eq_ignore_ascii_case(expected)),
                "access-control-expose-headers must expose {expected}; got {exposed:?}"
            );
        }
    }
}
