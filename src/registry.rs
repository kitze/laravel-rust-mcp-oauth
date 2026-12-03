use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use laravel::cache;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::McpConfig;

const MAX_IN_MEMORY_CLIENTS: usize = 2048;

pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpCaller {
    pub user_id: String,
    pub scopes: Vec<String>,
    pub api_key_id: Option<i64>,
    pub is_pro: bool,
    pub is_admin: bool,
}

impl McpCaller {
    /// Fails closed when `scopes` is empty. Only explicit scope match or `*` passes.
    pub fn has_scope(&self, required: &str) -> bool {
        if required.trim().is_empty() || self.scopes.is_empty() {
            return false;
        }
        self.scopes
            .iter()
            .any(|scope| scope == "*" || scope == required)
    }
}

/// Informational MCP tool annotations (never override explicit authorization policy).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolAnnotations {
    pub read_only_hint: bool,
    pub destructive_hint: bool,
    pub open_world_hint: bool,
}

impl ToolAnnotations {
    pub fn classify(name: &str, is_query: bool) -> Self {
        let lower = name.to_ascii_lowercase();
        let destructive_hint = !is_query
            && ["delete", "remove", "clear", "revoke", "drop"]
                .iter()
                .any(|verb| lower.starts_with(verb) || lower.contains(&format!("_{verb}")));

        Self {
            read_only_hint: is_query,
            destructive_hint,
            open_world_hint: false,
        }
    }
}

pub type ToolHandler =
    Arc<dyn Fn(McpCaller, Value) -> BoxFuture<laravel::Result<Value>> + Send + Sync>;

pub type KeyVerifier =
    Arc<dyn Fn(String) -> BoxFuture<laravel::Result<Option<McpCaller>>> + Send + Sync>;

#[derive(Clone)]
pub struct McpTool {
    pub name: String,
    pub description: String,
    /// Explicit authorization boundary: `true` requires read scope, `false` requires write scope.
    pub is_query: bool,
    pub input_schema: Value,
    pub annotations: ToolAnnotations,
    pub rest_hint: Option<String>,
    pub handler: ToolHandler,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct RegisteredClient {
    pub client_id: String,
    pub client_secret: Option<String>,
    pub redirect_uris: Vec<String>,
    pub token_endpoint_auth_method: String,
}

impl fmt::Debug for RegisteredClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisteredClient")
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("redirect_uris", &self.redirect_uris)
            .field(
                "token_endpoint_auth_method",
                &self.token_endpoint_auth_method,
            )
            .finish()
    }
}

#[derive(Clone, Default)]
pub struct McpRegistry {
    tools: Arc<RwLock<Vec<Arc<McpTool>>>>,
    verifier: Arc<RwLock<Option<KeyVerifier>>>,
    oauth_clients: Arc<RwLock<HashMap<String, RegisteredClient>>>,
}

impl McpRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_key_verifier<F, Fut>(&self, verifier: F)
    where
        F: Fn(String) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = laravel::Result<Option<McpCaller>>> + Send + 'static,
    {
        let mut guard = self.verifier.write().unwrap_or_else(|e| e.into_inner());
        *guard = Some(Arc::new(move |key| Box::pin(verifier(key))));
    }

    pub async fn verify_api_key(&self, raw_key: &str) -> laravel::Result<Option<McpCaller>> {
        let verifier = self
            .verifier
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();

        match verifier {
            Some(check) => check(raw_key.to_owned()).await,
            None => {
                tracing::warn!("MCP request arrived with no key verifier registered");
                Ok(None)
            }
        }
    }

    pub fn register_tool<F, Fut>(
        &self,
        name: impl Into<String>,
        description: impl Into<String>,
        is_query: bool,
        input_schema: Value,
        rest_hint: Option<String>,
        handler: F,
    ) where
        F: Fn(McpCaller, Value) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = laravel::Result<Value>> + Send + 'static,
    {
        let name = name.into();
        let annotations = ToolAnnotations::classify(&name, is_query);
        let tool = Arc::new(McpTool {
            name,
            description: description.into(),
            is_query,
            input_schema,
            annotations,
            rest_hint,
            handler: Arc::new(move |caller, args| Box::pin(handler(caller, args))),
        });

        let mut tools = self.tools.write().unwrap_or_else(|e| e.into_inner());
        tools.retain(|existing| existing.name != tool.name);
        tools.push(tool);
    }

    pub fn tools(&self) -> Vec<Arc<McpTool>> {
        self.tools.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn find_tool(&self, name: &str) -> Option<Arc<McpTool>> {
        self.tools
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|tool| tool.name == name)
            .cloned()
    }

    /// Persists an OAuth client in Laravel's shared cache store (survives restarts & scales
    /// across replicas when Redis/DB cache is used) plus a bounded in-memory mirror.
    pub async fn register_client(&self, client: RegisteredClient, ttl_secs: u64) -> laravel::Result<()> {
        let cache_key = format!("mcp:oauth:client:{}", client.client_id);
        cache::put(&cache_key, &client, Duration::from_secs(ttl_secs)).await?;

        let mut map = self.oauth_clients.write().unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_IN_MEMORY_CLIENTS {
            map.clear();
        }
        map.insert(client.client_id.clone(), client);
        Ok(())
    }

    pub async fn get_client(&self, client_id: &str) -> laravel::Result<Option<RegisteredClient>> {
        let cache_key = format!("mcp:oauth:client:{client_id}");
        if let Some(cached) = cache::get::<RegisteredClient>(&cache_key).await? {
            return Ok(Some(cached));
        }
        Ok(self
            .oauth_clients
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(client_id)
            .cloned())
    }

    /// Atomically marks an authorization code JTI as consumed across all instances via
    /// Laravel's cache store, retained for the exact remaining code TTL.
    pub async fn consume_code(&self, jti: &str, remaining_ttl_secs: u64) -> laravel::Result<bool> {
        let ttl = remaining_ttl_secs.max(1);
        let cache_key = format!("mcp:oauth:used:{jti}");
        cache::add(&cache_key, true, Duration::from_secs(ttl)).await
    }

    pub fn tools_list_json(&self, config: &McpConfig) -> Vec<Value> {
        self.tools()
            .into_iter()
            .map(|tool| {
                let scopes = if tool.is_query {
                    vec![config.read_scope.clone()]
                } else {
                    vec![config.write_scope.clone()]
                };
                let security = json!([{ "type": "oauth2", "scopes": scopes }]);

                json!({
                    "name": tool.name,
                    "description": tool.description,
                    "inputSchema": tool.input_schema,
                    "annotations": tool.annotations,
                    "securitySchemes": security,
                    "_meta": { "securitySchemes": security }
                })
            })
            .collect()
    }

    pub fn render_llms_txt(&self, config: &McpConfig, origin: &str) -> String {
        let tools = self.tools();
        let read_tools: Vec<_> = tools.iter().filter(|t| t.is_query).collect();
        let write_tools: Vec<_> = tools.iter().filter(|t| !t.is_query).collect();

        let mcp_path = config.normalized_mcp_path();
        let openapi_line = if config.openapi_path.trim().is_empty() {
            String::new()
        } else {
            format!("- OpenAPI: `{origin}{}`\n", config.openapi_path.trim())
        };

        let mut out = format!(
            "# {}\n\n> {}\n\n## Endpoints\n\n- Base URL: `{origin}`\n- REST API: `{origin}{}`\n{openapi_line}- MCP (Streamable HTTP): `{origin}{mcp_path}`\n- OAuth 2.1 Discovery: `{origin}/.well-known/oauth-authorization-server`\n\n## Authentication\n\nSend an API key via `Authorization: Bearer <key>` or `x-api-key: <key>`, or connect via OAuth 2.1 PKCE (scopes `{}` and `{}`).\n",
            config.app_name,
            config.app_description,
            config.rest_base_path,
            config.read_scope,
            config.write_scope,
        );

        if !read_tools.is_empty() {
            out.push_str("\n## Read-only tools\n\n");
            for tool in read_tools {
                let hint = tool
                    .rest_hint
                    .as_deref()
                    .map(|h| format!(" (`{h}`)"))
                    .unwrap_or_default();
                out.push_str(&format!("- `{}`{hint}: {}\n", tool.name, tool.description));
            }
        }

        if !write_tools.is_empty() {
            out.push_str("\n## Write tools\n\n");
            for tool in write_tools {
                let tag = if tool.annotations.destructive_hint {
                    " [destructive]"
                } else {
                    ""
                };
                let hint = tool
                    .rest_hint
                    .as_deref()
                    .map(|h| format!(" (`{h}`)"))
                    .unwrap_or_default();
                out.push_str(&format!(
                    "- `{}`{tag}{hint}: {}\n",
                    tool.name, tool.description
                ));
            }
        }

        out
    }
}
