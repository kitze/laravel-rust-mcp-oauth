use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use laravel::cache;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::McpConfig;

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
    pub fn classify(_name: &str, is_query: bool) -> Self {
        Self {
            read_only_hint: is_query,
            destructive_hint: !is_query,
            open_world_hint: true,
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

fn endpoint_url(origin: &str, path: &str) -> String {
    let origin = origin.trim_end_matches('/');
    let trimmed = path.trim().trim_start_matches('/');
    if trimmed.is_empty() {
        origin.to_owned()
    } else {
        format!("{origin}/{trimmed}")
    }
}

#[derive(Clone, Default)]
pub struct McpRegistry {
    tools: Arc<RwLock<Vec<Arc<McpTool>>>>,
    verifier: Arc<RwLock<Option<KeyVerifier>>>,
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
        let verifier: KeyVerifier = Arc::new(move |key| Box::pin(verifier(key)));

        let old = {
            let mut guard = self.verifier.write().unwrap_or_else(|e| e.into_inner());
            guard.replace(verifier)
        };

        // Captured values may re-enter the registry during destruction.
        drop(old);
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
        self.register_tool_with_annotations(
            name,
            description,
            is_query,
            input_schema,
            annotations,
            rest_hint,
            handler,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_tool_with_annotations<F, Fut>(
        &self,
        name: impl Into<String>,
        description: impl Into<String>,
        is_query: bool,
        input_schema: Value,
        annotations: ToolAnnotations,
        rest_hint: Option<String>,
        handler: F,
    ) where
        F: Fn(McpCaller, Value) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = laravel::Result<Value>> + Send + 'static,
    {
        let tool = Arc::new(McpTool {
            name: name.into(),
            description: description.into(),
            is_query,
            input_schema,
            annotations,
            rest_hint,
            handler: Arc::new(move |caller, args| Box::pin(handler(caller, args))),
        });

        let old = {
            let mut tools = self.tools.write().unwrap_or_else(|e| e.into_inner());
            let mut old = Vec::new();

            for index in (0..tools.len()).rev() {
                if tools[index].name == tool.name {
                    old.push(tools.remove(index));
                }
            }

            tools.push(tool);
            old
        };

        // Tool handlers may capture values whose destructors re-enter the registry.
        drop(old);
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

    /// Persists an OAuth client in Laravel's shared cache store with its configured TTL.
    pub async fn register_client(
        &self,
        client: RegisteredClient,
        ttl_secs: u64,
    ) -> laravel::Result<()> {
        let cache_key = format!("mcp:oauth:client:{}", client.client_id);
        cache::put(&cache_key, &client, Duration::from_secs(ttl_secs.max(1))).await
    }

    pub async fn get_client(&self, client_id: &str) -> laravel::Result<Option<RegisteredClient>> {
        let cache_key = format!("mcp:oauth:client:{client_id}");
        cache::get::<RegisteredClient>(&cache_key).await
    }

    /// Records a newly minted authorization code JTI in the shared cache store so redemption
    /// fails closed if the cache is flushed or evicted.
    pub async fn issue_code(&self, jti: &str, ttl_secs: u64) -> laravel::Result<()> {
        let ttl = ttl_secs.max(1);
        let pending_key = format!("mcp:oauth:pending:{jti}");
        cache::put(&pending_key, true, Duration::from_secs(ttl)).await
    }

    /// Atomically consumes an issued authorization code JTI across all instances via
    /// Laravel's cache store. Fails closed if the pending record is missing, already consumed,
    /// or evicted from cache.
    pub async fn consume_code(&self, jti: &str, remaining_ttl_secs: u64) -> laravel::Result<bool> {
        let pending_key = format!("mcp:oauth:pending:{jti}");
        if !cache::forget(&pending_key).await? {
            return Ok(false);
        }
        let ttl = remaining_ttl_secs.max(1);
        let used_key = format!("mcp:oauth:used:{jti}");
        cache::add(&used_key, true, Duration::from_secs(ttl)).await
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
        let rest_url = endpoint_url(origin, &config.rest_base_path);
        let openapi_line = if config.openapi_path.trim().is_empty() {
            String::new()
        } else {
            format!(
                "- OpenAPI: `{}`\n",
                endpoint_url(origin, &config.openapi_path)
            )
        };

        let mut out = format!(
            "# {}\n\n> {}\n\n## Endpoints\n\n- Base URL: `{origin}`\n- REST API: `{rest_url}`\n{openapi_line}- MCP (Streamable HTTP): `{origin}{mcp_path}`\n- OAuth 2.1 Discovery: `{origin}/.well-known/oauth-authorization-server`\n\n## Authentication\n\nSend an API key via `Authorization: Bearer <key>` or `x-api-key: <key>`, or connect via OAuth 2.1 PKCE (scopes `{}` and `{}`).\n",
            config.app_name,
            config.app_description,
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

#[cfg(test)]
mod replacement_regression_tests {
    use super::*;

    use std::sync::Weak;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Records whether the protected lock was readable when this value
    /// was destroyed. Weak avoids creating a registry ownership cycle.
    struct ReadOnDrop<T> {
        lock: Weak<RwLock<T>>,
        observed_unlocked: Arc<AtomicBool>,
    }

    impl<T> ReadOnDrop<T> {
        fn new(lock: &Arc<RwLock<T>>, observed_unlocked: Arc<AtomicBool>) -> Self {
            Self {
                lock: Arc::downgrade(lock),
                observed_unlocked,
            }
        }
    }

    impl<T> Drop for ReadOnDrop<T> {
        fn drop(&mut self) {
            let unlocked = self
                .lock
                .upgrade()
                .is_some_and(|lock| lock.try_read().is_ok());

            self.observed_unlocked.store(unlocked, Ordering::SeqCst);
        }
    }

    #[test]
    fn replacing_key_verifier_drops_previous_closure_outside_write_lock() {
        let registry = McpRegistry::new();
        let observed_unlocked = Arc::new(AtomicBool::new(false));

        let probe = ReadOnDrop::new(&registry.verifier, Arc::clone(&observed_unlocked));

        registry.set_key_verifier(move |_key| {
            let _keep_alive = &probe;
            async { Ok(None) }
        });

        assert!(
            !observed_unlocked.load(Ordering::SeqCst),
            "the original verifier must remain alive until replacement"
        );

        registry.set_key_verifier(|_key| async { Ok(None) });

        assert!(
            observed_unlocked.load(Ordering::SeqCst),
            "the previous verifier must be dropped after releasing the verifier write lock"
        );

        assert!(
            registry
                .verifier
                .try_read()
                .expect("verifier lock must remain readable")
                .is_some(),
            "the replacement verifier must remain registered"
        );
    }

    #[test]
    fn replacing_tool_drops_previous_handler_outside_write_lock() {
        let registry = McpRegistry::new();
        let observed_unlocked = Arc::new(AtomicBool::new(false));

        let probe = ReadOnDrop::new(&registry.tools, Arc::clone(&observed_unlocked));

        registry.register_tool(
            "example",
            "Original tool",
            true,
            serde_json::json!({ "type": "object" }),
            None,
            move |_caller, _args| {
                let _keep_alive = &probe;
                async { Ok(Value::Null) }
            },
        );

        registry.register_tool(
            "other",
            "Unrelated tool",
            true,
            serde_json::json!({ "type": "object" }),
            None,
            |_caller, _args| async { Ok(Value::Null) },
        );

        assert!(
            !observed_unlocked.load(Ordering::SeqCst),
            "registering an unrelated tool must not destroy the original handler"
        );

        registry.register_tool(
            "example",
            "Replacement tool",
            true,
            serde_json::json!({ "type": "object" }),
            None,
            |_caller, _args| async { Ok(Value::Null) },
        );

        assert!(
            observed_unlocked.load(Ordering::SeqCst),
            "the previous handler must be dropped after releasing the tools write lock"
        );

        let tools = registry.tools();

        assert_eq!(
            tools.len(),
            2,
            "replacement must not create duplicate tool registrations"
        );

        let names = tools
            .iter()
            .map(|tool| tool.name.as_str())
            .collect::<Vec<_>>();

        assert_eq!(
            names,
            ["other", "example"],
            "replacement must preserve ordering and append the new tool"
        );

        let replacement = registry
            .find_tool("example")
            .expect("replacement tool must be registered");

        assert_eq!(replacement.description, "Replacement tool");
    }
}
