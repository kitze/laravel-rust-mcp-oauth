#![forbid(unsafe_code)]
//! Stateless Streamable HTTP MCP server, `/llms.txt`, and OAuth 2.1 PKCE authorization server
//! for Laravel for Rust.

pub mod config;
pub mod mcp;
pub mod oauth;
pub mod registry;

use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;
use laravel::http::middleware::Throttle;

pub use crate::config::McpConfig;
pub use crate::oauth::{
    ACCESS_TOKEN_PREFIX, AUTH_CODE_PREFIX, SealedAccessToken, unseal_access_token,
};
pub use crate::registry::{McpCaller, McpRegistry, McpTool, RegisteredClient, ToolAnnotations};

pub struct McpOAuthServiceProvider;

impl ServiceProvider for McpOAuthServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.singleton(async |_| Ok(McpRegistry::new()));

        let mcp_path = app
            .config()
            .section::<McpConfig>()
            .validate_mcp_path()
            .unwrap_or_else(|err| panic!("Invalid MCP configuration: {err}"));
        let protected_subpath = format!("/.well-known/oauth-protected-resource{mcp_path}");

        app.routing().routes(move |route| {
            route.get("/llms.txt", mcp::llms_txt);
            // Avoid duplicate route registration if the user configured `MCP_PATH=/mcp`.
            if mcp_path != "/mcp" {
                route.get("/mcp", mcp::handle_mcp_hint);
            }

            route.post(&mcp_path, mcp::handle_post);
            route.options(&mcp_path, mcp::handle_options);
            route.get(&mcp_path, mcp::handle_method_not_allowed);
            route.delete(&mcp_path, mcp::handle_method_not_allowed);

            route.get(
                "/.well-known/oauth-authorization-server",
                oauth::authorization_server_metadata,
            );
            route.get(
                "/.well-known/oauth-protected-resource",
                oauth::protected_resource_metadata,
            );
            route.get(&protected_subpath, oauth::protected_resource_metadata);

            route
                .post("/oauth/register", oauth::register_client)
                .middleware(Throttle::per_minute(20));
            route.options("/oauth/register", oauth::preflight);
            route.get("/oauth/authorize", oauth::authorize_form);
            route
                .post("/oauth/authorize", oauth::authorize_submit)
                .middleware(Throttle::per_minute(30));
            route
                .post("/oauth/token", oauth::token)
                .middleware(Throttle::per_minute(60));
            route.options("/oauth/token", oauth::preflight);
        });
    }
}
