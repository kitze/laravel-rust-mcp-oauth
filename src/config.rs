use laravel::config::Section;
use url::{Host, Url};

#[derive(Debug, Clone, Section)]
#[non_exhaustive]
pub struct McpConfig {
    #[env("MCP_APP_NAME", default = "Laravel App")]
    pub app_name: String,

    #[env("MCP_SERVER_VERSION", default = "1.0.0")]
    pub server_version: String,

    #[env("MCP_APP_DESCRIPTION", default = "API and MCP server")]
    pub app_description: String,

    /// Canonical public origin (e.g. `https://api.example.com`). Never derived from untrusted proxy headers.
    #[env("MCP_BASE_URL", "APP_URL", default = "")]
    pub base_url: String,

    #[env("MCP_PATH", default = "/api/mcp")]
    pub mcp_path: String,

    #[env("MCP_REST_BASE_PATH", default = "/api/rest")]
    pub rest_base_path: String,

    /// Optional OpenAPI spec path advertised in `/llms.txt` (omitted when blank).
    #[env("MCP_OPENAPI_PATH", default = "")]
    pub openapi_path: String,

    #[env("MCP_API_KEYS_PATH", default = "/settings")]
    pub api_keys_path: String,

    #[env("MCP_READ_SCOPE", default = "mcp:read")]
    pub read_scope: String,

    #[env("MCP_WRITE_SCOPE", default = "mcp:write")]
    pub write_scope: String,

    #[env("MCP_TOKEN_TTL_SECS", default = 28800)]
    pub token_ttl_secs: i64,

    #[env("MCP_CODE_TTL_SECS", default = 300)]
    pub code_ttl_secs: i64,

    #[env("MCP_CLIENT_TTL_SECS", default = 2592000)]
    pub client_ttl_secs: i64,

    #[env("MCP_ALLOW_DYNAMIC_REGISTRATION", default = true)]
    pub allow_dynamic_registration: bool,

    #[env("MCP_ALLOW_LOOPBACK_REDIRECTS", default = true)]
    pub allow_loopback_redirects: bool,

    #[env("MCP_ALLOWED_REDIRECT_PREFIXES", separator = ",")]
    pub allowed_redirect_prefixes: Vec<String>,
}

const DEFAULT_HTTPS_REDIRECTS: &[&str] = &[
    "https://chatgpt.com/connector/oauth/",
    "https://chatgpt.com/aip/oauth/callback",
    "https://claude.ai/api/mcp/auth_callback",
];

fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

fn path_matches_rule(candidate_path: &str, rule_path: &str) -> bool {
    if rule_path.ends_with('/') {
        candidate_path.starts_with(rule_path)
    } else {
        candidate_path == rule_path
    }
}

const RESERVED_MCP_PATHS: &[&str] = &[
    "/llms.txt",
    "/.well-known/oauth-authorization-server",
    "/.well-known/oauth-protected-resource",
    "/oauth/register",
    "/oauth/authorize",
    "/oauth/token",
];

impl McpConfig {
    pub fn normalized_mcp_path(&self) -> String {
        let path = self.mcp_path.trim().trim_matches('/');
        if path.is_empty() {
            "/api/mcp".to_owned()
        } else {
            format!("/{path}")
        }
    }

    pub fn validate_mcp_path(&self) -> Result<String, String> {
        let normalized = self.normalized_mcp_path();
        if RESERVED_MCP_PATHS.contains(&normalized.as_str()) {
            return Err(format!(
                "MCP_PATH '{normalized}' collides with a reserved MCP OAuth route"
            ));
        }
        Ok(normalized)
    }

    pub fn effective_code_ttl_secs(&self) -> u64 {
        u64::try_from(self.code_ttl_secs)
            .ok()
            .filter(|&v| (30..=3600).contains(&v))
            .unwrap_or(300)
    }

    pub fn effective_token_ttl_secs(&self) -> u64 {
        u64::try_from(self.token_ttl_secs)
            .ok()
            .filter(|&v| (60..=86_400 * 30).contains(&v))
            .unwrap_or(28_800)
    }

    pub fn effective_client_ttl_secs(&self) -> u64 {
        u64::try_from(self.client_ttl_secs)
            .ok()
            .filter(|&v| v >= 300)
            .unwrap_or(2_592_000)
    }

    pub fn effective_https_redirect_rules(&self) -> Vec<String> {
        if self.allowed_redirect_prefixes.is_empty() {
            DEFAULT_HTTPS_REDIRECTS
                .iter()
                .map(|s| (*s).to_owned())
                .collect()
        } else {
            self.allowed_redirect_prefixes
                .iter()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect()
        }
    }

    /// Strict URL-parsed redirect boundary:
    /// - Rejects userinfo (`user@host`) and fragments (`#...`).
    /// - Loopback (`http://localhost`, `http://127.0.0.1`, `http://[::1]` on any port) allowed only
    ///   when `allow_loopback_redirects` is enabled (exact host match, never `localhost.evil.com`).
    /// - HTTPS rules require exact scheme, host, port, and exact or segment-prefixed normalized path.
    pub fn is_redirect_allowed(&self, raw_uri: &str) -> bool {
        let trimmed = raw_uri.trim();
        if trimmed.is_empty() || trimmed.len() > 512 {
            return false;
        }
        let Ok(candidate) = Url::parse(trimmed) else {
            return false;
        };
        if !candidate.username().is_empty()
            || candidate.password().is_some()
            || candidate.fragment().is_some()
        {
            return false;
        }

        if candidate.scheme() == "http" {
            return self.allow_loopback_redirects && is_loopback_host(&candidate);
        }

        if candidate.scheme() != "https" {
            return false;
        }

        for rule_raw in self.effective_https_redirect_rules() {
            let Ok(rule) = Url::parse(&rule_raw) else {
                continue;
            };
            if rule.scheme() != "https" {
                continue;
            }
            if candidate.host() == rule.host()
                && candidate.port_or_known_default() == rule.port_or_known_default()
                && path_matches_rule(candidate.path(), rule.path())
            {
                return true;
            }
        }

        false
    }
}
