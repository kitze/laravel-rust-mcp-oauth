# laravel-rust-mcp-oauth

Stateless Streamable HTTP MCP server (`POST /api/mcp`), auto-generated `/llms.txt`, and OAuth 2.1 PKCE authorization server (`/.well-known/*`, `/oauth/register`, `/oauth/authorize`, `/oauth/token`) for **Laravel for Rust** (`laravel-rust >= 0.1.6`).

## Features

- Streamable HTTP JSON-RPC 2.0 MCP endpoint (`initialize`, `ping`, `tools/list`, `tools/call`, and `202 Accepted` on notifications).
- Explicit tool authorization (`is_query` controls read vs. write scope — never overridden by tool naming heuristics) with sanitized internal error responses.
- Hardened OAuth 2.1 PKCE flow:
  - Type-separated, issuer-bound, `#[serde(deny_unknown_fields)]` encrypted authorization codes (`mcp_code_`) and access tokens (`mcp_at_`).
  - Strict scope non-amplification: rejects unknown or wildcard scopes, defaults omitted scopes to read-only, and intersects grant scopes with live API key scopes on every request.
  - URL-parsed redirect URI allowlist blocking userinfo (`localhost@evil.com`), host suffix (`localhost.evil.com`), path-prefix (`auth_callbackEVIL`), traversal (`/../`), and fragments.
  - Shared cache-backed client registry and single-use code replay protection (`laravel::cache`).
  - Supports `none`, `client_secret_post`, and `client_secret_basic` with constant-time secret verification.
  - Canonical origin pinned to `MCP_BASE_URL` / `APP_URL` (never trusts spoofable `X-Forwarded-*` headers).
  - Consent UI protected by CSP (`frame-ancestors 'none'`), `Referrer-Policy: no-referrer`, and `303 See Other` redirects.
- `#![forbid(unsafe_code)]`.

## Install

```toml
[dependencies]
laravel-rust-mcp-oauth = { git = "https://github.com/kitze/laravel-rust-mcp-oauth" }
```

## Configuration

| Variable | Default | Notes |
| --- | --- | --- |
| `MCP_APP_NAME` | `Laravel App` | Advertised in MCP `serverInfo` and `/llms.txt`. |
| `MCP_SERVER_VERSION` | `1.0.0` | Reported in MCP `initialize`. |
| `MCP_BASE_URL` | `""` | Canonical public origin (falls back to `APP_URL`). |
| `MCP_PATH` | `/api/mcp` | Mounted Streamable HTTP endpoint. |
| `MCP_READ_SCOPE` / `MCP_WRITE_SCOPE` | `mcp:read` / `mcp:write` | Scopes enforced on query vs. mutation tools. |
| `MCP_ALLOW_DYNAMIC_REGISTRATION` | `true` | Toggle RFC 7591 `/oauth/register`. |
| `MCP_ALLOW_LOOPBACK_REDIRECTS` | `true` | Allow `http://localhost` / `127.0.0.1` / `[::1]` callbacks. |
| `MCP_ALLOWED_REDIRECT_PREFIXES` | Claude + ChatGPT | Comma-separated HTTPS callback rules. |

## License

MIT — see [LICENSE](LICENSE).
