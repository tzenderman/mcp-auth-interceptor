# mcp-auth-interceptor

Centralized [ScaleKit](https://scalekit.com) email-allowlist interceptor service for the Jean Paul MCP server fleet.

ScaleKit interceptors are configured **per environment**, not per MCP server. Rather than hosting the
`PRE_SIGNUP` / `PRE_SESSION_CREATION` endpoints inside a product MCP server (which couples the allowlist to
that server's uptime), this tiny always-on service owns them. Every authenticated MCP server in the
environment is gated by it, and individual product servers can be retired or restarted freely.

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Liveness + config summary |
| POST | `/auth/interceptors/pre-signup` | `PRE_SIGNUP` allowlist decision |
| POST | `/auth/interceptors/pre-session-creation` | `PRE_SESSION_CREATION` allowlist decision |

Each interceptor verifies the ScaleKit request signature (when `SCALEKIT_INTERCEPTOR_SECRET` is set) and
returns `{"decision": "ALLOW"}` or `{"decision": "DENY", "error": {...}}` based on `ALLOWED_EMAILS`.

## Configuration

| Env var | Notes |
|---|---|
| `ALLOWED_EMAILS` | Comma-separated allowlist (empty = allow all authenticated users) |
| `SCALEKIT_ENVIRONMENT_URL` | e.g. `https://jeanpaul.scalekit.com` |
| `SCALEKIT_CLIENT_ID` | ScaleKit environment client id |
| `SCALEKIT_CLIENT_SECRET` | ScaleKit environment client secret |
| `SCALEKIT_INTERCEPTOR_SECRET` | Interceptor signing secret (`icpsec_...`); enables signature verification |
| `MCP_LOG_LEVEL` | Default `INFO` |

## Deploy

Deploys on Render via `render.yaml`. Build `uv pip install -e .`, start `uv run python -m interceptor.server`
(binds `$PORT` / `0.0.0.0`). After deploy, point the ScaleKit environment's two interceptors at this
service's `/auth/interceptors/*` URLs.

## Run locally

```bash
uv run python -m interceptor.server
```
