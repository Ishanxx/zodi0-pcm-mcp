# ZyroG²i PCM — Deployment MCP Server (v3)

A production-oriented, self-hosted **Model Context Protocol (MCP)** server implementing **ZyroG²i Persistent Context Manager (PCM)** and **Task Maxer**: durable task/project state, structured decisions, memories, artifacts, runtime routes, capability observations, knowledge navigation, and bounded context bundles that survive conversations, model swaps, process restarts, and serverless sleep/wake cycles.

## Key Capabilities

- **Dual Transports:** Remote **Streamable HTTP** (`/api/mcp` and `/mcp`) using official `@modelcontextprotocol/sdk` v1.x (`2025-11-25`) plus backward-compatible local **`stdio`** (`--transport stdio`).
- **One-URL OAuth 2.1 Sign-In:** Self-hosted OAuth 2.1 Authorization Server with **PKCE (`S256` mandatory)**, **RFC 9728** Protected Resource Metadata, **RFC 8414** Authorization Server Metadata, **RFC 7591** Dynamic Client Registration (DCR), **RFC 9207** `iss` binding, **RFC 7009** revocation, and **`offline_access`** rotating refresh tokens with reuse detection.
- **Bearer API Key Fallback:** SHA-256 hashed `pcm_live_...` keys (plus optional `PCM_API_KEY` env bootstrap) for Cursor, Windsurf, VS Code, scripts, and CI.
- **Built-in Connection Portal (`/` & `/connect`):** Dark responsive web page with one-click copyable URL, `Full (30 tools)` vs `Core (8 tools)` token-budget toggle, collapsible API key generator, live **Connected now** session manager with instant **Revoke** buttons, and an agent capability checklist.
- **Sleep/Wake Session Continuity:** Zero volatile RAM session maps—every `Mcp-Session-Id`, OAuth grant, refresh token family, and API key lives in **SQLite WAL** (built-in Node 22 `node:sqlite`, zero native C++ addons, behind a PostgreSQL-ready `DatabaseDriver` interface). Containers waking from Railway idle sleep transparently resume mid-session without `404 Session not found`.
- **30 Concise Namespaced Tools (`pcm_*`):** Plus `PCM_TOOL_PROFILE=core` / `?profile=core` exposing only the **8 highest-leverage daily tools** to keep token usage minimal on free-tier chatbots.

---

## Connect Your AI App

Replace `https://YOUR-DOMAIN` with your deployed HTTPS URL (e.g. `https://zyrog2i-pcm-production.up.railway.app`).

- **Full profile (all 30 tools):** `https://YOUR-DOMAIN/api/mcp`
- **Core profile (8 tools, low token overhead):** `https://YOUR-DOMAIN/api/mcp?profile=core`

### Claude (claude.ai & Claude Desktop)
1. Open **Settings → Connectors → Add custom connector**.
2. Paste `https://YOUR-DOMAIN/api/mcp` (or `?profile=core`).
3. Click **Connect**, sign in with `PCM_ADMIN_EMAIL` / `PCM_ADMIN_PASSWORD`, and click **Authorize**.

### ChatGPT (Developer Mode)
1. Enable **Developer Mode** in ChatGPT **Settings → Connectors / Apps → Advanced**.
2. Click **Create** custom connector and paste `https://YOUR-DOMAIN/api/mcp`.
3. Sign in and click **Authorize** when prompted.

### Grok
1. Add a custom MCP connector with URL `https://YOUR-DOMAIN/api/mcp`.
2. Sign in and click **Authorize** when prompted.

### Claude Code
```bash
claude mcp add --transport http zyrog2i-pcm https://YOUR-DOMAIN/api/mcp
```
Then run `/mcp` inside Claude Code to sign in via OAuth.

### Cursor, Windsurf, VS Code & Scripts (API Key Fallback)
1. Open `https://YOUR-DOMAIN/connect`, sign in, expand **"Need a key instead?"**, and click **Generate API Key** (copy your `pcm_live_...` key—shown once).
2. Add to your MCP client config (example for Cursor / VS Code):

```json
{
  "mcpServers": {
    "zyrog2i-pcm": {
      "url": "https://YOUR-DOMAIN/api/mcp?profile=core",
      "headers": {
        "Authorization": "Bearer pcm_live_YOUR_KEY"
      }
    }
  }
}
```

Or test directly with `curl`:
```bash
curl -X POST https://YOUR-DOMAIN/api/mcp \
  -H "Authorization: Bearer pcm_live_YOUR_KEY" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

### Local `stdio` Mode
```bash
npm install
npm run build
PCM_TRANSPORT=stdio PCM_DATA_DIR=./data node dist/index.js --transport stdio
```

---

## Tool Profiles (`core` vs `full`)

| Profile | Tools | Included |
| :--- | :---: | :--- |
| `core` (`?profile=core`) | **8** | `pcm_health`, `pcm_context_bundle_get`, `pcm_project_list`, `pcm_task_list`, `pcm_task_create`, `pcm_task_update`, `pcm_memory_create`, `pcm_memory_search` |
| `full` (`?profile=full`, default) | **30** | All `core` tools plus profile, memory update/archive/forget, project create/get/update, task get, decisions, artifacts, receipts, runtime routes, capability observations, knowledge navigation (`get` & `update`), and snapshot export. |

*(The redundant `pcm_knowledge_navigation_get_update` tool from v2 was removed.)*

---

## Deploy on Railway (Primary — Phone-Browser Friendly, Free Serverless Tier)

No local CLI required—everything works directly from your mobile or desktop browser:

1. Push this repository to GitHub (the included [`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs `npm install`, `tsc --noEmit`, `npm run build`, `npm test`, and Docker build on every push).
2. Open [railway.app](https://railway.app) → **New Project → Deploy from GitHub repo** → pick `Zyrix007/zyrog2i-pcm-deployment-mcp-`. Railway automatically detects [`railway.json`](railway.json) and [`Dockerfile`](Dockerfile) (with `sleepApplication: true`, `healthcheckPath: "/healthz"`, and single-replica SQLite safety).
3. In your Railway service → **Volumes** → **Add Volume** → Mount Path: **`/data`**.
4. In **Settings → Networking** → click **Generate Domain** (copy your `https://....up.railway.app` URL).
5. In **Variables**, add:
   - `PCM_PUBLIC_URL` = `https://YOUR-GENERATED-DOMAIN.up.railway.app` (no trailing slash)
   - `PCM_ADMIN_EMAIL` = your email (e.g. `you@example.com`)
   - `PCM_ADMIN_PASSWORD` = a strong random password (16+ characters)
   - `RAILWAY_RUN_UID` = `0` *(required so the container can write to Railway's root-mounted `/data` volume without `EACCES`)*
   - `PCM_DATA_DIR` = `/data`
   - `PCM_TOOL_PROFILE` = `full` *(or `core` to default all clients to 8 tools)*
   - Optional: `PCM_API_KEY` = `pcm_live_<random>` if you want a pre-seeded script/Cursor key.
6. Click **Deploy** (or let Railway redeploy automatically).
7. Open `https://YOUR-GENERATED-DOMAIN.up.railway.app/connect` to verify the portal, paste the URL into Claude/ChatGPT/Grok/Claude Code, and sign in.

### Optional Self-Hosting (Docker Compose)
```bash
cp .env.example .env
# Edit PCM_ADMIN_PASSWORD and PCM_PUBLIC_URL in .env
docker compose up -d --build
```

### Optional Secondary Host (Fly.io)
A secondary [`fly.toml`](fly.toml) is included with auto-stop/start scaling to zero and a `/data` volume mount.

---

## Configuration Reference

All environment variables are documented in [`.env.example`](.env.example).

- **Optional external OIDC IdP:** Set `PCM_OIDC_ISSUER` (plus `PCM_OIDC_CLIENT_ID`/`PCM_OIDC_CLIENT_SECRET`) to advertise an external authorization server in RFC 9728 metadata instead of the built-in self-hosted OAuth 2.1 server.
- **PostgreSQL adapter boundary:** SQLite WAL (`node:sqlite`) is active by default via [`DatabaseDriver`](src/storage/driver.ts); `DATABASE_URL` is reserved for future external PostgreSQL adapter implementations.
- **Zero idle outbound timers:** Lazy expiry cleanup and rate-limit sweeping run only during requests, and `GET /mcp` returns `405 Method Not Allowed` by default (`PCM_ENABLE_SSE_STREAM=false`) so serverless containers sleep cleanly. On `SIGTERM`/`SIGINT`, SQLite runs `PRAGMA wal_checkpoint(TRUNCATE)` before closing.

## Architecture & Security Guarantees

- **Strict tenant/namespace isolation:** Every request creates a principal-scoped `PcmService` bound to the verified token/key's `namespace_id`. Caller-supplied `namespace`/`namespace_id` fields are rejected with `NAMESPACE_MISMATCH`; cross-tenant entity ID lookups return `NOT_FOUND` (no ID enumeration oracle).
- **Optimistic concurrency & atomic receipts:** All mutations commit entity updates, operational receipts, and idempotency keys inside `BEGIN IMMEDIATE` transactions with `expected_version` checks.
- **Permanent forgetting (`pcm_memory_forget`):** Requires `confirm_permanent_delete: true` and `confirmation_phrase: "PERMANENTLY_FORGET"`, and purges `memories`, `memories_search_index`, `idempotency_keys`, and exact matching `receipts`.
- **Secret rejection & path hardening:** Rejects API keys, JWTs, `pcm_live_*`, private keys, and sensitive keys; blocks path traversal, `file://`, `%2e%2e`, and symlink escapes; redacts host filesystem paths from remote tool outputs.
- **HTTP protections:** DNS-rebinding `Host` allowlist, `Origin`/CORS allowlist, `X-CSRF-Token` on cookie admin mutations, `HttpOnly; SameSite=Lax; Secure` cookies, body-size limits (`413`), rate limiting (`429`), and strict CSP/security headers.

## Development & Verification

```bash
npm install
npm run typecheck   # tsc -p tsconfig.test.json --noEmit
npm run build       # tsc -p tsconfig.json -> dist/
npm test            # unit + stdio integration + HTTP/OAuth/sleep-wake + security suites
```

## License

MIT — see [`LICENSE`](LICENSE).
