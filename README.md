# ZyroG²i PCM — Deployment MCP Server (v3)

A production-oriented, self-hosted **Model Context Protocol (MCP)** server implementing **ZyroG²i Persistent Context Manager (PCM)** and **Task Maxer**: durable task/project state, structured decisions, memories, artifacts, runtime routes, capability observations, knowledge navigation, and bounded context bundles that survive conversations, model swaps, process restarts, and serverless sleep/wake cycles.

## Key Capabilities

- **Dual Transports:** Remote **Streamable HTTP** (`/api/mcp` and `/mcp`) using official `@modelcontextprotocol/sdk` v1.x (`2025-11-25`) plus backward-compatible local **`stdio`** (`--transport stdio`).
- **One-URL OAuth 2.1 Sign-In:** Self-hosted OAuth 2.1 Authorization Server with **PKCE (`S256` mandatory)**, **RFC 9728** Protected Resource Metadata, **RFC 8414** Authorization Server Metadata, **RFC 7591** Dynamic Client Registration (DCR), **RFC 9207** `iss` binding, **RFC 7009** revocation, and **`offline_access`** rotating refresh tokens with reuse detection.
- **Bearer API Key Fallback:** SHA-256 hashed `pcm_live_...` keys (plus optional `PCM_API_KEY` env bootstrap) for Cursor, Windsurf, VS Code, scripts, and CI.
- **Built-in Connection Portal (`/` & `/connect`):** Dark responsive web page powered by a dedicated `/connect.js` asset (strict `script-src 'self'` CSP, zero inline scripts) with one-click copyable URL, `Core` / `Standard` / `Full` profile selector, collapsible API key generator, live **Connected now** session manager with instant **Revoke** buttons, and an agent capability checklist.
- **Sleep/Wake Session Continuity:** Zero volatile RAM session maps—every `Mcp-Session-Id`, OAuth grant, refresh token family, and API key lives in **SQLite WAL** (built-in Node 22 `node:sqlite`, zero native C++ addons, behind a PostgreSQL-ready `DatabaseDriver` interface). Containers waking from Railway idle sleep transparently resume mid-session without `404 Session not found`.
- **32 Concise Namespaced Tools (`pcm_*`):** Plus `core` (8 tools), `standard` (14 tools: `core` + `pcm_project_create`/`merge`/`batch_update` + `pcm_memory_update`/`archive`/`forget`), and `full` (32 tools), with `PCM_EXTRA_TOOLS` / `PCM_DISABLED_TOOLS` overrides.

---

## Connect Your AI App

Replace `https://YOUR-DOMAIN` with your deployed HTTPS URL (e.g. `https://zyrog2i-pcm-production.up.railway.app`).

- **Core profile (8 tools, lowest token overhead):** `https://YOUR-DOMAIN/api/mcp?profile=core`
- **Standard profile (14 tools, recommended daily driver):** `https://YOUR-DOMAIN/api/mcp?profile=standard`
- **Full profile (all 32 tools):** `https://YOUR-DOMAIN/api/mcp?profile=full`
- **Server default:** `https://YOUR-DOMAIN/api/mcp` *(uses `PCM_TOOL_PROFILE`)*

### Claude (claude.ai & Claude Desktop)
1. Open **Settings → Connectors → Add custom connector**.
2. Paste your chosen URL (e.g. `https://YOUR-DOMAIN/api/mcp?profile=standard`).
3. Click **Connect**, sign in with `PCM_ADMIN_EMAIL` / `PCM_ADMIN_PASSWORD`, and click **Authorize**.

### ChatGPT (Developer Mode)
1. Enable **Developer Mode** in ChatGPT **Settings → Connectors / Apps → Advanced**.
2. Click **Create** custom connector and paste `https://YOUR-DOMAIN/api/mcp?profile=standard` (or `?profile=core` / `?profile=full`).
3. Sign in and click **Authorize** when prompted.

### Grok
1. Add a custom MCP connector with URL `https://YOUR-DOMAIN/api/mcp?profile=standard`.
2. Sign in and click **Authorize** when prompted.

### Google Gemini
1. Add a custom MCP server using `https://YOUR-DOMAIN/api/mcp?profile=standard`.
2. Sign in and click **Authorize** when prompted (`gemini.google.com` is included in recognized OAuth hosts and default CORS origins).

### Claude Code
```bash
claude mcp add --transport http zyrog2i-pcm https://YOUR-DOMAIN/api/mcp?profile=standard
```
Then run `/mcp` inside Claude Code to sign in via OAuth.

### Cursor, Windsurf, VS Code & Scripts (API Key Fallback)
1. Open `https://YOUR-DOMAIN/connect`, sign in, expand **"Need a key instead?"**, and click **Generate API Key** (copy your `pcm_live_...` key—shown once).
2. Add to your MCP client config (example for Cursor / VS Code):

```json
{
  "mcpServers": {
    "zyrog2i-pcm": {
      "url": "https://YOUR-DOMAIN/api/mcp?profile=standard",
      "headers": {
        "Authorization": "Bearer pcm_live_YOUR_KEY"
      }
    }
  }
}
```

Or test directly with `curl`:
```bash
curl -X POST https://YOUR-DOMAIN/api/mcp?profile=standard \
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

## Tool Profiles (`core`, `standard`, `full`) & Overrides

| Profile | Tools | Included |
| :--- | :---: | :--- |
| `core` (`?profile=core`) | **8** | `pcm_health`, `pcm_context_bundle_get`, `pcm_project_list`, `pcm_task_list`, `pcm_task_create`, `pcm_task_update`, `pcm_memory_create`, `pcm_memory_search` |
| `standard` (`?profile=standard`) | **14** | All 8 `core` tools **plus** `pcm_project_create`, `pcm_project_merge`, `pcm_project_batch_update`, `pcm_memory_update`, `pcm_memory_archive`, `pcm_memory_forget` |
| `full` (`?profile=full`, default) | **32** | All `standard` tools plus profile, project get/update, task get, decisions, artifacts, receipts, runtime routes, capability observations, knowledge navigation (`get` & `update`), and snapshot export. |

*(The redundant `pcm_knowledge_navigation_get_update` tool from v2 was removed.)*

### Exact Precedence Rules (highest → lowest)

1. **`PCM_DISABLED_TOOLS`** *(env, CSV)* — **always wins**: removes listed tool names from `tools/list` and rejects them on `tools/call`, even if included by the profile or `PCM_EXTRA_TOOLS`.
2. **`PCM_EXTRA_TOOLS`** *(env, CSV)* — **additive**: adds listed valid tool names on top of whichever profile (`core`, `standard`, or `full`) is active.
3. **`?profile=core|standard|full`** *(URL query param)* — overrides both the persisted session profile and `PCM_TOOL_PROFILE` for that request (and sets the persisted profile on `initialize`). Invalid values are ignored and fall back to the next level.
4. **Persisted session `tool_profile`** *(SQLite `mcp_sessions`)* — remembered across Railway sleep/wake restarts when a request carries `Mcp-Session-Id` without `?profile=`.
5. **`PCM_TOOL_PROFILE`** *(env, default `full`)* — server-wide default when no `?profile=` or existing session profile applies (also used in `stdio` mode).

Example: `PCM_TOOL_PROFILE=core` + `PCM_EXTRA_TOOLS=pcm_project_create,pcm_memory_update` exposes 10 tools by default, while `PCM_TOOL_PROFILE=standard` + `PCM_DISABLED_TOOLS=pcm_memory_forget` exposes 13 tools everywhere (and `/connect` reflects the exact resulting counts live on each pill).

#### OAuth `resource` URL Matching Note
- `/.well-known/oauth-protected-resource/api/mcp` advertises `resource: "https://YOUR-DOMAIN/api/mcp"` (no query string).
- On `/oauth/authorize`, the server validates the `resource` indicator strictly by **origin** (`parsed.origin === new URL(PCM_PUBLIC_URL).origin`), so connectors configured with `?profile=core`, `?profile=standard`, or `?profile=full` pass OAuth 2.1 validation cleanly while keeping a single HTTPS origin.

### Automatic Attribution & Receipt Diffs
- When a caller omits `actor_attribution`, the server populates it automatically from the session's MCP `clientInfo.name`, OAuth `client_name`/`client_id`, or API-key label.
- Every write receipt always records an immutable `metadata.verified_actor` block from server-verified auth state (caller-supplied `actor_attribution` or `metadata.verified_actor` can never overwrite or hide it), plus compact `changed_fields` and optional `change_summary`.
- Tasks, projects, and memories automatically record `provenance.created_by` and `provenance.last_updated_by`.

### Project-Line Isolation, Merge & Atomic Batch Updates
- **No orphan tasks:** Calling `pcm_task_create` without `project_id` atomically auto-creates an active project, attaches the task to it, and returns `auto_created_project: true` + `project_id` (preserved across idempotent replays).
- **Inherited `project_id` & global user memories:** Artifacts, decisions, and runtime routes inherit `project_id` from their linked task (and reject conflicting `project_id` values). `pcm_memory_create` defaults `scope` to `"task"` when `task_id` is set, `"project"` when `project_id` is set, or `"user"` otherwise—and rejects `scope: "user"` with `project_id`/`task_id` so global user memories stay strictly global. Legacy `project_id = NULL` rows remain readable for seamless Railway `/data` upgrades.
- **Transactional project merge (`pcm_project_merge`):** Rejects self-merges, version conflicts, and already-merged projects; re-parents tasks, memories, decisions, artifacts, runtime routes, and capability observations inside one SQLite transaction; archives the source with `merged_into_project_id` lineage metadata; preserves historical receipts immutably; and emits a `project.merged` receipt with `moved_counts`.
- **Full project audit (`pcm_context_bundle_get` with `include_all_project_entities: true`):** Returns every project task, project/task memory (separate from global user memories), decision, artifact, runtime route, capability observation, and receipt with exact `entity_versions` and explicit `total_count`/`returned_count`/`omitted_count`/`truncated` flags (limit 1,000 per section).
- **Two-phase batch updates (`pcm_project_batch_update`):**
  - `mode: "plan"` (dry run): validates proposed `project_update`, `task_updates`, and `memory_updates` against schemas, transition guards, and `expected_version` without mutating state; returns a structured diff, any `conflicts`, and (when conflict-free) a short-lived single-use `approval_token` persisted in SQLite (`batch_update_plans`, lazily pruned so serverless sleep works cleanly).
  - `mode: "apply"`: requires the valid `approval_token`, verifies optional resubmitted operations match `plan_hash`, re-checks every `expected_version` inside one SQLite transaction (rolling back completely on any version drift), and emits a single `project.batch_updated` receipt.

---

## Deploy on Railway (Primary — Phone-Browser Friendly, Free Serverless Tier)

No local CLI required—everything works directly from your mobile or desktop browser:

1. Push this repository to GitHub (the included [`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs install, `tsc --noEmit`, `npm run build`, `npm test`, and Docker build on every push).
2. Open [railway.app](https://railway.app) → **New Project → Deploy from GitHub repo** → pick `Zyrix007/zyrog2i-pcm-deployment-mcp-`. Railway automatically detects [`railway.json`](railway.json) and [`Dockerfile`](Dockerfile) (with `sleepApplication: true`, `healthcheckPath: "/healthz"`, and single-replica SQLite safety).
3. In your Railway service → **Volumes** → **Add Volume** → Mount Path: **`/data`**.
4. In **Settings → Networking** → click **Generate Domain** (copy your `https://....up.railway.app` URL).
5. In **Variables**, add:
   - `PCM_PUBLIC_URL` = `https://YOUR-GENERATED-DOMAIN.up.railway.app` (no trailing slash)
   - `PCM_ADMIN_EMAIL` = your email (e.g. `you@example.com`)
   - `PCM_ADMIN_PASSWORD` = a strong random password (16+ characters)
   - `RAILWAY_RUN_UID` = `0` *(required so the container can write to Railway's root-mounted `/data` volume without `EACCES`)*
   - `PCM_DATA_DIR` = `/data`
   - `PCM_TOOL_PROFILE` = `standard` *(recommended lean daily driver — 14 tools; or `core` for 8 / `full` for all 32)*
   - Optional: `PCM_EXTRA_TOOLS` / `PCM_DISABLED_TOOLS` = comma-separated tool names to add/remove
   - Optional: `PCM_API_KEY` = `pcm_live_<random>` if you want a pre-seeded script/Cursor key.
6. Click **Deploy** (or let Railway redeploy automatically).
7. Open `https://YOUR-GENERATED-DOMAIN.up.railway.app/connect` to verify the portal, pick `Core`, `Standard`, or `Full`, copy the URL into Claude/ChatGPT/Grok/Gemini/Claude Code, and sign in.

### Optional Self-Hosting (Docker Compose)
```bash
cp .env.example .env
# Edit PCM_ADMIN_PASSWORD and PCM_PUBLIC_URL in .env
docker compose up -d --build
```

### Optional Secondary Host (Fly.io)
A secondary [`fly.toml`](fly.toml) is included with auto-stop/start scaling to zero and a `/data` volume mount.

### Optional Host (Cloudflare Workers + SQLite Durable Objects)
This repository also includes a Cloudflare Workers adapter ([`src/cloudflare/worker.ts`](src/cloudflare/worker.ts), [`src/cloudflare/do-sqlite-driver.ts`](src/cloudflare/do-sqlite-driver.ts), and [`cloudflare.config.ts`](cloudflare.config.ts)) backed by **SQLite Durable Objects** (available on the Workers Free plan with zero external database round-trips) and `@modelcontextprotocol/sdk`'s `WebStandardStreamableHTTPServerTransport`.

```bash
npm install
npm run build:cloudflare   # bundles dist-cf/worker.js
npm install --global cf
cf deploy
```

Then set `PCM_ADMIN_PASSWORD` as a Worker secret (never commit it):
- In the Cloudflare Dashboard: **Workers & Pages → `zyrog2i-pcm-deployment-mcp` → Settings → Variables and Secrets → Add secret** (`PCM_ADMIN_PASSWORD`).
- Or via CLI: `npx wrangler secret put PCM_ADMIN_PASSWORD --name zyrog2i-pcm-deployment-mcp`.

> **Note:** Local filesystem snapshot export (`pcm_snapshot_export`) is unavailable on Cloudflare Workers; use `pcm_context_bundle_get` with `include_all_project_entities: true` for portable full-project audits.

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
