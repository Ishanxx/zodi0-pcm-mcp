import type { PcmConfig } from '../config.js';
import { AGENT_CAPABILITY_SUMMARY } from '../mcp/scopes.js';
import { escapeHtml, resolvePublicOrigin } from './utils.js';

export function renderConnectPortalHtml(config: PcmConfig): string {
  const origin = resolvePublicOrigin(config);
  const fullUrl = `${origin}/api/mcp`;
  const coreUrl = `${origin}/api/mcp?profile=core`;
  const defaultProfile = config.toolProfile;
  const initialUrl = defaultProfile === 'core' ? coreUrl : fullUrl;

  const capsHtml = AGENT_CAPABILITY_SUMMARY.map(
    (item) =>
      `<li><span class="check" aria-hidden="true">&#10003;</span><span>${escapeHtml(item.text)}</span></li>`
  ).join('');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>MCP — ZyroG²i PCM</title>
<style>
  :root{
    --bg:#0e1033;--bg2:#141748;--card:rgba(30,34,82,.78);--box:rgba(13,15,43,.72);
    --line:rgba(130,145,255,.18);--text:#f4f5ff;--muted:#a8aed8;--accent:#7c97ff;
    --accent2:#2a357d;--ok:#4ade80;--danger:#f87171;--warn:#fbbf24;
  }
  *{box-sizing:border-box}
  body{
    margin:0;min-height:100vh;color:var(--text);
    background:radial-gradient(ellipse at 20% 0%,#262d73 0%,var(--bg2) 38%,var(--bg) 100%);
    font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Inter,sans-serif;
    padding:18px 14px 48px;
  }
  .wrap{max-width:560px;margin:0 auto}
  header{display:flex;align-items:center;justify-content:space-between;margin-bottom:18px;padding:4px 2px}
  .brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:20px;letter-spacing:.2px}
  .brand small{display:block;font-weight:500;font-size:12px;color:var(--muted)}
  .auth-btn{background:var(--accent2);color:var(--text);border:1px solid var(--line);border-radius:10px;padding:7px 12px;font-size:13px;font-weight:600;cursor:pointer}
  .card{
    background:var(--card);border:1px solid var(--line);border-radius:18px;
    padding:20px;margin-bottom:14px;backdrop-filter:blur(10px);
    box-shadow:0 12px 32px rgba(0,0,0,.28);
  }
  h2{margin:0 0 6px;font-size:17px;font-weight:650}
  .lead{margin:0 0 14px;color:var(--muted);font-size:14px}
  .profile-row{display:flex;gap:8px;margin-bottom:12px}
  .pill{
    flex:1;padding:8px 10px;border-radius:10px;border:1px solid var(--line);
    background:var(--box);color:var(--muted);font-size:12.5px;font-weight:600;cursor:pointer;text-align:center
  }
  .pill.active{background:rgba(124,151,255,.18);border-color:var(--accent);color:var(--text)}
  .copy-box{
    display:flex;align-items:center;gap:10px;background:var(--box);
    border:1px solid var(--line);border-radius:12px;padding:12px 14px;margin-bottom:16px
  }
  .copy-box code{flex:1;font:500 13.5px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;color:#eef1ff;overflow-x:auto;white-space:nowrap}
  .copy-btn{
    flex-shrink:0;background:transparent;border:1px solid var(--line);color:var(--text);
    border-radius:8px;padding:6px 10px;font-size:12px;font-weight:600;cursor:pointer
  }
  .copy-btn:hover{border-color:var(--accent)}
  .client{margin:12px 0}.client strong{display:block;font-size:14px;margin-bottom:2px}
  .client span{color:var(--muted);font-size:13.5px}
  details.card{padding:0}
  details.card summary{
    list-style:none;cursor:pointer;padding:16px 20px;font-size:14px;color:#cbd1f7;
    display:flex;align-items:center;justify-content:space-between;gap:12px
  }
  details.card summary::-webkit-details-marker{display:none}
  .drawer-body{padding:0 20px 20px;border-top:1px solid var(--line)}
  .field{margin-top:12px}.field label{display:block;font-size:12.5px;color:var(--muted);margin-bottom:4px}
  .field input,.field select{
    width:100%;padding:9px 11px;border-radius:9px;border:1px solid var(--line);
    background:var(--box);color:var(--text);font-size:14px
  }
  .primary-btn{
    margin-top:12px;padding:10px 14px;border-radius:10px;border:none;
    background:var(--accent);color:#0b1029;font-weight:700;font-size:14px;cursor:pointer;width:100%
  }
  .key-reveal{margin-top:12px;padding:12px;border-radius:10px;background:rgba(74,222,128,.12);border:1px solid rgba(74,222,128,.35);font-size:13px;word-break:break-all}
  .session-item{
    display:flex;align-items:center;justify-content:space-between;gap:12px;
    padding:12px 0;border-bottom:1px solid var(--line)
  }
  .session-item:last-child{border-bottom:none;padding-bottom:0}
  .session-meta{min-width:0}
  .session-meta strong{display:block;font-size:14px}
  .session-meta small{color:var(--muted);font-size:12px;display:block;word-break:break-word}
  .badge{display:inline-block;font-size:11px;padding:2px 6px;border-radius:999px;background:rgba(124,151,255,.16);color:#c7d4ff;margin-left:6px}
  .revoke-btn{flex-shrink:0;background:rgba(248,113,113,.14);color:#fecaca;border:1px solid rgba(248,113,113,.35);border-radius:8px;padding:6px 10px;font-size:12px;font-weight:600;cursor:pointer}
  .caps{list-style:none;padding:0;margin:10px 0 0}
  .caps li{display:flex;gap:10px;margin:10px 0;font-size:14px;color:#e6e9ff}
  .check{display:inline-flex;align-items:center;justify-content:center;width:20px;height:20px;flex-shrink:0;border-radius:50%;background:rgba(124,151,255,.28);color:#c8d5ff;font-size:12px;font-weight:700;margin-top:1px}
  .note{margin-top:12px;color:var(--muted);font-size:12.5px}
  .muted{color:var(--muted);font-size:13.5px}
  .err{color:#fecaca;font-size:13px;margin-top:8px}
  .hidden{display:none}
  .modal-bg{position:fixed;inset:0;background:rgba(6,8,24,.75);display:flex;align-items:center;justify-content:center;padding:16px}
  .modal{width:100%;max-width:380px;background:#191d46;border:1px solid var(--line);border-radius:16px;padding:20px}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <div>MCP<small>ZyroG²i PCM</small></div>
    </div>
    <button id="authToggleBtn" class="auth-btn" type="button">Sign in</button>
  </header>

  <section class="card">
    <h2>Connect</h2>
    <p class="lead">Add this server URL in your app, then sign in here when it asks. No key to copy.</p>

    <div class="profile-row" role="group" aria-label="Tool budget profile">
      <button type="button" class="pill ${defaultProfile === 'full' ? 'active' : ''}" data-profile="full">Full · 30 tools</button>
      <button type="button" class="pill ${defaultProfile === 'core' ? 'active' : ''}" data-profile="core">Core · 8 tools (low tokens)</button>
    </div>

    <div class="copy-box">
      <code id="mcpUrl">${escapeHtml(initialUrl)}</code>
      <button class="copy-btn" type="button" data-copy="mcpUrl">Copy</button>
    </div>

    <div class="client">
      <strong>Claude (claude.ai and Claude Desktop)</strong>
      <span>Settings, Connectors, Add custom connector: paste the URL, then Connect.</span>
    </div>
    <div class="client">
      <strong>ChatGPT</strong>
      <span>Settings, Connectors, Create (developer mode on): paste the URL, then sign in when asked.</span>
    </div>
    <div class="client">
      <strong>Grok</strong>
      <span>Add a custom connector with the URL, then sign in when asked.</span>
    </div>
    <div class="client">
      <strong>Other apps</strong>
      <span>Any MCP client supporting OAuth 2.1 + PKCE can connect the same way. Unrecognized callback hosts show a warning banner on the sign-in screen.</span>
    </div>
    <div class="client">
      <strong>Claude Code</strong>
      <div class="copy-box" style="margin-top:8px;margin-bottom:6px">
        <code id="claudeCmd">claude mcp add --transport http zyrog2i-pcm ${escapeHtml(initialUrl)}</code>
        <button class="copy-btn" type="button" data-copy="claudeCmd">Copy</button>
      </div>
      <span>Then type <code>/mcp</code> in Claude Code to sign in.</span>
    </div>
  </section>

  <details class="card">
    <summary>
      <span>Need a key instead? For Cursor, Windsurf, VS Code, scripts, and any client without sign-in</span>
      <span aria-hidden="true">&#9662;</span>
    </summary>
    <div class="drawer-body">
      <p class="note">Sign in above to create a scoped Bearer API key (<code>pcm_live_...</code>). Keys are hashed with SHA-256 and shown once.</p>
      <div id="apiKeySignedOut" class="muted">Sign in to manage API keys.</div>
      <form id="apiKeyForm" class="hidden">
        <div class="field">
          <label for="keyLabel">Key label</label>
          <input id="keyLabel" type="text" placeholder="e.g. Cursor laptop" required maxlength="128" />
        </div>
        <div class="field">
          <label for="keyScope">Scope</label>
          <select id="keyScope">
            <option value="pcm:read pcm:write">Read + Write (recommended)</option>
            <option value="pcm:read">Read only</option>
          </select>
        </div>
        <button class="primary-btn" type="submit">Generate API Key</button>
      </form>
      <div id="apiKeyReveal" class="key-reveal hidden"></div>
      <div class="copy-box" style="margin-top:12px;margin-bottom:0">
        <code id="curlSnippet">curl -X POST ${escapeHtml(initialUrl)} -H "Authorization: Bearer pcm_live_YOUR_KEY" -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'</code>
        <button class="copy-btn" type="button" data-copy="curlSnippet">Copy</button>
      </div>
    </div>
  </details>

  <section class="card">
    <h2>Connected now</h2>
    <div id="connectedList" class="muted">Sign in to inspect and revoke connected clients, API keys, and active MCP sessions.</div>
  </section>

  <section class="card">
    <h2>What a connected agent can do</h2>
    <ul class="caps">${capsHtml}</ul>
    <p class="note">Persistent state survives conversations, model swaps, and Railway sleep/wake cycles via SQLite WAL with optimistic version locking and atomic operational receipts.</p>
  </section>
</div>

<div id="loginModal" class="modal-bg hidden" role="dialog" aria-modal="true" aria-labelledby="loginTitle">
  <form id="loginForm" class="modal">
    <h2 id="loginTitle">Sign in to ZyroG²i PCM</h2>
    <p class="muted" style="margin:4px 0 12px">Use your PCM admin credentials to manage API keys and connected sessions.</p>
    <div class="field"><label for="loginEmail">Email</label><input id="loginEmail" type="email" required autocomplete="username" /></div>
    <div class="field"><label for="loginPassword">Password</label><input id="loginPassword" type="password" required autocomplete="current-password" /></div>
    <div id="loginErr" class="err hidden"></div>
    <button class="primary-btn" type="submit">Sign in</button>
    <button id="loginCancel" class="auth-btn" style="width:100%;margin-top:8px" type="button">Cancel</button>
  </form>
</div>

<script>
(function(){
  const FULL_URL = ${JSON.stringify(fullUrl)};
  const CORE_URL = ${JSON.stringify(coreUrl)};
  let csrfToken = null;
  let signedIn = false;

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

  function setProfile(profile){
    const url = profile === 'core' ? CORE_URL : FULL_URL;
    $('mcpUrl').textContent = url;
    $('claudeCmd').textContent = 'claude mcp add --transport http zyrog2i-pcm ' + url;
    $('curlSnippet').textContent = 'curl -X POST ' + url + ' -H "Authorization: Bearer pcm_live_YOUR_KEY" -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" -d \'{"jsonrpc":"2.0","id":1,"method":"tools/list"}\'';
    document.querySelectorAll('.pill').forEach((btn) => btn.classList.toggle('active', btn.dataset.profile === profile));
  }
  document.querySelectorAll('.pill').forEach((btn) => btn.addEventListener('click', () => setProfile(btn.dataset.profile)));

  document.querySelectorAll('[data-copy]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const text = $(btn.dataset.copy).textContent || '';
      try {
        await navigator.clipboard.writeText(text);
        const prev = btn.textContent;
        btn.textContent = 'Copied';
        setTimeout(() => { btn.textContent = prev; }, 1400);
      } catch {
        btn.textContent = 'Select & copy';
      }
    });
  });

  function renderAuthState(isAuth){
    signedIn = isAuth;
    $('authToggleBtn').textContent = isAuth ? 'Sign out' : 'Sign in';
    $('apiKeySignedOut').classList.toggle('hidden', isAuth);
    $('apiKeyForm').classList.toggle('hidden', !isAuth);
  }

  async function loadSessions(){
    const listEl = $('connectedList');
    const meRes = await fetch('/api/admin/me');
    if (!meRes.ok) {
      csrfToken = null;
      renderAuthState(false);
      listEl.className = 'muted';
      listEl.textContent = 'Sign in to inspect and revoke connected clients, API keys, and active MCP sessions.';
      return;
    }
    const me = await meRes.json();
    csrfToken = me.csrf_token;
    renderAuthState(true);

    const res = await fetch('/api/admin/sessions');
    if (!res.ok) return;
    const data = await res.json();
    const items = [];

    for (const c of (data.oauth_clients || [])) {
      items.push({
        kind: 'oauth', id: c.id, title: c.client_name, badge: 'OAuth',
        detail: c.user_email + ' · scopes: ' + c.scopes.join(' ') + (c.active_mcp_sessions ? ' · ' + c.active_mcp_sessions + ' session(s)' : '')
      });
    }
    for (const k of (data.api_keys || [])) {
      items.push({
        kind: 'api_key', id: k.id, title: k.label, badge: k.is_bootstrap ? 'Env Key' : 'API Key',
        detail: k.key_prefix + '… · scopes: ' + k.scopes.join(' ') + (k.last_used_at ? ' · used ' + k.last_used_at : '')
      });
    }
    for (const s of (data.mcp_sessions || [])) {
      items.push({
        kind: 'mcp_session', id: s.id, title: s.client_name, badge: s.tool_profile,
        detail: s.auth_method + ' · ' + s.request_count + ' req(s) · last seen ' + s.last_seen_at
      });
    }

    if (items.length === 0) {
      listEl.className = 'muted';
      listEl.textContent = 'Nothing connected yet.';
      return;
    }
    listEl.className = '';
    listEl.innerHTML = items.map((it) =>
      '<div class="session-item">' +
      '<div class="session-meta"><strong>' + esc(it.title) + '<span class="badge">' + esc(it.badge) + '</span></strong>' +
      '<small>' + esc(it.detail) + '</small></div>' +
      '<button type="button" class="revoke-btn" data-kind="' + esc(it.kind) + '" data-id="' + esc(it.id) + '">Revoke</button>' +
      '</div>'
    ).join('');

    listEl.querySelectorAll('.revoke-btn').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const r = await fetch('/api/admin/sessions/' + encodeURIComponent(btn.dataset.kind) + '/' + encodeURIComponent(btn.dataset.id), {
          method: 'DELETE',
          headers: csrfToken ? { 'X-CSRF-Token': csrfToken } : {}
        });
        if (r.ok) await loadSessions();
      });
    });
  }

  $('authToggleBtn').addEventListener('click', async () => {
    if (signedIn) {
      await fetch('/api/admin/logout', { method: 'POST' });
      await loadSessions();
      return;
    }
    $('loginErr').classList.add('hidden');
    $('loginModal').classList.remove('hidden');
  });
  $('loginCancel').addEventListener('click', () => $('loginModal').classList.add('hidden'));

  $('loginForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const res = await fetch('/api/admin/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: $('loginEmail').value, password: $('loginPassword').value })
    });
    if (!res.ok) {
      $('loginErr').textContent = 'Invalid email or password.';
      $('loginErr').classList.remove('hidden');
      return;
    }
    $('loginModal').classList.add('hidden');
    $('loginPassword').value = '';
    await loadSessions();
  });

  $('apiKeyForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const res = await fetch('/api/admin/api-keys', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...(csrfToken ? { 'X-CSRF-Token': csrfToken } : {}) },
      body: JSON.stringify({ label: $('keyLabel').value, scopes: $('keyScope').value.split(' ') })
    });
    if (!res.ok) return;
    const data = await res.json();
    $('apiKeyReveal').classList.remove('hidden');
    $('apiKeyReveal').innerHTML = '<strong>Copy this key now (shown once):</strong><br/><code>' + esc(data.raw_key) + '</code>';
    $('keyLabel').value = '';
    await loadSessions();
  });

  loadSessions();
})();
</script>
</body>
</html>`;
}
