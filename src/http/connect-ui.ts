import type { PcmConfig, ToolProfile } from '../config.js';
import { AGENT_CAPABILITY_SUMMARY } from '../mcp/scopes.js';
import { getToolsForProfile } from '../mcp/tools.js';
import { escapeHtml, resolvePublicOrigin } from './utils.js';

export const CONNECT_PORTAL_JS = String.raw`(function () {
  var configEl = document.getElementById('portalConfig');
  if (!configEl) return;

  var PROFILE_URLS = {
    core: configEl.getAttribute('data-core-url') || '',
    standard: configEl.getAttribute('data-standard-url') || '',
    full: configEl.getAttribute('data-full-url') || '',
  };
  var PROFILE_SUMMARIES = {
    core: 'Core: health, context bundle, project list, task list/create/update, memory create/search.',
    standard: 'Standard: Core + project create/merge/batch update + memory update/archive/forget.',
    full: 'Full: all PCM tools including decisions, artifacts, receipts, routes, capabilities, knowledge nav, and snapshot export.',
  };

  var csrfToken = null;
  var signedIn = false;

  function $(id) {
    return document.getElementById(id);
  }

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  function ensureLoginInputsUsable() {
    var emailEl = $('loginEmail');
    var pwEl = $('loginPassword');
    var submitEl = $('loginSubmitBtn');
    if (emailEl) emailEl.disabled = false;
    if (pwEl) pwEl.disabled = false;
    if (submitEl) {
      submitEl.disabled = false;
      submitEl.textContent = 'Sign in';
    }
  }

  function openLoginModal() {
    ensureLoginInputsUsable();
    var errEl = $('loginErr');
    if (errEl) {
      errEl.textContent = '';
      errEl.classList.add('hidden');
    }
    var modal = $('loginModal');
    if (modal) modal.classList.remove('hidden');
    var emailEl = $('loginEmail');
    if (emailEl) {
      try {
        emailEl.focus();
      } catch (_err) {
        // Ignore focus errors on restricted mobile WebViews.
      }
    }
  }

  function closeLoginModal() {
    var modal = $('loginModal');
    if (modal) modal.classList.add('hidden');
    ensureLoginInputsUsable();
  }

  function setProfile(profile) {
    var normalized = profile === 'core' || profile === 'standard' || profile === 'full' ? profile : 'full';
    var url = PROFILE_URLS[normalized];
    var mcpUrlEl = $('mcpUrl');
    var claudeCmdEl = $('claudeCmd');
    var curlEl = $('curlSnippet');
    var summaryEl = $('profileSummary');

    if (mcpUrlEl) mcpUrlEl.textContent = url;
    if (claudeCmdEl) claudeCmdEl.textContent = 'claude mcp add --transport http zyrog2i-pcm ' + url;
    if (curlEl) {
      curlEl.textContent =
        'curl -X POST ' +
        url +
        ' -H "Authorization: Bearer pcm_live_YOUR_KEY" -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" -d \'{"jsonrpc":"2.0","id":1,"method":"tools/list"}\'';
    }
    if (summaryEl) summaryEl.textContent = PROFILE_SUMMARIES[normalized];

    var pills = document.querySelectorAll('.pill[data-profile]');
    for (var i = 0; i < pills.length; i++) {
      pills[i].classList.toggle('active', pills[i].getAttribute('data-profile') === normalized);
    }
  }

  function fallbackCopyText(text) {
    var area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', 'readonly');
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    var ok = false;
    try {
      ok = document.execCommand('copy');
    } catch (_err) {
      ok = false;
    }
    document.body.removeChild(area);
    return ok;
  }

  function renderAuthState(isAuth) {
    signedIn = isAuth;
    var toggleBtn = $('authToggleBtn');
    var signedOutEl = $('apiKeySignedOut');
    var formEl = $('apiKeyForm');
    if (toggleBtn) toggleBtn.textContent = isAuth ? 'Sign out' : 'Sign in';
    if (signedOutEl) signedOutEl.classList.toggle('hidden', isAuth);
    if (formEl) formEl.classList.toggle('hidden', !isAuth);
  }

  function renderSignedOutConnected(message) {
    var listEl = $('connectedList');
    if (!listEl) return;
    listEl.className = 'muted';
    listEl.innerHTML =
      esc(message || 'Sign in to inspect and revoke connected clients, API keys, and active MCP sessions.') +
      ' <button type="button" class="link-btn" data-open-login="true">Sign in</button>';
    bindOpenLoginTriggers(listEl);
  }

  function bindOpenLoginTriggers(root) {
    var scope = root || document;
    var triggers = scope.querySelectorAll('[data-open-login]');
    for (var i = 0; i < triggers.length; i++) {
      triggers[i].addEventListener('click', function () {
        openLoginModal();
      });
    }
  }

  async function loadSessions() {
    var listEl = $('connectedList');
    var errEl = $('connectedErr');
    if (errEl) {
      errEl.textContent = '';
      errEl.classList.add('hidden');
    }
    if (listEl) {
      listEl.className = 'muted';
      listEl.innerHTML = '<span class="spinner" aria-hidden="true"></span>Checking session…';
    }

    try {
      var meRes = await fetch('/api/admin/me', {
        method: 'GET',
        credentials: 'same-origin',
        cache: 'no-store',
      });

      if (!meRes.ok) {
        csrfToken = null;
        renderAuthState(false);
        ensureLoginInputsUsable();
        if (meRes.status === 401) {
          renderSignedOutConnected(
            'Sign in to inspect and revoke connected clients, API keys, and active MCP sessions.'
          );
        } else {
          renderSignedOutConnected(
            'Could not verify session (HTTP ' + meRes.status + '). Sign in to manage connections.'
          );
        }
        return;
      }

      var me = await meRes.json();
      csrfToken = me.csrf_token || null;
      renderAuthState(true);

      var res = await fetch('/api/admin/sessions', {
        method: 'GET',
        credentials: 'same-origin',
        cache: 'no-store',
      });
      if (!res.ok) {
        if (res.status === 401) {
          csrfToken = null;
          renderAuthState(false);
          ensureLoginInputsUsable();
          renderSignedOutConnected('Session expired. Sign in again to view connected clients.');
          return;
        }
        if (listEl) {
          listEl.className = 'err';
          listEl.textContent = 'Failed to load connected sessions (HTTP ' + res.status + ').';
        }
        return;
      }

      var data = await res.json();
      var items = [];
      var oauthClients = data.oauth_clients || [];
      var apiKeys = data.api_keys || [];
      var mcpSessions = data.mcp_sessions || [];

      for (var i = 0; i < oauthClients.length; i++) {
        var c = oauthClients[i];
        items.push({
          kind: 'oauth',
          id: c.id,
          title: c.client_name,
          badge: 'OAuth',
          detail:
            c.user_email +
            ' · scopes: ' +
            (c.scopes || []).join(' ') +
            (c.active_mcp_sessions ? ' · ' + c.active_mcp_sessions + ' session(s)' : ''),
        });
      }
      for (var j = 0; j < apiKeys.length; j++) {
        var k = apiKeys[j];
        items.push({
          kind: 'api_key',
          id: k.id,
          title: k.label,
          badge: k.is_bootstrap ? 'Env Key' : 'API Key',
          detail:
            k.key_prefix +
            '… · scopes: ' +
            (k.scopes || []).join(' ') +
            (k.last_used_at ? ' · used ' + k.last_used_at : ''),
        });
      }
      for (var m = 0; m < mcpSessions.length; m++) {
        var s = mcpSessions[m];
        items.push({
          kind: 'mcp_session',
          id: s.id,
          title: s.client_name,
          badge: s.tool_profile,
          detail: s.auth_method + ' · ' + s.request_count + ' req(s) · last seen ' + s.last_seen_at,
        });
      }

      if (!listEl) return;
      if (items.length === 0) {
        listEl.className = 'muted';
        listEl.textContent = 'Nothing connected yet.';
        return;
      }

      listEl.className = '';
      listEl.innerHTML = items
        .map(function (it) {
          return (
            '<div class="session-item">' +
            '<div class="session-meta"><strong>' +
            esc(it.title) +
            '<span class="badge">' +
            esc(it.badge) +
            '</span></strong>' +
            '<small>' +
            esc(it.detail) +
            '</small></div>' +
            '<button type="button" class="revoke-btn" data-kind="' +
            esc(it.kind) +
            '" data-id="' +
            esc(it.id) +
            '">Revoke</button>' +
            '</div>'
          );
        })
        .join('');

      var revokeButtons = listEl.querySelectorAll('.revoke-btn');
      for (var r = 0; r < revokeButtons.length; r++) {
        revokeButtons[r].addEventListener('click', async function (ev) {
          var btn = ev.currentTarget;
          btn.disabled = true;
          try {
            var headers = {};
            if (csrfToken) headers['X-CSRF-Token'] = csrfToken;
            var resp = await fetch(
              '/api/admin/sessions/' +
                encodeURIComponent(btn.getAttribute('data-kind')) +
                '/' +
                encodeURIComponent(btn.getAttribute('data-id')),
              {
                method: 'DELETE',
                credentials: 'same-origin',
                headers: headers,
              }
            );
            if (!resp.ok) {
              if (errEl) {
                errEl.textContent = 'Could not revoke session (HTTP ' + resp.status + ').';
                errEl.classList.remove('hidden');
              }
              return;
            }
            await loadSessions();
          } catch (_err) {
            if (errEl) {
              errEl.textContent = 'Network error while revoking session.';
              errEl.classList.remove('hidden');
            }
          } finally {
            btn.disabled = false;
          }
        });
      }
    } catch (_err) {
      csrfToken = null;
      renderAuthState(false);
      ensureLoginInputsUsable();
      renderSignedOutConnected('Network error checking session. Tap Sign in to continue.');
    }
  }

  var pills = document.querySelectorAll('.pill[data-profile]');
  for (var p = 0; p < pills.length; p++) {
    pills[p].addEventListener('click', function (ev) {
      setProfile(ev.currentTarget.getAttribute('data-profile'));
    });
  }

  var copyButtons = document.querySelectorAll('[data-copy]');
  for (var cb = 0; cb < copyButtons.length; cb++) {
    copyButtons[cb].addEventListener('click', async function (ev) {
      var btn = ev.currentTarget;
      var target = $(btn.getAttribute('data-copy'));
      var text = target ? target.textContent || '' : '';
      var prev = btn.textContent;
      var copied = false;
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(text);
          copied = true;
        } else {
          copied = fallbackCopyText(text);
        }
      } catch (_err) {
        copied = fallbackCopyText(text);
      }
      btn.textContent = copied ? 'Copied' : 'Select & copy';
      setTimeout(function () {
        btn.textContent = prev;
      }, 1400);
    });
  }

  bindOpenLoginTriggers(document);

  var authToggleBtn = $('authToggleBtn');
  if (authToggleBtn) {
    authToggleBtn.addEventListener('click', async function () {
      if (signedIn) {
        authToggleBtn.disabled = true;
        try {
          await fetch('/api/admin/logout', { method: 'POST', credentials: 'same-origin' });
        } catch (_err) {
          // Proceed to reload session state.
        } finally {
          authToggleBtn.disabled = false;
        }
        await loadSessions();
        return;
      }
      openLoginModal();
    });
  }

  var loginCancel = $('loginCancel');
  if (loginCancel) {
    loginCancel.addEventListener('click', function () {
      closeLoginModal();
    });
  }

  var loginModal = $('loginModal');
  if (loginModal) {
    loginModal.addEventListener('click', function (ev) {
      if (ev.target === loginModal) closeLoginModal();
    });
  }

  document.addEventListener('keydown', function (ev) {
    if (ev.key === 'Escape') {
      var modal = $('loginModal');
      if (modal && !modal.classList.contains('hidden')) closeLoginModal();
    }
  });

  var loginForm = $('loginForm');
  if (loginForm) {
    loginForm.addEventListener('submit', async function (ev) {
      ev.preventDefault();
      var errEl = $('loginErr');
      var submitEl = $('loginSubmitBtn');
      var emailEl = $('loginEmail');
      var pwEl = $('loginPassword');
      var email = emailEl ? emailEl.value.trim() : '';
      var password = pwEl ? pwEl.value : '';

      if (errEl) {
        errEl.textContent = '';
        errEl.classList.add('hidden');
      }
      if (submitEl) {
        submitEl.disabled = true;
        submitEl.textContent = 'Signing in…';
      }

      try {
        var res = await fetch('/api/admin/login', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email: email, password: password }),
        });
        if (!res.ok) {
          if (pwEl) pwEl.value = '';
          if (errEl) {
            errEl.textContent =
              res.status === 401
                ? 'Invalid email or password.'
                : 'Sign-in failed (HTTP ' + res.status + '). Please try again.';
            errEl.classList.remove('hidden');
          }
          return;
        }
        if (pwEl) pwEl.value = '';
        closeLoginModal();
        await loadSessions();
      } catch (_err) {
        if (errEl) {
          errEl.textContent = 'Network error while signing in. Please try again.';
          errEl.classList.remove('hidden');
        }
      } finally {
        ensureLoginInputsUsable();
      }
    });
  }

  var apiKeyForm = $('apiKeyForm');
  if (apiKeyForm) {
    apiKeyForm.addEventListener('submit', async function (ev) {
      ev.preventDefault();
      var errEl = $('apiKeyErr');
      var submitEl = apiKeyForm.querySelector('button[type="submit"]');
      if (errEl) {
        errEl.textContent = '';
        errEl.classList.add('hidden');
      }
      if (submitEl) submitEl.disabled = true;

      try {
        var headers = { 'Content-Type': 'application/json' };
        if (csrfToken) headers['X-CSRF-Token'] = csrfToken;
        var res = await fetch('/api/admin/api-keys', {
          method: 'POST',
          credentials: 'same-origin',
          headers: headers,
          body: JSON.stringify({
            label: $('keyLabel').value,
            scopes: $('keyScope').value.split(' '),
          }),
        });
        if (!res.ok) {
          if (errEl) {
            errEl.textContent =
              res.status === 401 || res.status === 403
                ? 'Session expired or invalid CSRF token. Sign in again.'
                : 'Could not generate API key (HTTP ' + res.status + ').';
            errEl.classList.remove('hidden');
          }
          return;
        }
        var data = await res.json();
        var revealEl = $('apiKeyReveal');
        if (revealEl) {
          revealEl.classList.remove('hidden');
          revealEl.innerHTML =
            '<strong>Copy this key now (shown once):</strong><br/><code>' + esc(data.raw_key) + '</code>';
        }
        $('keyLabel').value = '';
        await loadSessions();
      } catch (_err) {
        if (errEl) {
          errEl.textContent = 'Network error while creating API key.';
          errEl.classList.remove('hidden');
        }
      } finally {
        if (submitEl) submitEl.disabled = false;
      }
    });
  }

  ensureLoginInputsUsable();
  setProfile(configEl.getAttribute('data-default-profile') || 'full');
  loadSessions();
})();
`;

export function renderConnectPortalHtml(config: PcmConfig): string {
  const origin = resolvePublicOrigin(config);
  const coreUrl = `${origin}/api/mcp?profile=core`;
  const standardUrl = `${origin}/api/mcp?profile=standard`;
  const fullUrl = `${origin}/api/mcp?profile=full`;
  const defaultProfile: ToolProfile = config.toolProfile;

  const filterOverrides = {
    extraTools: config.extraTools,
    disabledTools: config.disabledTools,
  };
  const coreCount = getToolsForProfile('core', filterOverrides).length;
  const standardCount = getToolsForProfile('standard', filterOverrides).length;
  const fullCount = getToolsForProfile('full', filterOverrides).length;

  const initialUrl =
    defaultProfile === 'core' ? coreUrl : defaultProfile === 'standard' ? standardUrl : fullUrl;
  const initialSummary =
    defaultProfile === 'core'
      ? 'Core: health, context bundle, project list, task list/create/update, memory create/search.'
      : defaultProfile === 'standard'
        ? 'Standard: Core + project create/merge/batch update + memory update/archive/forget.'
        : 'Full: all PCM tools including decisions, artifacts, receipts, routes, capabilities, knowledge nav, and snapshot export.';

  const overridesNoteParts: string[] = [];
  if (config.extraTools.length > 0) {
    overridesNoteParts.push(`+${config.extraTools.join(', ')}`);
  }
  if (config.disabledTools.length > 0) {
    overridesNoteParts.push(`-${config.disabledTools.join(', ')}`);
  }
  const overridesBanner =
    overridesNoteParts.length > 0
      ? `<p class="note">Active env overrides: <code>${escapeHtml(overridesNoteParts.join(' · '))}</code></p>`
      : '';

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
  .auth-btn{background:var(--accent2);color:var(--text);border:1px solid var(--line);border-radius:10px;padding:8px 13px;font-size:13px;font-weight:600;cursor:pointer}
  .auth-btn:disabled{opacity:.65;cursor:not-allowed}
  .link-btn{background:none;border:none;color:var(--accent);font:inherit;font-weight:600;padding:0;cursor:pointer;text-decoration:underline}
  .card{
    background:var(--card);border:1px solid var(--line);border-radius:18px;
    padding:20px;margin-bottom:14px;backdrop-filter:blur(10px);
    box-shadow:0 12px 32px rgba(0,0,0,.28);
  }
  h2{margin:0 0 6px;font-size:17px;font-weight:650}
  .lead{margin:0 0 14px;color:var(--muted);font-size:14px}
  .profile-row{display:flex;gap:8px;margin-bottom:8px;flex-wrap:wrap}
  .pill{
    flex:1;min-width:96px;padding:8px 10px;border-radius:10px;border:1px solid var(--line);
    background:var(--box);color:var(--muted);font-size:12.5px;font-weight:600;cursor:pointer;text-align:center
  }
  .pill.active{background:rgba(124,151,255,.18);border-color:var(--accent);color:var(--text)}
  .profile-summary{margin:0 0 10px;color:var(--muted);font-size:12.5px}
  .copy-box{
    display:flex;align-items:center;gap:10px;background:var(--box);
    border:1px solid var(--line);border-radius:12px;padding:12px 14px;margin-bottom:16px
  }
  .copy-box-tight{margin-top:8px;margin-bottom:6px}
  .copy-box-bottom{margin-top:12px;margin-bottom:0}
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
    width:100%;padding:10px 12px;border-radius:9px;border:1px solid var(--line);
    background:var(--box);color:var(--text);font-size:16px
  }
  .primary-btn{
    margin-top:12px;padding:11px 14px;border-radius:10px;border:none;
    background:var(--accent);color:#0b1029;font-weight:700;font-size:14px;cursor:pointer;width:100%
  }
  .primary-btn:disabled{opacity:.65;cursor:not-allowed}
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
  .revoke-btn:disabled{opacity:.6;cursor:not-allowed}
  .caps{list-style:none;padding:0;margin:10px 0 0}
  .caps li{display:flex;gap:10px;margin:10px 0;font-size:14px;color:#e6e9ff}
  .check{display:inline-flex;align-items:center;justify-content:center;width:20px;height:20px;flex-shrink:0;border-radius:50%;background:rgba(124,151,255,.28);color:#c8d5ff;font-size:12px;font-weight:700;margin-top:1px}
  .spinner{display:inline-block;width:13px;height:13px;margin-right:7px;border:2px solid rgba(168,174,216,.3);border-top-color:var(--accent);border-radius:50%;animation:pcmSpin .8s linear infinite;vertical-align:-2px}
  @keyframes pcmSpin{to{transform:rotate(360deg)}}
  .note{margin-top:12px;color:var(--muted);font-size:12.5px}
  .muted{color:var(--muted);font-size:13.5px}
  .err{color:#fecaca;font-size:13px;margin-top:8px}
  .modal-lead{margin:4px 0 12px}
  .modal-cancel{width:100%;margin-top:8px}
  .hidden{display:none !important}
  .modal-bg{position:fixed;inset:0;z-index:100;background:rgba(6,8,24,.78);display:flex;align-items:center;justify-content:center;padding:16px}
  .modal{width:100%;max-width:380px;max-height:calc(100vh - 32px);overflow-y:auto;background:#191d46;border:1px solid var(--line);border-radius:16px;padding:20px;pointer-events:auto}
</style>
<script src="/connect.js" defer></script>
</head>
<body>
<div
  id="portalConfig"
  class="wrap"
  data-core-url="${escapeHtml(coreUrl)}"
  data-standard-url="${escapeHtml(standardUrl)}"
  data-full-url="${escapeHtml(fullUrl)}"
  data-default-profile="${escapeHtml(defaultProfile)}"
>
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
      <button type="button" class="pill ${defaultProfile === 'core' ? 'active' : ''}" data-profile="core">Core · ${coreCount} tools</button>
      <button type="button" class="pill ${defaultProfile === 'standard' ? 'active' : ''}" data-profile="standard">Standard · ${standardCount} tools</button>
      <button type="button" class="pill ${defaultProfile === 'full' ? 'active' : ''}" data-profile="full">Full · ${fullCount} tools</button>
    </div>
    <p id="profileSummary" class="profile-summary">${escapeHtml(initialSummary)}</p>
    ${overridesBanner}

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
      <strong>Google Gemini &amp; Antigravity</strong>
      <span>Connect as a custom MCP server with the URL above, then sign in when asked.</span>
    </div>
    <div class="client">
      <strong>Other apps</strong>
      <span>Any MCP client supporting OAuth 2.1 + PKCE can connect the same way. Unrecognized callback hosts show a warning banner on the sign-in screen.</span>
    </div>
    <div class="client">
      <strong>Claude Code</strong>
      <div class="copy-box copy-box-tight">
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
      <div id="apiKeySignedOut" class="muted">Sign in to manage API keys. <button type="button" class="link-btn" data-open-login="true">Sign in</button></div>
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
      <div id="apiKeyErr" class="err hidden"></div>
      <div id="apiKeyReveal" class="key-reveal hidden"></div>
      <div class="copy-box copy-box-bottom">
        <code id="curlSnippet">curl -X POST ${escapeHtml(initialUrl)} -H "Authorization: Bearer pcm_live_YOUR_KEY" -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'</code>
        <button class="copy-btn" type="button" data-copy="curlSnippet">Copy</button>
      </div>
    </div>
  </details>

  <section class="card">
    <h2>Connected now</h2>
    <div id="connectedList" class="muted">Sign in to inspect and revoke connected clients, API keys, and active MCP sessions. <button type="button" class="link-btn" data-open-login="true">Sign in</button></div>
    <div id="connectedErr" class="err hidden"></div>
  </section>

  <section class="card">
    <h2>What a connected agent can do</h2>
    <ul class="caps">${capsHtml}</ul>
    <p class="note">Persistent state survives conversations, model swaps, and Railway sleep/wake cycles via SQLite WAL with optimistic version locking and atomic operational receipts.</p>
  </section>
</div>

<div id="loginModal" class="modal-bg hidden" role="dialog" aria-modal="true" aria-labelledby="loginTitle">
  <form id="loginForm" class="modal" novalidate>
    <h2 id="loginTitle">Sign in to ZyroG²i PCM</h2>
    <p class="muted modal-lead">Use your PCM admin credentials to manage API keys and connected sessions.</p>
    <div class="field"><label for="loginEmail">Email</label><input id="loginEmail" name="email" type="email" required autocomplete="username" autocapitalize="none" spellcheck="false" /></div>
    <div class="field"><label for="loginPassword">Password</label><input id="loginPassword" name="password" type="password" required autocomplete="current-password" /></div>
    <div id="loginErr" class="err hidden"></div>
    <button id="loginSubmitBtn" class="primary-btn" type="submit">Sign in</button>
    <button id="loginCancel" class="auth-btn modal-cancel" type="button">Cancel</button>
  </form>
</div>
</body>
</html>`;
}
