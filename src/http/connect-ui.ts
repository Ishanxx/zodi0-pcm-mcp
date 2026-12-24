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
    core: 'Health, context bundle, project list, task list/create/update, memory create/search.',
    standard: 'Core plus project create/merge/batch update and memory update/archive/forget.',
    full: 'All PCM tools including decisions, artifacts, receipts, routes, capabilities, knowledge nav, and snapshot export.',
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
    if (claudeCmdEl) claudeCmdEl.textContent = 'claude mcp add --transport http zodi0-pcm ' + url;
    if (curlEl) {
      curlEl.textContent =
        'curl -X POST ' +
        url +
        ' -H "Authorization: Bearer pcm_live_YOUR_KEY" -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" -d \'{"jsonrpc":"2.0","id":1,"method":"tools/list"}\'';
    }
    if (summaryEl) summaryEl.textContent = PROFILE_SUMMARIES[normalized];

    var pills = document.querySelectorAll('.pill[data-profile]');
    for (var i = 0; i < pills.length; i++) {
      var isActive = pills[i].getAttribute('data-profile') === normalized;
      pills[i].classList.toggle('active', isActive);
      pills[i].setAttribute('aria-pressed', isActive ? 'true' : 'false');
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

  function setSessionCountBadge(text) {
    var badgeEl = $('sessionCountBadge');
    if (!badgeEl) return;
    if (text === null || text === undefined || text === '') {
      badgeEl.classList.add('hidden');
      badgeEl.textContent = '';
      return;
    }
    badgeEl.textContent = String(text);
    badgeEl.classList.remove('hidden');
  }

  function renderAuthState(isAuth) {
    signedIn = isAuth;
    var toggleBtn = $('authToggleBtn');
    var signedOutEl = $('apiKeySignedOut');
    var formEl = $('apiKeyForm');
    if (toggleBtn) toggleBtn.textContent = isAuth ? 'Sign out' : 'Sign in';
    if (signedOutEl) signedOutEl.classList.toggle('hidden', isAuth);
    if (formEl) formEl.classList.toggle('hidden', !isAuth);
    if (!isAuth) setSessionCountBadge(null);
  }

  function renderSignedOutConnected(message) {
    var listEl = $('connectedList');
    if (!listEl) return;
    listEl.className = 'empty-state';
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
      listEl.className = 'empty-state';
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
          listEl.className = 'alert alert-error';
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
            ' · ' +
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
            '… · ' +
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

      setSessionCountBadge(items.length);

      if (!listEl) return;
      if (items.length === 0) {
        listEl.className = 'empty-state';
        listEl.textContent = 'No active connections yet.';
        return;
      }

      listEl.className = 'session-list';
      listEl.innerHTML = items
        .map(function (it) {
          return (
            '<div class="session-item">' +
            '<div class="session-meta">' +
            '<div class="session-title"><strong>' +
            esc(it.title) +
            '</strong><span class="badge">' +
            esc(it.badge) +
            '</span></div>' +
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
      btn.classList.toggle('copied', copied);
      setTimeout(function () {
        btn.textContent = prev;
        btn.classList.remove('copied');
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
            '<strong>Copy this key now (shown once)</strong><div class="reveal-row"><code id="revealedKey">' +
            esc(data.raw_key) +
            '</code><button type="button" class="copy-btn" data-copy-reveal="true">Copy</button></div>';
          var copyRev = revealEl.querySelector('[data-copy-reveal]');
          if (copyRev) {
            copyRev.addEventListener('click', async function () {
              var kText = data.raw_key || '';
              var ok = false;
              try {
                if (navigator.clipboard && navigator.clipboard.writeText) {
                  await navigator.clipboard.writeText(kText);
                  ok = true;
                } else {
                  ok = fallbackCopyText(kText);
                }
              } catch (_e) {
                ok = fallbackCopyText(kText);
              }
              copyRev.textContent = ok ? 'Copied' : 'Select & copy';
              copyRev.classList.toggle('copied', ok);
              setTimeout(function () {
                copyRev.textContent = 'Copy';
                copyRev.classList.remove('copied');
              }, 1400);
            });
          }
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
      ? 'Health, context bundle, project list, task list/create/update, memory create/search.'
      : defaultProfile === 'standard'
        ? 'Core plus project create/merge/batch update and memory update/archive/forget.'
        : 'All PCM tools including decisions, artifacts, receipts, routes, capabilities, knowledge nav, and snapshot export.';

  const overridesNoteParts: string[] = [];
  if (config.extraTools.length > 0) {
    overridesNoteParts.push(`+${config.extraTools.join(', ')}`);
  }
  if (config.disabledTools.length > 0) {
    overridesNoteParts.push(`-${config.disabledTools.join(', ')}`);
  }
  const overridesBanner =
    overridesNoteParts.length > 0
      ? `<p class="override-note">Overrides: <code>${escapeHtml(overridesNoteParts.join(' · '))}</code></p>`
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
<title>MCP — Zodi0 PCM</title>
<style>
  :root{
    color-scheme:light dark;
    --bg:#fafafa;--surface:#ffffff;--subtle:#f4f4f5;--subtle-hover:#e4e4e7;
    --line:#e4e4e7;--line-strong:#d4d4d8;
    --text:#09090b;--text-secondary:#52525b;--muted:#71717a;
    --primary:#18181b;--primary-ink:#fafafa;--primary-hover:#27272a;
    --ok:#059669;--ok-bg:#ecfdf5;--ok-line:#a7f3d0;
    --danger:#dc2626;--danger-bg:#fef2f2;--danger-line:#fecaca;
    --shadow:0 1px 2px rgba(9,9,11,.04),0 4px 16px rgba(9,9,11,.03);
    --modal-shadow:0 24px 64px rgba(9,9,11,.18);
    --overlay:rgba(9,9,11,.42);
    --radius:14px;--radius-sm:9px;
  }
  @media (prefers-color-scheme: dark){
    :root{
      --bg:#09090b;--surface:#111113;--subtle:#18181b;--subtle-hover:#27272a;
      --line:#27272a;--line-strong:#3f3f46;
      --text:#fafafa;--text-secondary:#a1a1aa;--muted:#71717a;
      --primary:#fafafa;--primary-ink:#09090b;--primary-hover:#e4e4e7;
      --ok:#34d399;--ok-bg:rgba(16,185,129,.1);--ok-line:rgba(52,211,153,.28);
      --danger:#f87171;--danger-bg:rgba(239,68,68,.1);--danger-line:rgba(248,113,113,.28);
      --shadow:0 1px 2px rgba(0,0,0,.35);
      --modal-shadow:0 24px 64px rgba(0,0,0,.65);
      --overlay:rgba(0,0,0,.68);
    }
  }
  *{box-sizing:border-box}
  body{
    margin:0;min-height:100vh;background:var(--bg);color:var(--text);
    font:14.5px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Inter,Helvetica,Arial,sans-serif;
    -webkit-font-smoothing:antialiased;padding:24px 16px 64px;
  }
  .wrap{max-width:600px;margin:0 auto}

  /* Header */
  header{
    display:flex;align-items:center;justify-content:space-between;gap:12px;
    padding:4px 0 22px;border-bottom:1px solid var(--line);margin-bottom:20px;
  }
  .brand{display:flex;align-items:center;gap:10px;min-width:0}
  .mark{
    width:30px;height:30px;border-radius:8px;flex-shrink:0;
    background:var(--primary);color:var(--primary-ink);
    display:flex;align-items:center;justify-content:center;
    font-weight:700;font-size:13px;letter-spacing:-.04em;
  }
  .brand-text{display:flex;flex-direction:column;min-width:0}
  .brand-title{font-weight:650;font-size:15px;letter-spacing:-.015em;line-height:1.2}
  .brand-sub{font-size:12px;color:var(--muted);line-height:1.25;margin-top:2px}
  .header-actions{display:flex;align-items:center;gap:8px;flex-shrink:0}
  .status-pill{
    display:inline-flex;align-items:center;gap:6px;
    padding:4px 9px;border-radius:999px;font-size:11.5px;font-weight:500;
    color:var(--text-secondary);background:var(--surface);border:1px solid var(--line);
  }
  .status-dot{width:6px;height:6px;border-radius:50%;background:var(--ok)}

  /* Buttons */
  .btn-secondary{
    background:var(--surface);color:var(--text);border:1px solid var(--line);
    border-radius:var(--radius-sm);padding:7px 12px;font:500 13px/1 inherit;
    cursor:pointer;transition:background .15s,border-color .15s;
  }
  .btn-secondary:hover{background:var(--subtle);border-color:var(--line-strong)}
  .btn-secondary:disabled{opacity:.55;cursor:not-allowed}
  .btn-primary{
    width:100%;margin-top:14px;padding:10px 14px;border-radius:var(--radius-sm);
    border:none;background:var(--primary);color:var(--primary-ink);
    font:600 13.5px/1.2 inherit;cursor:pointer;transition:background .15s;
  }
  .btn-primary:hover{background:var(--primary-hover)}
  .btn-primary:disabled{opacity:.55;cursor:not-allowed}
  .link-btn{
    background:none;border:none;color:var(--text);font:inherit;font-weight:550;
    padding:0;cursor:pointer;text-decoration:underline;text-underline-offset:3px;
    text-decoration-color:var(--line-strong);
  }
  .link-btn:hover{text-decoration-color:var(--text)}

  /* Cards & Accordions */
  .panel{
    background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);
    padding:20px;margin-bottom:12px;box-shadow:var(--shadow);
  }
  .panel-header{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:4px}
  h2{margin:0;font-size:15px;font-weight:650;letter-spacing:-.015em}
  .lead{margin:0 0 16px;color:var(--text-secondary);font-size:13.5px}

  .accordion{
    background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);
    margin-bottom:12px;box-shadow:var(--shadow);overflow:hidden;
  }
  .accordion > summary{
    list-style:none;cursor:pointer;padding:15px 20px;
    display:flex;align-items:center;justify-content:space-between;gap:12px;
    user-select:none;transition:background .15s;
  }
  .accordion > summary:hover{background:var(--subtle)}
  .accordion > summary::-webkit-details-marker{display:none}
  .summary-left{display:flex;flex-direction:column;gap:1px;min-width:0}
  .summary-title{font-size:14px;font-weight:600;letter-spacing:-.01em;color:var(--text)}
  .summary-desc{font-size:12.5px;color:var(--muted)}
  .summary-right{display:flex;align-items:center;gap:8px;flex-shrink:0}
  .chevron{
    width:16px;height:16px;color:var(--muted);transition:transform .2s ease;flex-shrink:0;
  }
  .accordion[open] > summary .chevron{transform:rotate(180deg)}
  .accordion[open] > summary{border-bottom:1px solid var(--line)}
  .accordion-body{padding:16px 20px 18px}

  /* Segmented Control */
  .segmented{
    display:grid;grid-template-columns:repeat(3,1fr);gap:4px;
    background:var(--subtle);border:1px solid var(--line);
    border-radius:10px;padding:3px;margin-bottom:10px;
  }
  .pill{
    padding:7px 8px;border-radius:7px;border:1px solid transparent;
    background:transparent;color:var(--text-secondary);
    font:500 12.5px/1.2 inherit;cursor:pointer;text-align:center;
    transition:all .15s ease;white-space:nowrap;
  }
  .pill:hover{color:var(--text)}
  .pill.active{
    background:var(--surface);border-color:var(--line);color:var(--text);
    font-weight:600;box-shadow:0 1px 2px rgba(9,9,11,.06);
  }
  .profile-summary{margin:0 0 14px;color:var(--muted);font-size:12.5px;line-height:1.45}
  .override-note{
    margin:0 0 12px;padding:8px 10px;border-radius:8px;
    background:var(--subtle);border:1px solid var(--line);
    font-size:12px;color:var(--text-secondary);
  }
  .override-note code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--text)}

  /* Code / Copy boxes */
  .copy-box{
    display:flex;align-items:center;gap:10px;
    background:var(--subtle);border:1px solid var(--line);
    border-radius:10px;padding:9px 10px 9px 12px;
  }
  .copy-box-tight{margin-top:8px;margin-bottom:6px}
  .copy-box-top{margin-top:14px}
  .copy-box code{
    flex:1;min-width:0;
    font:500 12.5px/1.45 ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;
    color:var(--text);overflow-x:auto;white-space:nowrap;
  }
  .copy-btn{
    flex-shrink:0;background:var(--surface);border:1px solid var(--line);
    color:var(--text-secondary);border-radius:7px;padding:5px 10px;
    font:500 12px/1 inherit;cursor:pointer;transition:all .15s ease;
  }
  .copy-btn:hover{border-color:var(--line-strong);color:var(--text)}
  .copy-btn.copied{color:var(--ok);border-color:var(--ok-line);background:var(--ok-bg)}

  /* Expandable Guide Rows */
  .guide-list{display:flex;flex-direction:column}
  .guide-item{border-bottom:1px solid var(--line);padding:12px 0}
  .guide-item:first-child{padding-top:2px}
  .guide-item:last-child{border-bottom:none;padding-bottom:2px}
  .guide-item strong{display:block;font-size:13.5px;font-weight:600;margin-bottom:2px}
  .guide-item span{display:block;font-size:13px;color:var(--text-secondary)}
  .guide-item code{
    font:500 12px ui-monospace,SFMono-Regular,Menlo,monospace;
    background:var(--subtle);border:1px solid var(--line);
    border-radius:5px;padding:1px 5px;color:var(--text);
  }
  .guide-item .copy-box code{background:transparent;border:none;padding:0;font-size:12px}

  /* Forms */
  .field{margin-top:12px}
  .field label{display:block;font-size:12.5px;font-weight:500;color:var(--text-secondary);margin-bottom:5px}
  .field input,.field select{
    width:100%;padding:9px 11px;border-radius:var(--radius-sm);
    border:1px solid var(--line);background:var(--bg);color:var(--text);
    font:14px/1.4 inherit;outline:none;transition:border-color .15s,box-shadow .15s;
  }
  .field input:focus,.field select:focus{
    border-color:var(--text-secondary);
    box-shadow:0 0 0 3px var(--subtle);
  }

  /* Key reveal */
  .key-reveal{
    margin-top:12px;padding:12px;border-radius:var(--radius-sm);
    background:var(--ok-bg);border:1px solid var(--ok-line);
    color:var(--ok);font-size:12.5px;
  }
  .key-reveal strong{display:block;margin-bottom:6px;font-weight:600}
  .reveal-row{display:flex;align-items:center;gap:8px}
  .reveal-row code{
    flex:1;min-width:0;word-break:break-all;color:var(--text);
    font:500 12px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;
  }

  /* Sessions */
  .session-list{margin-top:4px}
  .session-item{
    display:flex;align-items:center;justify-content:space-between;gap:12px;
    padding:12px 0;border-bottom:1px solid var(--line);
  }
  .session-item:last-child{border-bottom:none;padding-bottom:0}
  .session-meta{min-width:0}
  .session-title{display:flex;align-items:center;gap:7px;flex-wrap:wrap}
  .session-title strong{font-size:13.5px;font-weight:600}
  .session-meta small{display:block;margin-top:2px;font-size:12px;color:var(--muted);word-break:break-word}
  .badge{
    display:inline-flex;align-items:center;font-size:11px;font-weight:500;
    padding:2px 7px;border-radius:999px;line-height:1.3;
    background:var(--subtle);color:var(--text-secondary);border:1px solid var(--line);
  }
  .count-badge{
    display:inline-flex;align-items:center;justify-content:center;
    min-width:20px;height:20px;padding:0 6px;border-radius:999px;
    font-size:11px;font-weight:600;background:var(--subtle);
    color:var(--text-secondary);border:1px solid var(--line);
  }
  .revoke-btn{
    flex-shrink:0;background:transparent;color:var(--danger);
    border:1px solid var(--danger-line);border-radius:7px;
    padding:5px 10px;font:500 12px/1 inherit;cursor:pointer;
    transition:background .15s;
  }
  .revoke-btn:hover{background:var(--danger-bg)}
  .revoke-btn:disabled{opacity:.55;cursor:not-allowed}

  /* Capabilities */
  .caps{list-style:none;padding:0;margin:0}
  .caps li{display:flex;gap:10px;padding:7px 0;font-size:13px;color:var(--text-secondary)}
  .check{
    display:inline-flex;align-items:center;justify-content:center;
    width:17px;height:17px;flex-shrink:0;border-radius:50%;
    background:var(--subtle);border:1px solid var(--line);
    color:var(--text);font-size:10.5px;font-weight:700;margin-top:2px;
  }

  /* Misc */
  .empty-state{color:var(--muted);font-size:13px;margin-top:6px}
  .note{margin:0;color:var(--muted);font-size:12.5px;line-height:1.5}
  .note-spaced{margin-top:12px;padding-top:12px;border-top:1px solid var(--line)}
  .note code{font:500 12px ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--text)}
  .alert{margin-top:10px;padding:9px 11px;border-radius:var(--radius-sm);font-size:12.5px}
  .alert-error{color:var(--danger);background:var(--danger-bg);border:1px solid var(--danger-line)}
  .err{color:var(--danger);font-size:12.5px;margin-top:8px}
  .spinner{
    display:inline-block;width:12px;height:12px;margin-right:7px;
    border:1.8px solid var(--line-strong);border-top-color:var(--text);
    border-radius:50%;animation:pcmSpin .75s linear infinite;vertical-align:-2px;
  }
  @keyframes pcmSpin{to{transform:rotate(360deg)}}
  .hidden{display:none !important}

  footer{
    margin-top:24px;padding-top:16px;border-top:1px solid var(--line);
    display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;
    font-size:12px;color:var(--muted);
  }
  footer code{font:500 11.5px ui-monospace,SFMono-Regular,Menlo,monospace}

  /* Modal */
  .modal-bg{
    position:fixed;inset:0;z-index:100;background:var(--overlay);
    backdrop-filter:blur(4px);display:flex;align-items:center;justify-content:center;padding:16px;
  }
  .modal{
    width:100%;max-width:380px;max-height:calc(100vh - 32px);overflow-y:auto;
    background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);
    padding:22px;box-shadow:var(--modal-shadow);
  }
  .modal-lead{margin:4px 0 8px;color:var(--text-secondary);font-size:13px}
  .modal-cancel{width:100%;margin-top:8px}

  @media (max-width:480px){
    body{padding:16px 12px 48px}
    .panel,.accordion-body{padding:16px}
    .accordion > summary{padding:14px 16px}
    .segmented{grid-template-columns:1fr}
    .status-pill{display:none}
  }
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
      <div class="mark" aria-hidden="true">Z0</div>
      <div class="brand-text">
        <span class="brand-title">Zodi0 PCM</span>
        <span class="brand-sub">Persistent Context MCP Server</span>
      </div>
    </div>
    <div class="header-actions">
      <span class="status-pill"><span class="status-dot" aria-hidden="true"></span>Ready</span>
      <button id="authToggleBtn" class="btn-secondary" type="button">Sign in</button>
    </div>
  </header>

  <section class="panel">
    <h2>Connect your client</h2>
    <p class="lead">Select a tool profile, copy the endpoint URL, and sign in with OAuth 2.1 when prompted.</p>

    <div class="segmented" role="group" aria-label="Tool budget profile">
      <button type="button" class="pill ${defaultProfile === 'core' ? 'active' : ''}" data-profile="core" aria-pressed="${defaultProfile === 'core' ? 'true' : 'false'}">Core · ${coreCount} tools</button>
      <button type="button" class="pill ${defaultProfile === 'standard' ? 'active' : ''}" data-profile="standard" aria-pressed="${defaultProfile === 'standard' ? 'true' : 'false'}">Standard · ${standardCount} tools</button>
      <button type="button" class="pill ${defaultProfile === 'full' ? 'active' : ''}" data-profile="full" aria-pressed="${defaultProfile === 'full' ? 'true' : 'false'}">Full · ${fullCount} tools</button>
    </div>
    <p id="profileSummary" class="profile-summary">${escapeHtml(initialSummary)}</p>
    ${overridesBanner}

    <div class="copy-box">
      <code id="mcpUrl">${escapeHtml(initialUrl)}</code>
      <button class="copy-btn" type="button" data-copy="mcpUrl">Copy</button>
    </div>
  </section>

  <details class="accordion">
    <summary>
      <span class="summary-left">
        <span class="summary-title">Client setup guides</span>
        <span class="summary-desc">Claude, ChatGPT, Grok, Gemini, Antigravity &amp; Claude Code</span>
      </span>
      <svg class="chevron" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="6 9 12 15 18 9"></polyline></svg>
    </summary>
    <div class="accordion-body">
      <div class="guide-list">
        <div class="guide-item">
          <strong>Claude (claude.ai &amp; Claude Desktop)</strong>
          <span>Settings → Connectors → Add custom connector. Paste the URL above, then click Connect.</span>
        </div>
        <div class="guide-item">
          <strong>ChatGPT</strong>
          <span>Settings → Connectors → Create (Developer Mode enabled). Paste the URL, then authorize.</span>
        </div>
        <div class="guide-item">
          <strong>Grok</strong>
          <span>Add a custom MCP connector with the URL above, then sign in when asked.</span>
        </div>
        <div class="guide-item">
          <strong>Google Gemini &amp; Antigravity</strong>
          <span>Connect as a custom MCP server with the URL above, then authorize via OAuth.</span>
        </div>
        <div class="guide-item">
          <strong>Claude Code</strong>
          <div class="copy-box copy-box-tight">
            <code id="claudeCmd">claude mcp add --transport http zodi0-pcm ${escapeHtml(initialUrl)}</code>
            <button class="copy-btn" type="button" data-copy="claudeCmd">Copy</button>
          </div>
          <span>Run <code>/mcp</code> inside Claude Code to sign in.</span>
        </div>
        <div class="guide-item">
          <strong>Other OAuth 2.1 clients</strong>
          <span>Any MCP client supporting OAuth 2.1 + PKCE (<code>S256</code>) works with the same URL. Unrecognized callback hosts show a warning banner on the consent screen.</span>
        </div>
      </div>
    </div>
  </details>

  <details class="accordion">
    <summary>
      <span class="summary-left">
        <span class="summary-title">Need a key instead?</span>
        <span class="summary-desc">Scoped API keys for Cursor, Windsurf, VS Code, scripts &amp; CI</span>
      </span>
      <svg class="chevron" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="6 9 12 15 18 9"></polyline></svg>
    </summary>
    <div class="accordion-body">
      <p class="note">Create a scoped Bearer API key (<code>pcm_live_...</code>). Keys are stored as SHA-256 hashes and shown once.</p>
      <div id="apiKeySignedOut" class="empty-state" style="margin-top:10px">Sign in to manage API keys. <button type="button" class="link-btn" data-open-login="true">Sign in</button></div>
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
        <button class="btn-primary" type="submit">Generate API Key</button>
      </form>
      <div id="apiKeyErr" class="err hidden"></div>
      <div id="apiKeyReveal" class="key-reveal hidden"></div>
      <div class="copy-box copy-box-top">
        <code id="curlSnippet">curl -X POST ${escapeHtml(initialUrl)} -H "Authorization: Bearer pcm_live_YOUR_KEY" -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'</code>
        <button class="copy-btn" type="button" data-copy="curlSnippet">Copy</button>
      </div>
    </div>
  </details>

  <section class="panel">
    <div class="panel-header">
      <h2>Connected now</h2>
      <span id="sessionCountBadge" class="count-badge hidden">0</span>
    </div>
    <div id="connectedList" class="empty-state">Sign in to inspect and revoke connected clients, API keys, and active MCP sessions. <button type="button" class="link-btn" data-open-login="true">Sign in</button></div>
    <div id="connectedErr" class="err hidden"></div>
  </section>

  <details class="accordion">
    <summary>
      <span class="summary-left">
        <span class="summary-title">Agent capabilities &amp; security</span>
        <span class="summary-desc">Permissions, durability, and tenant isolation guarantees</span>
      </span>
      <svg class="chevron" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="6 9 12 15 18 9"></polyline></svg>
    </summary>
    <div class="accordion-body">
      <ul class="caps">${capsHtml}</ul>
      <p class="note note-spaced">State persists across conversations, model swaps, and serverless sleep/wake cycles using SQLite WAL with optimistic version locking and atomic operational receipts.</p>
    </div>
  </details>

  <footer>
    <span>Zodi0 PCM · v3.0.0</span>
    <span><code>OAuth 2.1</code> · <code>PKCE S256</code> · <code>Streamable HTTP</code></span>
  </footer>
</div>

<div id="loginModal" class="modal-bg hidden" role="dialog" aria-modal="true" aria-labelledby="loginTitle">
  <form id="loginForm" class="modal" novalidate>
    <h2 id="loginTitle">Sign in to Zodi0 PCM</h2>
    <p class="modal-lead">Use your PCM admin credentials to manage API keys and connected sessions.</p>
    <div class="field"><label for="loginEmail">Email</label><input id="loginEmail" name="email" type="email" required autocomplete="username" autocapitalize="none" spellcheck="false" /></div>
    <div class="field"><label for="loginPassword">Password</label><input id="loginPassword" name="password" type="password" required autocomplete="current-password" /></div>
    <div id="loginErr" class="err hidden"></div>
    <button id="loginSubmitBtn" class="btn-primary" type="submit">Sign in</button>
    <button id="loginCancel" class="btn-secondary modal-cancel" type="button">Cancel</button>
  </form>
</div>
</body>
</html>`;
}
