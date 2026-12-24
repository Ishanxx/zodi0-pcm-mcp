import type * as http from 'node:http';
import type { PcmConfig } from '../config.js';
import { PcmError } from '../domain/errors.js';
import { AGENT_CAPABILITY_SUMMARY, SUPPORTED_SCOPES } from '../mcp/scopes.js';
import type { AuthService } from '../services/auth-service.js';
import {
  OAUTH_FORM_ACTION_CSP,
  escapeHtml,
  extractBasicCredentials,
  parseCookies,
  readFormOrJsonBody,
  resolvePublicOrigin,
  sendHtml,
  sendJson,
} from './utils.js';

export const ADMIN_COOKIE_NAME = 'pcm_admin_session';

function sendConsentHtml(res: http.ServerResponse, statusCode: number, html: string): void {
  sendHtml(res, statusCode, html, undefined, {
    scriptSrc: "'none'",
    formAction: OAUTH_FORM_ACTION_CSP,
  });
}

export function renderConsentPage(params: {
  clientName: string;
  isRecognized: boolean;
  redirectUri: string;
  scopes: string[];
  state: string;
  codeChallenge: string;
  codeChallengeMethod: string;
  clientId: string;
  resource: string;
  signedInEmail: string | null;
  csrfToken: string | null;
  errorMessage?: string;
}): string {
  const scopeItems = AGENT_CAPABILITY_SUMMARY.filter(
    (item) => item.scope === 'invariant' || params.scopes.includes(item.scope)
  )
    .map(
      (item) =>
        `<li><span class="check">&#10003;</span><span>${escapeHtml(item.text)}</span></li>`
    )
    .join('');

  const unrecognizedWarning = params.isRecognized
    ? ''
    : `<div class="warn"><strong>Unrecognized app:</strong> This client's callback (<code>${escapeHtml(
        new URL(params.redirectUri).hostname
      )}</code>) is not in our recognized AI host list. Only approve apps you set up yourself.</div>`;

  const errorBanner = params.errorMessage
    ? `<div class="err">${escapeHtml(params.errorMessage)}</div>`
    : '';

  const authFields = params.signedInEmail
    ? `<p class="hint">Signed in as <strong>${escapeHtml(params.signedInEmail)}</strong></p>
       <input type="hidden" name="csrf_token" value="${escapeHtml(params.csrfToken ?? '')}" />`
    : `<label>Email<input type="email" name="email" autocomplete="username" required placeholder="admin@local.pcm" /></label>
       <label>Password<input type="password" name="password" autocomplete="current-password" required placeholder="Your PCM password" /></label>`;

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Authorize ${escapeHtml(params.clientName)} — Zodi0 PCM</title>
<style>
  :root{
    color-scheme:light dark;
    --bg:#fafafa;--surface:#ffffff;--subtle:#f4f4f5;
    --line:#e4e4e7;--line-strong:#d4d4d8;
    --text:#09090b;--text-secondary:#52525b;--muted:#71717a;
    --primary:#18181b;--primary-ink:#fafafa;--primary-hover:#27272a;
    --warn:#b45309;--warn-bg:#fffbeb;--warn-line:#fde68a;
    --danger:#dc2626;--danger-bg:#fef2f2;--danger-line:#fecaca;
    --shadow:0 1px 2px rgba(9,9,11,.04),0 8px 28px rgba(9,9,11,.05);
    --radius:14px;--radius-sm:9px;
  }
  @media (prefers-color-scheme: dark){
    :root{
      --bg:#09090b;--surface:#111113;--subtle:#18181b;
      --line:#27272a;--line-strong:#3f3f46;
      --text:#fafafa;--text-secondary:#a1a1aa;--muted:#71717a;
      --primary:#fafafa;--primary-ink:#09090b;--primary-hover:#e4e4e7;
      --warn:#fbbf24;--warn-bg:rgba(245,158,11,.1);--warn-line:rgba(251,191,36,.3);
      --danger:#f87171;--danger-bg:rgba(239,68,68,.1);--danger-line:rgba(248,113,113,.3);
      --shadow:0 1px 2px rgba(0,0,0,.35),0 16px 40px rgba(0,0,0,.45);
    }
  }
  *{box-sizing:border-box}
  body{
    margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
    padding:20px 16px;background:var(--bg);color:var(--text);
    font:14.5px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Inter,Helvetica,Arial,sans-serif;
    -webkit-font-smoothing:antialiased;
  }
  .card{
    width:100%;max-width:420px;background:var(--surface);
    border:1px solid var(--line);border-radius:var(--radius);
    padding:24px;box-shadow:var(--shadow);
  }
  .brand{display:flex;align-items:center;gap:9px;margin-bottom:18px}
  .mark{
    width:26px;height:26px;border-radius:7px;flex-shrink:0;
    background:var(--primary);color:var(--primary-ink);
    display:flex;align-items:center;justify-content:center;
    font-weight:700;font-size:11.5px;letter-spacing:-.04em;
  }
  .brand span{font-size:13px;font-weight:600;color:var(--text-secondary)}
  h1{margin:0 0 4px;font-size:19px;font-weight:650;letter-spacing:-.02em}
  p.sub{margin:0 0 16px;color:var(--text-secondary);font-size:13.5px}
  .warn{
    background:var(--warn-bg);border:1px solid var(--warn-line);color:var(--warn);
    border-radius:var(--radius-sm);padding:10px 12px;margin-bottom:14px;font-size:12.5px;
  }
  .warn code{font:500 12px ui-monospace,SFMono-Regular,Menlo,monospace}
  .err{
    background:var(--danger-bg);border:1px solid var(--danger-line);color:var(--danger);
    border-radius:var(--radius-sm);padding:10px 12px;margin-bottom:14px;font-size:12.5px;
  }
  ul{
    list-style:none;padding:10px 12px;margin:0 0 16px;
    background:var(--subtle);border:1px solid var(--line);border-radius:10px;
  }
  li{display:flex;gap:9px;margin:6px 0;font-size:13px;color:var(--text-secondary)}
  .check{color:var(--text);font-weight:700;flex-shrink:0}
  label{display:block;font-size:12.5px;font-weight:500;color:var(--text-secondary);margin-bottom:11px}
  input[type=email],input[type=password]{
    width:100%;margin-top:5px;padding:9px 11px;border-radius:var(--radius-sm);
    border:1px solid var(--line);background:var(--bg);color:var(--text);
    font:14px/1.4 inherit;outline:none;transition:border-color .15s,box-shadow .15s;
  }
  input[type=email]:focus,input[type=password]:focus{
    border-color:var(--text-secondary);box-shadow:0 0 0 3px var(--subtle);
  }
  .hint{
    font-size:13px;color:var(--text-secondary);margin:0 0 14px;
    padding:9px 11px;background:var(--subtle);border:1px solid var(--line);border-radius:var(--radius-sm);
  }
  .btns{display:flex;gap:9px;margin-top:16px}
  button{
    flex:1;padding:10px 14px;border-radius:var(--radius-sm);
    font:600 13.5px/1.2 inherit;cursor:pointer;transition:background .15s,border-color .15s;
  }
  button.allow{background:var(--primary);color:var(--primary-ink);border:none}
  button.allow:hover{background:var(--primary-hover)}
  button.deny{background:var(--surface);border:1px solid var(--line);color:var(--text-secondary)}
  button.deny:hover{background:var(--subtle);border-color:var(--line-strong);color:var(--text)}
  details.scopes{
    margin-top:16px;padding-top:12px;border-top:1px solid var(--line);
    font-size:12px;color:var(--muted);
  }
  details.scopes summary{cursor:pointer;user-select:none;font-weight:500}
  details.scopes code{
    display:block;margin-top:6px;padding:7px 9px;border-radius:7px;
    background:var(--subtle);border:1px solid var(--line);color:var(--text-secondary);
    font:500 11.5px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-word;
  }
</style>
</head>
<body>
  <main class="card">
    <div class="brand">
      <div class="mark" aria-hidden="true">Z0</div>
      <span>Zodi0 PCM</span>
    </div>
    <h1>Connect ${escapeHtml(params.clientName)}</h1>
    <p class="sub">Sign in and approve access to your Zodi0 PCM workspace.</p>
    ${unrecognizedWarning}
    ${errorBanner}
    <ul>${scopeItems}</ul>
    <form method="POST" action="/oauth/authorize">
      <input type="hidden" name="client_id" value="${escapeHtml(params.clientId)}" />
      <input type="hidden" name="redirect_uri" value="${escapeHtml(params.redirectUri)}" />
      <input type="hidden" name="response_type" value="code" />
      <input type="hidden" name="scope" value="${escapeHtml(params.scopes.join(' '))}" />
      <input type="hidden" name="state" value="${escapeHtml(params.state)}" />
      <input type="hidden" name="code_challenge" value="${escapeHtml(params.codeChallenge)}" />
      <input type="hidden" name="code_challenge_method" value="${escapeHtml(params.codeChallengeMethod)}" />
      <input type="hidden" name="resource" value="${escapeHtml(params.resource)}" />
      ${authFields}
      <div class="btns">
        <button class="deny" type="submit" name="decision" value="deny" formnovalidate>Cancel</button>
        <button class="allow" type="submit" name="decision" value="approve">Authorize</button>
      </div>
    </form>
    <details class="scopes">
      <summary>Requested scopes</summary>
      <code>${escapeHtml(params.scopes.join(' '))}</code>
    </details>
  </main>
</body>
</html>`;
}

function appendRedirectParams(baseUri: string, params: Record<string, string>): string {
  const url = new URL(baseUri);
  for (const [k, v] of Object.entries(params)) {
    if (v !== '') url.searchParams.set(k, v);
  }
  return url.toString();
}

export async function handleOAuthRoute(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  url: URL,
  config: PcmConfig,
  authService: AuthService
): Promise<boolean> {
  const origin = resolvePublicOrigin(config);
  const method = (req.method ?? 'GET').toUpperCase();
  const pathname = url.pathname;

  // 1. OAuth 2.0 Protected Resource Metadata (RFC 9728)
  if (
    method === 'GET' &&
    (pathname === '/.well-known/oauth-protected-resource' ||
      pathname === '/.well-known/oauth-protected-resource/mcp' ||
      pathname === '/.well-known/oauth-protected-resource/api/mcp')
  ) {
    const resourcePath = pathname.endsWith('/api/mcp')
      ? '/api/mcp'
      : pathname.endsWith('/mcp')
        ? '/mcp'
        : '/api/mcp';
    sendJson(res, 200, {
      resource: `${origin}${resourcePath}`,
      authorization_servers: [config.oidcIssuer ?? origin],
      scopes_supported: [...SUPPORTED_SCOPES],
      bearer_methods_supported: ['header'],
      resource_name: 'Zodi0 PCM MCP',
    });
    return true;
  }

  // 2. OAuth 2.0 Authorization Server Metadata (RFC 8414)
  if (
    method === 'GET' &&
    (pathname === '/.well-known/oauth-authorization-server' ||
      pathname === '/.well-known/openid-configuration')
  ) {
    sendJson(res, 200, {
      issuer: config.oidcIssuer ?? origin,
      authorization_endpoint: `${origin}/oauth/authorize`,
      token_endpoint: `${origin}/oauth/token`,
      registration_endpoint: `${origin}/oauth/register`,
      revocation_endpoint: `${origin}/oauth/revoke`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['none', 'client_secret_post', 'client_secret_basic'],
      scopes_supported: [...SUPPORTED_SCOPES],
      ...(config.oidcIssuer ? { external_oidc_configured: true } : {}),
    });
    return true;
  }

  // 3. Dynamic Client Registration (RFC 7591)
  if (method === 'POST' && pathname === '/oauth/register') {
    const body = await readFormOrJsonBody(req, config.maxBodyBytes);
    try {
      const created = authService.registerOAuthClient(body);
      sendJson(res, 201, created);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      sendJson(res, 400, { error: 'invalid_client_metadata', error_description: msg });
    }
    return true;
  }

  // 4. Authorization Endpoint (GET consent screen)
  if (method === 'GET' && pathname === '/oauth/authorize') {
    const clientId = url.searchParams.get('client_id') ?? '';
    const redirectUri = url.searchParams.get('redirect_uri') ?? '';
    const responseType = url.searchParams.get('response_type') ?? '';
    const codeChallenge = url.searchParams.get('code_challenge') ?? '';
    const codeChallengeMethod = url.searchParams.get('code_challenge_method') ?? '';
    const scope = url.searchParams.get('scope') ?? undefined;
    const state = url.searchParams.get('state') ?? '';
    const resource = url.searchParams.get('resource') ?? undefined;

    try {
      const validated = authService.getValidatedClientForAuthorize({
        clientId,
        redirectUri,
        responseType,
        codeChallenge,
        codeChallengeMethod,
        scope,
        resource,
      });

      const cookies = parseCookies(req);
      const admin = authService.verifyAdminSession(cookies[ADMIN_COOKIE_NAME]);

      sendConsentHtml(
        res,
        200,
        renderConsentPage({
          clientName: validated.client.client_name,
          isRecognized: validated.client.is_recognized === 1,
          redirectUri: validated.redirectUri,
          scopes: validated.scopes,
          state,
          codeChallenge,
          codeChallengeMethod,
          clientId,
          resource: validated.resource ?? '',
          signedInEmail: admin?.email ?? null,
          csrfToken: admin?.csrfToken ?? null,
        })
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      sendJson(res, 400, { error: 'invalid_request', error_description: msg });
    }
    return true;
  }

  // 5. Authorization Endpoint (POST login + consent approval)
  if (method === 'POST' && pathname === '/oauth/authorize') {
    const body = await readFormOrJsonBody(req, config.maxBodyBytes);
    const clientId = String(body.client_id ?? '');
    const redirectUri = String(body.redirect_uri ?? '');
    const responseType = String(body.response_type ?? 'code');
    const codeChallenge = String(body.code_challenge ?? '');
    const codeChallengeMethod = String(body.code_challenge_method ?? '');
    const scope = body.scope ? String(body.scope) : undefined;
    const state = String(body.state ?? '');
    const resource = body.resource ? String(body.resource) : undefined;
    const decision = String(body.decision ?? 'approve');

    let validated: ReturnType<AuthService['getValidatedClientForAuthorize']>;
    try {
      validated = authService.getValidatedClientForAuthorize({
        clientId,
        redirectUri,
        responseType,
        codeChallenge,
        codeChallengeMethod,
        scope,
        resource,
      });
    } catch (err) {
      sendJson(res, 400, {
        error: 'invalid_request',
        error_description: err instanceof Error ? err.message : String(err),
      });
      return true;
    }

    if (decision === 'deny') {
      res.statusCode = 302;
      res.setHeader(
        'Location',
        appendRedirectParams(validated.redirectUri, {
          error: 'access_denied',
          state,
          iss: origin,
        })
      );
      res.end();
      return true;
    }

    const cookies = parseCookies(req);
    const admin = authService.verifyAdminSession(cookies[ADMIN_COOKIE_NAME]);
    let user = null;
    let extraHeaders: Record<string, string> | undefined;

    if (admin) {
      const providedCsrf = String(body.csrf_token ?? '');
      if (!providedCsrf || providedCsrf !== admin.csrfToken) {
        sendConsentHtml(
          res,
          403,
          renderConsentPage({
            clientName: validated.client.client_name,
            isRecognized: validated.client.is_recognized === 1,
            redirectUri: validated.redirectUri,
            scopes: validated.scopes,
            state,
            codeChallenge,
            codeChallengeMethod,
            clientId,
            resource: validated.resource ?? '',
            signedInEmail: admin.email,
            csrfToken: admin.csrfToken,
            errorMessage: 'Session verification failed (CSRF token mismatch). Please try again.',
          })
        );
        return true;
      }
      user = authService.repo.findUserById(admin.userId) ?? null;
    } else {
      const email = String(body.email ?? '').trim();
      const password = String(body.password ?? '');
      user = authService.authenticateLocalUser(email, password);
      if (!user) {
        sendConsentHtml(
          res,
          401,
          renderConsentPage({
            clientName: validated.client.client_name,
            isRecognized: validated.client.is_recognized === 1,
            redirectUri: validated.redirectUri,
            scopes: validated.scopes,
            state,
            codeChallenge,
            codeChallengeMethod,
            clientId,
            resource: validated.resource ?? '',
            signedInEmail: null,
            csrfToken: null,
            errorMessage: 'Invalid email or password.',
          })
        );
        return true;
      }
      const createdAdmin = authService.createAdminSession(user);
      const secureFlag = origin.startsWith('https://') ? '; Secure' : '';
      extraHeaders = {
        'Set-Cookie': `${ADMIN_COOKIE_NAME}=${encodeURIComponent(createdAdmin.rawSession)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${config.adminSessionTtlSeconds}${secureFlag}`,
      };
    }

    if (!user) {
      sendJson(res, 401, { error: 'access_denied', error_description: 'User account unavailable' });
      return true;
    }

    const code = authService.issueAuthorizationCode({
      clientId: validated.client.client_id,
      user,
      redirectUri: validated.redirectUri,
      scopes: validated.scopes,
      resource: validated.resource,
      codeChallenge,
      codeChallengeMethod,
    });

    res.statusCode = 302;
    if (extraHeaders) {
      for (const [k, v] of Object.entries(extraHeaders)) res.setHeader(k, v);
    }
    res.setHeader(
      'Location',
      appendRedirectParams(validated.redirectUri, {
        code,
        state,
        iss: origin, // RFC 9207 issuer verification
      })
    );
    res.end();
    return true;
  }

  // 6. Token Endpoint (authorization_code & rotating refresh_token)
  if (method === 'POST' && pathname === '/oauth/token') {
    const body = await readFormOrJsonBody(req, config.maxBodyBytes);
    const basic = extractBasicCredentials(req);
    const grantType = String(body.grant_type ?? '');
    const clientId = String(basic?.clientId ?? body.client_id ?? '');
    const clientSecret = basic?.clientSecret ?? (body.client_secret ? String(body.client_secret) : null);

    try {
      if (grantType === 'authorization_code') {
        const tokenRes = authService.exchangeAuthorizationCode({
          code: String(body.code ?? ''),
          clientId,
          clientSecret,
          redirectUri: String(body.redirect_uri ?? ''),
          codeVerifier: String(body.code_verifier ?? ''),
        });
        sendJson(res, 200, tokenRes);
        return true;
      }

      if (grantType === 'refresh_token') {
        const tokenRes = authService.exchangeRefreshToken({
          refreshToken: String(body.refresh_token ?? ''),
          clientId: clientId || null,
          clientSecret,
        });
        sendJson(res, 200, tokenRes);
        return true;
      }

      sendJson(res, 400, {
        error: 'unsupported_grant_type',
        error_description: 'Supported grant_types: authorization_code, refresh_token',
      });
    } catch (err) {
      const isUnauthorized = err instanceof PcmError && err.code === 'UNAUTHORIZED';
      sendJson(res, isUnauthorized ? 401 : 400, {
        error: isUnauthorized ? 'invalid_client' : 'invalid_grant',
        error_description: err instanceof Error ? err.message : String(err),
      });
    }
    return true;
  }

  // 7. Token Revocation (RFC 7009)
  if (method === 'POST' && pathname === '/oauth/revoke') {
    const body = await readFormOrJsonBody(req, config.maxBodyBytes);
    const token = String(body.token ?? '').trim();
    if (token) {
      authService.revokeToken(token);
    }
    sendJson(res, 200, { revoked: true });
    return true;
  }

  return false;
}
