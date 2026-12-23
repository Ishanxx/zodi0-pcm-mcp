import * as http from 'node:http';
import type { PcmConfig } from '../config.js';
import { PcmError } from '../domain/errors.js';
import { type PcmScope, SUPPORTED_SCOPES } from '../mcp/scopes.js';
import type { AuthService } from '../services/auth-service.js';
import { ADMIN_COOKIE_NAME } from './oauth-routes.js';
import {
  extractBearerToken,
  parseCookies,
  readFormOrJsonBody,
  resolvePublicOrigin,
  sendJson,
} from './utils.js';

interface AdminAuthContext {
  viaCookie: boolean;
  workspaceId: string;
  namespaceId: string;
  userId: string | null;
  email: string | null;
  csrfToken: string | null;
}

function resolveAdminAuth(
  req: http.IncomingMessage,
  authService: AuthService
): AdminAuthContext | null {
  const cookies = parseCookies(req);
  const adminSession = authService.verifyAdminSession(cookies[ADMIN_COOKIE_NAME]);
  if (adminSession) {
    return {
      viaCookie: true,
      workspaceId: adminSession.workspaceId,
      namespaceId: adminSession.namespaceId,
      userId: adminSession.userId,
      email: adminSession.email,
      csrfToken: adminSession.csrfToken,
    };
  }

  const bearer = extractBearerToken(req);
  if (bearer) {
    const principal = authService.authenticateToken(bearer);
    if (principal && principal.scopes.includes('pcm:admin')) {
      return {
        viaCookie: false,
        workspaceId: principal.workspaceId,
        namespaceId: principal.namespaceId,
        userId: principal.userId,
        email: principal.email,
        csrfToken: null,
      };
    }
  }
  return null;
}

function requireCsrfIfCookie(req: http.IncomingMessage, ctx: AdminAuthContext): boolean {
  if (!ctx.viaCookie) return true;
  const header = req.headers['x-csrf-token'];
  return typeof header === 'string' && header.length > 0 && header === ctx.csrfToken;
}

export async function handleAdminRoute(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  url: URL,
  config: PcmConfig,
  authService: AuthService
): Promise<boolean> {
  const method = (req.method ?? 'GET').toUpperCase();
  const pathname = url.pathname;
  if (!pathname.startsWith('/api/admin/')) {
    return false;
  }

  const origin = resolvePublicOrigin(config);
  const secureFlag = origin.startsWith('https://') ? '; Secure' : '';

  if (method === 'POST' && pathname === '/api/admin/login') {
    const body = await readFormOrJsonBody(req, config.maxBodyBytes);
    const email = String(body.email ?? '').trim();
    const password = String(body.password ?? '');
    const user = authService.authenticateLocalUser(email, password);
    if (!user) {
      sendJson(res, 401, { error: 'invalid_credentials', error_description: 'Invalid email or password.' });
      return true;
    }
    const created = authService.createAdminSession(user);
    const ws = authService.repo.findWorkspaceByNamespace(config.adminWorkspace);
    sendJson(
      res,
      200,
      {
        email: user.email,
        workspace: ws?.namespace_id ?? config.adminWorkspace,
        csrf_token: created.csrfToken,
        expires_at: created.expiresAt,
      },
      {
        'Set-Cookie': `${ADMIN_COOKIE_NAME}=${encodeURIComponent(created.rawSession)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${config.adminSessionTtlSeconds}${secureFlag}`,
      }
    );
    return true;
  }

  if (method === 'POST' && pathname === '/api/admin/logout') {
    const cookies = parseCookies(req);
    authService.revokeAdminSession(cookies[ADMIN_COOKIE_NAME]);
    sendJson(
      res,
      200,
      { logged_out: true },
      { 'Set-Cookie': `${ADMIN_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secureFlag}` }
    );
    return true;
  }

  const auth = resolveAdminAuth(req, authService);
  if (!auth) {
    sendJson(res, 401, {
      error: 'unauthorized',
      error_description: 'Sign in or provide a pcm:admin Bearer token.',
    });
    return true;
  }

  if (method === 'GET' && pathname === '/api/admin/me') {
    sendJson(res, 200, {
      email: auth.email,
      namespace: auth.namespaceId,
      csrf_token: auth.csrfToken,
    });
    return true;
  }

  if (method === 'GET' && pathname === '/api/admin/sessions') {
    const data = authService.listConnected(auth.workspaceId);
    sendJson(res, 200, {
      namespace: auth.namespaceId,
      ...data,
    });
    return true;
  }

  if (method === 'POST' && pathname === '/api/admin/api-keys') {
    if (!requireCsrfIfCookie(req, auth)) {
      sendJson(res, 403, { error: 'csrf_invalid', error_description: 'Missing or invalid X-CSRF-Token' });
      return true;
    }
    const body = await readFormOrJsonBody(req, config.maxBodyBytes);
    const label = String(body.label ?? '').trim();
    const rawScopes = Array.isArray(body.scopes)
      ? body.scopes.map(String)
      : ['pcm:read', 'pcm:write'];
    const validScopes = rawScopes.filter((s): s is PcmScope =>
      (SUPPORTED_SCOPES as readonly string[]).includes(s)
    );
    const expiresInDays =
      typeof body.expires_in_days === 'number' && Number.isFinite(body.expires_in_days)
        ? body.expires_in_days
        : null;
    try {
      const created = authService.createApiKey({
        workspaceId: auth.workspaceId,
        userId: auth.userId,
        label,
        scopes: validScopes.length > 0 ? validScopes : ['pcm:read', 'pcm:write'],
        expiresInDays,
      });
      sendJson(res, 201, created);
    } catch (err) {
      if (err instanceof PcmError) {
        sendJson(res, 400, { error: err.code, error_description: err.message });
      } else {
        throw err;
      }
    }
    return true;
  }

  const typedRevokeMatch = /^\/api\/admin\/sessions\/(oauth|api_key|mcp_session)\/([^/]+)$/.exec(pathname);
  if (method === 'DELETE' && typedRevokeMatch) {
    if (!requireCsrfIfCookie(req, auth)) {
      sendJson(res, 403, { error: 'csrf_invalid', error_description: 'Missing or invalid X-CSRF-Token' });
      return true;
    }
    const kind = typedRevokeMatch[1] as 'oauth' | 'api_key' | 'mcp_session';
    const id = decodeURIComponent(typedRevokeMatch[2]);
    const revoked = authService.revokeAnyConnection(auth.workspaceId, kind, id);
    sendJson(res, revoked ? 200 : 404, { revoked, kind, id });
    return true;
  }

  const genericSessionMatch = /^\/api\/admin\/sessions\/([^/]+)$/.exec(pathname);
  if (method === 'DELETE' && genericSessionMatch) {
    if (!requireCsrfIfCookie(req, auth)) {
      sendJson(res, 403, { error: 'csrf_invalid', error_description: 'Missing or invalid X-CSRF-Token' });
      return true;
    }
    const id = decodeURIComponent(genericSessionMatch[1]);
    const revoked =
      authService.revokeAnyConnection(auth.workspaceId, 'mcp_session', id) ||
      authService.revokeAnyConnection(auth.workspaceId, 'oauth', id) ||
      authService.revokeAnyConnection(auth.workspaceId, 'api_key', id);
    sendJson(res, revoked ? 200 : 404, { revoked, id });
    return true;
  }

  const keyRevokeMatch = /^\/api\/admin\/api-keys\/([^/]+)$/.exec(pathname);
  if (method === 'DELETE' && keyRevokeMatch) {
    if (!requireCsrfIfCookie(req, auth)) {
      sendJson(res, 403, { error: 'csrf_invalid', error_description: 'Missing or invalid X-CSRF-Token' });
      return true;
    }
    const id = decodeURIComponent(keyRevokeMatch[1]);
    const revoked = authService.revokeAnyConnection(auth.workspaceId, 'api_key', id);
    sendJson(res, revoked ? 200 : 404, { revoked, id });
    return true;
  }

  sendJson(res, 404, { error: 'not_found', error_description: 'Admin endpoint not found' });
  return true;
}
