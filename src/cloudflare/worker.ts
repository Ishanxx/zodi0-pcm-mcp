import { DurableObject } from 'cloudflare:workers';
import { WebStandardStreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js';
import {
  type LogLevel,
  type PcmConfig,
  StderrLogger,
  type ToolProfile,
  loadConfig,
} from '../config.js';
import { PcmError } from '../domain/errors.js';
import { CONNECT_PORTAL_JS, renderConnectPortalHtml } from '../http/connect-ui.js';
import { ADMIN_COOKIE_NAME, renderConsentPage } from '../http/oauth-routes.js';
import {
  LazyRateLimiter,
  OAUTH_FORM_ACTION_CSP,
  isOriginAllowed,
  resolvePublicOrigin,
} from '../http/utils.js';
import { type PcmScope, SUPPORTED_SCOPES } from '../mcp/scopes.js';
import { createMcpProtocolServer } from '../mcp/server.js';
import { AuthService } from '../services/auth-service.js';
import { PcmService } from '../services/pcm-service.js';
import { SqliteDatabase } from '../storage/database.js';
import { type CfDurableObjectStorage, DoSqliteDriver } from './do-sqlite-driver.js';

export interface CloudflareEnv {
  PCM_DO: {
    idFromName(name: string): unknown;
    get(id: unknown): { fetch(request: Request): Promise<Response> };
  };
  PCM_PUBLIC_URL?: string;
  PCM_ALLOWED_HOSTS?: string;
  PCM_ALLOWED_ORIGINS?: string;
  PCM_TOOL_PROFILE?: string;
  PCM_EXTRA_TOOLS?: string;
  PCM_DISABLED_TOOLS?: string;
  PCM_NAMESPACE?: string;
  PCM_ADMIN_EMAIL?: string;
  PCM_ADMIN_PASSWORD?: string;
  PCM_ADMIN_WORKSPACE?: string;
  PCM_API_KEY?: string;
  PCM_OIDC_ISSUER?: string;
  PCM_OIDC_CLIENT_ID?: string;
  PCM_OIDC_CLIENT_SECRET?: string;
  PCM_ENABLE_SSE_STREAM?: string;
  PCM_LOG_LEVEL?: string;
  PCM_ACCESS_TOKEN_TTL_SECONDS?: string;
  PCM_REFRESH_TOKEN_TTL_SECONDS?: string;
  PCM_AUTH_CODE_TTL_SECONDS?: string;
  PCM_ADMIN_SESSION_TTL_SECONDS?: string;
  PCM_MCP_SESSION_TTL_SECONDS?: string;
  PCM_MAX_BODY_BYTES?: string;
  PCM_RATE_LIMIT_PER_MINUTE?: string;
  PCM_OAUTH_RATE_LIMIT_PER_MINUTE?: string;
}

interface CfDurableObjectState {
  storage: CfDurableObjectStorage;
}

interface AdminAuthContext {
  viaCookie: boolean;
  workspaceId: string;
  namespaceId: string;
  userId: string | null;
  email: string | null;
  csrfToken: string | null;
}

function buildConfigFromEnv(env: CloudflareEnv, requestOrigin: string): PcmConfig {
  const publicUrl = (env.PCM_PUBLIC_URL ?? requestOrigin).trim().replace(/\/+$/, '');
  const rawProfile = (env.PCM_TOOL_PROFILE ?? 'standard').toLowerCase().trim();
  const toolProfile: ToolProfile =
    rawProfile === 'core' ? 'core' : rawProfile === 'full' ? 'full' : 'standard';
  const rawLogLevel = (env.PCM_LOG_LEVEL ?? 'info').toLowerCase().trim();
  const logLevel: LogLevel =
    rawLogLevel === 'debug' ||
    rawLogLevel === 'info' ||
    rawLogLevel === 'warn' ||
    rawLogLevel === 'error' ||
    rawLogLevel === 'silent'
      ? rawLogLevel
      : 'info';

  const processEnv: Record<string, string | undefined> = {
    PCM_TRANSPORT: 'http',
    PCM_PUBLIC_URL: publicUrl,
    PCM_ALLOWED_HOSTS: env.PCM_ALLOWED_HOSTS,
    PCM_ALLOWED_ORIGINS: env.PCM_ALLOWED_ORIGINS,
    PCM_TRUST_PROXY: 'true',
    PCM_ENABLE_SSE_STREAM: env.PCM_ENABLE_SSE_STREAM ?? 'false',
    PCM_TOOL_PROFILE: toolProfile,
    PCM_EXTRA_TOOLS: env.PCM_EXTRA_TOOLS,
    PCM_DISABLED_TOOLS: env.PCM_DISABLED_TOOLS,
    PCM_NAMESPACE: env.PCM_NAMESPACE ?? 'default',
    PCM_ADMIN_EMAIL: env.PCM_ADMIN_EMAIL ?? 'admin@local.pcm',
    PCM_ADMIN_PASSWORD: env.PCM_ADMIN_PASSWORD,
    PCM_ADMIN_WORKSPACE: env.PCM_ADMIN_WORKSPACE ?? env.PCM_NAMESPACE ?? 'default',
    PCM_API_KEY: env.PCM_API_KEY,
    PCM_OIDC_ISSUER: env.PCM_OIDC_ISSUER,
    PCM_OIDC_CLIENT_ID: env.PCM_OIDC_CLIENT_ID,
    PCM_OIDC_CLIENT_SECRET: env.PCM_OIDC_CLIENT_SECRET,
    PCM_LOG_LEVEL: logLevel,
    PCM_DATA_DIR: '/tmp/pcm',
    PCM_ACCESS_TOKEN_TTL_SECONDS: env.PCM_ACCESS_TOKEN_TTL_SECONDS,
    PCM_REFRESH_TOKEN_TTL_SECONDS: env.PCM_REFRESH_TOKEN_TTL_SECONDS,
    PCM_AUTH_CODE_TTL_SECONDS: env.PCM_AUTH_CODE_TTL_SECONDS,
    PCM_ADMIN_SESSION_TTL_SECONDS: env.PCM_ADMIN_SESSION_TTL_SECONDS,
    PCM_MCP_SESSION_TTL_SECONDS: env.PCM_MCP_SESSION_TTL_SECONDS,
    PCM_MAX_BODY_BYTES: env.PCM_MAX_BODY_BYTES,
    PCM_RATE_LIMIT_PER_MINUTE: env.PCM_RATE_LIMIT_PER_MINUTE,
    PCM_OAUTH_RATE_LIMIT_PER_MINUTE: env.PCM_OAUTH_RATE_LIMIT_PER_MINUTE,
  };

  return loadConfig({ transport: 'http', env: processEnv });
}

function applySecurityHeaders(
  headers: Headers,
  isHtml = false,
  htmlOptions?: { scriptSrc?: string; formAction?: string }
): void {
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('X-Frame-Options', 'DENY');
  headers.set('Referrer-Policy', 'no-referrer');
  headers.set('Cache-Control', 'no-store');
  if (isHtml) {
    const scriptSrc = htmlOptions?.scriptSrc ?? "'self'";
    const formAction = htmlOptions?.formAction ?? OAUTH_FORM_ACTION_CSP;
    headers.set(
      'Content-Security-Policy',
      `default-src 'none'; style-src 'unsafe-inline'; script-src ${scriptSrc}; connect-src 'self'; img-src 'self' data:; form-action ${formAction}; frame-ancestors 'none'; base-uri 'none'`
    );
  }
}

function jsonResponse(
  status: number,
  body: unknown,
  extraHeaders?: Record<string, string>
): Response {
  const headers = new Headers();
  applySecurityHeaders(headers, false);
  headers.set('Content-Type', 'application/json; charset=utf-8');
  if (extraHeaders) {
    for (const [k, v] of Object.entries(extraHeaders)) headers.set(k, v);
  }
  return new Response(JSON.stringify(body), { status, headers });
}

function htmlResponse(
  status: number,
  html: string,
  htmlOptions?: { scriptSrc?: string; formAction?: string },
  extraHeaders?: Record<string, string>
): Response {
  const headers = new Headers();
  applySecurityHeaders(headers, true, htmlOptions);
  headers.set('Content-Type', 'text/html; charset=utf-8');
  if (extraHeaders) {
    for (const [k, v] of Object.entries(extraHeaders)) headers.set(k, v);
  }
  return new Response(html, { status, headers });
}

function jsResponse(status: number, js: string): Response {
  const headers = new Headers();
  applySecurityHeaders(headers, false);
  headers.set('Content-Type', 'application/javascript; charset=utf-8');
  return new Response(js, { status, headers });
}

function isAllowedRequestHost(request: Request, config: PcmConfig): boolean {
  const rawHost = request.headers.get('host');
  if (!rawHost) return false;
  let hostname: string;
  try {
    hostname = new URL(`http://${rawHost}`).hostname.toLowerCase();
  } catch {
    return false;
  }
  return config.allowedHosts.some((allowed) => {
    const a = allowed.toLowerCase();
    return a === hostname || a === '*';
  });
}

function buildCorsHeaders(request: Request, config: PcmConfig): { ok: boolean; headers: Record<string, string> } {
  const origin = request.headers.get('origin') ?? undefined;
  if (origin && !isOriginAllowed(origin, config)) {
    return { ok: false, headers: {} };
  }
  const headers: Record<string, string> = {
    'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
    'Access-Control-Allow-Headers':
      'Authorization, Content-Type, Accept, X-API-Key, Mcp-Session-Id, Mcp-Protocol-Version, Last-Event-ID, X-CSRF-Token',
    'Access-Control-Expose-Headers': 'Mcp-Session-Id, Mcp-Protocol-Version, WWW-Authenticate',
    'Access-Control-Max-Age': '600',
  };
  if (origin) {
    headers['Access-Control-Allow-Origin'] = origin;
    headers['Vary'] = 'Origin';
  }
  return { ok: true, headers };
}

function unauthorizedWithMetadata(
  config: PcmConfig,
  mcpPath: string,
  options?: { error?: 'invalid_token'; description?: string }
): Response {
  const origin = resolvePublicOrigin(config);
  const metadataPath =
    mcpPath === '/api/mcp'
      ? '/.well-known/oauth-protected-resource/api/mcp'
      : '/.well-known/oauth-protected-resource/mcp';
  const parts = ['Bearer realm="zyrog2i-pcm"', `resource_metadata="${origin}${metadataPath}"`];
  if (options?.error) parts.push(`error="${options.error}"`);
  if (options?.description) parts.push(`error_description="${options.description.replace(/"/g, "'")}"`);
  return jsonResponse(
    401,
    {
      error: options?.error ?? 'unauthorized',
      error_description: options?.description ?? 'Authentication required (OAuth 2.1 Bearer token or API key).',
    },
    { 'WWW-Authenticate': parts.join(', ') }
  );
}

function extractBearerToken(request: Request): string | null {
  const auth = request.headers.get('authorization');
  if (auth) {
    const match = /^Bearer\s+(.+)$/i.exec(auth.trim());
    if (match && match[1]) return match[1].trim();
  }
  const apiKey = request.headers.get('x-api-key');
  if (apiKey && apiKey.trim().length > 0) return apiKey.trim();
  return null;
}

function extractBasicCredentials(request: Request): { clientId: string; clientSecret: string } | null {
  const auth = request.headers.get('authorization');
  if (!auth) return null;
  const match = /^Basic\s+(.+)$/i.exec(auth.trim());
  if (!match) return null;
  try {
    const decoded = atob(match[1]);
    const sep = decoded.indexOf(':');
    if (sep === -1) return null;
    return {
      clientId: decodeURIComponent(decoded.slice(0, sep)),
      clientSecret: decodeURIComponent(decoded.slice(sep + 1)),
    };
  } catch {
    return null;
  }
}

function parseCookies(request: Request): Record<string, string> {
  const raw = request.headers.get('cookie');
  const out: Record<string, string> = {};
  if (!raw) return out;
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) {
      try {
        out[key] = decodeURIComponent(val);
      } catch {
        out[key] = val;
      }
    }
  }
  return out;
}

async function readRawBody(request: Request, maxBytes: number): Promise<string> {
  const contentLength = request.headers.get('content-length');
  if (contentLength) {
    const parsedLen = Number.parseInt(contentLength, 10);
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      throw new PcmError('INVALID_INPUT', `Request body exceeds limit of ${maxBytes} bytes`, { status: 413 });
    }
  }
  const buf = await request.arrayBuffer();
  if (buf.byteLength > maxBytes) {
    throw new PcmError('INVALID_INPUT', `Request body exceeds limit of ${maxBytes} bytes`, { status: 413 });
  }
  return new TextDecoder('utf-8').decode(buf);
}

async function readFormOrJsonBody(request: Request, maxBytes: number): Promise<Record<string, unknown>> {
  const raw = await readRawBody(request, maxBytes);
  if (!raw.trim()) return {};
  const ct = (request.headers.get('content-type') ?? '').toLowerCase();
  if (ct.includes('application/x-www-form-urlencoded')) {
    const params = new URLSearchParams(raw);
    const out: Record<string, unknown> = {};
    for (const [k, v] of params.entries()) out[k] = v;
    return out;
  }
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Expected JSON object');
    }
    return parsed as Record<string, unknown>;
  } catch {
    throw new PcmError('INVALID_INPUT', 'Malformed request body');
  }
}

function appendRedirectParams(baseUri: string, params: Record<string, string>): string {
  const url = new URL(baseUri);
  for (const [k, v] of Object.entries(params)) {
    if (v !== '') url.searchParams.set(k, v);
  }
  return url.toString();
}

function resolveProfileParam(url: URL, fallback: ToolProfile): ToolProfile {
  const q = url.searchParams.get('profile')?.toLowerCase().trim();
  if (q === 'core') return 'core';
  if (q === 'standard') return 'standard';
  if (q === 'full') return 'full';
  return fallback;
}

function resolveAdminAuth(request: Request, authService: AuthService): AdminAuthContext | null {
  const cookies = parseCookies(request);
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
  const bearer = extractBearerToken(request);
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

function requireCsrfIfCookie(request: Request, ctx: AdminAuthContext): boolean {
  if (!ctx.viaCookie) return true;
  const header = request.headers.get('x-csrf-token');
  return typeof header === 'string' && header.length > 0 && header === ctx.csrfToken;
}

function getClientIp(request: Request): string {
  const cfIp = request.headers.get('cf-connecting-ip');
  if (cfIp && cfIp.trim()) return cfIp.trim();
  const xff = request.headers.get('x-forwarded-for');
  if (xff && xff.trim()) return xff.split(',')[0].trim();
  return 'unknown';
}

export class PcmDurableObject extends DurableObject<CloudflareEnv> {
  private readonly doState: CfDurableObjectState;
  private db: SqliteDatabase | null = null;
  private authService: AuthService | null = null;
  private config: PcmConfig | null = null;
  private logger: StderrLogger | null = null;
  private mcpLimiter: LazyRateLimiter | null = null;
  private oauthLimiter: LazyRateLimiter | null = null;

  constructor(ctx: CfDurableObjectState, env: CloudflareEnv) {
    super(ctx as never, env);
    this.doState = ctx;
  }

  private ensureInitialized(requestOrigin: string): {
    config: PcmConfig;
    logger: StderrLogger;
    db: SqliteDatabase;
    authService: AuthService;
    mcpLimiter: LazyRateLimiter;
    oauthLimiter: LazyRateLimiter;
  } {
    if (!this.db || !this.authService || !this.config || !this.logger || !this.mcpLimiter || !this.oauthLimiter) {
      const config = buildConfigFromEnv(this.env, requestOrigin);
      const logger = new StderrLogger(config.logLevel, config.namespace);
      const driver = new DoSqliteDriver(this.doState.storage);
      const db = new SqliteDatabase(driver);
      const migrationResult = db.runMigrations();
      logger.info('Cloudflare Durable Object SQLite initialized and migrations verified', {
        namespace: config.namespace,
        currentSchemaVersion: migrationResult.currentVersion,
        appliedMigrations: migrationResult.appliedVersions,
        toolProfile: config.toolProfile,
      });

      const authService = new AuthService(db, config, logger);
      authService.bootstrapFromConfig();

      this.config = config;
      this.logger = logger;
      this.db = db;
      this.authService = authService;
      this.mcpLimiter = new LazyRateLimiter(config.rateLimitPerMinute);
      this.oauthLimiter = new LazyRateLimiter(config.oauthRateLimitPerMinute);
    }
    return {
      config: this.config,
      logger: this.logger,
      db: this.db,
      authService: this.authService,
      mcpLimiter: this.mcpLimiter,
      oauthLimiter: this.oauthLimiter,
    };
  }

  private async handleOAuth(
    request: Request,
    url: URL,
    config: PcmConfig,
    authService: AuthService
  ): Promise<Response | null> {
    const origin = resolvePublicOrigin(config);
    const method = request.method.toUpperCase();
    const pathname = url.pathname;

    // 1. RFC 9728 Protected Resource Metadata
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
      return jsonResponse(200, {
        resource: `${origin}${resourcePath}`,
        authorization_servers: [config.oidcIssuer ?? origin],
        scopes_supported: [...SUPPORTED_SCOPES],
        bearer_methods_supported: ['header'],
        resource_name: 'ZyroG2i PCM Deployment MCP',
      });
    }

    // 2. RFC 8414 Authorization Server Metadata
    if (
      method === 'GET' &&
      (pathname === '/.well-known/oauth-authorization-server' ||
        pathname === '/.well-known/openid-configuration')
    ) {
      return jsonResponse(200, {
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
    }

    // 3. RFC 7591 Dynamic Client Registration
    if (method === 'POST' && pathname === '/oauth/register') {
      const body = await readFormOrJsonBody(request, config.maxBodyBytes);
      try {
        return jsonResponse(201, authService.registerOAuthClient(body));
      } catch (err) {
        return jsonResponse(400, {
          error: 'invalid_client_metadata',
          error_description: err instanceof Error ? err.message : String(err),
        });
      }
    }

    // 4. GET /oauth/authorize consent screen
    if (method === 'GET' && pathname === '/oauth/authorize') {
      try {
        const validated = authService.getValidatedClientForAuthorize({
          clientId: url.searchParams.get('client_id') ?? '',
          redirectUri: url.searchParams.get('redirect_uri') ?? '',
          responseType: url.searchParams.get('response_type') ?? '',
          codeChallenge: url.searchParams.get('code_challenge') ?? '',
          codeChallengeMethod: url.searchParams.get('code_challenge_method') ?? '',
          scope: url.searchParams.get('scope') ?? undefined,
          resource: url.searchParams.get('resource') ?? undefined,
        });
        const cookies = parseCookies(request);
        const admin = authService.verifyAdminSession(cookies[ADMIN_COOKIE_NAME]);
        return htmlResponse(
          200,
          renderConsentPage({
            clientName: validated.client.client_name,
            isRecognized: validated.client.is_recognized === 1,
            redirectUri: validated.redirectUri,
            scopes: validated.scopes,
            state: url.searchParams.get('state') ?? '',
            codeChallenge: url.searchParams.get('code_challenge') ?? '',
            codeChallengeMethod: url.searchParams.get('code_challenge_method') ?? '',
            clientId: url.searchParams.get('client_id') ?? '',
            resource: validated.resource ?? '',
            signedInEmail: admin?.email ?? null,
            csrfToken: admin?.csrfToken ?? null,
          }),
          { scriptSrc: "'none'", formAction: OAUTH_FORM_ACTION_CSP }
        );
      } catch (err) {
        return jsonResponse(400, {
          error: 'invalid_request',
          error_description: err instanceof Error ? err.message : String(err),
        });
      }
    }

    // 5. POST /oauth/authorize login + consent approval
    if (method === 'POST' && pathname === '/oauth/authorize') {
      const body = await readFormOrJsonBody(request, config.maxBodyBytes);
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
        return jsonResponse(400, {
          error: 'invalid_request',
          error_description: err instanceof Error ? err.message : String(err),
        });
      }

      if (decision === 'deny') {
        return new Response(null, {
          status: 302,
          headers: {
            Location: appendRedirectParams(validated.redirectUri, {
              error: 'access_denied',
              state,
              iss: origin,
            }),
          },
        });
      }

      const cookies = parseCookies(request);
      const admin = authService.verifyAdminSession(cookies[ADMIN_COOKIE_NAME]);
      let user = null;
      const headers = new Headers();

      if (admin) {
        const providedCsrf = String(body.csrf_token ?? '');
        if (!providedCsrf || providedCsrf !== admin.csrfToken) {
          return htmlResponse(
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
            }),
            { scriptSrc: "'none'", formAction: OAUTH_FORM_ACTION_CSP }
          );
        }
        user = authService.repo.findUserById(admin.userId) ?? null;
      } else {
        const email = String(body.email ?? '').trim();
        const password = String(body.password ?? '');
        user = authService.authenticateLocalUser(email, password);
        if (!user) {
          return htmlResponse(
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
            }),
            { scriptSrc: "'none'", formAction: OAUTH_FORM_ACTION_CSP }
          );
        }
        const createdAdmin = authService.createAdminSession(user);
        const secureFlag = origin.startsWith('https://') ? '; Secure' : '';
        headers.set(
          'Set-Cookie',
          `${ADMIN_COOKIE_NAME}=${encodeURIComponent(createdAdmin.rawSession)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${config.adminSessionTtlSeconds}${secureFlag}`
        );
      }

      if (!user) {
        return jsonResponse(401, { error: 'access_denied', error_description: 'User account unavailable' });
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

      headers.set(
        'Location',
        appendRedirectParams(validated.redirectUri, { code, state, iss: origin })
      );
      return new Response(null, { status: 302, headers });
    }

    // 6. POST /oauth/token
    if (method === 'POST' && pathname === '/oauth/token') {
      const body = await readFormOrJsonBody(request, config.maxBodyBytes);
      const basic = extractBasicCredentials(request);
      const grantType = String(body.grant_type ?? '');
      const clientId = String(basic?.clientId ?? body.client_id ?? '');
      const clientSecret = basic?.clientSecret ?? (body.client_secret ? String(body.client_secret) : null);

      try {
        if (grantType === 'authorization_code') {
          return jsonResponse(
            200,
            authService.exchangeAuthorizationCode({
              code: String(body.code ?? ''),
              clientId,
              clientSecret,
              redirectUri: String(body.redirect_uri ?? ''),
              codeVerifier: String(body.code_verifier ?? ''),
            })
          );
        }
        if (grantType === 'refresh_token') {
          return jsonResponse(
            200,
            authService.exchangeRefreshToken({
              refreshToken: String(body.refresh_token ?? ''),
              clientId: clientId || null,
              clientSecret,
            })
          );
        }
        return jsonResponse(400, {
          error: 'unsupported_grant_type',
          error_description: 'Supported grant_types: authorization_code, refresh_token',
        });
      } catch (err) {
        const isUnauthorized = err instanceof PcmError && err.code === 'UNAUTHORIZED';
        return jsonResponse(isUnauthorized ? 401 : 400, {
          error: isUnauthorized ? 'invalid_client' : 'invalid_grant',
          error_description: err instanceof Error ? err.message : String(err),
        });
      }
    }

    // 7. POST /oauth/revoke
    if (method === 'POST' && pathname === '/oauth/revoke') {
      const body = await readFormOrJsonBody(request, config.maxBodyBytes);
      const token = String(body.token ?? '').trim();
      if (token) authService.revokeToken(token);
      return jsonResponse(200, { revoked: true });
    }

    return null;
  }

  private async handleAdmin(
    request: Request,
    url: URL,
    config: PcmConfig,
    authService: AuthService
  ): Promise<Response | null> {
    const method = request.method.toUpperCase();
    const pathname = url.pathname;
    if (!pathname.startsWith('/api/admin/')) return null;

    const origin = resolvePublicOrigin(config);
    const secureFlag = origin.startsWith('https://') ? '; Secure' : '';

    if (method === 'POST' && pathname === '/api/admin/login') {
      const body = await readFormOrJsonBody(request, config.maxBodyBytes);
      const user = authService.authenticateLocalUser(
        String(body.email ?? '').trim(),
        String(body.password ?? '')
      );
      if (!user) {
        return jsonResponse(401, {
          error: 'invalid_credentials',
          error_description: 'Invalid email or password.',
        });
      }
      const created = authService.createAdminSession(user);
      const ws = authService.repo.findWorkspaceByNamespace(config.adminWorkspace);
      return jsonResponse(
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
    }

    if (method === 'POST' && pathname === '/api/admin/logout') {
      const cookies = parseCookies(request);
      authService.revokeAdminSession(cookies[ADMIN_COOKIE_NAME]);
      return jsonResponse(
        200,
        { logged_out: true },
        {
          'Set-Cookie': `${ADMIN_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secureFlag}`,
        }
      );
    }

    const auth = resolveAdminAuth(request, authService);
    if (!auth) {
      return jsonResponse(401, {
        error: 'unauthorized',
        error_description: 'Sign in or provide a pcm:admin Bearer token.',
      });
    }

    if (method === 'GET' && pathname === '/api/admin/me') {
      return jsonResponse(200, {
        email: auth.email,
        namespace: auth.namespaceId,
        csrf_token: auth.csrfToken,
      });
    }

    if (method === 'GET' && pathname === '/api/admin/sessions') {
      return jsonResponse(200, {
        namespace: auth.namespaceId,
        ...authService.listConnected(auth.workspaceId),
      });
    }

    if (method === 'POST' && pathname === '/api/admin/api-keys') {
      if (!requireCsrfIfCookie(request, auth)) {
        return jsonResponse(403, { error: 'csrf_invalid', error_description: 'Missing or invalid X-CSRF-Token' });
      }
      const body = await readFormOrJsonBody(request, config.maxBodyBytes);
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
        return jsonResponse(
          201,
          authService.createApiKey({
            workspaceId: auth.workspaceId,
            userId: auth.userId,
            label,
            scopes: validScopes.length > 0 ? validScopes : ['pcm:read', 'pcm:write'],
            expiresInDays,
          })
        );
      } catch (err) {
        if (err instanceof PcmError) {
          return jsonResponse(400, { error: err.code, error_description: err.message });
        }
        throw err;
      }
    }

    const typedRevokeMatch = /^\/api\/admin\/sessions\/(oauth|api_key|mcp_session)\/([^/]+)$/.exec(pathname);
    if (method === 'DELETE' && typedRevokeMatch) {
      if (!requireCsrfIfCookie(request, auth)) {
        return jsonResponse(403, { error: 'csrf_invalid', error_description: 'Missing or invalid X-CSRF-Token' });
      }
      const kind = typedRevokeMatch[1] as 'oauth' | 'api_key' | 'mcp_session';
      const id = decodeURIComponent(typedRevokeMatch[2]);
      const revoked = authService.revokeAnyConnection(auth.workspaceId, kind, id);
      return jsonResponse(revoked ? 200 : 404, { revoked, kind, id });
    }

    const genericSessionMatch = /^\/api\/admin\/sessions\/([^/]+)$/.exec(pathname);
    if (method === 'DELETE' && genericSessionMatch) {
      if (!requireCsrfIfCookie(request, auth)) {
        return jsonResponse(403, { error: 'csrf_invalid', error_description: 'Missing or invalid X-CSRF-Token' });
      }
      const id = decodeURIComponent(genericSessionMatch[1]);
      const revoked =
        authService.revokeAnyConnection(auth.workspaceId, 'mcp_session', id) ||
        authService.revokeAnyConnection(auth.workspaceId, 'oauth', id) ||
        authService.revokeAnyConnection(auth.workspaceId, 'api_key', id);
      return jsonResponse(revoked ? 200 : 404, { revoked, id });
    }

    const keyRevokeMatch = /^\/api\/admin\/api-keys\/([^/]+)$/.exec(pathname);
    if (method === 'DELETE' && keyRevokeMatch) {
      if (!requireCsrfIfCookie(request, auth)) {
        return jsonResponse(403, { error: 'csrf_invalid', error_description: 'Missing or invalid X-CSRF-Token' });
      }
      const id = decodeURIComponent(keyRevokeMatch[1]);
      const revoked = authService.revokeAnyConnection(auth.workspaceId, 'api_key', id);
      return jsonResponse(revoked ? 200 : 404, { revoked, id });
    }

    return jsonResponse(404, { error: 'not_found', error_description: 'Admin endpoint not found' });
  }

  private async handleMcp(
    request: Request,
    url: URL,
    deps: { config: PcmConfig; db: SqliteDatabase; authService: AuthService; logger: StderrLogger }
  ): Promise<Response | null> {
    const pathname = url.pathname;
    if (pathname !== '/mcp' && pathname !== '/api/mcp') return null;

    const { config, db, authService, logger } = deps;
    const cors = buildCorsHeaders(request, config);
    if (!cors.ok) {
      return jsonResponse(403, { error: 'forbidden_origin', error_description: 'Origin header is not allowed' });
    }

    const withCors = (resp: Response): Response => {
      const headers = new Headers(resp.headers);
      for (const [k, v] of Object.entries(cors.headers)) headers.set(k, v);
      return new Response(resp.body, { status: resp.status, statusText: resp.statusText, headers });
    };

    const method = request.method.toUpperCase();
    if (method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: cors.headers });
    }

    const token = extractBearerToken(request);
    if (!token) return withCors(unauthorizedWithMetadata(config, pathname));
    const principal = authService.authenticateToken(token);
    if (!principal) {
      return withCors(
        unauthorizedWithMetadata(config, pathname, {
          error: 'invalid_token',
          description: 'Bearer token or API key is invalid, expired, or revoked.',
        })
      );
    }

    const rawSessionId = request.headers.get('mcp-session-id');
    const incomingSessionId = rawSessionId && rawSessionId.trim().length > 0 ? rawSessionId.trim() : null;

    if (method === 'DELETE') {
      if (!incomingSessionId) {
        return withCors(
          jsonResponse(400, {
            jsonrpc: '2.0',
            error: { code: -32600, message: 'Mcp-Session-Id header required for DELETE' },
            id: null,
          })
        );
      }
      const deleted = authService.terminateMcpSession(incomingSessionId, principal.workspaceId);
      if (!deleted) {
        return withCors(
          jsonResponse(404, {
            jsonrpc: '2.0',
            error: { code: -32001, message: 'Session not found or already revoked' },
            id: null,
          })
        );
      }
      return withCors(new Response(null, { status: 204 }));
    }

    if (method === 'GET') {
      if (!config.enableSseStream) {
        return withCors(
          jsonResponse(
            405,
            {
              jsonrpc: '2.0',
              error: {
                code: -32000,
                message: 'Method Not Allowed: Server uses direct JSON responses over POST.',
              },
              id: null,
            },
            { Allow: 'POST, DELETE, OPTIONS' }
          )
        );
      }
      if (incomingSessionId && !authService.validateAndTouchMcpSession(incomingSessionId, principal)) {
        return withCors(
          jsonResponse(404, {
            jsonrpc: '2.0',
            error: { code: -32001, message: 'Session not found or revoked' },
            id: null,
          })
        );
      }
      const sseHeaders = new Headers({
        ...cors.headers,
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
      });
      if (incomingSessionId) sseHeaders.set('Mcp-Session-Id', incomingSessionId);
      return new Response(': connected\n\n', { status: 200, headers: sseHeaders });
    }

    if (method !== 'POST') {
      return withCors(
        jsonResponse(
          405,
          { jsonrpc: '2.0', error: { code: -32000, message: 'Method Not Allowed' }, id: null },
          { Allow: 'POST, DELETE, OPTIONS' }
        )
      );
    }

    let rawBody: string;
    try {
      rawBody = await readRawBody(request, config.maxBodyBytes);
    } catch (err) {
      if (err instanceof PcmError && err.details?.status === 413) {
        return withCors(
          jsonResponse(413, {
            jsonrpc: '2.0',
            error: { code: -32600, message: err.message },
            id: null,
          })
        );
      }
      throw err;
    }

    let parsedBody: unknown;
    try {
      parsedBody = JSON.parse(rawBody);
    } catch {
      return withCors(
        jsonResponse(400, {
          jsonrpc: '2.0',
          error: { code: -32700, message: 'Parse error: invalid JSON payload' },
          id: null,
        })
      );
    }

    if (!parsedBody || typeof parsedBody !== 'object' || Array.isArray(parsedBody)) {
      return withCors(
        jsonResponse(400, {
          jsonrpc: '2.0',
          error: { code: -32600, message: 'Invalid Request: expected single JSON-RPC 2.0 object' },
          id: null,
        })
      );
    }

    const rpcMsg = parsedBody as {
      id?: unknown;
      method?: string;
      params?: {
        protocolVersion?: string;
        clientInfo?: { name?: string; version?: string };
      };
    };
    const isInitialize = rpcMsg.method === 'initialize';

    let activeSessionId: string | null = incomingSessionId;
    let sessionClientName: string | null = null;
    let effectiveProfile: ToolProfile = resolveProfileParam(url, config.toolProfile);

    if (isInitialize) {
      const sessionRow = authService.createMcpSession({
        principal,
        toolProfile: effectiveProfile,
        clientName: rpcMsg.params?.clientInfo?.name ?? principal.clientName,
        clientVersion: rpcMsg.params?.clientInfo?.version ?? null,
        protocolVersion: rpcMsg.params?.protocolVersion ?? null,
      });
      activeSessionId = sessionRow.session_id;
      sessionClientName = sessionRow.client_name;
    } else if (incomingSessionId) {
      const existing = authService.validateAndTouchMcpSession(incomingSessionId, principal);
      if (!existing) {
        return withCors(
          jsonResponse(404, {
            jsonrpc: '2.0',
            error: { code: -32001, message: 'Session not found, expired, or revoked' },
            id: rpcMsg.id ?? null,
          })
        );
      }
      if (!url.searchParams.has('profile')) {
        effectiveProfile = existing.tool_profile;
      }
      activeSessionId = existing.session_id;
      sessionClientName = existing.client_name;
    }

    const actorDisplay =
      sessionClientName || principal.clientName || principal.clientId || principal.authMethod;

    const scopedService = new PcmService(db, config, logger, {
      namespace: principal.namespaceId,
      exposeHostPaths: false,
      actorIdentity: {
        display: actorDisplay.slice(0, 128),
        auth_method: principal.authMethod,
        session_client_name: sessionClientName,
        client_name: principal.clientName,
        client_id: principal.clientId,
        credential_id: principal.credentialId,
        ...(principal.authMethod === 'api_key' ? { api_key_label: principal.clientName } : {}),
        user_email: principal.email,
      },
    });

    const server = createMcpProtocolServer(scopedService, {
      profile: effectiveProfile,
      extraTools: config.extraTools,
      disabledTools: config.disabledTools,
      grantedScopes: principal.scopes,
    });
    const transport = new WebStandardStreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: true,
    });

    // Normalize Accept header so clients sending only application/json or */* work seamlessly.
    const normalizedHeaders = new Headers(request.headers);
    const acceptLower = (normalizedHeaders.get('accept') ?? '').toLowerCase();
    if (!(acceptLower.includes('application/json') && acceptLower.includes('text/event-stream'))) {
      normalizedHeaders.set('accept', 'application/json, text/event-stream');
    }
    const mcpRequest = new Request(request.url, {
      method: request.method,
      headers: normalizedHeaders,
    });

    try {
      await server.connect(transport);
      const mcpResp = await transport.handleRequest(mcpRequest, { parsedBody });
      const outHeaders = new Headers(mcpResp.headers);
      for (const [k, v] of Object.entries(cors.headers)) outHeaders.set(k, v);
      if (activeSessionId) outHeaders.set('Mcp-Session-Id', activeSessionId);
      outHeaders.set('Cache-Control', 'no-store');
      outHeaders.set('X-Content-Type-Options', 'nosniff');
      return new Response(mcpResp.body, {
        status: mcpResp.status,
        statusText: mcpResp.statusText,
        headers: outHeaders,
      });
    } catch (err) {
      logger.error('WebStandard Streamable HTTP MCP request failed', {
        error: err instanceof Error ? err.message : String(err),
        method: rpcMsg.method ?? 'unknown',
      });
      return withCors(
        jsonResponse(500, {
          jsonrpc: '2.0',
          error: { code: -32603, message: 'Internal server error' },
          id: rpcMsg.id ?? null,
        })
      );
    } finally {
      void transport.close().catch(() => {});
      void server.close().catch(() => {});
    }
  }

  public async fetch(request: Request): Promise<Response> {
    let url: URL;
    try {
      url = new URL(request.url);
    } catch {
      return jsonResponse(400, { error: 'bad_request', error_description: 'Malformed request URL' });
    }

    const { config, logger, db, authService, mcpLimiter, oauthLimiter } = this.ensureInitialized(url.origin);
    const method = request.method.toUpperCase();

    try {
      // Health & readiness probes
      if ((method === 'GET' || method === 'HEAD') && (url.pathname === '/healthz' || url.pathname === '/readyz')) {
        const schema = db.isOpen() ? db.getSchemaStatus() : null;
        const ok = Boolean(schema && schema.foreign_keys_enabled && schema.is_up_to_date);
        const body = {
          status: ok ? 'ready' : 'unavailable',
          service: 'zyrog2i-pcm-deployment-mcp',
          runtime: 'cloudflare-workers-durable-object-sqlite',
          version: '3.0.0',
          schema_version: schema?.current_version ?? 0,
          tool_profile: config.toolProfile,
          admin_password_configured: Boolean(config.adminPassword),
        };
        if (method === 'HEAD') {
          const headers = new Headers();
          applySecurityHeaders(headers, false);
          headers.set('Content-Type', 'application/json; charset=utf-8');
          return new Response(null, { status: ok ? 200 : 503, headers });
        }
        return jsonResponse(ok ? 200 : 503, body);
      }

      // Host allowlist (DNS rebinding protection)
      if (!isAllowedRequestHost(request, config)) {
        return jsonResponse(403, {
          error: 'invalid_host',
          error_description: 'Host header is not permitted by PCM_ALLOWED_HOSTS',
        });
      }

      // Lazy rate limiting
      const ip = getClientIp(request);
      const isOAuthOrAuthPath =
        url.pathname.startsWith('/oauth/') || url.pathname === '/api/admin/login';
      const limitCheck = isOAuthOrAuthPath ? oauthLimiter.check(ip) : mcpLimiter.check(ip);
      if (!limitCheck.allowed) {
        return jsonResponse(
          429,
          { error: 'rate_limited', error_description: 'Too many requests; retry shortly.' },
          { 'Retry-After': String(limitCheck.retryAfterSeconds) }
        );
      }

      if ((method === 'GET' || method === 'HEAD') && url.pathname === '/favicon.ico') {
        return new Response(null, { status: 204 });
      }

      if ((method === 'GET' || method === 'HEAD') && url.pathname === '/connect.js') {
        return jsResponse(200, method === 'HEAD' ? '' : CONNECT_PORTAL_JS);
      }

      if ((method === 'GET' || method === 'HEAD') && (url.pathname === '/' || url.pathname === '/connect')) {
        return htmlResponse(
          200,
          method === 'HEAD' ? '' : renderConnectPortalHtml(config),
          { scriptSrc: "'self'", formAction: "'self'" }
        );
      }

      const oauthResp = await this.handleOAuth(request, url, config, authService);
      if (oauthResp) return oauthResp;

      const adminResp = await this.handleAdmin(request, url, config, authService);
      if (adminResp) return adminResp;

      const mcpResp = await this.handleMcp(request, url, { config, db, authService, logger });
      if (mcpResp) return mcpResp;

      return jsonResponse(404, { error: 'not_found', error_description: 'Endpoint not found' });
    } catch (err) {
      logger.error('Unhandled Cloudflare Worker request error', {
        error: err instanceof Error ? err.message : String(err),
        path: url.pathname,
      });
      return jsonResponse(500, { error: 'internal_error', error_description: 'Internal server error' });
    }
  }
}

export default {
  async fetch(request: Request, env: CloudflareEnv): Promise<Response> {
    const namespace = (env.PCM_NAMESPACE ?? 'default').trim() || 'default';
    const id = env.PCM_DO.idFromName(namespace);
    const stub = env.PCM_DO.get(id);
    return stub.fetch(request);
  },
};
