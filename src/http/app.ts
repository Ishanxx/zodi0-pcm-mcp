import * as http from 'node:http';
import {
  type PcmConfig,
  StderrLogger,
  ensureConfiguredDirectories,
  loadConfig,
} from '../config.js';
import { AuthService } from '../services/auth-service.js';
import { SqliteDatabase } from '../storage/database.js';
import { handleAdminRoute } from './admin-routes.js';
import { CONNECT_PORTAL_JS, renderConnectPortalHtml } from './connect-ui.js';
import { handleMcpHttpRoute } from './mcp-route.js';
import { handleOAuthRoute } from './oauth-routes.js';
import {
  LazyRateLimiter,
  getClientIp,
  isAllowedHost,
  sendHtml,
  sendJavaScript,
  sendJson,
} from './utils.js';

export interface PcmHttpRuntime {
  config: PcmConfig;
  logger: StderrLogger;
  db: SqliteDatabase;
  authService: AuthService;
  server: http.Server;
  listen: () => Promise<{ host: string; port: number; url: string }>;
  close: () => Promise<void>;
}

export function createPcmHttpServer(configOverrides?: Partial<PcmConfig>): PcmHttpRuntime {
  const config = loadConfig({ ...configOverrides, transport: 'http' });
  const logger = new StderrLogger(config.logLevel, config.namespace);

  ensureConfiguredDirectories(config);
  const db = new SqliteDatabase(config.dbPath);
  const migrationResult = db.runMigrations();
  logger.info('SQLite database initialized and migrations verified (HTTP mode)', {
    namespace: config.namespace,
    currentSchemaVersion: migrationResult.currentVersion,
    appliedMigrations: migrationResult.appliedVersions,
    toolProfile: config.toolProfile,
  });

  const authService = new AuthService(db, config, logger);
  authService.bootstrapFromConfig();

  const mcpLimiter = new LazyRateLimiter(config.rateLimitPerMinute);
  const oauthLimiter = new LazyRateLimiter(config.oauthRateLimitPerMinute);

  const server = http.createServer((req, res) => {
    void (async () => {
      const rawUrl = req.url ?? '/';
      let url: URL;
      try {
        url = new URL(rawUrl, config.publicUrl);
      } catch {
        sendJson(res, 400, { error: 'bad_request', error_description: 'Malformed request URL' });
        return;
      }

      // Health & readiness probes (allowed without Host restriction for platform healthcheckers)
      if ((req.method === 'GET' || req.method === 'HEAD') && (url.pathname === '/healthz' || url.pathname === '/readyz')) {
        const schema = db.isOpen() ? db.getSchemaStatus() : null;
        const ok = Boolean(schema && schema.foreign_keys_enabled && schema.is_up_to_date);
        sendJson(res, ok ? 200 : 503, {
          status: ok ? 'ready' : 'unavailable',
          service: 'zyrog2i-pcm-deployment-mcp',
          version: '3.0.0',
          schema_version: schema?.current_version ?? 0,
          tool_profile: config.toolProfile,
        });
        return;
      }

      // DNS rebinding protection via Host allowlist
      if (!isAllowedHost(req, config)) {
        sendJson(res, 403, {
          error: 'invalid_host',
          error_description: 'Host header is not permitted by PCM_ALLOWED_HOSTS',
        });
        return;
      }

      // Lazy rate limiting (zero background timers so Railway can sleep cleanly)
      const ip = getClientIp(req, config.trustProxy);
      const isOAuthOrAuthPath =
        url.pathname.startsWith('/oauth/') || url.pathname === '/api/admin/login';
      const limitCheck = isOAuthOrAuthPath ? oauthLimiter.check(ip) : mcpLimiter.check(ip);
      if (!limitCheck.allowed) {
        sendJson(
          res,
          429,
          { error: 'rate_limited', error_description: 'Too many requests; retry shortly.' },
          { 'Retry-After': String(limitCheck.retryAfterSeconds) }
        );
        return;
      }

      // Favicon shortcut (avoid harmless 404 console noise on mobile browsers)
      if ((req.method === 'GET' || req.method === 'HEAD') && url.pathname === '/favicon.ico') {
        res.statusCode = 204;
        res.end();
        return;
      }

      // Connect Portal JS asset (strict CSP script-src 'self' — zero inline scripts)
      if ((req.method === 'GET' || req.method === 'HEAD') && url.pathname === '/connect.js') {
        sendJavaScript(res, 200, req.method === 'HEAD' ? '' : CONNECT_PORTAL_JS);
        return;
      }

      // Connect Portal UI
      if ((req.method === 'GET' || req.method === 'HEAD') && (url.pathname === '/' || url.pathname === '/connect')) {
        sendHtml(
          res,
          200,
          req.method === 'HEAD' ? '' : renderConnectPortalHtml(config),
          undefined,
          { scriptSrc: "'self'", formAction: "'self'" }
        );
        return;
      }

      // OAuth 2.1 Discovery, DCR, Authorize, Token, Revoke
      if (await handleOAuthRoute(req, res, url, config, authService)) return;

      // Admin API (login, logout, live connected sessions, API keys, revocation)
      if (await handleAdminRoute(req, res, url, config, authService)) return;

      // Streamable HTTP MCP endpoint (/mcp and /api/mcp)
      if (await handleMcpHttpRoute(req, res, url, { config, db, authService, logger })) return;

      sendJson(res, 404, { error: 'not_found', error_description: 'Endpoint not found' });
    })().catch((err) => {
      logger.error('Unhandled HTTP request error', {
        error: err instanceof Error ? err.message : String(err),
        path: req.url,
      });
      if (!res.headersSent) {
        sendJson(res, 500, { error: 'internal_error', error_description: 'Internal server error' });
      } else {
        res.end();
      }
    });
  });

  // Safe HTTP timeouts so idle sockets close cleanly (supports Railway serverless sleep)
  server.keepAliveTimeout = 65_000;
  server.headersTimeout = 66_000;
  server.requestTimeout = 30_000;

  return {
    config,
    logger,
    db,
    authService,
    server,
    listen: async () => {
      await new Promise<void>((resolve, reject) => {
        server.once('error', reject);
        server.listen(config.port, config.host, () => {
          server.off('error', reject);
          resolve();
        });
      });
      const addr = server.address();
      const actualPort = typeof addr === 'object' && addr ? addr.port : config.port;
      const url = `http://${config.host === '0.0.0.0' ? '127.0.0.1' : config.host}:${actualPort}`;
      logger.info('PCM MCP HTTP server listening', {
        host: config.host,
        port: actualPort,
        publicUrl: config.publicUrl,
        mcpEndpoint: `${config.publicUrl}/api/mcp`,
        toolProfile: config.toolProfile,
      });
      return { host: config.host, port: actualPort, url };
    },
    close: async () => {
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
        if (typeof server.closeAllConnections === 'function') {
          server.closeAllConnections();
        }
      });
      db.close();
      logger.info('PCM MCP HTTP server stopped; SQLite WAL checkpointed and closed');
    },
  };
}
