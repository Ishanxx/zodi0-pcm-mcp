import * as http from 'node:http';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import type { PcmConfig, StderrLogger, ToolProfile } from '../config.js';
import { PcmError } from '../domain/errors.js';
import { createMcpProtocolServer } from '../mcp/server.js';
import type { AuthService } from '../services/auth-service.js';
import { PcmService } from '../services/pcm-service.js';
import type { SqliteDatabase } from '../storage/database.js';
import {
  applyCorsHeaders,
  extractBearerToken,
  readRawBody,
  sendJson,
  sendUnauthorizedWithMetadata,
} from './utils.js';

function normalizeAcceptHeader(req: http.IncomingMessage): void {
  const existing = String(req.headers.accept ?? '');
  const lower = existing.toLowerCase();
  if (lower.includes('application/json') && lower.includes('text/event-stream')) {
    return;
  }
  const normalized = 'application/json, text/event-stream';
  req.headers.accept = normalized;
  // StreamableHTTPServerTransport inspects req.rawHeaders in some SDK v1 builds.
  const raw: string[] = [];
  let replaced = false;
  for (let i = 0; i < req.rawHeaders.length; i += 2) {
    const key = req.rawHeaders[i];
    const val = req.rawHeaders[i + 1];
    if (key.toLowerCase() === 'accept') {
      if (!replaced) {
        raw.push(key, normalized);
        replaced = true;
      }
    } else {
      raw.push(key, val);
    }
  }
  if (!replaced) {
    raw.push('Accept', normalized);
  }
  (req as unknown as { rawHeaders: string[] }).rawHeaders = raw;
}

function resolveProfileParam(url: URL, fallback: ToolProfile): ToolProfile {
  const q = url.searchParams.get('profile')?.toLowerCase().trim();
  if (q === 'core') return 'core';
  if (q === 'standard') return 'standard';
  if (q === 'full') return 'full';
  return fallback;
}

export async function handleMcpHttpRoute(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  url: URL,
  deps: {
    config: PcmConfig;
    db: SqliteDatabase;
    authService: AuthService;
    logger: StderrLogger;
  }
): Promise<boolean> {
  const pathname = url.pathname;
  if (pathname !== '/mcp' && pathname !== '/api/mcp') {
    return false;
  }

  const { config, db, authService, logger } = deps;
  const corsOk = applyCorsHeaders(req, res, config);
  if (!corsOk) {
    sendJson(res, 403, { error: 'forbidden_origin', error_description: 'Origin header is not allowed' });
    return true;
  }

  const method = (req.method ?? 'POST').toUpperCase();
  if (method === 'OPTIONS') {
    res.statusCode = 204;
    res.end();
    return true;
  }

  // Dual Authentication: OAuth 2.1 Bearer token OR pcm_live_* API key fallback
  const token = extractBearerToken(req);
  if (!token) {
    sendUnauthorizedWithMetadata(res, config, pathname);
    return true;
  }
  const principal = authService.authenticateToken(token);
  if (!principal) {
    sendUnauthorizedWithMetadata(res, config, pathname, {
      error: 'invalid_token',
      description: 'Bearer token or API key is invalid, expired, or revoked.',
    });
    return true;
  }

  const incomingSessionId =
    typeof req.headers['mcp-session-id'] === 'string' && req.headers['mcp-session-id'].trim().length > 0
      ? req.headers['mcp-session-id'].trim()
      : null;

  // DELETE terminates and revokes the persisted MCP session
  if (method === 'DELETE') {
    if (!incomingSessionId) {
      sendJson(res, 400, {
        jsonrpc: '2.0',
        error: { code: -32600, message: 'Mcp-Session-Id header required for DELETE' },
        id: null,
      });
      return true;
    }
    const deleted = authService.terminateMcpSession(incomingSessionId, principal.workspaceId);
    if (!deleted) {
      sendJson(res, 404, {
        jsonrpc: '2.0',
        error: { code: -32001, message: 'Session not found or already revoked' },
        id: null,
      });
      return true;
    }
    res.statusCode = 204;
    res.end();
    return true;
  }

  // GET SSE stream: default 405 Method Not Allowed so Railway Serverless can sleep cleanly
  if (method === 'GET') {
    if (!config.enableSseStream) {
      sendJson(
        res,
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
      );
      return true;
    }
    if (incomingSessionId && !authService.validateAndTouchMcpSession(incomingSessionId, principal)) {
      sendJson(res, 404, {
        jsonrpc: '2.0',
        error: { code: -32001, message: 'Session not found or revoked' },
        id: null,
      });
      return true;
    }
    res.statusCode = 200;
    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    if (incomingSessionId) res.setHeader('Mcp-Session-Id', incomingSessionId);
    res.write(': connected\n\n');
    req.on('close', () => {
      res.end();
    });
    return true;
  }

  if (method !== 'POST') {
    sendJson(
      res,
      405,
      { jsonrpc: '2.0', error: { code: -32000, message: 'Method Not Allowed' }, id: null },
      { Allow: 'POST, DELETE, OPTIONS' }
    );
    return true;
  }

  // Parse JSON-RPC body strictly within size budget
  let rawBody: string;
  try {
    rawBody = await readRawBody(req, config.maxBodyBytes);
  } catch (err) {
    if (err instanceof PcmError && err.details?.status === 413) {
      sendJson(
        res,
        413,
        {
          jsonrpc: '2.0',
          error: { code: -32600, message: err.message },
          id: null,
        },
        { Connection: 'close' }
      );
      return true;
    }
    throw err;
  }

  let parsedBody: unknown;
  try {
    parsedBody = JSON.parse(rawBody);
  } catch {
    sendJson(res, 400, {
      jsonrpc: '2.0',
      error: { code: -32700, message: 'Parse error: invalid JSON payload' },
      id: null,
    });
    return true;
  }

  if (!parsedBody || typeof parsedBody !== 'object' || Array.isArray(parsedBody)) {
    sendJson(res, 400, {
      jsonrpc: '2.0',
      error: { code: -32600, message: 'Invalid Request: expected single JSON-RPC 2.0 object' },
      id: null,
    });
    return true;
  }

  const rpcMsg = parsedBody as {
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
    // Always mint a fresh durable Mcp-Session-Id on initialize (prevents session fixation)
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
    // Transparent sleep/wake & restart session rehydration straight from SQLite!
    const existing = authService.validateAndTouchMcpSession(incomingSessionId, principal);
    if (!existing) {
      sendJson(res, 404, {
        jsonrpc: '2.0',
        error: { code: -32001, message: 'Session not found, expired, or revoked' },
        id: (parsedBody as { id?: unknown }).id ?? null,
      });
      return true;
    }
    if (!url.searchParams.has('profile')) {
      effectiveProfile = existing.tool_profile;
    }
    activeSessionId = existing.session_id;
    sessionClientName = existing.client_name;
  }

  normalizeAcceptHeader(req);
  if (activeSessionId) {
    res.setHeader('Mcp-Session-Id', activeSessionId);
  }
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');

  const actorDisplay =
    sessionClientName ||
    principal.clientName ||
    principal.clientId ||
    principal.authMethod;

  // Principal-scoped PCM service: remote callers never see host filesystem paths and cannot spoof verified_actor.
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

  // Per-request stateless StreamableHTTPServerTransport guarantees:
  // 1) Zero RAM transport map -> seamless Railway sleep/wake & process restarts with persisted Mcp-Session-Id
  // 2) Zero "Already connected to a transport" collisions under concurrent calls
  const server = createMcpProtocolServer(scopedService, {
    profile: effectiveProfile,
    extraTools: config.extraTools,
    disabledTools: config.disabledTools,
    grantedScopes: principal.scopes,
  });
  const transport = new StreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
    enableJsonResponse: true,
  });

  res.on('close', () => {
    void transport.close().catch(() => {});
    void server.close().catch(() => {});
  });

  try {
    await server.connect(transport);
    await transport.handleRequest(req, res, parsedBody);
  } catch (err) {
    logger.error('Streamable HTTP MCP request failed', {
      error: err instanceof Error ? err.message : String(err),
      method: rpcMsg.method ?? 'unknown',
    });
    if (!res.headersSent) {
      sendJson(res, 500, {
        jsonrpc: '2.0',
        error: { code: -32603, message: 'Internal server error' },
        id: (parsedBody as { id?: unknown }).id ?? null,
      });
    }
  }
  return true;
}
