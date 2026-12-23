import type * as http from 'node:http';
import type { PcmConfig } from '../config.js';
import { PcmError } from '../domain/errors.js';

export function escapeHtml(input: string): string {
  return input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function resolvePublicOrigin(config: PcmConfig): string {
  // Always use server-configured publicUrl so untrusted Host/X-Forwarded-Proto cannot poison discovery URLs.
  return config.publicUrl;
}

export function isAllowedHost(req: http.IncomingMessage, config: PcmConfig): boolean {
  const rawHost = req.headers.host;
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

export const OAUTH_FORM_ACTION_CSP =
  "'self' https: https://claude.ai https://chatgpt.com https://chat.openai.com https://grok.com https://x.ai https://gemini.google.com https://antigravity.google https://antigravity.google.com http://127.0.0.1:* http://localhost:*";

export interface HtmlSecurityOptions {
  scriptSrc?: string;
  formAction?: string;
}

export function applySecurityHeaders(
  res: http.ServerResponse,
  isHtml = false,
  htmlOptions?: HtmlSecurityOptions
): void {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
  if (isHtml) {
    const scriptSrc = htmlOptions?.scriptSrc ?? "'self'";
    const formAction = htmlOptions?.formAction ?? OAUTH_FORM_ACTION_CSP;
    res.setHeader(
      'Content-Security-Policy',
      `default-src 'none'; style-src 'unsafe-inline'; script-src ${scriptSrc}; connect-src 'self'; img-src 'self' data:; form-action ${formAction}; frame-ancestors 'none'; base-uri 'none'`
    );
  }
}

export function isOriginAllowed(origin: string | undefined, config: PcmConfig): boolean {
  if (!origin) return true; // Non-browser clients (CLI, server-to-server, curl) omit Origin.
  const normalized = origin.trim().replace(/\/+$/, '');
  return config.allowedOrigins.some((allowed) => allowed.replace(/\/+$/, '') === normalized);
}

export function applyCorsHeaders(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  config: PcmConfig
): boolean {
  const origin = req.headers.origin;
  if (origin && !isOriginAllowed(origin, config)) {
    return false;
  }
  if (origin) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
  }
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
  res.setHeader(
    'Access-Control-Allow-Headers',
    'Authorization, Content-Type, Accept, X-API-Key, Mcp-Session-Id, Mcp-Protocol-Version, Last-Event-ID, X-CSRF-Token'
  );
  res.setHeader(
    'Access-Control-Expose-Headers',
    'Mcp-Session-Id, Mcp-Protocol-Version, WWW-Authenticate'
  );
  res.setHeader('Access-Control-Max-Age', '600');
  return true;
}

export function sendJson(
  res: http.ServerResponse,
  statusCode: number,
  body: unknown,
  extraHeaders?: Record<string, string>
): void {
  const payload = JSON.stringify(body);
  applySecurityHeaders(res, false);
  res.statusCode = statusCode;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  if (extraHeaders) {
    for (const [k, v] of Object.entries(extraHeaders)) {
      res.setHeader(k, v);
    }
  }
  res.end(payload);
}

export function sendHtml(
  res: http.ServerResponse,
  statusCode: number,
  html: string,
  extraHeaders?: Record<string, string>,
  htmlOptions?: HtmlSecurityOptions
): void {
  applySecurityHeaders(res, true, htmlOptions);
  res.statusCode = statusCode;
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  if (extraHeaders) {
    for (const [k, v] of Object.entries(extraHeaders)) {
      res.setHeader(k, v);
    }
  }
  res.end(html);
}

export function sendJavaScript(
  res: http.ServerResponse,
  statusCode: number,
  js: string,
  extraHeaders?: Record<string, string>
): void {
  applySecurityHeaders(res, false);
  res.statusCode = statusCode;
  res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
  if (extraHeaders) {
    for (const [k, v] of Object.entries(extraHeaders)) {
      res.setHeader(k, v);
    }
  }
  res.end(js);
}

export function sendUnauthorizedWithMetadata(
  res: http.ServerResponse,
  config: PcmConfig,
  mcpPath: string,
  options?: { error?: 'invalid_token'; description?: string }
): void {
  const origin = resolvePublicOrigin(config);
  const metadataPath =
    mcpPath === '/api/mcp'
      ? '/.well-known/oauth-protected-resource/api/mcp'
      : '/.well-known/oauth-protected-resource/mcp';
  const parts = [
    'Bearer realm="zyrog2i-pcm"',
    `resource_metadata="${origin}${metadataPath}"`,
  ];
  if (options?.error) {
    parts.push(`error="${options.error}"`);
  }
  if (options?.description) {
    parts.push(`error_description="${options.description.replace(/"/g, "'")}"`);
  }
  sendJson(
    res,
    401,
    {
      error: options?.error ?? 'unauthorized',
      error_description: options?.description ?? 'Authentication required (OAuth 2.1 Bearer token or API key).',
    },
    { 'WWW-Authenticate': parts.join(', ') }
  );
}

export function extractBearerToken(req: http.IncomingMessage): string | null {
  const auth = req.headers.authorization;
  if (typeof auth === 'string') {
    const match = /^Bearer\s+(.+)$/i.exec(auth.trim());
    if (match && match[1]) return match[1].trim();
  }
  const apiKeyHeader = req.headers['x-api-key'];
  if (typeof apiKeyHeader === 'string' && apiKeyHeader.trim().length > 0) {
    return apiKeyHeader.trim();
  }
  return null;
}

export function extractBasicCredentials(req: http.IncomingMessage): {
  clientId: string;
  clientSecret: string;
} | null {
  const auth = req.headers.authorization;
  if (typeof auth !== 'string') return null;
  const match = /^Basic\s+(.+)$/i.exec(auth.trim());
  if (!match) return null;
  try {
    const decoded = Buffer.from(match[1], 'base64').toString('utf8');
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

export function parseCookies(req: http.IncomingMessage): Record<string, string> {
  const raw = req.headers.cookie;
  const out: Record<string, string> = {};
  if (!raw) return out;
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) out[key] = decodeURIComponent(val);
  }
  return out;
}

export async function readRawBody(req: http.IncomingMessage, maxBytes: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let aborted = false;

    req.on('data', (chunk: Buffer) => {
      total += chunk.length;
      if (aborted) {
        if (total > maxBytes * 4) req.destroy();
        return;
      }
      if (total > maxBytes) {
        aborted = true;
        chunks.length = 0;
        reject(new PcmError('INVALID_INPUT', `Request body exceeds limit of ${maxBytes} bytes`, { status: 413 }));
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (aborted) return;
      resolve(Buffer.concat(chunks).toString('utf8'));
    });

    req.on('error', (err) => {
      if (aborted) return;
      aborted = true;
      reject(err);
    });
  });
}

export async function readFormOrJsonBody(
  req: http.IncomingMessage,
  maxBytes: number
): Promise<Record<string, unknown>> {
  const raw = await readRawBody(req, maxBytes);
  if (!raw.trim()) return {};
  const ct = String(req.headers['content-type'] ?? '').toLowerCase();
  if (ct.includes('application/x-www-form-urlencoded')) {
    const params = new URLSearchParams(raw);
    const out: Record<string, unknown> = {};
    for (const [k, v] of params.entries()) {
      out[k] = v;
    }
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

export function getClientIp(req: http.IncomingMessage, trustProxy: boolean): string {
  if (trustProxy) {
    const xff = req.headers['x-forwarded-for'];
    if (typeof xff === 'string' && xff.trim().length > 0) {
      return xff.split(',')[0].trim();
    }
  }
  return req.socket.remoteAddress ?? 'unknown';
}

/**
 * Lazy sliding-window rate limiter with zero background timers (Railway serverless sleep safe).
 */
export class LazyRateLimiter {
  private readonly buckets = new Map<string, { count: number; resetAtMs: number }>();
  private lastSweepMs = 0;

  constructor(private readonly maxRequests: number, private readonly windowMs = 60_000) {}

  public check(key: string): { allowed: boolean; retryAfterSeconds: number } {
    const now = Date.now();
    if (now - this.lastSweepMs > this.windowMs) {
      this.lastSweepMs = now;
      for (const [k, v] of this.buckets.entries()) {
        if (v.resetAtMs <= now) this.buckets.delete(k);
      }
    }

    const existing = this.buckets.get(key);
    if (!existing || existing.resetAtMs <= now) {
      this.buckets.set(key, { count: 1, resetAtMs: now + this.windowMs });
      return { allowed: true, retryAfterSeconds: 0 };
    }
    existing.count += 1;
    if (existing.count > this.maxRequests) {
      return { allowed: false, retryAfterSeconds: Math.max(1, Math.ceil((existing.resetAtMs - now) / 1000)) };
    }
    return { allowed: true, retryAfterSeconds: 0 };
  }
}
