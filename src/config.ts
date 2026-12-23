import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

export type LogLevel = 'debug' | 'info' | 'warn' | 'error' | 'silent';
export type TransportMode = 'stdio' | 'http';
export type ToolProfile = 'core' | 'standard' | 'full';

export interface PcmConfig {
  transport: TransportMode;
  host: string;
  port: number;
  publicUrl: string;
  allowedHosts: string[];
  allowedOrigins: string[];
  trustProxy: boolean;
  enableSseStream: boolean;
  toolProfile: ToolProfile;
  extraTools: string[];
  disabledTools: string[];
  dataDir: string;
  dbPath: string;
  namespace: string;
  artifactRoot: string;
  exportDir: string;
  databaseUrl: string | null;
  adminEmail: string;
  adminPassword: string | null;
  adminWorkspace: string;
  bootstrapApiKey: string | null;
  oidcIssuer: string | null;
  oidcClientId: string | null;
  oidcClientSecret: string | null;
  accessTokenTtlSeconds: number;
  refreshTokenTtlSeconds: number;
  authCodeTtlSeconds: number;
  adminSessionTtlSeconds: number;
  mcpSessionTtlSeconds: number;
  maxBodyBytes: number;
  rateLimitPerMinute: number;
  oauthRateLimitPerMinute: number;
  logLevel: LogLevel;
}

const LOG_PRIORITY: Record<LogLevel, number> = {
  debug: 10,
  info: 20,
  warn: 30,
  error: 40,
  silent: 100,
};

export const VALID_NAMESPACE_RE = /^[a-zA-Z0-9._-]{1,64}$/;

function parseBool(raw: string | undefined, fallback: boolean): boolean {
  if (raw === undefined || raw.trim() === '') return fallback;
  const v = raw.trim().toLowerCase();
  if (v === '1' || v === 'true' || v === 'yes' || v === 'on') return true;
  if (v === '0' || v === 'false' || v === 'no' || v === 'off') return false;
  return fallback;
}

function parsePositiveInt(raw: string | undefined, fallback: number, min: number, max: number): number {
  if (raw === undefined || raw.trim() === '') return fallback;
  const parsed = Number.parseInt(raw.trim(), 10);
  if (!Number.isFinite(parsed) || parsed < min || parsed > max) {
    throw new Error(`Invalid integer config value "${raw}": expected ${min}..${max}`);
  }
  return parsed;
}

function parseCsvList(raw: string | undefined): string[] {
  if (!raw) return [];
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function normalizeOriginUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim().replace(/\/+$/, '');
  const parsed = new URL(trimmed);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Invalid PCM_PUBLIC_URL protocol "${parsed.protocol}": must be http: or https:`);
  }
  return parsed.origin;
}

export function loadConfig(overrides?: Partial<PcmConfig> & { env?: NodeJS.ProcessEnv }): PcmConfig {
  const env = overrides?.env ?? process.env;

  const rawTransport = (overrides?.transport ?? env.PCM_TRANSPORT ?? 'stdio').toLowerCase().trim();
  const transport: TransportMode = rawTransport === 'http' ? 'http' : 'stdio';

  const host = (overrides?.host ?? env.HOST ?? '0.0.0.0').trim();
  const port = overrides?.port ?? parsePositiveInt(env.PORT ?? env.PCM_PORT, 8080, 0, 65535);

  const defaultPublicUrl = `http://127.0.0.1:${port === 0 ? 8080 : port}`;
  const rawPublicUrl =
    overrides?.publicUrl ??
    env.PCM_PUBLIC_URL ??
    (env.RAILWAY_PUBLIC_DOMAIN ? `https://${env.RAILWAY_PUBLIC_DOMAIN}` : defaultPublicUrl);
  const publicUrl = normalizeOriginUrl(rawPublicUrl);
  const publicHost = new URL(publicUrl).hostname.toLowerCase();

  const envAllowedHosts = parseCsvList(env.PCM_ALLOWED_HOSTS).map((h) => h.toLowerCase());
  const allowedHosts =
    overrides?.allowedHosts ??
    Array.from(
      new Set([
        ...envAllowedHosts,
        publicHost,
        'localhost',
        '127.0.0.1',
        '[::1]',
        ...(env.RAILWAY_PUBLIC_DOMAIN ? [env.RAILWAY_PUBLIC_DOMAIN.toLowerCase()] : []),
      ])
    );

  const defaultAllowedOrigins = [
    publicUrl,
    'https://claude.ai',
    'https://chatgpt.com',
    'https://chat.openai.com',
    'https://grok.com',
    'https://x.ai',
    'https://gemini.google.com',
    'https://antigravity.google',
    'https://antigravity.google.com',
  ];
  const envAllowedOrigins = parseCsvList(env.PCM_ALLOWED_ORIGINS);
  const allowedOrigins =
    overrides?.allowedOrigins ?? (envAllowedOrigins.length > 0 ? envAllowedOrigins : defaultAllowedOrigins);

  const trustProxy = overrides?.trustProxy ?? parseBool(env.PCM_TRUST_PROXY, Boolean(env.RAILWAY_ENVIRONMENT || env.RAILWAY_PUBLIC_DOMAIN));
  const enableSseStream = overrides?.enableSseStream ?? parseBool(env.PCM_ENABLE_SSE_STREAM, false);

  const rawProfile = (overrides?.toolProfile ?? env.PCM_TOOL_PROFILE ?? 'full').toLowerCase().trim();
  const toolProfile: ToolProfile =
    rawProfile === 'core' ? 'core' : rawProfile === 'standard' ? 'standard' : 'full';
  const normalizeToolList = (list: readonly string[]): string[] =>
    Array.from(new Set(list.map((s) => s.trim().toLowerCase()).filter((s) => s.length > 0)));
  const extraTools = normalizeToolList(overrides?.extraTools ?? parseCsvList(env.PCM_EXTRA_TOOLS));
  const disabledTools = normalizeToolList(overrides?.disabledTools ?? parseCsvList(env.PCM_DISABLED_TOOLS));

  const defaultDataDir = path.join(os.homedir(), '.local', 'share', 'zyrog2i-pcm');
  const rawDataDir = overrides?.dataDir ?? env.PCM_DATA_DIR ?? defaultDataDir;
  const dataDir = path.resolve(rawDataDir);

  const rawNamespace = (overrides?.namespace ?? env.PCM_NAMESPACE ?? 'default').trim();
  if (!VALID_NAMESPACE_RE.test(rawNamespace)) {
    throw new Error(
      `Invalid PCM_NAMESPACE "${rawNamespace}": must be 1-64 characters matching [a-zA-Z0-9._-]`
    );
  }

  const rawAdminWorkspace = (overrides?.adminWorkspace ?? env.PCM_ADMIN_WORKSPACE ?? rawNamespace).trim();
  if (!VALID_NAMESPACE_RE.test(rawAdminWorkspace)) {
    throw new Error(
      `Invalid PCM_ADMIN_WORKSPACE "${rawAdminWorkspace}": must be 1-64 characters matching [a-zA-Z0-9._-]`
    );
  }

  const rawArtifactRoot =
    overrides?.artifactRoot ?? env.PCM_ARTIFACT_ROOT ?? path.join(dataDir, 'artifacts');
  const artifactRoot = path.resolve(rawArtifactRoot);

  const rawExportDir =
    overrides?.exportDir ?? env.PCM_EXPORT_DIR ?? path.join(dataDir, 'exports');
  const exportDir = path.resolve(rawExportDir);

  const dbPath = overrides?.dbPath
    ? path.resolve(overrides.dbPath)
    : path.join(dataDir, 'pcm.sqlite');

  const rawLogLevel = (overrides?.logLevel ?? env.PCM_LOG_LEVEL ?? 'info').toLowerCase();
  const logLevel: LogLevel =
    rawLogLevel === 'debug' ||
    rawLogLevel === 'info' ||
    rawLogLevel === 'warn' ||
    rawLogLevel === 'error' ||
    rawLogLevel === 'silent'
      ? rawLogLevel
      : 'info';

  const rawAdminPassword = overrides?.adminPassword ?? (env.PCM_ADMIN_PASSWORD?.trim() || null);
  const rawApiKey = overrides?.bootstrapApiKey ?? (env.PCM_API_KEY?.trim() || null);
  const rawOidcIssuer = overrides?.oidcIssuer ?? (env.PCM_OIDC_ISSUER?.trim() || null);

  return {
    transport,
    host,
    port,
    publicUrl,
    allowedHosts,
    allowedOrigins,
    trustProxy,
    enableSseStream,
    toolProfile,
    extraTools,
    disabledTools,
    dataDir,
    dbPath,
    namespace: rawNamespace,
    artifactRoot,
    exportDir,
    databaseUrl: overrides?.databaseUrl ?? (env.DATABASE_URL?.trim() || null),
    adminEmail: (overrides?.adminEmail ?? env.PCM_ADMIN_EMAIL ?? 'admin@local.pcm').trim().toLowerCase(),
    adminPassword: rawAdminPassword,
    adminWorkspace: rawAdminWorkspace,
    bootstrapApiKey: rawApiKey,
    oidcIssuer: rawOidcIssuer ? normalizeOriginUrl(rawOidcIssuer) : null,
    oidcClientId: overrides?.oidcClientId ?? (env.PCM_OIDC_CLIENT_ID?.trim() || null),
    oidcClientSecret: overrides?.oidcClientSecret ?? (env.PCM_OIDC_CLIENT_SECRET?.trim() || null),
    accessTokenTtlSeconds:
      overrides?.accessTokenTtlSeconds ?? parsePositiveInt(env.PCM_ACCESS_TOKEN_TTL_SECONDS, 3600, 60, 86400),
    refreshTokenTtlSeconds:
      overrides?.refreshTokenTtlSeconds ?? parsePositiveInt(env.PCM_REFRESH_TOKEN_TTL_SECONDS, 2592000, 300, 31536000),
    authCodeTtlSeconds:
      overrides?.authCodeTtlSeconds ?? parsePositiveInt(env.PCM_AUTH_CODE_TTL_SECONDS, 60, 15, 600),
    adminSessionTtlSeconds:
      overrides?.adminSessionTtlSeconds ?? parsePositiveInt(env.PCM_ADMIN_SESSION_TTL_SECONDS, 86400, 300, 2592000),
    mcpSessionTtlSeconds:
      overrides?.mcpSessionTtlSeconds ?? parsePositiveInt(env.PCM_MCP_SESSION_TTL_SECONDS, 2592000, 300, 31536000),
    maxBodyBytes: overrides?.maxBodyBytes ?? parsePositiveInt(env.PCM_MAX_BODY_BYTES, 1048576, 1024, 10485760),
    rateLimitPerMinute: overrides?.rateLimitPerMinute ?? parsePositiveInt(env.PCM_RATE_LIMIT_PER_MINUTE, 120, 1, 10000),
    oauthRateLimitPerMinute:
      overrides?.oauthRateLimitPerMinute ?? parsePositiveInt(env.PCM_OAUTH_RATE_LIMIT_PER_MINUTE, 30, 1, 1000),
    logLevel,
  };
}

export function ensureConfiguredDirectories(config: PcmConfig): void {
  const dirs = [config.dataDir, path.dirname(config.dbPath), config.artifactRoot, config.exportDir];
  for (const dir of dirs) {
    try {
      fs.mkdirSync(dir, { recursive: true });
      fs.accessSync(dir, fs.constants.R_OK | fs.constants.W_OK);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code ?? 'UNKNOWN';
      const hint =
        code === 'EACCES' && dir.startsWith('/data')
          ? ' On Railway, set RAILWAY_RUN_UID=0 in Variables so the container can write to the root-mounted /data volume.'
          : '';
      throw new Error(`Directory "${dir}" is not readable/writable (${code}).${hint}`);
    }
  }
}

export class StderrLogger {
  private readonly minPriority: number;
  private readonly namespace: string;

  constructor(level: LogLevel = 'info', namespace: string = 'default') {
    this.minPriority = LOG_PRIORITY[level] ?? LOG_PRIORITY.info;
    this.namespace = namespace;
  }

  private write(level: Exclude<LogLevel, 'silent'>, message: string, meta?: Record<string, unknown>): void {
    if (LOG_PRIORITY[level] < this.minPriority) {
      return;
    }
    const payload: Record<string, unknown> = {
      ts: new Date().toISOString(),
      level,
      ns: this.namespace,
      msg: message,
    };
    if (meta && Object.keys(meta).length > 0) {
      payload.meta = meta;
    }
    // Invariant: stdout stays strictly JSON-RPC protocol-only under stdio; always log to stderr.
    process.stderr.write(JSON.stringify(payload) + '\n');
  }

  debug(message: string, meta?: Record<string, unknown>): void {
    this.write('debug', message, meta);
  }

  info(message: string, meta?: Record<string, unknown>): void {
    this.write('info', message, meta);
  }

  warn(message: string, meta?: Record<string, unknown>): void {
    this.write('warn', message, meta);
  }

  error(message: string, meta?: Record<string, unknown>): void {
    this.write('error', message, meta);
  }
}
