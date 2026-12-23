import * as crypto from 'node:crypto';
import type { PcmConfig, StderrLogger, ToolProfile } from '../config.js';
import { PcmError } from '../domain/errors.js';
import {
  type PcmScope,
  SUPPORTED_SCOPES,
  formatScopes,
  parseScopeString,
} from '../mcp/scopes.js';
import type { SqliteDatabase } from '../storage/database.js';
import {
  AuthRepository,
  type McpSessionRow,
  type OAuthClientRow,
  type UserRow,
  type WorkspaceRow,
} from '../storage/repositories/auth-repository.js';

export interface AuthPrincipal {
  authMethod: 'oauth' | 'api_key';
  credentialId: string; // family_id for oauth, key id for api_key
  userId: string | null;
  email: string | null;
  role: 'owner' | 'member';
  workspaceId: string;
  namespaceId: string;
  clientId: string | null;
  clientName: string;
  scopes: PcmScope[];
  resource: string | null;
}

export interface AdminPrincipal {
  sessionHash: string;
  userId: string;
  email: string;
  role: 'owner' | 'member';
  workspaceId: string;
  namespaceId: string;
  csrfToken: string;
}

export interface OAuthRegistrationInput {
  client_name?: unknown;
  client_uri?: unknown;
  redirect_uris?: unknown;
  grant_types?: unknown;
  response_types?: unknown;
  token_endpoint_auth_method?: unknown;
  scope?: unknown;
}

export interface OAuthTokenResponse {
  access_token: string;
  token_type: 'Bearer';
  expires_in: number;
  scope: string;
  refresh_token?: string;
}

const RECOGNIZED_HOST_SUFFIXES = [
  'claude.ai',
  'chatgpt.com',
  'chat.openai.com',
  'grok.com',
  'x.ai',
  'gemini.google.com',
  'antigravity.google',
  'antigravity.google.com',
];

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]', '::1']);
const PKCE_VERIFIER_RE = /^[A-Za-z0-9._~-]{43,128}$/;

function sha256Hex(raw: string): string {
  return crypto.createHash('sha256').update(raw, 'utf8').digest('hex');
}

function sha256Base64Url(raw: string): string {
  return crypto.createHash('sha256').update(raw, 'utf8').digest('base64url');
}

function safeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const N = 16384;
  const r = 8;
  const p = 1;
  const derived = crypto.scryptSync(password, salt, 64, { N, r, p }).toString('hex');
  return `scrypt$${N}$${r}$${p}$${salt}$${derived}`;
}

export function verifyPassword(password: string, stored: string | null): boolean {
  if (!stored || !stored.startsWith('scrypt$')) return false;
  const parts = stored.split('$');
  if (parts.length !== 6) return false;
  const N = Number.parseInt(parts[1], 10);
  const r = Number.parseInt(parts[2], 10);
  const p = Number.parseInt(parts[3], 10);
  const salt = parts[4];
  const expectedHex = parts[5];
  if (!Number.isFinite(N) || !Number.isFinite(r) || !Number.isFinite(p) || !salt || !expectedHex) {
    return false;
  }
  const actualBuf = crypto.scryptSync(password, salt, Buffer.from(expectedHex, 'hex').length, { N, r, p });
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  if (actualBuf.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(actualBuf, expectedBuf);
}

export function validateRedirectUri(raw: string): { normalized: string; isRecognized: boolean } {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new PcmError('INVALID_INPUT', `Invalid redirect_uri: "${raw}"`);
  }
  if (parsed.hash) {
    throw new PcmError('INVALID_INPUT', 'redirect_uri must not contain a URL fragment');
  }
  const host = parsed.hostname.toLowerCase();
  const isLoopback = LOOPBACK_HOSTS.has(host);
  if (parsed.protocol === 'https:') {
    const isRecognized = RECOGNIZED_HOST_SUFFIXES.some(
      (suffix) => host === suffix || host.endsWith(`.${suffix}`)
    );
    return { normalized: parsed.toString(), isRecognized };
  }
  if (parsed.protocol === 'http:' && isLoopback) {
    return { normalized: parsed.toString(), isRecognized: true };
  }
  throw new PcmError(
    'INVALID_INPUT',
    'redirect_uri must use https:// (or http:// on loopback 127.0.0.1/localhost/[::1])'
  );
}

export class AuthService {
  public readonly repo: AuthRepository;
  private lastPruneMs = 0;

  constructor(
    private readonly db: SqliteDatabase,
    private readonly config: PcmConfig,
    private readonly logger: StderrLogger
  ) {
    this.repo = new AuthRepository(db);
  }

  private nowIso(): string {
    return new Date().toISOString();
  }

  private futureIso(seconds: number): string {
    return new Date(Date.now() + seconds * 1000).toISOString();
  }

  private maybeTouchNeeded(lastUsedIso: string | null): boolean {
    if (!lastUsedIso) return true;
    const ms = Date.parse(lastUsedIso);
    return !Number.isFinite(ms) || Date.now() - ms > 30_000;
  }

  /**
   * Lazy cleanup with no background setInterval so Railway serverless containers can sleep cleanly.
   */
  public pruneExpiredIfNeeded(): void {
    const now = Date.now();
    if (now - this.lastPruneMs < 600_000) return;
    this.lastPruneMs = now;
    try {
      this.repo.pruneExpired(this.nowIso());
    } catch (err) {
      this.logger.warn('Failed lazy expiry cleanup', {
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  public bootstrapFromConfig(): { workspace: WorkspaceRow; adminUser: UserRow | null } {
    const now = this.nowIso();
    let workspace = this.repo.findWorkspaceByNamespace(this.config.adminWorkspace);
    if (!workspace) {
      workspace = {
        id: `ws_${crypto.randomUUID()}`,
        namespace_id: this.config.adminWorkspace,
        name: this.config.adminWorkspace,
        created_at: now,
        updated_at: now,
      };
      this.repo.upsertWorkspace(workspace);
      workspace = this.repo.findWorkspaceByNamespace(this.config.adminWorkspace)!;
    }

    let adminUser: UserRow | null = this.repo.findUserByEmail(this.config.adminEmail) ?? null;
    if (this.config.adminPassword) {
      if (this.config.adminPassword.length < 8) {
        throw new PcmError('INVALID_INPUT', 'PCM_ADMIN_PASSWORD must be at least 8 characters long');
      }
      if (this.config.adminPassword.length < 16) {
        this.logger.warn('PCM_ADMIN_PASSWORD is shorter than 16 characters; use a stronger secret in production');
      }
      const passwordHash = hashPassword(this.config.adminPassword);
      if (!adminUser) {
        adminUser = {
          id: `usr_${crypto.randomUUID()}`,
          email: this.config.adminEmail,
          password_hash: passwordHash,
          external_sub: null,
          workspace_id: workspace.id,
          role: 'owner',
          disabled_at: null,
          created_at: now,
          updated_at: now,
        };
        this.repo.insertUser(adminUser);
        this.logger.info('Bootstrapped local admin user for OAuth portal', {
          email: adminUser.email,
          workspace: workspace.namespace_id,
        });
      } else if (!verifyPassword(this.config.adminPassword, adminUser.password_hash)) {
        this.repo.updateUserPassword(adminUser.id, passwordHash, now);
        adminUser = this.repo.findUserById(adminUser.id) ?? adminUser;
        this.logger.info('Synchronized local admin password hash from environment', {
          email: adminUser.email,
        });
      }
    } else if (this.config.transport === 'http' && !adminUser && !this.config.oidcIssuer) {
      this.logger.warn(
        'No PCM_ADMIN_PASSWORD configured: OAuth sign-in portal has no password account until PCM_ADMIN_PASSWORD is set.'
      );
    }

    if (this.config.bootstrapApiKey) {
      const keyHash = sha256Hex(this.config.bootstrapApiKey);
      this.repo.revokeBootstrapKeysExcept(workspace.id, keyHash, now);
      const existingKey = this.repo.findApiKeyJoinByHash(keyHash);
      if (!existingKey) {
        this.repo.insertApiKey({
          id: `key_${crypto.randomUUID()}`,
          key_hash: keyHash,
          key_prefix: this.config.bootstrapApiKey.slice(0, 12),
          label: 'Bootstrap API Key (env)',
          user_id: adminUser?.id ?? null,
          workspace_id: workspace.id,
          scopes_json: JSON.stringify(['pcm:read', 'pcm:write', 'pcm:admin']),
          is_bootstrap: 1,
          expires_at: null,
          revoked_at: null,
          last_used_at: null,
          created_at: now,
        });
        this.logger.info('Registered hashed bootstrap API key from PCM_API_KEY env');
      }
    }

    return { workspace, adminUser };
  }

  public authenticateLocalUser(email: string, password: string): UserRow | null {
    const user = this.repo.findUserByEmail(email.trim().toLowerCase());
    if (!user || user.disabled_at) return null;
    if (!verifyPassword(password, user.password_hash)) return null;
    return user;
  }

  public createAdminSession(user: UserRow): { rawSession: string; csrfToken: string; expiresAt: string } {
    const rawSession = `pcm_adm_${crypto.randomBytes(32).toString('base64url')}`;
    const csrfToken = crypto.randomBytes(24).toString('base64url');
    const now = this.nowIso();
    const expiresAt = this.futureIso(this.config.adminSessionTtlSeconds);
    this.repo.insertAdminSession({
      session_hash: sha256Hex(rawSession),
      user_id: user.id,
      workspace_id: user.workspace_id,
      csrf_token: csrfToken,
      expires_at: expiresAt,
      created_at: now,
    });
    return { rawSession, csrfToken, expiresAt };
  }

  public verifyAdminSession(rawSession: string | undefined | null): AdminPrincipal | null {
    if (!rawSession) return null;
    const hash = sha256Hex(rawSession);
    const row = this.repo.findAdminSessionJoin(hash);
    if (!row || row.revoked_at || row.user_disabled_at) return null;
    if (row.expires_at <= this.nowIso()) return null;
    if (this.maybeTouchNeeded(row.last_used_at)) {
      this.repo.touchAdminSession(hash, this.nowIso());
    }
    return {
      sessionHash: hash,
      userId: row.user_id,
      email: row.email,
      role: row.role,
      workspaceId: row.workspace_id,
      namespaceId: row.namespace_id,
      csrfToken: row.csrf_token,
    };
  }

  public revokeAdminSession(rawSession: string | undefined | null): void {
    if (!rawSession) return;
    this.repo.revokeAdminSession(sha256Hex(rawSession), this.nowIso());
  }

  // ==========================================================================
  // Dynamic Client Registration (RFC 7591)
  // ==========================================================================

  public registerOAuthClient(input: OAuthRegistrationInput): Record<string, unknown> {
    if (!Array.isArray(input.redirect_uris) || input.redirect_uris.length === 0 || input.redirect_uris.length > 20) {
      throw new PcmError('INVALID_INPUT', 'redirect_uris must be a non-empty array (1..20 URIs)');
    }

    const normalizedUris: string[] = [];
    let allRecognized = true;
    for (const rawUri of input.redirect_uris) {
      if (typeof rawUri !== 'string' || rawUri.trim() === '') {
        throw new PcmError('INVALID_INPUT', 'Each redirect_uri must be a non-empty string');
      }
      const validated = validateRedirectUri(rawUri.trim());
      normalizedUris.push(validated.normalized);
      if (!validated.isRecognized) allRecognized = false;
    }

    const clientName =
      typeof input.client_name === 'string' && input.client_name.trim().length > 0
        ? input.client_name.trim().slice(0, 128)
        : 'Unnamed MCP Client';

    const clientUri =
      typeof input.client_uri === 'string' && /^https?:\/\//i.test(input.client_uri.trim())
        ? input.client_uri.trim().slice(0, 256)
        : null;

    const allowedGrants = new Set(['authorization_code', 'refresh_token']);
    const grantTypes =
      Array.isArray(input.grant_types) && input.grant_types.length > 0
        ? input.grant_types.map(String)
        : ['authorization_code', 'refresh_token'];
    for (const g of grantTypes) {
      if (!allowedGrants.has(g)) {
        throw new PcmError('INVALID_INPUT', `Unsupported grant_type: "${g}"`);
      }
    }

    const responseTypes =
      Array.isArray(input.response_types) && input.response_types.length > 0
        ? input.response_types.map(String)
        : ['code'];
    for (const rt of responseTypes) {
      if (rt !== 'code') {
        throw new PcmError('INVALID_INPUT', `Unsupported response_type: "${rt}"`);
      }
    }

    const rawAuthMethod =
      typeof input.token_endpoint_auth_method === 'string'
        ? input.token_endpoint_auth_method
        : 'none';
    if (
      rawAuthMethod !== 'none' &&
      rawAuthMethod !== 'client_secret_post' &&
      rawAuthMethod !== 'client_secret_basic'
    ) {
      throw new PcmError(
        'INVALID_INPUT',
        `Unsupported token_endpoint_auth_method: "${rawAuthMethod}"`
      );
    }

    const requestedScopes = parseScopeString(typeof input.scope === 'string' ? input.scope : undefined);
    const scopes = requestedScopes.length > 0 ? requestedScopes : ['pcm:read', 'pcm:write', 'offline_access'];
    const scopeStr = formatScopes(scopes);

    const clientId = `pcm_cid_${crypto.randomBytes(16).toString('base64url')}`;
    const rawSecret =
      rawAuthMethod === 'none' ? null : `pcm_cs_${crypto.randomBytes(24).toString('base64url')}`;
    const now = this.nowIso();

    this.repo.insertOAuthClient({
      client_id: clientId,
      client_secret_hash: rawSecret ? sha256Hex(rawSecret) : null,
      client_name: clientName,
      client_uri: clientUri,
      redirect_uris_json: JSON.stringify(normalizedUris),
      grant_types_json: JSON.stringify(grantTypes),
      response_types_json: JSON.stringify(responseTypes),
      token_endpoint_auth_method: rawAuthMethod,
      scope: scopeStr,
      is_recognized: allRecognized ? 1 : 0,
      created_at: now,
      last_used_at: null,
    });

    return {
      client_id: clientId,
      ...(rawSecret ? { client_secret: rawSecret, client_secret_expires_at: 0 } : {}),
      client_id_issued_at: Math.floor(Date.now() / 1000),
      client_name: clientName,
      ...(clientUri ? { client_uri: clientUri } : {}),
      redirect_uris: normalizedUris,
      grant_types: grantTypes,
      response_types: responseTypes,
      token_endpoint_auth_method: rawAuthMethod,
      scope: scopeStr,
    };
  }

  public getValidatedClientForAuthorize(params: {
    clientId: string;
    redirectUri: string;
    responseType: string;
    codeChallenge: string;
    codeChallengeMethod: string;
    scope?: string;
    resource?: string;
  }): {
    client: OAuthClientRow;
    scopes: PcmScope[];
    resource: string | null;
    redirectUri: string;
  } {
    if (params.responseType !== 'code') {
      throw new PcmError('INVALID_INPUT', 'Only response_type=code is supported');
    }
    const client = this.repo.findOAuthClient(params.clientId);
    if (!client) {
      throw new PcmError('INVALID_INPUT', 'Unknown OAuth client_id');
    }
    const registeredUris = JSON.parse(client.redirect_uris_json) as string[];
    const normalizedRequested = validateRedirectUri(params.redirectUri).normalized;
    if (!registeredUris.includes(normalizedRequested)) {
      throw new PcmError('INVALID_INPUT', 'redirect_uri does not exactly match registered URIs');
    }
    if (params.codeChallengeMethod !== 'S256') {
      throw new PcmError('INVALID_INPUT', 'PKCE code_challenge_method=S256 is strictly required (plain is forbidden)');
    }
    if (!params.codeChallenge || params.codeChallenge.length < 43 || params.codeChallenge.length > 128) {
      throw new PcmError('INVALID_INPUT', 'Valid PKCE code_challenge is required');
    }

    const resource = this.validateResourceParameter(params.resource);
    const scopes = parseScopeString(params.scope);
    if (scopes.length === 0) {
      throw new PcmError('INVALID_INPUT', `Requested scope contains no supported values (${SUPPORTED_SCOPES.join(', ')})`);
    }
    // Always preserve offline_access when client asks for it or sent default scopes.
    return { client, scopes, resource, redirectUri: normalizedRequested };
  }

  private validateResourceParameter(rawResource: string | undefined | null): string | null {
    if (!rawResource || rawResource.trim() === '') return null;
    let parsed: URL;
    try {
      parsed = new URL(rawResource.trim());
    } catch {
      throw new PcmError('INVALID_INPUT', 'Invalid OAuth resource indicator URL');
    }
    const expectedOrigin = new URL(this.config.publicUrl).origin;
    if (parsed.origin !== expectedOrigin) {
      throw new PcmError('INVALID_INPUT', 'OAuth resource parameter does not match this MCP server origin');
    }
    return parsed.toString();
  }

  public issueAuthorizationCode(params: {
    clientId: string;
    user: UserRow;
    redirectUri: string;
    scopes: PcmScope[];
    resource: string | null;
    codeChallenge: string;
    codeChallengeMethod: string;
  }): string {
    if (params.codeChallengeMethod !== 'S256') {
      throw new PcmError('INVALID_INPUT', 'PKCE S256 required');
    }
    const rawCode = `pcm_ac_${crypto.randomBytes(32).toString('base64url')}`;
    const now = this.nowIso();
    this.repo.insertAuthCode({
      code_hash: sha256Hex(rawCode),
      client_id: params.clientId,
      user_id: params.user.id,
      workspace_id: params.user.workspace_id,
      redirect_uri: params.redirectUri,
      scope: formatScopes(params.scopes),
      resource: params.resource,
      code_challenge: params.codeChallenge,
      code_challenge_method: 'S256',
      expires_at: this.futureIso(this.config.authCodeTtlSeconds),
      consumed_at: null,
      created_at: now,
    });
    return rawCode;
  }

  private verifyClientAuthentication(
    client: OAuthClientRow,
    clientSecretProvided: string | undefined | null
  ): void {
    if (client.token_endpoint_auth_method === 'none') return;
    if (!client.client_secret_hash || !clientSecretProvided) {
      throw new PcmError('UNAUTHORIZED', 'Client authentication failed');
    }
    if (!safeStringEqual(sha256Hex(clientSecretProvided), client.client_secret_hash)) {
      throw new PcmError('UNAUTHORIZED', 'Client authentication failed');
    }
  }

  public exchangeAuthorizationCode(params: {
    code: string;
    clientId: string;
    clientSecret?: string | null;
    redirectUri: string;
    codeVerifier: string;
  }): OAuthTokenResponse {
    const client = this.repo.findOAuthClient(params.clientId);
    if (!client) throw new PcmError('UNAUTHORIZED', 'Unknown OAuth client');
    this.verifyClientAuthentication(client, params.clientSecret);

    if (!PKCE_VERIFIER_RE.test(params.codeVerifier)) {
      throw new PcmError('INVALID_INPUT', 'Invalid PKCE code_verifier format');
    }

    const codeHash = sha256Hex(params.code);
    const now = this.nowIso();

    return this.db.transaction(() => {
      const codeRow = this.repo.findAuthCode(codeHash);
      if (!codeRow || codeRow.client_id !== params.clientId) {
        throw new PcmError('INVALID_INPUT', 'Invalid authorization code');
      }
      if (codeRow.consumed_at) {
        throw new PcmError('INVALID_INPUT', 'Authorization code has already been used');
      }
      if (codeRow.expires_at <= now) {
        throw new PcmError('INVALID_INPUT', 'Authorization code has expired');
      }
      const normalizedRedirect = validateRedirectUri(params.redirectUri).normalized;
      if (codeRow.redirect_uri !== normalizedRedirect) {
        throw new PcmError('INVALID_INPUT', 'redirect_uri mismatch');
      }
      const computedChallenge = sha256Base64Url(params.codeVerifier);
      if (!safeStringEqual(computedChallenge, codeRow.code_challenge)) {
        throw new PcmError('INVALID_INPUT', 'PKCE code_verifier failed S256 verification');
      }

      const consumed = this.repo.markAuthCodeConsumed(codeHash, now);
      if (consumed !== 1) {
        throw new PcmError('INVALID_INPUT', 'Authorization code replay rejected');
      }

      const scopes = parseScopeString(codeRow.scope);
      const familyId = `fam_${crypto.randomUUID()}`;
      this.repo.insertTokenFamily({
        family_id: familyId,
        client_id: codeRow.client_id,
        user_id: codeRow.user_id,
        workspace_id: codeRow.workspace_id,
        scope: codeRow.scope,
        resource: codeRow.resource,
        created_at: now,
        last_used_at: now,
        revoked_at: null,
        revoked_reason: null,
      });

      const rawAccess = `pcm_at_${crypto.randomBytes(32).toString('base64url')}`;
      this.repo.insertAccessToken({
        token_hash: sha256Hex(rawAccess),
        family_id: familyId,
        client_id: codeRow.client_id,
        user_id: codeRow.user_id,
        workspace_id: codeRow.workspace_id,
        scope: codeRow.scope,
        resource: codeRow.resource,
        expires_at: this.futureIso(this.config.accessTokenTtlSeconds),
        created_at: now,
      });

      let rawRefresh: string | undefined;
      if (scopes.includes('offline_access')) {
        rawRefresh = `pcm_rt_${crypto.randomBytes(32).toString('base64url')}`;
        this.repo.insertRefreshToken({
          token_hash: sha256Hex(rawRefresh),
          family_id: familyId,
          parent_token_hash: null,
          replaced_by_hash: null,
          expires_at: this.futureIso(this.config.refreshTokenTtlSeconds),
          consumed_at: null,
          revoked_at: null,
          created_at: now,
        });
      }

      this.repo.touchOAuthClient(client.client_id, now);
      return {
        access_token: rawAccess,
        token_type: 'Bearer',
        expires_in: this.config.accessTokenTtlSeconds,
        scope: codeRow.scope,
        ...(rawRefresh ? { refresh_token: rawRefresh } : {}),
      };
    });
  }

  public exchangeRefreshToken(params: {
    refreshToken: string;
    clientId?: string | null;
    clientSecret?: string | null;
  }): OAuthTokenResponse {
    const oldHash = sha256Hex(params.refreshToken);
    const now = this.nowIso();

    const outcome = this.db.transaction((): { kind: 'ok'; tokens: OAuthTokenResponse } | { kind: 'reuse'; familyId: string; clientId: string; message: string } => {
      const rt = this.repo.findRefreshToken(oldHash);
      if (!rt) throw new PcmError('INVALID_INPUT', 'Invalid refresh token');

      const family = this.repo.findTokenFamily(rt.family_id);
      if (!family) throw new PcmError('INVALID_INPUT', 'Invalid refresh token family');

      if (params.clientId && params.clientId !== family.client_id) {
        throw new PcmError('UNAUTHORIZED', 'Refresh token does not belong to this client');
      }
      const client = this.repo.findOAuthClient(family.client_id);
      if (!client) throw new PcmError('UNAUTHORIZED', 'Unknown OAuth client');
      this.verifyClientAuthentication(client, params.clientSecret);

      // OAuth 2.1 reuse detection: return (don't throw inside tx!) so revocation COMMITS cleanly.
      if (rt.consumed_at !== null) {
        this.repo.revokeTokenFamily(family.family_id, 'refresh_token_reuse_detected', now);
        return {
          kind: 'reuse',
          familyId: family.family_id,
          clientId: family.client_id,
          message: 'Refresh token reuse detected; session revoked',
        };
      }
      if (rt.revoked_at !== null || family.revoked_at !== null) {
        throw new PcmError('UNAUTHORIZED', 'Refresh token has been revoked');
      }
      if (rt.expires_at <= now) {
        throw new PcmError('UNAUTHORIZED', 'Refresh token has expired');
      }

      const newRefresh = `pcm_rt_${crypto.randomBytes(32).toString('base64url')}`;
      const newRefreshHash = sha256Hex(newRefresh);
      const changed = this.repo.consumeRefreshToken(oldHash, newRefreshHash, now);
      if (changed !== 1) {
        this.repo.revokeTokenFamily(family.family_id, 'concurrent_refresh_reuse', now);
        return {
          kind: 'reuse',
          familyId: family.family_id,
          clientId: family.client_id,
          message: 'Refresh token reuse detected; session revoked',
        };
      }

      this.repo.insertRefreshToken({
        token_hash: newRefreshHash,
        family_id: family.family_id,
        parent_token_hash: oldHash,
        replaced_by_hash: null,
        expires_at: this.futureIso(this.config.refreshTokenTtlSeconds),
        consumed_at: null,
        revoked_at: null,
        created_at: now,
      });

      const newAccess = `pcm_at_${crypto.randomBytes(32).toString('base64url')}`;
      this.repo.insertAccessToken({
        token_hash: sha256Hex(newAccess),
        family_id: family.family_id,
        client_id: family.client_id,
        user_id: family.user_id,
        workspace_id: family.workspace_id,
        scope: family.scope,
        resource: family.resource,
        expires_at: this.futureIso(this.config.accessTokenTtlSeconds),
        created_at: now,
      });
      this.repo.touchOAuthClient(client.client_id, now);

      return {
        kind: 'ok',
        tokens: {
          access_token: newAccess,
          token_type: 'Bearer',
          expires_in: this.config.accessTokenTtlSeconds,
          scope: family.scope,
          refresh_token: newRefresh,
        },
      };
    });

    if (outcome.kind === 'reuse') {
      this.logger.warn('Refresh token reuse detected; revoked entire token family', {
        family_id: outcome.familyId,
        client_id: outcome.clientId,
      });
      throw new PcmError('UNAUTHORIZED', outcome.message);
    }
    return outcome.tokens;
  }

  public revokeToken(rawToken: string): void {
    const hash = sha256Hex(rawToken);
    const familyId = this.repo.findFamilyIdByAnyTokenHash(hash);
    if (familyId) {
      this.repo.revokeTokenFamily(familyId, 'rfc7009_revoked', this.nowIso());
    }
  }

  // ==========================================================================
  // API Keys Fallback (Cursor, Windsurf, VS Code, Scripts)
  // ==========================================================================

  public createApiKey(params: {
    workspaceId: string;
    userId: string | null;
    label: string;
    scopes: PcmScope[];
    expiresInDays?: number | null;
  }): { id: string; raw_key: string; key_prefix: string; label: string; scopes: PcmScope[]; expires_at: string | null } {
    const label = params.label.trim().slice(0, 128);
    if (!label) throw new PcmError('INVALID_INPUT', 'API key label is required');
    const scopes = params.scopes.filter((s) => s !== 'offline_access');
    if (scopes.length === 0) throw new PcmError('INVALID_INPUT', 'At least one scope is required');

    const rawKey = `pcm_live_${crypto.randomBytes(24).toString('base64url')}`;
    const id = `key_${crypto.randomUUID()}`;
    const prefix = rawKey.slice(0, 14);
    const expiresAt =
      params.expiresInDays && params.expiresInDays > 0
        ? this.futureIso(Math.round(params.expiresInDays * 86400))
        : null;

    this.repo.insertApiKey({
      id,
      key_hash: sha256Hex(rawKey),
      key_prefix: prefix,
      label,
      user_id: params.userId,
      workspace_id: params.workspaceId,
      scopes_json: JSON.stringify(scopes),
      is_bootstrap: 0,
      expires_at: expiresAt,
      revoked_at: null,
      last_used_at: null,
      created_at: this.nowIso(),
    });
    return { id, raw_key: rawKey, key_prefix: prefix, label, scopes, expires_at: expiresAt };
  }

  // ==========================================================================
  // Dual Request Authentication (OAuth Bearer OR API Key)
  // ==========================================================================

  public authenticateToken(rawToken: string): AuthPrincipal | null {
    this.pruneExpiredIfNeeded();
    const token = rawToken.trim();
    if (!token) return null;
    const now = this.nowIso();
    const hash = sha256Hex(token);

    if (token.startsWith('pcm_live_')) {
      const key = this.repo.findApiKeyJoinByHash(hash);
      if (!key || key.revoked_at || key.user_disabled_at) return null;
      if (key.expires_at && key.expires_at <= now) return null;
      if (!safeStringEqual(key.key_hash, hash)) return null;
      if (this.maybeTouchNeeded(key.last_used_at)) {
        this.repo.touchApiKey(key.id, now);
      }
      const scopes = JSON.parse(key.scopes_json) as PcmScope[];
      return {
        authMethod: 'api_key',
        credentialId: key.id,
        userId: key.user_id,
        email: key.email,
        role: key.role ?? 'owner',
        workspaceId: key.workspace_id,
        namespaceId: key.namespace_id,
        clientId: null,
        clientName: key.label,
        scopes,
        resource: null,
      };
    }

    const access = this.repo.findAccessTokenJoin(hash);
    if (!access) return null;
    if (access.revoked_at || access.family_revoked_at || access.user_disabled_at) return null;
    if (access.expires_at <= now) return null;
    if (this.maybeTouchNeeded(access.last_used_at)) {
      this.repo.touchAccessTokenAndFamily(hash, access.family_id, now);
    }

    return {
      authMethod: 'oauth',
      credentialId: access.family_id,
      userId: access.user_id,
      email: access.email,
      role: access.role,
      workspaceId: access.workspace_id,
      namespaceId: access.namespace_id,
      clientId: access.client_id,
      clientName: access.client_name,
      scopes: parseScopeString(access.scope),
      resource: access.resource,
    };
  }

  // ==========================================================================
  // Durable MCP HTTP Session Continuity (survives Railway sleep/wake & restarts)
  // ==========================================================================

  public createMcpSession(params: {
    principal: AuthPrincipal;
    toolProfile: ToolProfile;
    clientName?: string | null;
    clientVersion?: string | null;
    protocolVersion?: string | null;
  }): McpSessionRow {
    const now = this.nowIso();
    const row: McpSessionRow = {
      session_id: crypto.randomUUID(),
      workspace_id: params.principal.workspaceId,
      namespace_id: params.principal.namespaceId,
      user_id: params.principal.userId,
      auth_method: params.principal.authMethod,
      credential_id: params.principal.credentialId,
      client_id: params.principal.clientId,
      client_name: (params.clientName || params.principal.clientName || 'MCP Client').slice(0, 128),
      client_version: params.clientVersion ? params.clientVersion.slice(0, 64) : null,
      tool_profile: params.toolProfile,
      protocol_version: params.protocolVersion ? params.protocolVersion.slice(0, 64) : null,
      request_count: 1,
      created_at: now,
      last_seen_at: now,
      expires_at: this.futureIso(this.config.mcpSessionTtlSeconds),
      revoked_at: null,
    };
    this.repo.upsertMcpSession(row);
    return row;
  }

  public validateAndTouchMcpSession(
    sessionId: string,
    principal: AuthPrincipal
  ): McpSessionRow | null {
    const row = this.repo.findMcpSession(sessionId);
    const now = this.nowIso();
    if (!row || row.revoked_at !== null || row.expires_at <= now) return null;
    // Bind session strictly to owning workspace and active credential (prevents hijacking).
    if (row.workspace_id !== principal.workspaceId || row.namespace_id !== principal.namespaceId) {
      return null;
    }
    if (!this.repo.isCredentialActive(row.auth_method, row.credential_id, now)) {
      return null;
    }
    this.repo.touchMcpSession(sessionId, now, this.futureIso(this.config.mcpSessionTtlSeconds));
    return row;
  }

  public terminateMcpSession(sessionId: string, workspaceId: string): boolean {
    return this.repo.revokeMcpSession(sessionId, workspaceId, this.nowIso()) > 0;
  }

  public revokeAnyConnection(
    workspaceId: string,
    kind: 'oauth' | 'api_key' | 'mcp_session',
    id: string
  ): boolean {
    const now = this.nowIso();
    if (kind === 'mcp_session') {
      return this.repo.revokeMcpSession(id, workspaceId, now) > 0;
    }
    if (kind === 'api_key') {
      return this.repo.revokeApiKey(id, workspaceId, now) > 0;
    }
    const fam = this.repo.findTokenFamily(id);
    if (!fam || fam.workspace_id !== workspaceId) return false;
    return this.repo.revokeTokenFamily(id, 'admin_revoked', now) > 0;
  }

  public listConnected(workspaceId: string) {
    return this.repo.listConnected(workspaceId, this.nowIso());
  }
}
