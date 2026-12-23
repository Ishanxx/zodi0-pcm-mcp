import type { ToolProfile } from '../../config.js';
import type { SqliteDatabase } from '../database.js';

export interface WorkspaceRow {
  id: string;
  namespace_id: string;
  name: string;
  created_at: string;
  updated_at: string;
}

export interface UserRow {
  id: string;
  email: string;
  password_hash: string | null;
  external_sub: string | null;
  workspace_id: string;
  role: 'owner' | 'member';
  disabled_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface OAuthClientRow {
  client_id: string;
  client_secret_hash: string | null;
  client_name: string;
  client_uri: string | null;
  redirect_uris_json: string;
  grant_types_json: string;
  response_types_json: string;
  token_endpoint_auth_method: string;
  scope: string;
  is_recognized: number;
  created_at: string;
  last_used_at: string | null;
}

export interface OAuthAuthCodeRow {
  code_hash: string;
  client_id: string;
  user_id: string;
  workspace_id: string;
  redirect_uri: string;
  scope: string;
  resource: string | null;
  code_challenge: string;
  code_challenge_method: string;
  expires_at: string;
  consumed_at: string | null;
  created_at: string;
}

export interface OAuthTokenFamilyRow {
  family_id: string;
  client_id: string;
  user_id: string;
  workspace_id: string;
  scope: string;
  resource: string | null;
  created_at: string;
  last_used_at: string | null;
  revoked_at: string | null;
  revoked_reason: string | null;
}

export interface OAuthAccessTokenJoinRow {
  token_hash: string;
  family_id: string;
  client_id: string;
  client_name: string;
  user_id: string;
  email: string;
  role: 'owner' | 'member';
  workspace_id: string;
  namespace_id: string;
  scope: string;
  resource: string | null;
  expires_at: string;
  revoked_at: string | null;
  family_revoked_at: string | null;
  user_disabled_at: string | null;
  last_used_at: string | null;
}

export interface OAuthRefreshTokenRow {
  token_hash: string;
  family_id: string;
  parent_token_hash: string | null;
  replaced_by_hash: string | null;
  expires_at: string;
  consumed_at: string | null;
  revoked_at: string | null;
  created_at: string;
}

export interface ApiKeyRow {
  id: string;
  key_hash: string;
  key_prefix: string;
  label: string;
  user_id: string | null;
  workspace_id: string;
  scopes_json: string;
  is_bootstrap: number;
  expires_at: string | null;
  revoked_at: string | null;
  last_used_at: string | null;
  created_at: string;
}

export interface ApiKeyJoinRow extends ApiKeyRow {
  namespace_id: string;
  email: string | null;
  role: 'owner' | 'member' | null;
  user_disabled_at: string | null;
}

export interface AdminSessionJoinRow {
  session_hash: string;
  user_id: string;
  email: string;
  role: 'owner' | 'member';
  workspace_id: string;
  namespace_id: string;
  csrf_token: string;
  expires_at: string;
  revoked_at: string | null;
  last_used_at: string | null;
  user_disabled_at: string | null;
}

export interface McpSessionRow {
  session_id: string;
  workspace_id: string;
  namespace_id: string;
  user_id: string | null;
  auth_method: 'oauth' | 'api_key';
  credential_id: string;
  client_id: string | null;
  client_name: string | null;
  client_version: string | null;
  tool_profile: ToolProfile;
  protocol_version: string | null;
  request_count: number;
  created_at: string;
  last_seen_at: string;
  expires_at: string;
  revoked_at: string | null;
}

export interface ConnectedOAuthSummary {
  kind: 'oauth';
  id: string;
  client_id: string;
  client_name: string;
  user_email: string;
  scopes: string[];
  created_at: string;
  last_used_at: string | null;
  active_mcp_sessions: number;
}

export interface ConnectedApiKeySummary {
  kind: 'api_key';
  id: string;
  label: string;
  key_prefix: string;
  scopes: string[];
  is_bootstrap: boolean;
  created_at: string;
  last_used_at: string | null;
  expires_at: string | null;
  active_mcp_sessions: number;
}

export interface ConnectedMcpSessionSummary {
  kind: 'mcp_session';
  id: string;
  client_name: string;
  client_version: string | null;
  auth_method: 'oauth' | 'api_key';
  credential_id: string;
  tool_profile: ToolProfile;
  protocol_version: string | null;
  request_count: number;
  created_at: string;
  last_seen_at: string;
  expires_at: string;
}

export class AuthRepository {
  constructor(private readonly db: SqliteDatabase) {}

  public findWorkspaceByNamespace(namespaceId: string): WorkspaceRow | undefined {
    return this.db.get<WorkspaceRow>('SELECT * FROM workspaces WHERE namespace_id = ?', [namespaceId]);
  }

  public upsertWorkspace(row: WorkspaceRow): void {
    this.db.run(
      `INSERT INTO workspaces (id, namespace_id, name, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(namespace_id) DO NOTHING`,
      [row.id, row.namespace_id, row.name, row.created_at, row.updated_at]
    );
  }

  public findUserByEmail(email: string): UserRow | undefined {
    return this.db.get<UserRow>('SELECT * FROM users WHERE lower(email) = lower(?)', [email]);
  }

  public findUserById(id: string): UserRow | undefined {
    return this.db.get<UserRow>('SELECT * FROM users WHERE id = ?', [id]);
  }

  public insertUser(row: UserRow): void {
    this.db.run(
      `INSERT INTO users (id, email, password_hash, external_sub, workspace_id, role, disabled_at, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        row.id,
        row.email.toLowerCase(),
        row.password_hash,
        row.external_sub,
        row.workspace_id,
        row.role,
        row.disabled_at,
        row.created_at,
        row.updated_at,
      ]
    );
  }

  public updateUserPassword(userId: string, passwordHash: string, now: string): void {
    this.db.run('UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?', [
      passwordHash,
      now,
      userId,
    ]);
  }

  public insertOAuthClient(row: OAuthClientRow): void {
    this.db.run(
      `INSERT INTO oauth_clients (
        client_id, client_secret_hash, client_name, client_uri, redirect_uris_json,
        grant_types_json, response_types_json, token_endpoint_auth_method, scope,
        is_recognized, created_at, last_used_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        row.client_id,
        row.client_secret_hash,
        row.client_name,
        row.client_uri,
        row.redirect_uris_json,
        row.grant_types_json,
        row.response_types_json,
        row.token_endpoint_auth_method,
        row.scope,
        row.is_recognized,
        row.created_at,
        row.last_used_at,
      ]
    );
  }

  public findOAuthClient(clientId: string): OAuthClientRow | undefined {
    return this.db.get<OAuthClientRow>('SELECT * FROM oauth_clients WHERE client_id = ?', [clientId]);
  }

  public touchOAuthClient(clientId: string, now: string): void {
    this.db.run('UPDATE oauth_clients SET last_used_at = ? WHERE client_id = ?', [now, clientId]);
  }

  public insertAuthCode(row: OAuthAuthCodeRow): void {
    this.db.run(
      `INSERT INTO oauth_auth_codes (
        code_hash, client_id, user_id, workspace_id, redirect_uri, scope, resource,
        code_challenge, code_challenge_method, expires_at, consumed_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        row.code_hash,
        row.client_id,
        row.user_id,
        row.workspace_id,
        row.redirect_uri,
        row.scope,
        row.resource,
        row.code_challenge,
        row.code_challenge_method,
        row.expires_at,
        row.consumed_at,
        row.created_at,
      ]
    );
  }

  public findAuthCode(codeHash: string): OAuthAuthCodeRow | undefined {
    return this.db.get<OAuthAuthCodeRow>('SELECT * FROM oauth_auth_codes WHERE code_hash = ?', [codeHash]);
  }

  public markAuthCodeConsumed(codeHash: string, now: string): number {
    return this.db.run(
      'UPDATE oauth_auth_codes SET consumed_at = ? WHERE code_hash = ? AND consumed_at IS NULL',
      [now, codeHash]
    ).changes;
  }

  public insertTokenFamily(row: OAuthTokenFamilyRow): void {
    this.db.run(
      `INSERT INTO oauth_token_families (
        family_id, client_id, user_id, workspace_id, scope, resource,
        created_at, last_used_at, revoked_at, revoked_reason
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        row.family_id,
        row.client_id,
        row.user_id,
        row.workspace_id,
        row.scope,
        row.resource,
        row.created_at,
        row.last_used_at,
        row.revoked_at,
        row.revoked_reason,
      ]
    );
  }

  public findTokenFamily(familyId: string): OAuthTokenFamilyRow | undefined {
    return this.db.get<OAuthTokenFamilyRow>('SELECT * FROM oauth_token_families WHERE family_id = ?', [familyId]);
  }

  public insertAccessToken(row: {
    token_hash: string;
    family_id: string;
    client_id: string;
    user_id: string;
    workspace_id: string;
    scope: string;
    resource: string | null;
    expires_at: string;
    created_at: string;
  }): void {
    this.db.run(
      `INSERT INTO oauth_access_tokens (
        token_hash, family_id, client_id, user_id, workspace_id, scope, resource,
        expires_at, revoked_at, last_used_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?)`,
      [
        row.token_hash,
        row.family_id,
        row.client_id,
        row.user_id,
        row.workspace_id,
        row.scope,
        row.resource,
        row.expires_at,
        row.created_at,
      ]
    );
  }

  public findAccessTokenJoin(tokenHash: string): OAuthAccessTokenJoinRow | undefined {
    return this.db.get<OAuthAccessTokenJoinRow>(
      `SELECT a.token_hash, a.family_id, a.client_id, c.client_name,
              a.user_id, u.email, u.role, a.workspace_id, w.namespace_id,
              a.scope, a.resource, a.expires_at, a.revoked_at,
              f.revoked_at as family_revoked_at, u.disabled_at as user_disabled_at,
              a.last_used_at
       FROM oauth_access_tokens a
       INNER JOIN oauth_token_families f ON f.family_id = a.family_id
       INNER JOIN oauth_clients c ON c.client_id = a.client_id
       INNER JOIN users u ON u.id = a.user_id
       INNER JOIN workspaces w ON w.id = a.workspace_id
       WHERE a.token_hash = ?`,
      [tokenHash]
    );
  }

  public touchAccessTokenAndFamily(tokenHash: string, familyId: string, now: string): void {
    this.db.run('UPDATE oauth_access_tokens SET last_used_at = ? WHERE token_hash = ?', [now, tokenHash]);
    this.db.run('UPDATE oauth_token_families SET last_used_at = ? WHERE family_id = ?', [now, familyId]);
  }

  public insertRefreshToken(row: OAuthRefreshTokenRow): void {
    this.db.run(
      `INSERT INTO oauth_refresh_tokens (
        token_hash, family_id, parent_token_hash, replaced_by_hash,
        expires_at, consumed_at, revoked_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        row.token_hash,
        row.family_id,
        row.parent_token_hash,
        row.replaced_by_hash,
        row.expires_at,
        row.consumed_at,
        row.revoked_at,
        row.created_at,
      ]
    );
  }

  public findRefreshToken(tokenHash: string): OAuthRefreshTokenRow | undefined {
    return this.db.get<OAuthRefreshTokenRow>('SELECT * FROM oauth_refresh_tokens WHERE token_hash = ?', [
      tokenHash,
    ]);
  }

  public consumeRefreshToken(tokenHash: string, replacedByHash: string, now: string): number {
    return this.db.run(
      `UPDATE oauth_refresh_tokens
       SET consumed_at = ?, replaced_by_hash = ?
       WHERE token_hash = ? AND consumed_at IS NULL AND revoked_at IS NULL`,
      [now, replacedByHash, tokenHash]
    ).changes;
  }

  public revokeTokenFamily(familyId: string, reason: string, now: string): number {
    const changed = this.db.run(
      'UPDATE oauth_token_families SET revoked_at = ?, revoked_reason = ? WHERE family_id = ? AND revoked_at IS NULL',
      [now, reason, familyId]
    ).changes;
    this.db.run('UPDATE oauth_access_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL', [
      now,
      familyId,
    ]);
    this.db.run('UPDATE oauth_refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL', [
      now,
      familyId,
    ]);
    this.db.run(
      "UPDATE mcp_sessions SET revoked_at = ? WHERE auth_method = 'oauth' AND credential_id = ? AND revoked_at IS NULL",
      [now, familyId]
    );
    return changed;
  }

  public findFamilyIdByAnyTokenHash(tokenHash: string): string | undefined {
    const access = this.db.get<{ family_id: string }>(
      'SELECT family_id FROM oauth_access_tokens WHERE token_hash = ?',
      [tokenHash]
    );
    if (access) return access.family_id;
    const refresh = this.db.get<{ family_id: string }>(
      'SELECT family_id FROM oauth_refresh_tokens WHERE token_hash = ?',
      [tokenHash]
    );
    return refresh?.family_id;
  }

  public insertApiKey(row: ApiKeyRow): void {
    this.db.run(
      `INSERT INTO api_keys (
        id, key_hash, key_prefix, label, user_id, workspace_id, scopes_json,
        is_bootstrap, expires_at, revoked_at, last_used_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        row.id,
        row.key_hash,
        row.key_prefix,
        row.label,
        row.user_id,
        row.workspace_id,
        row.scopes_json,
        row.is_bootstrap,
        row.expires_at,
        row.revoked_at,
        row.last_used_at,
        row.created_at,
      ]
    );
  }

  public findApiKeyJoinByHash(keyHash: string): ApiKeyJoinRow | undefined {
    return this.db.get<ApiKeyJoinRow>(
      `SELECT k.*, w.namespace_id, u.email, u.role, u.disabled_at as user_disabled_at
       FROM api_keys k
       INNER JOIN workspaces w ON w.id = k.workspace_id
       LEFT JOIN users u ON u.id = k.user_id
       WHERE k.key_hash = ?`,
      [keyHash]
    );
  }

  public touchApiKey(keyId: string, now: string): void {
    this.db.run('UPDATE api_keys SET last_used_at = ? WHERE id = ?', [now, keyId]);
  }

  public revokeApiKey(keyId: string, workspaceId: string, now: string): number {
    const changed = this.db.run(
      'UPDATE api_keys SET revoked_at = ? WHERE id = ? AND workspace_id = ? AND revoked_at IS NULL',
      [now, keyId, workspaceId]
    ).changes;
    if (changed > 0) {
      this.db.run(
        "UPDATE mcp_sessions SET revoked_at = ? WHERE auth_method = 'api_key' AND credential_id = ? AND revoked_at IS NULL",
        [now, keyId]
      );
    }
    return changed;
  }

  public revokeBootstrapKeysExcept(workspaceId: string, keepHash: string, now: string): void {
    const stale = this.db.all<{ id: string }>(
      'SELECT id FROM api_keys WHERE workspace_id = ? AND is_bootstrap = 1 AND key_hash != ? AND revoked_at IS NULL',
      [workspaceId, keepHash]
    );
    for (const row of stale) {
      this.revokeApiKey(row.id, workspaceId, now);
    }
  }

  public insertAdminSession(row: {
    session_hash: string;
    user_id: string;
    workspace_id: string;
    csrf_token: string;
    expires_at: string;
    created_at: string;
  }): void {
    this.db.run(
      `INSERT INTO admin_sessions (session_hash, user_id, workspace_id, csrf_token, expires_at, revoked_at, last_used_at, created_at)
       VALUES (?, ?, ?, ?, ?, NULL, ?, ?)`,
      [row.session_hash, row.user_id, row.workspace_id, row.csrf_token, row.expires_at, row.created_at, row.created_at]
    );
  }

  public findAdminSessionJoin(sessionHash: string): AdminSessionJoinRow | undefined {
    return this.db.get<AdminSessionJoinRow>(
      `SELECT s.session_hash, s.user_id, u.email, u.role, s.workspace_id, w.namespace_id,
              s.csrf_token, s.expires_at, s.revoked_at, s.last_used_at, u.disabled_at as user_disabled_at
       FROM admin_sessions s
       INNER JOIN users u ON u.id = s.user_id
       INNER JOIN workspaces w ON w.id = s.workspace_id
       WHERE s.session_hash = ?`,
      [sessionHash]
    );
  }

  public touchAdminSession(sessionHash: string, now: string): void {
    this.db.run('UPDATE admin_sessions SET last_used_at = ? WHERE session_hash = ?', [now, sessionHash]);
  }

  public revokeAdminSession(sessionHash: string, now: string): void {
    this.db.run('UPDATE admin_sessions SET revoked_at = ? WHERE session_hash = ? AND revoked_at IS NULL', [
      now,
      sessionHash,
    ]);
  }

  public upsertMcpSession(row: McpSessionRow): void {
    this.db.run(
      `INSERT INTO mcp_sessions (
        session_id, workspace_id, namespace_id, user_id, auth_method, credential_id,
        client_id, client_name, client_version, tool_profile, protocol_version,
        request_count, created_at, last_seen_at, expires_at, revoked_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
      [
        row.session_id,
        row.workspace_id,
        row.namespace_id,
        row.user_id,
        row.auth_method,
        row.credential_id,
        row.client_id,
        row.client_name,
        row.client_version,
        row.tool_profile,
        row.protocol_version,
        row.request_count,
        row.created_at,
        row.last_seen_at,
        row.expires_at,
      ]
    );
  }

  public findMcpSession(sessionId: string): McpSessionRow | undefined {
    return this.db.get<McpSessionRow>('SELECT * FROM mcp_sessions WHERE session_id = ?', [sessionId]);
  }

  public touchMcpSession(sessionId: string, now: string, expiresAt: string): void {
    this.db.run(
      'UPDATE mcp_sessions SET last_seen_at = ?, expires_at = ?, request_count = request_count + 1 WHERE session_id = ?',
      [now, expiresAt, sessionId]
    );
  }

  public revokeMcpSession(sessionId: string, workspaceId: string, now: string): number {
    return this.db.run(
      'UPDATE mcp_sessions SET revoked_at = ? WHERE session_id = ? AND workspace_id = ? AND revoked_at IS NULL',
      [now, sessionId, workspaceId]
    ).changes;
  }

  public isCredentialActive(authMethod: 'oauth' | 'api_key', credentialId: string, nowIso: string): boolean {
    if (authMethod === 'oauth') {
      const f = this.db.get<{ revoked_at: string | null }>(
        'SELECT revoked_at FROM oauth_token_families WHERE family_id = ?',
        [credentialId]
      );
      return Boolean(f && f.revoked_at === null);
    }
    const k = this.db.get<{ revoked_at: string | null; expires_at: string | null }>(
      'SELECT revoked_at, expires_at FROM api_keys WHERE id = ?',
      [credentialId]
    );
    if (!k || k.revoked_at !== null) return false;
    if (k.expires_at && k.expires_at <= nowIso) return false;
    return true;
  }

  public listConnected(workspaceId: string, nowIso: string): {
    oauth_clients: ConnectedOAuthSummary[];
    api_keys: ConnectedApiKeySummary[];
    mcp_sessions: ConnectedMcpSessionSummary[];
  } {
    const mcpRows = this.db.all<McpSessionRow>(
      `SELECT * FROM mcp_sessions
       WHERE workspace_id = ? AND revoked_at IS NULL AND expires_at > ?
       ORDER BY last_seen_at DESC`,
      [workspaceId, nowIso]
    );
    const activeCountByCred = new Map<string, number>();
    for (const m of mcpRows) {
      const k = `${m.auth_method}:${m.credential_id}`;
      activeCountByCred.set(k, (activeCountByCred.get(k) ?? 0) + 1);
    }

    const oauthRows = this.db.all<{
      family_id: string;
      client_id: string;
      client_name: string;
      email: string;
      scope: string;
      created_at: string;
      last_used_at: string | null;
    }>(
      `SELECT f.family_id, f.client_id, c.client_name, u.email, f.scope, f.created_at, f.last_used_at
       FROM oauth_token_families f
       INNER JOIN oauth_clients c ON c.client_id = f.client_id
       INNER JOIN users u ON u.id = f.user_id
       WHERE f.workspace_id = ? AND f.revoked_at IS NULL
       ORDER BY COALESCE(f.last_used_at, f.created_at) DESC`,
      [workspaceId]
    );

    const keyRows = this.db.all<ApiKeyRow>(
      `SELECT * FROM api_keys
       WHERE workspace_id = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)
       ORDER BY COALESCE(last_used_at, created_at) DESC`,
      [workspaceId, nowIso]
    );

    return {
      oauth_clients: oauthRows.map((r) => ({
        kind: 'oauth',
        id: r.family_id,
        client_id: r.client_id,
        client_name: r.client_name,
        user_email: r.email,
        scopes: r.scope.split(/\s+/).filter(Boolean),
        created_at: r.created_at,
        last_used_at: r.last_used_at,
        active_mcp_sessions: activeCountByCred.get(`oauth:${r.family_id}`) ?? 0,
      })),
      api_keys: keyRows.map((k) => {
        let scopes: string[] = [];
        try {
          scopes = JSON.parse(k.scopes_json) as string[];
        } catch {
          scopes = [];
        }
        return {
          kind: 'api_key',
          id: k.id,
          label: k.label,
          key_prefix: k.key_prefix,
          scopes,
          is_bootstrap: k.is_bootstrap === 1,
          created_at: k.created_at,
          last_used_at: k.last_used_at,
          expires_at: k.expires_at,
          active_mcp_sessions: activeCountByCred.get(`api_key:${k.id}`) ?? 0,
        };
      }),
      mcp_sessions: mcpRows.map((m) => ({
        kind: 'mcp_session',
        id: m.session_id,
        client_name: m.client_name || 'MCP Client',
        client_version: m.client_version,
        auth_method: m.auth_method,
        credential_id: m.credential_id,
        tool_profile: m.tool_profile,
        protocol_version: m.protocol_version,
        request_count: Number(m.request_count),
        created_at: m.created_at,
        last_seen_at: m.last_seen_at,
        expires_at: m.expires_at,
      })),
    };
  }

  public pruneExpired(nowIso: string): void {
    this.db.run('DELETE FROM oauth_auth_codes WHERE expires_at < ?', [nowIso]);
    this.db.run('DELETE FROM admin_sessions WHERE expires_at < ? OR revoked_at IS NOT NULL', [nowIso]);
    this.db.run('DELETE FROM oauth_access_tokens WHERE expires_at < ?', [nowIso]);
    this.db.run('DELETE FROM mcp_sessions WHERE expires_at < ?', [nowIso]);
  }
}
