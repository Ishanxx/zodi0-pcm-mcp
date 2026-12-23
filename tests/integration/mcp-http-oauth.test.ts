import * as assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { test } from 'node:test';
import { createPcmHttpServer } from '../../src/http/app.js';

async function postRpc(
  url: string,
  body: Record<string, unknown>,
  token: string,
  sessionId?: string
): Promise<{ status: number; sessionId: string | null; json: any }> {
  const res = await fetch(url, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      ...(sessionId ? { 'Mcp-Session-Id': sessionId } : {}),
    },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  return {
    status: res.status,
    sessionId: res.headers.get('mcp-session-id'),
    json: text ? JSON.parse(text) : null,
  };
}

test('Full HTTP + OAuth 2.1 (offline_access) + API key + Railway sleep/wake Mcp-Session-Id rehydration + profile override + session revocation', async () => {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'pcm-http-e2e-'));
  const adminPassword = 'StrongTestPassword!98765';
  const bootstrapApiKey = 'pcm_live_e2e_bootstrap_key_1234567890abcdef';

  const makeServer = () =>
    createPcmHttpServer({
      dataDir: path.join(tempRoot, 'data'),
      artifactRoot: path.join(tempRoot, 'artifacts'),
      exportDir: path.join(tempRoot, 'exports'),
      port: 0,
      host: '127.0.0.1',
      publicUrl: 'http://127.0.0.1:8080',
      allowedHosts: ['127.0.0.1', 'localhost'],
      adminEmail: 'owner@local.pcm',
      adminPassword,
      bootstrapApiKey,
      toolProfile: 'full',
      logLevel: 'silent',
    });

  let runtime = makeServer();
  let started = await runtime.listen();
  try {
    // 1. Health & Connect Portal UI
    const healthz = await fetch(`${started.url}/healthz`);
    assert.equal(healthz.status, 200);
    const portal = await fetch(`${started.url}/connect`);
    assert.equal(portal.status, 200);
    const portalHtml = await portal.text();
    assert.ok(portalHtml.includes('Connected now'));
    assert.ok(portalHtml.includes('Need a key instead?'));
    assert.ok(portalHtml.includes('Core · 8 tools'));

    // 2. Unauthenticated POST /api/mcp -> 401 + WWW-Authenticate resource_metadata
    const unauth = await fetch(`${started.url}/api/mcp`, { method: 'POST', body: '{}' });
    assert.equal(unauth.status, 401);
    const wwwAuth = unauth.headers.get('www-authenticate') ?? '';
    assert.ok(wwwAuth.includes('resource_metadata='));
    assert.ok(wwwAuth.includes('/.well-known/oauth-protected-resource/api/mcp'));

    // 3. Discovery Metadata (RFC 9728 + RFC 8414 with offline_access & S256 only)
    const prm = (await (await fetch(`${started.url}/.well-known/oauth-protected-resource/api/mcp`)).json()) as any;
    assert.ok(prm.scopes_supported.includes('offline_access'));
    const asm = (await (await fetch(`${started.url}/.well-known/oauth-authorization-server`)).json()) as any;
    assert.ok(asm.scopes_supported.includes('offline_access'));
    assert.deepEqual(asm.code_challenge_methods_supported, ['S256']);

    // 4. DCR -> Authorize (PKCE S256) -> Consent POST -> Token exchange
    const dcrRes = await fetch(`${started.url}/oauth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_name: 'Claude E2E Test',
        redirect_uris: ['https://claude.ai/api/mcp/auth_callback'],
      }),
    });
    assert.equal(dcrRes.status, 201);
    const client = (await dcrRes.json()) as { client_id: string };

    const verifier = crypto.randomBytes(32).toString('base64url');
    const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');

    const consentPost = await fetch(`${started.url}/oauth/authorize`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: client.client_id,
        redirect_uri: 'https://claude.ai/api/mcp/auth_callback',
        response_type: 'code',
        scope: 'pcm:read pcm:write offline_access',
        state: 'xyz123',
        code_challenge: challenge,
        code_challenge_method: 'S256',
        resource: 'http://127.0.0.1:8080/api/mcp',
        email: 'owner@local.pcm',
        password: adminPassword,
        decision: 'approve',
      }),
    });
    assert.equal(consentPost.status, 302);
    const loc = new URL(consentPost.headers.get('location')!);
    assert.equal(loc.searchParams.get('state'), 'xyz123');
    assert.equal(loc.searchParams.get('iss'), 'http://127.0.0.1:8080');
    const code = loc.searchParams.get('code')!;
    assert.ok(code);

    const tokRes = await fetch(`${started.url}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        client_id: client.client_id,
        redirect_uri: 'https://claude.ai/api/mcp/auth_callback',
        code_verifier: verifier,
      }),
    });
    assert.equal(tokRes.status, 200);
    const tokens = (await tokRes.json()) as { access_token: string; refresh_token?: string };
    assert.ok(tokens.access_token);
    assert.ok(tokens.refresh_token, 'offline_access must issue a refresh_token');

    // 5. GET /api/mcp returns 405 cleanly (Railway Serverless sleep friendly)
    const getRes = await fetch(`${started.url}/api/mcp`, {
      method: 'GET',
      headers: { Authorization: `Bearer ${tokens.access_token}` },
    });
    assert.equal(getRes.status, 405);

    // 6. Initialize MCP session over Streamable HTTP (OAuth Bearer)
    const init = await postRpc(
      `${started.url}/api/mcp`,
      {
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'claude-e2e', version: '1.0' } },
      },
      tokens.access_token
    );
    assert.equal(init.status, 200);
    assert.ok(init.sessionId, 'Server must persist and return Mcp-Session-Id');
    const persistedSessionId = init.sessionId!;

    // 7. Create a project and task inside this MCP session
    const projRes = await postRpc(
      `${started.url}/api/mcp`,
      {
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: { name: 'pcm_project_create', arguments: { name: 'Sleep Survival Project' } },
      },
      tokens.access_token,
      persistedSessionId
    );
    assert.equal(projRes.status, 200);
    const projId = JSON.parse(projRes.json.result.content[0].text).data.entity.id;

    const taskRes = await postRpc(
      `${started.url}/api/mcp`,
      {
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: {
          name: 'pcm_task_create',
          arguments: { project_id: projId, title: 'Verify wake', confirmed_specification: 'Survive sleep' },
        },
      },
      tokens.access_token,
      persistedSessionId
    );
    assert.equal(taskRes.status, 200);
    const taskId = JSON.parse(taskRes.json.result.content[0].text).data.entity.id;

    // 8. Concurrent optimistic-locked writes: exactly one succeeds, one returns VERSION_CONFLICT
    const [w1, w2] = await Promise.all([
      postRpc(
        `${started.url}/api/mcp`,
        { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'pcm_task_update', arguments: { id: taskId, expected_version: 1, title: 'Writer A' } } },
        tokens.access_token,
        persistedSessionId
      ),
      postRpc(
        `${started.url}/api/mcp`,
        { jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'pcm_task_update', arguments: { id: taskId, expected_version: 1, title: 'Writer B' } } },
        tokens.access_token,
        persistedSessionId
      ),
    ]);
    const r1 = JSON.parse(w1.json.result.content[0].text);
    const r2 = JSON.parse(w2.json.result.content[0].text);
    const statuses = [r1.ok, r2.ok].sort();
    assert.deepEqual(statuses, [false, true], 'Exactly one concurrent writer must win');
    const loser = r1.ok ? r2 : r1;
    assert.equal(loser.error.code, 'VERSION_CONFLICT');

    // 9. SIMULATE RAILWAY SLEEP / RESTART MID-MCP-SESSION (destroy server & empty RAM!)
    await runtime.close();
    runtime = makeServer();
    started = await runtime.listen();

    // Reuse the EXACT same Mcp-Session-Id from before restart WITHOUT re-initializing!
    const afterWake = await postRpc(
      `${started.url}/api/mcp`,
      {
        jsonrpc: '2.0',
        id: 6,
        method: 'tools/call',
        params: { name: 'pcm_project_get', arguments: { id: projId } },
      },
      tokens.access_token,
      persistedSessionId
    );
    assert.equal(afterWake.status, 200, 'Rehydrated Mcp-Session-Id must NOT return 404 after restart');
    assert.equal(afterWake.sessionId, persistedSessionId);
    const resumedData = JSON.parse(afterWake.json.result.content[0].text);
    assert.equal(resumedData.ok, true);
    assert.equal(resumedData.data.name, 'Sleep Survival Project');

    // 10. Core profile query override exposes only 8 tools; API key fallback works
    const coreList = await postRpc(
      `${started.url}/api/mcp?profile=core`,
      { jsonrpc: '2.0', id: 7, method: 'tools/list', params: {} },
      bootstrapApiKey
    );
    assert.equal(coreList.status, 200);
    assert.equal(coreList.json.result.tools.length, 8);

    const fullList = await postRpc(
      `${started.url}/api/mcp?profile=full`,
      { jsonrpc: '2.0', id: 8, method: 'tools/list', params: {} },
      bootstrapApiKey
    );
    assert.equal(fullList.json.result.tools.length, 30);

    // 11. Admin session listing & revocation immediately invalidates OAuth token AND MCP session
    const sessionsRes = await fetch(`${started.url}/api/admin/sessions`, {
      headers: { Authorization: `Bearer ${bootstrapApiKey}` },
    });
    assert.equal(sessionsRes.status, 200);
    const sessions = (await sessionsRes.json()) as any;
    assert.ok(sessions.oauth_clients.length >= 1);
    assert.ok(sessions.mcp_sessions.some((s: any) => s.id === persistedSessionId));

    const familyId = sessions.oauth_clients[0].id;
    const revokeRes = await fetch(`${started.url}/api/admin/sessions/oauth/${encodeURIComponent(familyId)}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${bootstrapApiKey}` },
    });
    assert.equal(revokeRes.status, 200);

    const rejected = await postRpc(
      `${started.url}/api/mcp`,
      { jsonrpc: '2.0', id: 9, method: 'tools/list', params: {} },
      tokens.access_token,
      persistedSessionId
    );
    assert.equal(rejected.status, 401);
  } finally {
    await runtime.close();
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
});
