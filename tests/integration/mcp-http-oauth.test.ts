import * as assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { test } from 'node:test';
import * as vm from 'node:vm';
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
    // 1. Health, Connect Portal UI, strict CSP & /connect.js asset
    const healthz = await fetch(`${started.url}/healthz`);
    assert.equal(healthz.status, 200);
    const portal = await fetch(`${started.url}/connect`);
    assert.equal(portal.status, 200);
    const portalCsp = portal.headers.get('content-security-policy') ?? '';
    assert.ok(portalCsp.includes("script-src 'self'"), `Expected script-src 'self', got: ${portalCsp}`);
    assert.ok(!portalCsp.includes("script-src 'unsafe-inline'"), 'Must not rely on unsafe-inline scripts');

    const portalHtml = await portal.text();
    assert.ok(portalHtml.includes('Connected now'));
    assert.ok(portalHtml.includes('Need a key instead?'));
    assert.ok(portalHtml.includes('Core · 8 tools'));
    assert.ok(portalHtml.includes('Standard · 14 tools'));
    assert.ok(portalHtml.includes('Full · 32 tools'));
    assert.ok(portalHtml.includes('?profile=core'));
    assert.ok(portalHtml.includes('?profile=standard'));
    assert.ok(portalHtml.includes('?profile=full'));
    assert.ok(portalHtml.includes('<script src="/connect.js" defer></script>'));
    assert.ok(!/<script(?![^>]*\bsrc=)/i.test(portalHtml), 'Portal HTML must have zero inline <script> blocks');
    assert.ok(!/<input[^>]*id="loginEmail"[^>]*disabled/i.test(portalHtml), 'Email input must not be disabled');
    assert.ok(!/<input[^>]*id="loginPassword"[^>]*disabled/i.test(portalHtml), 'Password input must not be disabled');

    const jsRes = await fetch(`${started.url}/connect.js`);
    assert.equal(jsRes.status, 200);
    assert.ok((jsRes.headers.get('content-type') ?? '').includes('javascript'));
    const jsBody = await jsRes.text();
    // Parse with vm.Script to catch any JavaScript syntax error (like escaped-quote bugs)
    assert.doesNotThrow(() => new vm.Script(jsBody, { filename: 'connect.js' }));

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

    // 4. DCR -> Authorize GET CSP check -> Consent POST -> Token exchange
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

    const consentGet = await fetch(
      `${started.url}/oauth/authorize?client_id=${encodeURIComponent(client.client_id)}&redirect_uri=${encodeURIComponent('https://claude.ai/api/mcp/auth_callback')}&response_type=code&scope=${encodeURIComponent('pcm:read pcm:write offline_access')}&state=xyz123&code_challenge=${encodeURIComponent(challenge)}&code_challenge_method=S256&resource=${encodeURIComponent('http://127.0.0.1:8080/api/mcp')}`
    );
    assert.equal(consentGet.status, 200);
    const authCsp = consentGet.headers.get('content-security-policy') ?? '';
    assert.ok(authCsp.includes("script-src 'none'"), `Expected script-src 'none' on consent page, got: ${authCsp}`);
    for (const host of [
      'https://claude.ai',
      'https://grok.com',
      'https://gemini.google.com',
      'https://chatgpt.com',
      'https://antigravity.google',
      'https://antigravity.google.com',
    ]) {
      assert.ok(authCsp.includes(host), `OAuth form-action CSP must include ${host}`);
    }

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

    // 6. Initialize MCP session over Streamable HTTP (OAuth Bearer) with ?profile=standard
    const init = await postRpc(
      `${started.url}/api/mcp?profile=standard`,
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

    // 7. Create a project and task inside this standard-profile MCP session, then assign via task_update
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
          arguments: { title: 'Verify wake', confirmed_specification: 'Survive sleep' },
        },
      },
      tokens.access_token,
      persistedSessionId
    );
    assert.equal(taskRes.status, 200);
    const taskPayload = JSON.parse(taskRes.json.result.content[0].text).data;
    assert.equal(taskPayload.auto_created_project, true);
    assert.ok(taskPayload.project_id);
    assert.notEqual(taskPayload.project_id, projId);
    const taskId = taskPayload.entity.id;

    const assignRes = await postRpc(
      `${started.url}/api/mcp`,
      {
        jsonrpc: '2.0',
        id: 31,
        method: 'tools/call',
        params: { name: 'pcm_task_update', arguments: { id: taskId, expected_version: 1, project_id: projId } },
      },
      tokens.access_token,
      persistedSessionId
    );
    assert.equal(assignRes.status, 200);
    assert.equal(JSON.parse(assignRes.json.result.content[0].text).data.entity.project_id, projId);

    // 8. Concurrent optimistic-locked writes: exactly one succeeds, one returns VERSION_CONFLICT
    const [w1, w2] = await Promise.all([
      postRpc(
        `${started.url}/api/mcp`,
        { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'pcm_task_update', arguments: { id: taskId, expected_version: 2, title: 'Writer A' } } },
        tokens.access_token,
        persistedSessionId
      ),
      postRpc(
        `${started.url}/api/mcp`,
        { jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'pcm_task_update', arguments: { id: taskId, expected_version: 2, title: 'Writer B' } } },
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
    // Without ?profile=, it must retain its persisted 'standard' profile (14 tools).
    const afterWakeList = await postRpc(
      `${started.url}/api/mcp`,
      { jsonrpc: '2.0', id: 60, method: 'tools/list', params: {} },
      tokens.access_token,
      persistedSessionId
    );
    assert.equal(afterWakeList.status, 200);
    assert.equal(afterWakeList.json.result.tools.length, 14, 'Persisted standard profile must survive restart');

    // Override per-request to ?profile=full to fetch project
    const afterWake = await postRpc(
      `${started.url}/api/mcp?profile=full`,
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
    assert.deepEqual(resumedData.data.task_ids, [taskId]);

    // 9b. Smoke-test pcm_project_merge and two-phase pcm_project_batch_update over HTTP (standard profile)
    const mergeSrcRes = await postRpc(
      `${started.url}/api/mcp`,
      {
        jsonrpc: '2.0',
        id: 61,
        method: 'tools/call',
        params: { name: 'pcm_project_create', arguments: { name: 'HTTP Merge Source', objectives: ['obj-merge'] } },
      },
      tokens.access_token,
      persistedSessionId
    );
    const mergeSrcId = JSON.parse(mergeSrcRes.json.result.content[0].text).data.entity.id;
    const mergeRes = await postRpc(
      `${started.url}/api/mcp`,
      {
        jsonrpc: '2.0',
        id: 62,
        method: 'tools/call',
        params: {
          name: 'pcm_project_merge',
          arguments: {
            source_project_id: mergeSrcId,
            target_project_id: projId,
            expected_source_version: 1,
            expected_target_version: 1,
          },
        },
      },
      tokens.access_token,
      persistedSessionId
    );
    const mergeData = JSON.parse(mergeRes.json.result.content[0].text);
    assert.equal(mergeData.ok, true);
    assert.equal(mergeData.data.entity.source_project.merged_into_project_id, projId);

    const planRes = await postRpc(
      `${started.url}/api/mcp`,
      {
        jsonrpc: '2.0',
        id: 63,
        method: 'tools/call',
        params: {
          name: 'pcm_project_batch_update',
          arguments: {
            mode: 'plan',
            project_id: projId,
            project_update: { expected_version: 2, description: 'Batch updated via HTTP' },
            task_updates: [{ id: taskId, expected_version: 3, priority: 'high' }],
          },
        },
      },
      tokens.access_token,
      persistedSessionId
    );
    const planData = JSON.parse(planRes.json.result.content[0].text);
    assert.equal(planData.ok, true);
    assert.equal(planData.data.can_apply, true);
    assert.ok(planData.data.approval_token);

    const applyRes = await postRpc(
      `${started.url}/api/mcp`,
      {
        jsonrpc: '2.0',
        id: 64,
        method: 'tools/call',
        params: {
          name: 'pcm_project_batch_update',
          arguments: {
            mode: 'apply',
            project_id: projId,
            approval_token: planData.data.approval_token,
          },
        },
      },
      tokens.access_token,
      persistedSessionId
    );
    const applyData = JSON.parse(applyRes.json.result.content[0].text);
    assert.equal(applyData.ok, true);
    assert.equal(applyData.data.updated_entities.length, 2);

    // 10. Core/Standard/Full query overrides; API key fallback works
    const coreList = await postRpc(
      `${started.url}/api/mcp?profile=core`,
      { jsonrpc: '2.0', id: 7, method: 'tools/list', params: {} },
      bootstrapApiKey
    );
    assert.equal(coreList.status, 200);
    assert.equal(coreList.json.result.tools.length, 8);

    const standardList = await postRpc(
      `${started.url}/api/mcp?profile=standard`,
      { jsonrpc: '2.0', id: 71, method: 'tools/list', params: {} },
      bootstrapApiKey
    );
    assert.equal(standardList.status, 200);
    assert.equal(standardList.json.result.tools.length, 14);

    const fullList = await postRpc(
      `${started.url}/api/mcp?profile=full`,
      { jsonrpc: '2.0', id: 8, method: 'tools/list', params: {} },
      bootstrapApiKey
    );
    assert.equal(fullList.json.result.tools.length, 32);

    // 11. Admin session listing & revocation immediately invalidates OAuth token AND MCP session
    const sessionsRes = await fetch(`${started.url}/api/admin/sessions`, {
      headers: { Authorization: `Bearer ${bootstrapApiKey}` },
    });
    assert.equal(sessionsRes.status, 200);
    const sessions = (await sessionsRes.json()) as any;
    assert.ok(sessions.oauth_clients.length >= 1);
    assert.ok(sessions.mcp_sessions.some((s: any) => s.id === persistedSessionId && s.tool_profile === 'standard'));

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

test('PCM_EXTRA_TOOLS and PCM_DISABLED_TOOLS apply over HTTP and reflect accurate counts on /connect', async () => {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'pcm-http-overrides-'));
  const apiKey = 'pcm_live_override_test_key_1234567890abcd';
  const runtime = createPcmHttpServer({
    dataDir: tempRoot,
    port: 0,
    host: '127.0.0.1',
    publicUrl: 'http://127.0.0.1:8080',
    allowedHosts: ['127.0.0.1', 'localhost'],
    adminPassword: 'OverrideTestPassword!123',
    bootstrapApiKey: apiKey,
    toolProfile: 'core',
    extraTools: ['pcm_project_create', 'pcm_memory_update'],
    disabledTools: ['pcm_memory_update', 'pcm_memory_forget'],
    logLevel: 'silent',
  });
  const started = await runtime.listen();
  try {
    // core (8) + pcm_project_create - (pcm_memory_update already excluded) = 9
    const coreRes = await postRpc(
      `${started.url}/api/mcp`,
      { jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} },
      apiKey
    );
    assert.equal(coreRes.status, 200);
    const coreNames = coreRes.json.result.tools.map((t: any) => t.name);
    assert.equal(coreNames.length, 9);
    assert.ok(coreNames.includes('pcm_project_create'));
    assert.ok(!coreNames.includes('pcm_memory_update'));

    // standard (14) - pcm_memory_update - pcm_memory_forget = 12
    const stdRes = await postRpc(
      `${started.url}/api/mcp?profile=standard`,
      { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} },
      apiKey
    );
    assert.equal(stdRes.json.result.tools.length, 12);

    // /connect pills show live overridden counts (9, 12, 30)
    const html = await (await fetch(`${started.url}/connect`)).text();
    assert.ok(html.includes('Core · 9 tools'));
    assert.ok(html.includes('Standard · 12 tools'));
    assert.ok(html.includes('Full · 30 tools'));
  } finally {
    await runtime.close();
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
});
