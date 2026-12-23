import * as assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { test } from 'node:test';
import { loadConfig } from '../../src/config.js';
import { PcmError } from '../../src/domain/errors.js';
import { createPcmHttpServer } from '../../src/http/app.js';
import { validateRedirectUri } from '../../src/services/auth-service.js';
import { SYNTHETIC_FIXTURES, createIsolatedTestEnv } from '../fixtures/synthetic-fixtures.js';

function expectErrorCode(fn: () => unknown, expectedCode: string): void {
  try {
    fn();
  } catch (err) {
    assert.ok(err instanceof PcmError, `Expected PcmError, got ${String(err)}`);
    assert.equal(err.code, expectedCode, `Expected ${expectedCode}, got ${err.code}: ${err.message}`);
    return;
  }
  assert.fail(`Expected PcmError(${expectedCode})`);
}

test('Rejects caller namespace spoofing with NAMESPACE_MISMATCH and closes cross-tenant ID enumeration oracle with NOT_FOUND', () => {
  const env = createIsolatedTestEnv('tenant_a');
  try {
    expectErrorCode(() => env.service.projectCreate({ name: 'Spoof', namespace: 'tenant_b' }), 'NAMESPACE_MISMATCH');
    expectErrorCode(() => env.service.taskList({ namespace_id: 'tenant_b' }), 'NAMESPACE_MISMATCH');

    env.db.run(
      `INSERT INTO projects (
        id, namespace_id, name, objectives_json, constraints_json, status, version, created_at, updated_at
      ) VALUES ('proj_tenant_b', 'tenant_b', 'B Secret', '[]', '[]', 'active', 1, ?, ?)`,
      [new Date().toISOString(), new Date().toISOString()]
    );

    // Must return NOT_FOUND (identical to nonexistent ID) — never leak existence via NAMESPACE_MISMATCH!
    expectErrorCode(() => env.service.projectGet({ id: 'proj_tenant_b' }), 'NOT_FOUND');
    expectErrorCode(() => env.service.projectGet({ id: 'proj_does_not_exist' }), 'NOT_FOUND');
  } finally {
    env.cleanup();
  }
});

test('Rejects artifact traversal, file:// URIs, encoded %2e%2e URIs, and symlink escapes without leaking target path', () => {
  const env = createIsolatedTestEnv('sec_paths');
  try {
    const proj = env.service.projectCreate(SYNTHETIC_FIXTURES.projectAlpha).entity;
    for (const badRef of [
      '../outside.txt',
      'reports/../../secret.db',
      '/etc/passwd',
      'file:///etc/hosts',
      'https://example.com/%2e%2e/secret',
    ]) {
      expectErrorCode(
        () => env.service.artifactRegister({ project_id: proj.id, name: 'Bad', type: 'r', relative_path_or_external_reference: badRef }),
        'PATH_NOT_ALLOWED'
      );
    }

    const outsideFile = path.join(env.tempRoot, 'outside-secret.txt');
    fs.writeFileSync(outsideFile, 'secret', 'utf8');
    fs.symlinkSync(outsideFile, path.join(env.config.artifactRoot, 'escape-link.txt'));
    try {
      env.service.artifactRegister({ project_id: proj.id, name: 'Symlink', type: 'r', relative_path_or_external_reference: 'escape-link.txt' });
      assert.fail('Expected PATH_NOT_ALLOWED');
    } catch (err) {
      assert.ok(err instanceof PcmError && err.code === 'PATH_NOT_ALLOWED');
      assert.equal(err.details?.symlink_target, undefined, 'Must not disclose external symlink target path');
    }
  } finally {
    env.cleanup();
  }
});

test('Rejects expanded secret patterns (JWT, pcm_live_, refresh_token, cookie keys) and unapproved profile fields', () => {
  const env = createIsolatedTestEnv('sec_secrets');
  try {
    expectErrorCode(() => env.service.profileUpdate({ expected_version: 1, disable_safety_checks: true }), 'INVALID_INPUT');
    expectErrorCode(
      () => env.service.memoryCreate({ content: 'Key sk-1234567890abcdef1234567890abcdef', type: 'working_note', scope: 'user' }),
      'INVALID_INPUT'
    );
    expectErrorCode(
      () => env.service.memoryCreate({ content: 'Key pcm_live_abcdefghijklmnopqrstuvwxyz123456', type: 'working_note', scope: 'user' }),
      'INVALID_INPUT'
    );
    expectErrorCode(
      () => env.service.memoryCreate({ content: 'JWT eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF1234567890', type: 'working_note', scope: 'user' }),
      'INVALID_INPUT'
    );
    expectErrorCode(
      () => env.service.memoryCreate({ content: 'safe', type: 'working_note', scope: 'user', provenance: { refresh_token: 'xyz' } as any }),
      'INVALID_INPUT'
    );
  } finally {
    env.cleanup();
  }
});

test('OAuth redirect URI validator rejects non-HTTPS non-loopback, fragments, and tags unknown hosts unrecognized', () => {
  assert.equal(validateRedirectUri('https://claude.ai/api/mcp/auth_callback').isRecognized, true);
  assert.equal(validateRedirectUri('https://chatgpt.com/connector_platform_oauth_redirect').isRecognized, true);
  assert.equal(validateRedirectUri('https://grok.com/callback').isRecognized, true);
  assert.equal(validateRedirectUri('https://gemini.google.com/callback').isRecognized, true);
  assert.equal(validateRedirectUri('https://antigravity.google/callback').isRecognized, true);
  assert.equal(validateRedirectUri('https://antigravity.google.com/callback').isRecognized, true);
  assert.equal(validateRedirectUri('http://127.0.0.1:43210/callback').isRecognized, true);
  assert.equal(validateRedirectUri('https://evil-custom-app.example/cb').isRecognized, false);
  expectErrorCode(() => validateRedirectUri('http://evil.example/cb'), 'INVALID_INPUT');
  expectErrorCode(() => validateRedirectUri('https://claude.ai/cb#frag'), 'INVALID_INPUT');
});

test('HTTP server rejects disallowed Host (DNS rebinding), disallowed Origin, PKCE plain, oversized body (413), and rate limit (429)', async () => {
  const tempRoot = fs.mkdtempSync(path.join(process.env.TMPDIR ?? '/tmp', 'pcm-sec-http-'));
  const runtime = createPcmHttpServer({
    dataDir: tempRoot,
    port: 0,
    publicUrl: 'http://127.0.0.1:8080',
    allowedHosts: ['127.0.0.1', 'localhost'],
    allowedOrigins: ['https://claude.ai'],
    adminPassword: 'super-strong-test-password-123',
    bootstrapApiKey: 'pcm_live_sec_test_key_1234567890abcdef',
    maxBodyBytes: 2048,
    rateLimitPerMinute: 6,
    oauthRateLimitPerMinute: 5,
    logLevel: 'silent',
  });
  const started = await runtime.listen();
  try {
    // 1. DNS rebinding Host header -> 403
    const rebindStatus = await new Promise<number>((resolve, reject) => {
      import('node:http').then((http) => {
        const req = http.request(
          { hostname: '127.0.0.1', port: started.port, path: '/connect', method: 'GET', headers: { Host: 'attacker.evil' } },
          (res) => { res.resume(); resolve(res.statusCode ?? 0); }
        );
        req.on('error', reject);
        req.end();
      });
    });
    assert.equal(rebindStatus, 403);

    // 2. Disallowed Origin -> 403
    const badOrigin = await fetch(`${started.url}/api/mcp`, {
      method: 'POST',
      headers: {
        Origin: 'https://evil.attacker',
        Authorization: 'Bearer pcm_live_sec_test_key_1234567890abcdef',
        'Content-Type': 'application/json',
      },
      body: '{}',
    });
    assert.equal(badOrigin.status, 403);

    // 3. PKCE plain downgrade rejected -> 400
    const reg = await fetch(`${started.url}/oauth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ client_name: 'BadPKCE', redirect_uris: ['https://claude.ai/api/mcp/auth_callback'] }),
    });
    const client = (await reg.json()) as { client_id: string };
    const plainAuth = await fetch(
      `${started.url}/oauth/authorize?client_id=${encodeURIComponent(client.client_id)}&redirect_uri=${encodeURIComponent('https://claude.ai/api/mcp/auth_callback')}&response_type=code&code_challenge=${'a'.repeat(43)}&code_challenge_method=plain`
    );
    assert.equal(plainAuth.status, 400);

    // 4. Oversized body -> 413
    const bigRes = await fetch(`${started.url}/api/mcp`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer pcm_live_sec_test_key_1234567890abcdef',
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping', params: { pad: 'x'.repeat(4000) } }),
    });
    assert.equal(bigRes.status, 413);

    // 5. Rate limiter triggers 429
    let hit429 = false;
    for (let i = 0; i < 10; i++) {
      const r = await fetch(`${started.url}/connect`);
      if (r.status === 429) { hit429 = true; break; }
    }
    assert.equal(hit429, true, 'Expected 429 rate limit response');
  } finally {
    await runtime.close();
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
});

test('OAuth refresh token reuse revokes the entire token family immediately', async () => {
  const tempRoot = fs.mkdtempSync(path.join(process.env.TMPDIR ?? '/tmp', 'pcm-sec-rt-'));
  const cfg = loadConfig({
    dataDir: tempRoot,
    transport: 'http',
    publicUrl: 'https://pcm.example.com',
    adminPassword: 'strong-test-password-1234',
    logLevel: 'silent',
  });
  const runtime = createPcmHttpServer(cfg);
  try {
    const client = runtime.authService.registerOAuthClient({
      client_name: 'Reuse Test',
      redirect_uris: ['https://claude.ai/api/mcp/auth_callback'],
    });
    const verifier = crypto.randomBytes(32).toString('base64url');
    const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
    const user = runtime.authService.authenticateLocalUser(cfg.adminEmail, cfg.adminPassword!)!;
    const code = runtime.authService.issueAuthorizationCode({
      clientId: String(client.client_id),
      user,
      redirectUri: 'https://claude.ai/api/mcp/auth_callback',
      scopes: ['pcm:read', 'pcm:write', 'offline_access'],
      resource: 'https://pcm.example.com/api/mcp',
      codeChallenge: challenge,
      codeChallengeMethod: 'S256',
    });

    const tok1 = runtime.authService.exchangeAuthorizationCode({
      code,
      clientId: String(client.client_id),
      redirectUri: 'https://claude.ai/api/mcp/auth_callback',
      codeVerifier: verifier,
    });
    assert.ok(tok1.refresh_token);

    const tok2 = runtime.authService.exchangeRefreshToken({ refreshToken: tok1.refresh_token!, clientId: String(client.client_id) });
    assert.ok(tok2.refresh_token && tok2.refresh_token !== tok1.refresh_token);

    // Replaying old refresh token tok1 must fail AND revoke tok2's family!
    assert.throws(() => runtime.authService.exchangeRefreshToken({ refreshToken: tok1.refresh_token!, clientId: String(client.client_id) }));
    assert.equal(runtime.authService.authenticateToken(tok2.access_token), null, 'Access token in compromised family must be revoked');
  } finally {
    await runtime.close();
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
});
