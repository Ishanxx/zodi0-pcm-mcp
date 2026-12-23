import * as assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { test } from 'node:test';
import { PcmError } from '../../src/domain/errors.js';
import { PCM_TOOLS, executeToolCall, getToolsForProfile } from '../../src/mcp/tools.js';
import { SqliteDatabase } from '../../src/storage/database.js';
import { SYNTHETIC_FIXTURES, createIsolatedTestEnv } from '../fixtures/synthetic-fixtures.js';

function expectPcmError(fn: () => unknown, expectedCode: string): PcmError {
  try {
    fn();
  } catch (err) {
    assert.ok(err instanceof PcmError, `Expected PcmError, got: ${String(err)}`);
    assert.equal(err.code, expectedCode, `Expected ${expectedCode}, got ${err.code}: ${err.message}`);
    return err;
  }
  assert.fail(`Expected PcmError(${expectedCode}), but function succeeded`);
}

test('SQLite storage rejects :memory: and file::memory: URIs, enforces foreign keys and v3 migrations', () => {
  expectPcmError(() => new SqliteDatabase(':memory:'), 'STORAGE_UNAVAILABLE');
  expectPcmError(() => new SqliteDatabase('file::memory:?cache=shared'), 'STORAGE_UNAVAILABLE');

  const env = createIsolatedTestEnv('unit_storage');
  try {
    assert.equal(env.db.foreignKeysEnabled(), true);
    const status = env.db.getSchemaStatus();
    assert.equal(status.is_up_to_date, true);
    assert.equal(status.current_version, 3);

    expectPcmError(
      () =>
        env.db.run(
          `INSERT INTO tasks (
            id, namespace_id, project_id, title, confirmed_specification_json,
            status, priority, verification_status, version, created_at, updated_at
          ) VALUES ('task_bad_fk', 'unit_storage', 'missing_proj', 'Bad FK', '{}', 'draft', 'medium', 'not_started', 1, ?, ?)`,
          [new Date().toISOString(), new Date().toISOString()]
        ),
      'INTEGRITY_ERROR'
    );
  } finally {
    env.cleanup();
  }
});

test('Migration v2 -> v3 preserves existing mcp_sessions rows and allows tool_profile=standard', async () => {
  const { MIGRATIONS, computeMigrationChecksum } = await import('../../src/storage/migrations/index.js');
  const os = await import('node:os');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pcm-mig-v2-v3-'));
  const db = new SqliteDatabase(path.join(tmpDir, 'pcm.sqlite'));
  try {
    db.exec(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        checksum TEXT NOT NULL,
        applied_at TEXT NOT NULL
      );
    `);
    const now = new Date().toISOString();
    for (const mig of MIGRATIONS.filter((m) => m.version <= 2)) {
      db.transaction(() => {
        db.exec(mig.sql);
        db.run(
          'INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (?, ?, ?, ?)',
          [mig.version, mig.name, computeMigrationChecksum(mig.sql), now]
        );
      });
    }
    db.run(
      `INSERT INTO workspaces (id, namespace_id, name, created_at, updated_at)
       VALUES ('ws_v3', 'unit_mig_v3', 'V3 WS', ?, ?)`,
      [now, now]
    );
    db.run(
      `INSERT INTO mcp_sessions (
        session_id, workspace_id, namespace_id, auth_method, credential_id,
        tool_profile, request_count, created_at, last_seen_at, expires_at
      ) VALUES ('sess_core', 'ws_v3', 'unit_mig_v3', 'api_key', 'k1', 'core', 2, ?, ?, ?)`,
      [now, now, now]
    );
    // Confirm v2 rejects 'standard' (CHECK constraint maps to INVALID_INPUT)
    expectPcmError(
      () =>
        db.run(
          `INSERT INTO mcp_sessions (
            session_id, workspace_id, namespace_id, auth_method, credential_id,
            tool_profile, request_count, created_at, last_seen_at, expires_at
          ) VALUES ('sess_pre', 'ws_v3', 'unit_mig_v3', 'api_key', 'k1', 'standard', 1, ?, ?, ?)`,
          [now, now, now]
        ),
      'INVALID_INPUT'
    );

    // Upgrade to v3
    const migRes = db.runMigrations();
    assert.deepEqual(migRes.appliedVersions, [3]);
    assert.equal(migRes.currentVersion, 3);

    db.run(
      `INSERT INTO mcp_sessions (
        session_id, workspace_id, namespace_id, auth_method, credential_id,
        tool_profile, request_count, created_at, last_seen_at, expires_at
      ) VALUES ('sess_std', 'ws_v3', 'unit_mig_v3', 'api_key', 'k1', 'standard', 1, ?, ?, ?)`,
      [now, now, now]
    );
    const rows = db.all<{ session_id: string; tool_profile: string }>(
      'SELECT session_id, tool_profile FROM mcp_sessions ORDER BY session_id ASC'
    );
    assert.deepEqual(rows, [
      { session_id: 'sess_core', tool_profile: 'core' },
      { session_id: 'sess_std', tool_profile: 'standard' },
    ]);
  } finally {
    db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Tool registry exposes 8 (core), 12 (standard), 30 (full) tools and honors extra/disabled overrides', () => {
  assert.equal(PCM_TOOLS.length, 30);
  assert.equal(getToolsForProfile('full').length, 30);
  assert.equal(getToolsForProfile('core').length, 8);
  const standard = getToolsForProfile('standard').map((t) => t.name);
  assert.equal(standard.length, 12);
  for (const required of [
    'pcm_project_create',
    'pcm_memory_update',
    'pcm_memory_archive',
    'pcm_memory_forget',
  ]) {
    assert.ok(standard.includes(required), `standard profile must include ${required}`);
  }
  assert.ok(!PCM_TOOLS.some((t) => t.name === 'pcm_knowledge_navigation_get_update'));

  // PCM_EXTRA_TOOLS adds onto core/standard; PCM_DISABLED_TOOLS always wins
  const corePlus = getToolsForProfile('core', {
    extraTools: ['pcm_project_create', 'pcm_memory_update', 'nonexistent_tool'],
  }).map((t) => t.name);
  assert.equal(corePlus.length, 10);
  assert.ok(corePlus.includes('pcm_project_create'));
  assert.ok(corePlus.includes('pcm_memory_update'));

  const disabledWins = getToolsForProfile('standard', {
    extraTools: ['pcm_project_get', 'pcm_memory_forget'],
    disabledTools: ['pcm_memory_forget', 'pcm_health'],
  }).map((t) => t.name);
  assert.equal(disabledWins.length, 11); // 12 + pcm_project_get - pcm_memory_forget - pcm_health
  assert.ok(disabledWins.includes('pcm_project_get'));
  assert.ok(!disabledWins.includes('pcm_memory_forget'));
  assert.ok(!disabledWins.includes('pcm_health'));
});

test('executeToolCall omits structuredContent, enforces core/standard/overrides, and rejects non-object args', async () => {
  const env = createIsolatedTestEnv('unit_tools');
  try {
    const okRes = await executeToolCall(env.service, 'pcm_health', {}, { profile: 'core' });
    assert.equal(okRes.isError, false);
    assert.equal('structuredContent' in okRes, false);
    const parsed = JSON.parse(okRes.content[0].text);
    assert.equal(parsed.data.storage.db_path, undefined, 'Remote health must redact host db_path');

    const blockedRes = await executeToolCall(env.service, 'pcm_project_create', { name: 'X' }, { profile: 'core' });
    assert.equal(blockedRes.isError, true);
    assert.equal(JSON.parse(blockedRes.content[0].text).error.code, 'INVALID_INPUT');

    const stdAllowed = await executeToolCall(
      env.service,
      'pcm_project_create',
      { name: 'Standard Allowed' },
      { profile: 'standard' }
    );
    assert.equal(stdAllowed.isError, false);

    const disabledRes = await executeToolCall(
      env.service,
      'pcm_memory_forget',
      { id: 'mem_x', confirm_permanent_delete: true, confirmation_phrase: 'PERMANENTLY_FORGET' },
      { profile: 'standard', extraTools: ['pcm_memory_forget'], disabledTools: ['pcm_memory_forget'] }
    );
    assert.equal(disabledRes.isError, true);
    assert.ok(JSON.parse(disabledRes.content[0].text).error.message.includes('PCM_DISABLED_TOOLS'));

    const badArgsRes = await executeToolCall(env.service, 'pcm_health', ['not-an-object']);
    assert.equal(badArgsRes.isError, true);
    assert.equal(JSON.parse(badArgsRes.content[0].text).error.code, 'INVALID_INPUT');
  } finally {
    env.cleanup();
  }
});

test('Profile get/update enforces optimistic concurrency', () => {
  const env = createIsolatedTestEnv('unit_profile');
  try {
    assert.equal(env.service.profileGet().version, 1);
    const upd = env.service.profileUpdate({ expected_version: 1, tone: 'technical' });
    assert.equal(upd.entity.version, 2);
    expectPcmError(() => env.service.profileUpdate({ expected_version: 1, tone: 'concise' }), 'VERSION_CONFLICT');
    assert.equal(env.service.profileGet().tone, 'technical');
  } finally {
    env.cleanup();
  }
});

test('Task Maxer validates transitions, completion criteria, and protects unresolved blockers/questions/dependencies', () => {
  const env = createIsolatedTestEnv('unit_task_maxer');
  try {
    const proj = env.service.projectCreate(SYNTHETIC_FIXTURES.projectAlpha).entity;
    const task = env.service.taskCreate({ ...SYNTHETIC_FIXTURES.taskPrimary, project_id: proj.id }).entity;

    expectPcmError(() => env.service.taskUpdate({ id: task.id, expected_version: 1, status: 'completed' }), 'INVALID_STATE_TRANSITION');
    const active = env.service.taskUpdate({ id: task.id, expected_version: 1, status: 'active' }).entity;
    assert.equal(active.version, 2);

    expectPcmError(() => env.service.taskUpdate({ id: task.id, expected_version: 2, blockers: [] }), 'INVALID_INPUT');
    expectPcmError(() => env.service.taskUpdate({ id: task.id, expected_version: 2, open_questions: [] }), 'INVALID_INPUT');
    expectPcmError(() => env.service.taskUpdate({ id: task.id, expected_version: 2, dependency_refs: [] }), 'INVALID_INPUT');
    expectPcmError(
      () => env.service.taskUpdate({ id: task.id, expected_version: 2, status: 'completed', verification_status: 'passed' }),
      'INVALID_STATE_TRANSITION'
    );

    const done = env.service.taskUpdate({
      id: task.id,
      expected_version: 2,
      status: 'completed',
      verification_status: 'passed',
      acceptance_criteria: [
        { id: 'ac_fk', description: 'Foreign keys enabled', mandatory: true, met: true },
        { id: 'ac_atomic', description: 'Atomic mutations and receipts', mandatory: true, met: true },
      ],
      blockers: [{ id: 'blk_audit', description: 'Awaiting security review', resolved: true, resolution: 'Done' }],
      open_questions: [{ id: 'oq_backup', question: 'Use online backup API?', resolved: true, resolution: 'Yes' }],
    }).entity;
    assert.equal(done.status, 'completed');
    assert.equal(done.version, 3);
  } finally {
    env.cleanup();
  }
});

test('Atomic rollback works via test-only driver fault injection (no production backdoor flags)', () => {
  const env = createIsolatedTestEnv('unit_atomic');
  try {
    const beforeProjects = env.service.projectList().total_count;
    const beforeReceipts = env.service.receiptSearch().total_count;

    env.driver.failOnSqlMatch = /INSERT INTO receipts/i;
    assert.throws(() => env.service.projectCreate({ name: 'Should Rollback' }));
    env.driver.failOnSqlMatch = null;

    assert.equal(env.service.projectList().total_count, beforeProjects);
    assert.equal(env.service.receiptSearch().total_count, beforeReceipts);
  } finally {
    env.cleanup();
  }
});

test('Idempotency key replays safely, rejects payload mismatch, and duplicate IDs return CONFLICT', () => {
  const env = createIsolatedTestEnv('unit_idempotency');
  try {
    const first = env.service.projectCreate({ id: 'proj_fixed', name: 'Idem', idempotency_key: 'k1' });
    const second = env.service.projectCreate({ id: 'proj_fixed', name: 'Idem', idempotency_key: 'k1' });
    assert.equal(first.idempotent_replay, false);
    assert.equal(second.idempotent_replay, true);
    assert.equal(second.entity.id, first.entity.id);

    expectPcmError(() => env.service.projectCreate({ name: 'Different', idempotency_key: 'k1' }), 'DUPLICATE_IDEMPOTENCY_KEY');
    expectPcmError(() => env.service.projectCreate({ id: 'proj_fixed', name: 'Dup ID' }), 'CONFLICT');
  } finally {
    env.cleanup();
  }
});

test('memorySearch escapes SQL LIKE wildcards and memoryForget purges idempotency cache without scrubbing sibling IDs', () => {
  const env = createIsolatedTestEnv('unit_memory_hygiene');
  try {
    const m1 = env.service.memoryCreate({
      id: 'mem_1',
      content: 'Sensitive note ALPHA_PURGE_99 with 100% literal token',
      type: 'working_note',
      scope: 'user',
      tags: ['tag_100%'],
      idempotency_key: 'idem_mem_1',
    }).entity;

    const m10 = env.service.memoryCreate({
      id: 'mem_10',
      content: 'Sibling note MUST_SURVIVE_INTACT',
      type: 'confirmed_fact',
      scope: 'user',
      tags: ['keep'],
    }).entity;

    assert.equal(env.service.memorySearch({ query: '100%' }).total_count, 1);
    assert.equal(env.service.memorySearch({ query: '100_' }).total_count, 0, 'Underscore must not act as wildcard');

    env.service.memoryForget({
      id: m1.id,
      confirm_permanent_delete: true,
      confirmation_phrase: 'PERMANENTLY_FORGET',
    });

    const allIdem = JSON.stringify(env.db.all('SELECT * FROM idempotency_keys'));
    assert.ok(!allIdem.includes('ALPHA_PURGE_99'), 'Idempotency cache must purge forgotten memory content');

    const m10Receipt = env.db.get<{ summary: string }>(
      "SELECT summary FROM receipts WHERE operation = 'memory_create' AND json_extract(metadata_json, '$.memory_id') = ?",
      [m10.id]
    );
    assert.ok(m10Receipt && !m10Receipt.summary.includes('REDACTED'), 'Sibling mem_10 receipt must not be scrubbed when forgetting mem_1');
  } finally {
    env.cleanup();
  }
});

test('Knowledge navigation requires expected_version=0 on initial create', () => {
  const env = createIsolatedTestEnv('unit_knav');
  try {
    const task = env.service.taskCreate({ title: 'Nav task', confirmed_specification: 'spec' }).entity;
    expectPcmError(
      () =>
        env.service.knowledgeNavigationUpdate({
          task_id: task.id,
          expected_version: 1,
          domain: 'sys',
          subject: 'mcp',
          chapter_or_concept: 'http',
          current_position: 'start',
        }),
      'VERSION_CONFLICT'
    );
    const created = env.service.knowledgeNavigationUpdate({
      task_id: task.id,
      expected_version: 0,
      domain: 'sys',
      subject: 'mcp',
      chapter_or_concept: 'http',
      current_position: 'start',
    }).entity;
    assert.equal(created.version, 1);
  } finally {
    env.cleanup();
  }
});

test('Async snapshot export uses node:sqlite online backup, canonical checksum, tenant isolation, and hides host path remotely', async () => {
  const env = createIsolatedTestEnv('unit_snapshot', { exposeHostPaths: false });
  try {
    const proj = env.service.projectCreate(SYNTHETIC_FIXTURES.projectAlpha).entity;
    env.service.taskCreate({ ...SYNTHETIC_FIXTURES.taskPrimary, project_id: proj.id });
    env.db.run(
      `INSERT INTO projects (
        id, namespace_id, name, objectives_json, constraints_json, status, version, created_at, updated_at
      ) VALUES ('proj_other', 'other_ns', 'Secret Other', '[]', '[]', 'active', 1, ?, ?)`,
      [new Date().toISOString(), new Date().toISOString()]
    );

    const exported = (await env.service.snapshotExport({ label: 'rel_v3' })) as Record<string, any>;
    assert.equal(exported.export_path, undefined, 'Remote export must omit host export_path');
    assert.equal(exported.manifest.namespace_id, 'unit_snapshot');
    assert.equal(exported.manifest.schema_version, 3);
    assert.equal(exported.manifest.entity_counts.projects, 1);

    const filePath = path.join(env.config.exportDir, exported.filename);
    const raw = fs.readFileSync(filePath, 'utf8');
    assert.ok(!raw.includes('other_ns'));
    assert.ok(!raw.includes('Secret Other'));
  } finally {
    env.cleanup();
  }
});

test('pcm_project_create + pcm_task_update assigns, reassigns, unassigns, and rejects missing project_id', async () => {
  const env = createIsolatedTestEnv('unit_task_proj_assign');
  try {
    const p1Res = await executeToolCall(env.service, 'pcm_project_create', { name: 'Project One' }, { profile: 'standard' });
    assert.equal(p1Res.isError, false);
    const p1 = JSON.parse(p1Res.content[0].text).data.entity;

    const p2 = env.service.projectCreate({ name: 'Project Two' }).entity;
    const task = env.service.taskCreate({ title: 'Unassigned task', confirmed_specification: 'Spec' }).entity;
    assert.equal(task.project_id, null);

    // Assign to Project One via pcm_task_update
    const assignRes = await executeToolCall(
      env.service,
      'pcm_task_update',
      { id: task.id, expected_version: 1, project_id: p1.id },
      { profile: 'standard' }
    );
    assert.equal(assignRes.isError, false);
    assert.equal(JSON.parse(assignRes.content[0].text).data.entity.project_id, p1.id);
    assert.deepEqual(env.service.projectGet({ id: p1.id }).task_ids, [task.id]);

    // Reassign to Project Two
    const reassign = env.service.taskUpdate({ id: task.id, expected_version: 2, project_id: p2.id }).entity;
    assert.equal(reassign.project_id, p2.id);
    assert.deepEqual(env.service.projectGet({ id: p1.id }).task_ids, []);
    assert.deepEqual(env.service.projectGet({ id: p2.id }).task_ids, [task.id]);

    // Reject missing project_id with NOT_FOUND
    expectPcmError(
      () => env.service.taskUpdate({ id: task.id, expected_version: 3, project_id: 'proj_missing_xyz' }),
      'NOT_FOUND'
    );

    // Unassign cleanly with null
    const unassigned = env.service.taskUpdate({ id: task.id, expected_version: 3, project_id: null }).entity;
    assert.equal(unassigned.project_id, null);
    assert.deepEqual(env.service.projectGet({ id: p2.id }).task_ids, []);
  } finally {
    env.cleanup();
  }
});

test('Automatic attribution, spoof-proof verified_actor, receipt changed_fields/change_summary, and provenance created_by/last_updated_by', async () => {
  const env = createIsolatedTestEnv('unit_attribution');
  const { PcmService } = await import('../../src/services/pcm-service.js');
  try {
    const svcA = new PcmService(env.db, env.config, env.service.logger, {
      namespace: 'unit_attribution',
      exposeHostPaths: false,
      actorIdentity: {
        display: 'Claude Desktop',
        auth_method: 'oauth',
        session_client_name: 'Claude Desktop',
        client_name: 'Claude',
        client_id: 'cid_claude_1',
      },
    });
    const svcB = new PcmService(env.db, env.config, env.service.logger, {
      namespace: 'unit_attribution',
      exposeHostPaths: false,
      actorIdentity: {
        display: 'Cursor Key',
        auth_method: 'api_key',
        api_key_label: 'Cursor Key',
        credential_id: 'key_123',
      },
    });

    const projCreate = svcA.projectCreate({ name: 'Attr Project' });
    assert.equal(projCreate.receipt.actor_attribution, 'Claude Desktop');
    assert.equal((projCreate.receipt.metadata as any).verified_actor.client_id, 'cid_claude_1');
    assert.equal(projCreate.entity.provenance?.created_by, 'Claude Desktop');
    assert.equal(projCreate.entity.provenance?.last_updated_by, 'Claude Desktop');

    // Spoofed actor_attribution must NOT overwrite metadata.verified_actor
    const projUpd = svcB.projectUpdate({
      id: projCreate.entity.id,
      expected_version: 1,
      description: 'Updated desc',
      actor_attribution: 'FakeSpoofedModel',
      change_summary: 'Added concise project description',
    });
    assert.equal(projUpd.receipt.actor_attribution, 'FakeSpoofedModel');
    assert.equal((projUpd.receipt.metadata as any).verified_actor.api_key_label, 'Cursor Key');
    assert.equal((projUpd.receipt.metadata as any).verified_actor.display, 'Cursor Key');
    assert.deepEqual((projUpd.receipt.metadata as any).changed_fields, ['description']);
    assert.equal((projUpd.receipt.metadata as any).change_summary, 'Added concise project description');
    assert.equal(projUpd.entity.provenance?.created_by, 'Claude Desktop');
    assert.equal(projUpd.entity.provenance?.last_updated_by, 'Cursor Key');

    const taskCreate = svcA.taskCreate({
      project_id: projCreate.entity.id,
      title: 'Attr Task',
      confirmed_specification: 'Check attribution',
    });
    assert.equal(taskCreate.entity.provenance?.created_by, 'Claude Desktop');
    const taskUpd = svcB.taskUpdate({
      id: taskCreate.entity.id,
      expected_version: 1,
      status: 'active',
    });
    assert.equal(taskUpd.receipt.actor_attribution, 'Cursor Key');
    assert.deepEqual((taskUpd.receipt.metadata as any).changed_fields, ['status']);
    assert.equal(taskUpd.entity.provenance?.created_by, 'Claude Desktop');
    assert.equal(taskUpd.entity.provenance?.last_updated_by, 'Cursor Key');

    const memCreate = svcA.memoryCreate({
      content: 'Fact about attribution',
      type: 'confirmed_fact',
      scope: 'project',
      project_id: projCreate.entity.id,
    });
    assert.equal(memCreate.entity.provenance?.created_by, 'Claude Desktop');
    const memUpd = svcB.memoryUpdate({
      id: memCreate.entity.id,
      expected_version: 1,
      tags: ['verified'],
    });
    assert.equal(memUpd.entity.provenance?.created_by, 'Claude Desktop');
    assert.equal(memUpd.entity.provenance?.last_updated_by, 'Cursor Key');
    assert.deepEqual((memUpd.receipt.metadata as any).changed_fields, ['tags']);

    // Direct receipt_append cannot spoof metadata.verified_actor
    const directRcpt = svcB.receiptAppend({
      event_type: 'custom.note',
      operation: 'custom_note',
      outcome: 'success',
      summary: 'Direct note',
      metadata: { verified_actor: { display: 'EVIL_FAKE' }, extra: 1 },
    });
    assert.equal(directRcpt.actor_attribution, 'Cursor Key');
    assert.equal((directRcpt.metadata as any).verified_actor.display, 'Cursor Key');
    assert.equal((directRcpt.metadata as any).extra, 1);
  } finally {
    env.cleanup();
  }
});

test('State survives full DB close and reopen (simulated container restart)', () => {
  const env = createIsolatedTestEnv('unit_restart');
  const dbPath = env.config.dbPath;
  try {
    const proj = env.service.projectCreate({ name: 'Persistent Proj' }).entity;
    env.db.close();

    const reopenedDb = new SqliteDatabase(dbPath);
    reopenedDb.runMigrations();
    const svc2 = new (env.service.constructor as typeof import('../../src/services/pcm-service.js').PcmService)(
      reopenedDb,
      env.config,
      undefined,
      { namespace: 'unit_restart', exposeHostPaths: false }
    );
    const fetched = svc2.projectGet({ id: proj.id });
    assert.equal(fetched.name, 'Persistent Proj');
    reopenedDb.close();
  } finally {
    fs.rmSync(env.tempRoot, { recursive: true, force: true });
  }
});
