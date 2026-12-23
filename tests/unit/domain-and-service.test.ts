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

test('SQLite storage rejects :memory: and file::memory: URIs, enforces foreign keys and v4 migrations', () => {
  expectPcmError(() => new SqliteDatabase(':memory:'), 'STORAGE_UNAVAILABLE');
  expectPcmError(() => new SqliteDatabase('file::memory:?cache=shared'), 'STORAGE_UNAVAILABLE');

  const env = createIsolatedTestEnv('unit_storage');
  try {
    assert.equal(env.db.foreignKeysEnabled(), true);
    const status = env.db.getSchemaStatus();
    assert.equal(status.is_up_to_date, true);
    assert.equal(status.current_version, 4);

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

    // Upgrade through v3 and v4
    const migRes = db.runMigrations();
    assert.deepEqual(migRes.appliedVersions, [3, 4]);
    assert.equal(migRes.currentVersion, 4);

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

test('Tool registry exposes 8 (core), 14 (standard), 32 (full) tools and honors extra/disabled overrides', () => {
  assert.equal(PCM_TOOLS.length, 32);
  assert.equal(getToolsForProfile('full').length, 32);
  assert.equal(getToolsForProfile('core').length, 8);
  const standard = getToolsForProfile('standard').map((t) => t.name);
  assert.equal(standard.length, 14);
  for (const required of [
    'pcm_project_create',
    'pcm_project_merge',
    'pcm_project_batch_update',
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
  assert.equal(disabledWins.length, 13); // 14 + pcm_project_get - pcm_memory_forget - pcm_health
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
    assert.equal(exported.manifest.schema_version, 4);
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
    const taskRes = env.service.taskCreate({ title: 'Auto-project task', confirmed_specification: 'Spec' });
    assert.equal(taskRes.auto_created_project, true);
    assert.ok(taskRes.project_id);
    const task = taskRes.entity;
    assert.equal(task.project_id, taskRes.project_id);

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

test('Migration v3 -> v4 backfills decision/route project_id and keeps legacy NULL project_id tasks readable', async () => {
  const { MIGRATIONS, computeMigrationChecksum } = await import('../../src/storage/migrations/index.js');
  const os = await import('node:os');
  const { loadConfig } = await import('../../src/config.js');
  const { PcmService } = await import('../../src/services/pcm-service.js');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pcm-mig-v3-v4-'));
  const dbPath = path.join(tmpDir, 'pcm.sqlite');
  const db = new SqliteDatabase(dbPath);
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
    for (const mig of MIGRATIONS.filter((m) => m.version <= 3)) {
      db.transaction(() => {
        db.exec(mig.sql);
        db.run(
          'INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (?, ?, ?, ?)',
          [mig.version, mig.name, computeMigrationChecksum(mig.sql), now]
        );
      });
    }
    db.run(
      `INSERT INTO projects (
        id, namespace_id, name, objectives_json, constraints_json, status, version, created_at, updated_at
      ) VALUES ('proj_legacy', 'mig_v4', 'Legacy Proj', '[]', '[]', 'active', 1, ?, ?)`,
      [now, now]
    );
    db.run(
      `INSERT INTO tasks (
        id, namespace_id, project_id, title, confirmed_specification_json,
        status, priority, verification_status, version, created_at, updated_at
      ) VALUES ('task_attached', 'mig_v4', 'proj_legacy', 'Attached Task', '{}', 'active', 'medium', 'not_started', 1, ?, ?)`,
      [now, now]
    );
    db.run(
      `INSERT INTO tasks (
        id, namespace_id, project_id, title, confirmed_specification_json,
        status, priority, verification_status, version, created_at, updated_at
      ) VALUES ('task_orphan', 'mig_v4', NULL, 'Legacy Orphan Task', '{}', 'active', 'medium', 'not_started', 1, ?, ?)`,
      [now, now]
    );
    db.run(
      `INSERT INTO decisions (
        id, namespace_id, task_id, state_version_observed, objective, options_json,
        chosen_option, evidence_refs_json, created_at
      ) VALUES ('dec_legacy', 'mig_v4', 'task_attached', 1, 'Pick approach', '[{"option_id":"a","description":"A"}]', 'a', '[]', ?)`,
      [now]
    );
    db.run(
      `INSERT INTO runtime_routes (
        id, namespace_id, task_id, route_summary, status, observations_json, evidence_refs_json, created_at
      ) VALUES ('route_legacy', 'mig_v4', 'task_attached', 'Primary route', 'viable', '[]', '[]', ?)`,
      [now]
    );

    const migRes = db.runMigrations();
    assert.deepEqual(migRes.appliedVersions, [4]);
    assert.equal(migRes.currentVersion, 4);

    const decRow = db.get<{ project_id: string | null }>('SELECT project_id FROM decisions WHERE id = ?', ['dec_legacy']);
    const routeRow = db.get<{ project_id: string | null }>('SELECT project_id FROM runtime_routes WHERE id = ?', ['route_legacy']);
    assert.equal(decRow?.project_id, 'proj_legacy');
    assert.equal(routeRow?.project_id, 'proj_legacy');

    const cfg = loadConfig({
      dataDir: tmpDir,
      namespace: 'mig_v4',
      artifactRoot: path.join(tmpDir, 'artifacts'),
      exportDir: path.join(tmpDir, 'exports'),
      logLevel: 'silent',
      transport: 'http',
    });
    const svc = new PcmService(db, cfg, undefined, {
      namespace: 'mig_v4',
      exposeHostPaths: false,
    });
    const orphan = svc.taskGet({ id: 'task_orphan' });
    assert.equal(orphan.project_id, null);
    assert.equal(orphan.title, 'Legacy Orphan Task');
  } finally {
    db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Project-line isolation: auto-project on taskCreate (incl. idempotent replay), project_id inheritance, and memory scope defaults', () => {
  const env = createIsolatedTestEnv('unit_isolation');
  try {
    // 1. taskCreate without project_id auto-creates project and preserves metadata on idempotent replay
    const t1 = env.service.taskCreate({
      idempotency_key: 'idem_auto_proj_1',
      title: 'Standalone Idea',
      confirmed_specification: 'No orphan tasks allowed',
    });
    assert.equal(t1.auto_created_project, true);
    assert.ok(t1.project_id);
    assert.equal(t1.entity.project_id, t1.project_id);
    const autoProj = env.service.projectGet({ id: t1.project_id as string });
    assert.equal(autoProj.status, 'active');

    const replay = env.service.taskCreate({
      idempotency_key: 'idem_auto_proj_1',
      title: 'Standalone Idea',
      confirmed_specification: 'No orphan tasks allowed',
    });
    assert.equal(replay.idempotent_replay, true);
    assert.equal(replay.auto_created_project, true);
    assert.equal(replay.project_id, t1.project_id);
    assert.equal(env.service.projectList().total_count, 1);

    const pOther = env.service.projectCreate({ name: 'Other Project' }).entity;

    // 2. memoryCreate defaults scope and rejects scope="user" with project_id/task_id
    const globalMem = env.service.memoryCreate({ content: 'Global user pref', type: 'preference' }).entity;
    assert.equal(globalMem.scope, 'user');
    assert.equal(globalMem.project_id, null);
    assert.equal(globalMem.task_id, null);

    const projMem = env.service.memoryCreate({
      content: 'Project scoped note',
      type: 'working_note',
      project_id: t1.project_id as string,
    }).entity;
    assert.equal(projMem.scope, 'project');
    assert.equal(projMem.project_id, t1.project_id);

    const taskMem = env.service.memoryCreate({
      content: 'Task scoped fact',
      type: 'confirmed_fact',
      task_id: t1.entity.id,
    }).entity;
    assert.equal(taskMem.scope, 'task');
    assert.equal(taskMem.project_id, t1.project_id);

    expectPcmError(
      () => env.service.memoryCreate({ content: 'Bad user scope', type: 'confirmed_fact', scope: 'user', project_id: pOther.id }),
      'INVALID_INPUT'
    );
    expectPcmError(
      () => env.service.memoryCreate({ content: 'Conflict task/proj', type: 'confirmed_fact', task_id: t1.entity.id, project_id: pOther.id }),
      'INVALID_INPUT'
    );

    // 3. artifactRegister, decisionAppend, runtimeRouteAppend inherit project_id and reject conflicts
    const art = env.service.artifactRegister({
      task_id: t1.entity.id,
      name: 'Design Doc',
      type: 'doc',
      relative_path_or_external_reference: 'docs/design.md',
    }).entity;
    assert.equal(art.project_id, t1.project_id);
    expectPcmError(
      () =>
        env.service.artifactRegister({
          task_id: t1.entity.id,
          project_id: pOther.id,
          name: 'Bad Art',
          type: 'doc',
          relative_path_or_external_reference: 'docs/bad.md',
        }),
      'INVALID_INPUT'
    );

    const dec = env.service.decisionAppend({
      task_id: t1.entity.id,
      state_version_observed: 1,
      objective: 'Choose storage',
      options: [{ option_id: 'sqlite', description: 'SQLite WAL' }],
      chosen_option: 'sqlite',
    }).entity;
    assert.equal(dec.project_id, t1.project_id);
    expectPcmError(
      () =>
        env.service.decisionAppend({
          task_id: t1.entity.id,
          project_id: pOther.id,
          state_version_observed: 1,
          objective: 'Conflict dec',
          options: [{ option_id: 'a', description: 'A' }],
          chosen_option: 'a',
        }),
      'INVALID_INPUT'
    );

    const route = env.service.runtimeRouteAppend({
      task_id: t1.entity.id,
      route_summary: 'Route A',
      status: 'viable',
    }).entity;
    assert.equal(route.project_id, t1.project_id);
    expectPcmError(
      () =>
        env.service.runtimeRouteAppend({
          task_id: t1.entity.id,
          project_id: pOther.id,
          route_summary: 'Conflict route',
          status: 'viable',
        }),
      'INVALID_INPUT'
    );

    // 4. capabilityObservationRecord/Get supports optional project_id
    const cap = env.service.capabilityObservationRecord({
      project_id: t1.project_id as string,
      machine_or_runtime_id: 'rt_1',
      kind: 'static_capability',
      observations: { runtime: 'node22' },
      measured_at: new Date().toISOString(),
    }).entity;
    assert.equal(cap.project_id, t1.project_id);
    assert.equal(env.service.capabilityObservationGet({ project_id: t1.project_id as string }).total_count, 1);
    assert.equal(env.service.capabilityObservationGet({ project_id: pOther.id }).total_count, 0);
  } finally {
    env.cleanup();
  }
});

test('projectMerge transactionally re-parents all 6 tables, preserves receipts, archives source, and blocks invalid merges', () => {
  const env = createIsolatedTestEnv('unit_merge');
  try {
    const src = env.service.projectCreate({
      name: 'Source Project',
      objectives: ['shared', 'src-only'],
      constraints: ['c-src'],
    }).entity;
    const tgt = env.service.projectCreate({
      name: 'Target Project',
      objectives: ['shared', 'tgt-only'],
      constraints: ['c-tgt'],
    }).entity;

    const srcTask = env.service.taskCreate({ project_id: src.id, title: 'Src Task', confirmed_specification: 'Move me' }).entity;
    const srcMem = env.service.memoryCreate({ content: 'Src memory', type: 'working_note', project_id: src.id }).entity;
    const srcDec = env.service.decisionAppend({
      task_id: srcTask.id,
      state_version_observed: 1,
      objective: 'Src decision',
      options: [{ option_id: 'opt1', description: 'Option 1' }],
      chosen_option: 'opt1',
    }).entity;
    const srcArt = env.service.artifactRegister({
      task_id: srcTask.id,
      name: 'Src Art',
      type: 'file',
      relative_path_or_external_reference: 'src/a.txt',
    }).entity;
    const srcRoute = env.service.runtimeRouteAppend({
      task_id: srcTask.id,
      route_summary: 'Src route',
      status: 'viable',
    }).entity;
    const srcCap = env.service.capabilityObservationRecord({
      project_id: src.id,
      machine_or_runtime_id: 'm1',
      kind: 'static_capability',
      observations: { ok: true },
      measured_at: new Date().toISOString(),
    }).entity;

    // Simulate legacy NULL project_id on task-linked decision & route
    env.db.run('UPDATE decisions SET project_id = NULL WHERE id = ?', [srcDec.id]);
    env.db.run('UPDATE runtime_routes SET project_id = NULL WHERE id = ?', [srcRoute.id]);

    const receiptsBefore = env.service.receiptSearch({ project_id: src.id, limit: 100 }).total_count;
    assert.ok(receiptsBefore >= 1);

    // Reject self-merge & version conflicts
    expectPcmError(
      () => env.service.projectMerge({ source_project_id: src.id, target_project_id: src.id, expected_source_version: 1, expected_target_version: 1 }),
      'INVALID_INPUT'
    );
    expectPcmError(
      () => env.service.projectMerge({ source_project_id: src.id, target_project_id: tgt.id, expected_source_version: 9, expected_target_version: 1 }),
      'VERSION_CONFLICT'
    );

    const merged = env.service.projectMerge({
      source_project_id: src.id,
      target_project_id: tgt.id,
      expected_source_version: 1,
      expected_target_version: 1,
    });
    assert.equal(merged.receipt.event_type, 'project.merged');
    assert.deepEqual(merged.entity.moved_counts, {
      tasks: 1,
      memories: 1,
      decisions: 1,
      artifacts: 1,
      runtime_routes: 1,
      capability_observations: 1,
    });
    assert.equal(merged.entity.source_project.status, 'archived');
    assert.equal(merged.entity.source_project.merged_into_project_id, tgt.id);
    assert.deepEqual(merged.entity.target_project.objectives, ['shared', 'tgt-only', 'src-only']);
    assert.deepEqual(merged.entity.target_project.constraints, ['c-tgt', 'c-src']);

    // Verify all 6 tables re-parented (including legacy NULL task-linked rows) and task/memory versions bumped
    assert.equal(env.service.taskGet({ id: srcTask.id }).project_id, tgt.id);
    assert.equal(env.service.taskGet({ id: srcTask.id }).version, srcTask.version + 1);
    const movedMem = env.service.memorySearch({ project_id: tgt.id }).items.find((m) => m.id === srcMem.id);
    assert.ok(movedMem);
    assert.equal(movedMem.version, srcMem.version + 1);
    assert.equal(env.service.decisionList({ task_id: srcTask.id }).items[0].project_id, tgt.id);
    assert.equal(env.service.artifactList({ project_id: tgt.id }).items[0].id, srcArt.id);
    assert.equal(env.service.runtimeRouteList({ task_id: srcTask.id }).items[0].project_id, tgt.id);
    assert.equal(env.service.capabilityObservationGet({ project_id: tgt.id }).items[0].id, srcCap.id);

    // Historical source receipts remain immutable & attached to src.id
    assert.equal(env.service.receiptSearch({ project_id: src.id, limit: 100 }).total_count, receiptsBefore);

    // Already-merged source cannot be merged again or used as a target
    expectPcmError(
      () =>
        env.service.projectMerge({
          source_project_id: src.id,
          target_project_id: tgt.id,
          expected_source_version: merged.entity.source_project.version,
          expected_target_version: merged.entity.target_project.version,
        }),
      'CONFLICT'
    );
    const third = env.service.projectCreate({ name: 'Third' }).entity;
    expectPcmError(
      () =>
        env.service.projectMerge({
          source_project_id: third.id,
          target_project_id: src.id,
          expected_source_version: 1,
          expected_target_version: merged.entity.source_project.version,
        }),
      'CONFLICT'
    );
  } finally {
    env.cleanup();
  }
});

test('contextBundleGet include_all_project_entities returns full audit with separate global user memories and exact entity versions', () => {
  const env = createIsolatedTestEnv('unit_audit');
  try {
    const p1 = env.service.projectCreate({ name: 'Audit Proj' }).entity;
    const p2 = env.service.projectCreate({ name: 'Unrelated Proj' }).entity;
    const t1 = env.service.taskCreate({
      project_id: p1.id,
      title: 'T1',
      confirmed_specification: 'Spec 1',
      assumptions: ['assume-1'],
      constraints: ['con-1'],
      acceptance_criteria: [{ id: 'ac1', description: 'Done', mandatory: true, met: false }],
    }).entity;
    const t2 = env.service.taskCreate({ project_id: p1.id, title: 'T2', confirmed_specification: 'Spec 2' }).entity;
    env.service.taskCreate({ project_id: p2.id, title: 'Other Task', confirmed_specification: 'Hidden' });

    const userMem = env.service.memoryCreate({ content: 'Global pref', type: 'preference' }).entity;
    const projMem = env.service.memoryCreate({ content: 'Proj mem', type: 'confirmed_fact', project_id: p1.id }).entity;
    const taskMem = env.service.memoryCreate({ content: 'Task mem', type: 'working_note', task_id: t1.id }).entity;
    env.service.memoryCreate({ content: 'Other proj mem', type: 'working_note', project_id: p2.id });

    env.service.decisionAppend({
      task_id: t1.id,
      state_version_observed: 1,
      objective: 'Audit dec',
      options: [{ option_id: 'x', description: 'X' }],
      chosen_option: 'x',
    });
    env.service.artifactRegister({
      task_id: t2.id,
      name: 'Audit art',
      type: 'doc',
      relative_path_or_external_reference: 'docs/audit.md',
    });
    env.service.runtimeRouteAppend({ task_id: t1.id, route_summary: 'Audit route', status: 'viable' });
    env.service.capabilityObservationRecord({
      project_id: p1.id,
      machine_or_runtime_id: 'audit_rt',
      kind: 'static_capability',
      observations: { v: 1 },
      measured_at: new Date().toISOString(),
    });

    const bundle = env.service.contextBundleGet({ project_id: p1.id, include_all_project_entities: true }) as Record<string, any>;
    assert.equal(bundle.bounded, false);
    assert.equal(bundle.audit_limit_per_section, 1000);
    assert.equal(bundle.tasks.total_count, 2);
    assert.equal(bundle.tasks.truncated, false);
    assert.deepEqual(bundle.tasks.items[0].assumptions, ['assume-1']);
    assert.equal(bundle.project_and_task_memories.total_count, 2);
    assert.ok(bundle.project_and_task_memories.items.every((m: any) => m.id === projMem.id || m.id === taskMem.id));
    assert.equal(bundle.relevant_memories.total_count, 1);
    assert.equal(bundle.relevant_memories.items[0].id, userMem.id);
    assert.equal(bundle.decisions.total_count, 1);
    assert.equal(bundle.artifacts.total_count, 1);
    assert.equal(bundle.runtime_routes.total_count, 1);
    assert.equal(bundle.capability_observations.total_count, 1);
    assert.ok(bundle.recent_receipts.total_count >= 1);
    assert.equal(bundle.entity_versions[`project:${p1.id}`], 1);
    assert.equal(bundle.entity_versions[`task:${t1.id}`], 1);
    assert.equal(bundle.entity_versions[`task:${t2.id}`], 1);
    assert.equal(bundle.entity_versions[`memory:${projMem.id}`], 1);
    assert.equal(bundle.entity_versions[`memory:${taskMem.id}`], 1);
  } finally {
    env.cleanup();
  }
});

test('projectBatchUpdate enforces plan dry-run, conflicts, plan_hash, single-use token, atomic apply, and full rollback on drift', () => {
  const env = createIsolatedTestEnv('unit_batch');
  try {
    const proj = env.service.projectCreate({ name: 'Batch Project', objectives: ['v1'] }).entity;
    const t1 = env.service.taskCreate({ project_id: proj.id, title: 'T1', confirmed_specification: 'S1' }).entity;
    const mem = env.service.memoryCreate({ content: 'Initial mem', type: 'working_note', project_id: proj.id }).entity;

    // 1. Apply without approval_token fails
    expectPcmError(
      () => env.service.projectBatchUpdate({ mode: 'apply', project_id: proj.id }),
      'CONFIRMATION_REQUIRED'
    );

    // 2. Plan with stale expected_version returns conflicts and NO approval_token without mutating DB
    const conflictPlan = env.service.projectBatchUpdate({
      mode: 'plan',
      project_id: proj.id,
      project_update: { expected_version: 99, description: 'Should not apply' },
    }) as Record<string, any>;
    assert.equal(conflictPlan.can_apply, false);
    assert.equal(conflictPlan.approval_token, null);
    assert.equal(conflictPlan.conflicts.length, 1);
    assert.equal(env.service.projectGet({ id: proj.id }).version, 1);

    // 3. Valid plan returns approval_token and does NOT mutate DB yet
    const plan = env.service.projectBatchUpdate({
      mode: 'plan',
      project_id: proj.id,
      project_update: { expected_version: 1, description: 'Atomic desc' },
      task_updates: [{ id: t1.id, expected_version: 1, title: 'T1 Updated', assumptions: ['new-a'] }],
      memory_updates: [{ id: mem.id, expected_version: 1, content: 'Updated mem' }],
    }) as Record<string, any>;
    assert.equal(plan.can_apply, true);
    assert.ok(plan.approval_token);
    assert.equal(plan.diff.length, 3);
    assert.equal(env.service.projectGet({ id: proj.id }).description, null);

    // 4. Tampered ops on apply fail plan_hash check
    expectPcmError(
      () =>
        env.service.projectBatchUpdate({
          mode: 'apply',
          project_id: proj.id,
          approval_token: plan.approval_token,
          project_update: { expected_version: 1, description: 'TAMPERED' },
          task_updates: [{ id: t1.id, expected_version: 1, title: 'T1 Updated', assumptions: ['new-a'] }],
          memory_updates: [{ id: mem.id, expected_version: 1, content: 'Updated mem' }],
        }),
      'CONFLICT'
    );

    // 5. Atomic rollback if ANY entity drifts after plan
    const driftedTask = env.service.taskUpdate({ id: t1.id, expected_version: 1, priority: 'high' }).entity;
    assert.equal(driftedTask.version, 2);
    expectPcmError(
      () => env.service.projectBatchUpdate({ mode: 'apply', project_id: proj.id, approval_token: plan.approval_token }),
      'VERSION_CONFLICT'
    );
    // Project and memory MUST be completely rolled back
    assert.equal(env.service.projectGet({ id: proj.id }).version, 1);
    assert.equal(env.service.memorySearch({ project_id: proj.id }).items[0].version, 1);

    // 6. Fresh plan + apply commits all 3 atomically and emits one project.batch_updated receipt
    const freshPlan = env.service.projectBatchUpdate({
      mode: 'plan',
      project_id: proj.id,
      project_update: { expected_version: 1, description: 'Atomic desc' },
      task_updates: [{ id: t1.id, expected_version: 2, title: 'T1 Updated', assumptions: ['new-a'] }],
      memory_updates: [{ id: mem.id, expected_version: 1, content: 'Updated mem' }],
    }) as Record<string, any>;
    const applied = env.service.projectBatchUpdate({
      mode: 'apply',
      project_id: proj.id,
      approval_token: freshPlan.approval_token,
    }) as Record<string, any>;
    assert.equal(applied.receipt.event_type, 'project.batch_updated');
    assert.equal(applied.updated_entities.length, 3);
    assert.equal(env.service.projectGet({ id: proj.id }).description, 'Atomic desc');
    assert.equal(env.service.taskGet({ id: t1.id }).title, 'T1 Updated');
    assert.equal(env.service.memorySearch({ project_id: proj.id, query: 'Updated mem' }).total_count, 1);

    // 7. Token cannot be reused
    expectPcmError(
      () => env.service.projectBatchUpdate({ mode: 'apply', project_id: proj.id, approval_token: freshPlan.approval_token }),
      'CONFLICT'
    );
  } finally {
    env.cleanup();
  }
});

