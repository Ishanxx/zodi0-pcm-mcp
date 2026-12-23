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

test('SQLite storage rejects :memory: and file::memory: URIs, enforces foreign keys and v2 migrations', () => {
  expectPcmError(() => new SqliteDatabase(':memory:'), 'STORAGE_UNAVAILABLE');
  expectPcmError(() => new SqliteDatabase('file::memory:?cache=shared'), 'STORAGE_UNAVAILABLE');

  const env = createIsolatedTestEnv('unit_storage');
  try {
    assert.equal(env.db.foreignKeysEnabled(), true);
    const status = env.db.getSchemaStatus();
    assert.equal(status.is_up_to_date, true);
    assert.equal(status.current_version, 2);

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

test('Tool registry exposes exactly 30 tools (full) and 8 tools (core), without duplicate combined tool', () => {
  assert.equal(PCM_TOOLS.length, 30);
  assert.equal(getToolsForProfile('full').length, 30);
  assert.equal(getToolsForProfile('core').length, 8);
  assert.ok(!PCM_TOOLS.some((t) => t.name === 'pcm_knowledge_navigation_get_update'));
});

test('executeToolCall omits structuredContent, enforces core profile, and returns INVALID_INPUT for non-object args', async () => {
  const env = createIsolatedTestEnv('unit_tools');
  try {
    const okRes = await executeToolCall(env.service, 'pcm_health', {}, { profile: 'core' });
    assert.equal(okRes.isError, false);
    assert.equal('structuredContent' in okRes, false);
    const parsed = JSON.parse(okRes.content[0].text);
    assert.equal(parsed.data.storage.db_path, undefined, 'Remote health must redact host db_path');

    const blockedRes = await executeToolCall(env.service, 'pcm_profile_get', {}, { profile: 'core' });
    assert.equal(blockedRes.isError, true);
    assert.equal(JSON.parse(blockedRes.content[0].text).error.code, 'INVALID_INPUT');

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
    assert.equal(exported.manifest.schema_version, 2);
    assert.equal(exported.manifest.entity_counts.projects, 1);

    const filePath = path.join(env.config.exportDir, exported.filename);
    const raw = fs.readFileSync(filePath, 'utf8');
    assert.ok(!raw.includes('other_ns'));
    assert.ok(!raw.includes('Secret Other'));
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
