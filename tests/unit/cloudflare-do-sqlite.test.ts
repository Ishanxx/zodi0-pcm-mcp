import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { loadConfig, StderrLogger } from '../../src/config.js';
import {
  type CfDurableObjectStorage,
  type CfSqlCursor,
  DoSqliteDriver,
} from '../../src/cloudflare/do-sqlite-driver.js';
import { AuthService } from '../../src/services/auth-service.js';
import { PcmService } from '../../src/services/pcm-service.js';
import { SqliteDatabase } from '../../src/storage/database.js';

/**
 * In-memory simulation of Cloudflare Durable Object `SqlStorage` + `transactionSync`
 * backed by Node's real SQLite engine. Intentionally inflates `rowsWritten` to catch
 * any driver bug that relies on `cursor.rowsWritten` instead of SQLite `changes()`.
 */
function createFakeDoStorage(): { storage: CfDurableObjectStorage; close: () => void } {
  const db = new DatabaseSync(':memory:');
  const storage: CfDurableObjectStorage = {
    sql: {
      exec(query: string, ...bindings: unknown[]): CfSqlCursor {
        const trimmed = query.trim();
        const isMulti = trimmed.includes(';') && trimmed.indexOf(';') < trimmed.length - 1;
        if (isMulti && bindings.length === 0) {
          db.exec(query);
          return { toArray: () => [], rowsRead: 0, rowsWritten: 99 };
        }
        const stmt = db.prepare(query);
        const upper = trimmed.toUpperCase();
        const returnsRows =
          upper.startsWith('SELECT') || upper.startsWith('PRAGMA') || upper.includes('RETURNING');
        if (returnsRows) {
          const rows = stmt.all(...(bindings as Array<string | number | bigint | Uint8Array | null>)) as Array<
            Record<string, unknown>
          >;
          return { toArray: () => rows, rowsRead: rows.length, rowsWritten: 0 };
        }
        const res = stmt.run(...(bindings as Array<string | number | bigint | Uint8Array | null>));
        // Deliberately inflate rowsWritten (as DO SQLite does with secondary indexes)
        return {
          toArray: () => [],
          rowsRead: 0,
          rowsWritten: Number(res.changes) > 0 ? Number(res.changes) + 3 : 0,
        };
      },
    },
    transactionSync<T>(closure: () => T): T {
      db.exec('BEGIN IMMEDIATE TRANSACTION;');
      try {
        const result = closure();
        db.exec('COMMIT;');
        return result;
      } catch (err) {
        try {
          db.exec('ROLLBACK;');
        } catch {
          // ignore
        }
        throw err;
      }
    },
  };
  return { storage, close: () => db.close() };
}

test('DoSqliteDriver runs migrations, reports exact SQLite changes(), and enforces transactionSync rollback', () => {
  const fake = createFakeDoStorage();
  try {
    const driver = new DoSqliteDriver(fake.storage);
    const db = new SqliteDatabase(driver);
    const mig = db.runMigrations();
    assert.ok(mig.currentVersion >= 4);
    assert.equal(db.foreignKeysEnabled(), true);

    const status = db.getSchemaStatus();
    assert.equal(status.is_up_to_date, true);
    assert.equal(status.foreign_keys_enabled, true);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pcm-cf-test-'));
    try {
      const config = loadConfig({
        transport: 'http',
        publicUrl: 'https://zodi0-pcm-mcp.task-maxer-pcm.workers.dev',
        dataDir: tmpDir,
        namespace: 'cf-test',
        adminEmail: 'admin@example.com',
        adminPassword: null,
        toolProfile: 'standard',
      });
      const logger = new StderrLogger('silent', config.namespace);

      // AuthService bootstrap must succeed cleanly even before PCM_ADMIN_PASSWORD is set.
      const auth = new AuthService(db, config, logger);
      const boot = auth.bootstrapFromConfig();
      assert.equal(boot.workspace.namespace_id, 'cf-test');
      assert.equal(boot.adminUser, null);

      // Create API key & validate lookup
      const createdKey = auth.createApiKey({
        workspaceId: boot.workspace.id,
        userId: null,
        label: 'cf-test-key',
        scopes: ['pcm:read', 'pcm:write'],
        expiresInDays: null,
      });
      const principal = auth.authenticateToken(createdKey.raw_key);
      assert.ok(principal);
      assert.equal(principal.namespaceId, 'cf-test');

      // Verify full PCM CRUD + optimistic concurrency check (relies on exact changes() === 1!)
      const service = new PcmService(db, config, logger, { namespace: 'cf-test', exposeHostPaths: false });
      const created = service.taskCreate({
        title: 'Verify DO SQLite driver',
        confirmed_specification: { goal: 'Ensure exact changes() and ACID txns work' },
      });
      const createdTask = created.entity as { id: string; version: number };
      assert.equal(created.auto_created_project, true);
      assert.equal(createdTask.version, 1);

      const updated = service.taskUpdate({
        id: createdTask.id,
        expected_version: 1,
        status: 'active',
      });
      const updatedTask = updated.entity as { id: string; version: number };
      assert.equal(updatedTask.version, 2);

      // Stale version must fail with VERSION_CONFLICT
      assert.throws(() => {
        service.taskUpdate({
          id: createdTask.id,
          expected_version: 1,
          status: 'blocked',
        });
      });

      // Verify transactionSync rolls back on error
      assert.throws(() => {
        db.transaction(() => {
          db.run(
            'INSERT INTO projects (id, namespace_id, name, status, version, created_at, updated_at) VALUES (?, ?, ?, ?, 1, ?, ?)',
            ['proj_rollback_test', 'cf-test', 'Should rollback', 'active', new Date().toISOString(), new Date().toISOString()]
          );
          throw new Error('force rollback');
        });
      });
      const leaked = db.get('SELECT id FROM projects WHERE id = ?', ['proj_rollback_test']);
      assert.equal(leaked, undefined);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  } finally {
    fake.close();
  }
});
