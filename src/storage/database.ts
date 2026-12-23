import { PcmError, normalizeError } from '../domain/errors.js';
import type { DatabaseDriver, RunResult } from './driver.js';
import { MIGRATIONS, computeMigrationChecksum } from './migrations/index.js';
import { NodeSqliteDriver } from './sqlite-driver.js';

export type { RunResult, DatabaseDriver };

export class SqliteDatabase {
  public readonly dbPath: string;
  public readonly driver: DatabaseDriver;
  private inTransaction = false;

  constructor(dbPathOrDriver: string | DatabaseDriver) {
    if (typeof dbPathOrDriver === 'string') {
      this.driver = new NodeSqliteDriver(dbPathOrDriver);
    } else {
      this.driver = dbPathOrDriver;
    }
    this.dbPath = this.driver.location;
  }

  public sqliteVersion(): string {
    return this.driver.version();
  }

  public isOpen(): boolean {
    return this.driver.isOpen();
  }

  public foreignKeysEnabled(): boolean {
    const row = this.get<{ foreign_keys: number }>('PRAGMA foreign_keys;');
    return Boolean(row && Number(row.foreign_keys) === 1);
  }

  public exec(sql: string): void {
    this.driver.exec(sql);
  }

  public run(sql: string, params: unknown[] = []): RunResult {
    return this.driver.run(sql, params);
  }

  public all<T = Record<string, unknown>>(sql: string, params: unknown[] = []): T[] {
    return this.driver.all<T>(sql, params);
  }

  public get<T = Record<string, unknown>>(sql: string, params: unknown[] = []): T | undefined {
    return this.driver.get<T>(sql, params);
  }

  public transaction<T>(fn: () => T): T {
    if (!this.isOpen()) {
      throw new PcmError('STORAGE_UNAVAILABLE', 'Database connection is closed');
    }
    if (this.inTransaction) {
      return fn();
    }
    if (typeof this.driver.runInTransaction === 'function') {
      this.inTransaction = true;
      try {
        const result = this.driver.runInTransaction(fn);
        this.inTransaction = false;
        return result;
      } catch (err) {
        this.inTransaction = false;
        throw normalizeError(err);
      }
    }
    this.exec('BEGIN IMMEDIATE TRANSACTION;');
    this.inTransaction = true;
    try {
      const result = fn();
      this.exec('COMMIT;');
      this.inTransaction = false;
      return result;
    } catch (err) {
      try {
        this.exec('ROLLBACK;');
      } catch {
        // Ignore secondary rollback error
      }
      this.inTransaction = false;
      throw normalizeError(err);
    }
  }

  public async backupToFile(destPath: string): Promise<void> {
    await this.driver.backupToFile(destPath);
  }

  public checkpoint(): void {
    this.driver.checkpoint();
  }

  public runMigrations(): {
    appliedVersions: number[];
    currentVersion: number;
    migrationsCount: number;
  } {
    if (!this.isOpen()) {
      throw new PcmError('STORAGE_UNAVAILABLE', 'Database connection is closed');
    }
    try {
      this.exec(`
        CREATE TABLE IF NOT EXISTS schema_migrations (
          version INTEGER PRIMARY KEY,
          name TEXT NOT NULL,
          checksum TEXT NOT NULL,
          applied_at TEXT NOT NULL
        );
      `);

      const existingRows = this.all<{ version: number; name: string; checksum: string }>(
        'SELECT version, name, checksum FROM schema_migrations ORDER BY version ASC'
      );
      const existingMap = new Map<number, { name: string; checksum: string }>();
      for (const row of existingRows) {
        existingMap.set(Number(row.version), { name: row.name, checksum: row.checksum });
      }

      const appliedVersions: number[] = [];

      for (const migration of MIGRATIONS) {
        const checksum = computeMigrationChecksum(migration.sql);
        const existing = existingMap.get(migration.version);
        if (existing) {
          if (existing.checksum !== checksum) {
            throw new PcmError(
              'MIGRATION_FAILED',
              `Migration v${migration.version} (${migration.name}) checksum mismatch`,
              {
                version: migration.version,
                expected_checksum: existing.checksum,
                actual_checksum: checksum,
              }
            );
          }
          continue;
        }

        this.transaction(() => {
          this.exec(migration.sql);
          this.run(
            'INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (?, ?, ?, ?)',
            [migration.version, migration.name, checksum, new Date().toISOString()]
          );
        });
        appliedVersions.push(migration.version);
      }

      const currentRows = this.all<{ version: number }>(
        'SELECT version FROM schema_migrations ORDER BY version DESC LIMIT 1'
      );
      const currentVersion = currentRows.length > 0 ? Number(currentRows[0].version) : 0;
      const totalCountRow = this.get<{ cnt: number }>('SELECT COUNT(*) as cnt FROM schema_migrations');

      return {
        appliedVersions,
        currentVersion,
        migrationsCount: totalCountRow ? Number(totalCountRow.cnt) : 0,
      };
    } catch (err) {
      if (err instanceof PcmError && err.code === 'MIGRATION_FAILED') {
        throw err;
      }
      throw new PcmError(
        'MIGRATION_FAILED',
        `Schema migration failed: ${err instanceof Error ? err.message : String(err)}`
      );
    }
  }

  public getSchemaStatus(): {
    current_version: number;
    expected_version: number;
    is_up_to_date: boolean;
    foreign_keys_enabled: boolean;
    sqlite_version: string;
    applied_migrations: Array<{ version: number; name: string; applied_at: string }>;
  } {
    const applied = this.all<{ version: number; name: string; applied_at: string }>(
      'SELECT version, name, applied_at FROM schema_migrations ORDER BY version ASC'
    );
    const expectedVersion = MIGRATIONS.length > 0 ? MIGRATIONS[MIGRATIONS.length - 1].version : 0;
    const currentVersion = applied.length > 0 ? Number(applied[applied.length - 1].version) : 0;

    return {
      current_version: currentVersion,
      expected_version: expectedVersion,
      is_up_to_date: currentVersion === expectedVersion,
      foreign_keys_enabled: this.foreignKeysEnabled(),
      sqlite_version: this.sqliteVersion(),
      applied_migrations: applied.map((r) => ({
        version: Number(r.version),
        name: String(r.name),
        applied_at: String(r.applied_at),
      })),
    };
  }

  public close(): void {
    this.driver.close();
    this.inTransaction = false;
  }
}
