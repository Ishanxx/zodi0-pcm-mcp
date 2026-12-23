import * as fs from 'node:fs';
import * as path from 'node:path';
import { DatabaseSync, backup as sqliteBackup } from 'node:sqlite';
import { PcmError, normalizeError } from '../domain/errors.js';
import type { DatabaseDriver, RunResult, SqlParam } from './driver.js';

function normalizeParam(value: unknown): SqlParam {
  if (value === undefined || value === null) return null;
  if (typeof value === 'boolean') return value ? 1 : 0;
  if (typeof value === 'number' || typeof value === 'bigint' || typeof value === 'string') {
    return value;
  }
  if (value instanceof Uint8Array) return value;
  return JSON.stringify(value);
}

function toPlainRow<T>(row: unknown): T {
  // node:sqlite returns null-prototype objects; copy to plain object for JSON/assert consistency.
  return Object.assign({}, row) as T;
}

export function assertPersistentDbPath(dbPath: string): string {
  const trimmed = (dbPath ?? '').trim();
  if (!trimmed) {
    throw new PcmError('STORAGE_UNAVAILABLE', 'Persistent SQLite file path is required.');
  }
  if (trimmed === ':memory:' || /^file:/i.test(trimmed) || trimmed.includes('\0')) {
    throw new PcmError(
      'STORAGE_UNAVAILABLE',
      'In-memory storage, file: URIs, and null bytes are forbidden for PCM persistent SQLite path.'
    );
  }
  return path.resolve(trimmed);
}

export class NodeSqliteDriver implements DatabaseDriver {
  public readonly engine = 'sqlite' as const;
  public readonly location: string;
  private db: DatabaseSync | null = null;

  constructor(dbPath: string) {
    this.location = assertPersistentDbPath(dbPath);
    fs.mkdirSync(path.dirname(this.location), { recursive: true });
    try {
      this.db = new DatabaseSync(this.location);
      this.db.exec('PRAGMA foreign_keys = ON;');
      this.db.exec('PRAGMA journal_mode = WAL;');
      this.db.exec('PRAGMA synchronous = FULL;');
      this.db.exec('PRAGMA busy_timeout = 5000;');
      const fkRow = this.get<{ foreign_keys: number }>('PRAGMA foreign_keys;');
      if (!fkRow || Number(fkRow.foreign_keys) !== 1) {
        throw new PcmError('STORAGE_UNAVAILABLE', 'Failed to enable SQLite PRAGMA foreign_keys');
      }
    } catch (err) {
      if (this.db) {
        try {
          this.db.close();
        } catch {
          // ignore close error during init failure
        }
        this.db = null;
      }
      if (err instanceof PcmError) throw err;
      throw new PcmError(
        'STORAGE_UNAVAILABLE',
        `Failed to initialize SQLite database: ${err instanceof Error ? err.message : String(err)}`
      );
    }
  }

  private ensureOpen(): DatabaseSync {
    if (!this.db) {
      throw new PcmError('STORAGE_UNAVAILABLE', 'SQLite database connection is closed');
    }
    return this.db;
  }

  public isOpen(): boolean {
    return this.db !== null;
  }

  public version(): string {
    const row = this.get<{ v: string }>('SELECT sqlite_version() as v');
    return row ? String(row.v) : 'unknown';
  }

  public exec(sql: string): void {
    const db = this.ensureOpen();
    try {
      db.exec(sql);
    } catch (err) {
      throw normalizeError(err);
    }
  }

  public run(sql: string, params: unknown[] = []): RunResult {
    const db = this.ensureOpen();
    try {
      const stmt = db.prepare(sql);
      const res = stmt.run(...params.map(normalizeParam));
      return {
        changes: Number(res.changes),
        lastInsertRowid: Number(res.lastInsertRowid),
      };
    } catch (err) {
      throw normalizeError(err);
    }
  }

  public all<T = Record<string, unknown>>(sql: string, params: unknown[] = []): T[] {
    const db = this.ensureOpen();
    try {
      const stmt = db.prepare(sql);
      const rows = stmt.all(...params.map(normalizeParam));
      return rows.map((r) => toPlainRow<T>(r));
    } catch (err) {
      throw normalizeError(err);
    }
  }

  public get<T = Record<string, unknown>>(sql: string, params: unknown[] = []): T | undefined {
    const db = this.ensureOpen();
    try {
      const stmt = db.prepare(sql);
      const row = stmt.get(...params.map(normalizeParam));
      return row === undefined ? undefined : toPlainRow<T>(row);
    } catch (err) {
      throw normalizeError(err);
    }
  }

  public async backupToFile(destPath: string): Promise<void> {
    const db = this.ensureOpen();
    const resolvedDest = assertPersistentDbPath(destPath);
    fs.mkdirSync(path.dirname(resolvedDest), { recursive: true });
    const tmpDest = `${resolvedDest}.tmp-${process.pid}-${Date.now()}`;
    try {
      await sqliteBackup(db, tmpDest);
      try {
        fs.chmodSync(tmpDest, 0o600);
      } catch {
        // best effort on non-POSIX filesystems
      }
      fs.renameSync(tmpDest, resolvedDest);
    } catch (err) {
      try {
        if (fs.existsSync(tmpDest)) fs.unlinkSync(tmpDest);
      } catch {
        // ignore cleanup error
      }
      throw normalizeError(err);
    }
  }

  public checkpoint(): void {
    if (!this.db) return;
    try {
      this.db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
    } catch {
      // Best-effort during shutdown; WAL stays crash-safe regardless.
    }
  }

  public close(): void {
    if (!this.db) return;
    this.checkpoint();
    try {
      this.db.close();
    } finally {
      this.db = null;
    }
  }
}
