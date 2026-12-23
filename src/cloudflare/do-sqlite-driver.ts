import { PcmError, normalizeError } from '../domain/errors.js';
import type { DatabaseDriver, RunResult, SqlParam } from '../storage/driver.js';

export interface CfSqlCursor {
  toArray(): Array<Record<string, unknown>>;
  rowsRead: number;
  rowsWritten: number;
}

export interface CfSqlStorage {
  exec(query: string, ...bindings: unknown[]): CfSqlCursor;
}

export interface CfDurableObjectStorage {
  sql: CfSqlStorage;
  transactionSync<T>(closure: () => T): T;
}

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
  return Object.assign({}, row) as T;
}

/**
 * Storage driver adapter for Cloudflare SQLite-backed Durable Objects.
 *
 * Uses `ctx.storage.sql` synchronously and delegates transactions to
 * `ctx.storage.transactionSync(...)`, preserving every PCM ACID and
 * optimistic-concurrency invariant without relying on Node filesystem SQLite.
 */
export class DoSqliteDriver implements DatabaseDriver {
  public readonly engine = 'sqlite' as const;
  public readonly location: string;
  private readonly storage: CfDurableObjectStorage;
  private open = true;

  constructor(storage: CfDurableObjectStorage, location = 'cloudflare-durable-object:sqlite') {
    this.storage = storage;
    this.location = location;
    try {
      this.storage.sql.exec('PRAGMA foreign_keys = ON;');
      const fkRow = this.get<{ foreign_keys: number }>('PRAGMA foreign_keys;');
      if (!fkRow || Number(fkRow.foreign_keys) !== 1) {
        throw new PcmError('STORAGE_UNAVAILABLE', 'Failed to enable SQLite PRAGMA foreign_keys');
      }
    } catch (err) {
      if (err instanceof PcmError) throw err;
      throw new PcmError(
        'STORAGE_UNAVAILABLE',
        `Failed to initialize Durable Object SQLite storage: ${err instanceof Error ? err.message : String(err)}`
      );
    }
  }

  private ensureOpen(): CfSqlStorage {
    if (!this.open) {
      throw new PcmError('STORAGE_UNAVAILABLE', 'Durable Object SQLite storage is closed');
    }
    return this.storage.sql;
  }

  public isOpen(): boolean {
    return this.open;
  }

  public version(): string {
    // Cloudflare Durable Object SQLite disables the sqlite_version() SQL function.
    return 'cloudflare-durable-object-sqlite';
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
      // Drain cursor so the statement executes completely before querying changes().
      db.exec(sql, ...params.map(normalizeParam)).toArray();
      // Use SQLite's exact changes() rather than cursor.rowsWritten (which also counts index writes).
      const metaRows = db.exec('SELECT changes() AS changes, last_insert_rowid() AS last_id').toArray();
      const meta = metaRows[0] as { changes?: number | bigint; last_id?: number | bigint } | undefined;
      return {
        changes: Number(meta?.changes ?? 0),
        lastInsertRowid: Number(meta?.last_id ?? 0),
      };
    } catch (err) {
      throw normalizeError(err);
    }
  }

  public all<T = Record<string, unknown>>(sql: string, params: unknown[] = []): T[] {
    const db = this.ensureOpen();
    try {
      return db
        .exec(sql, ...params.map(normalizeParam))
        .toArray()
        .map((r) => toPlainRow<T>(r));
    } catch (err) {
      throw normalizeError(err);
    }
  }

  public get<T = Record<string, unknown>>(sql: string, params: unknown[] = []): T | undefined {
    const db = this.ensureOpen();
    try {
      const rows = db.exec(sql, ...params.map(normalizeParam)).toArray();
      return rows.length === 0 ? undefined : toPlainRow<T>(rows[0]);
    } catch (err) {
      throw normalizeError(err);
    }
  }

  public runInTransaction<T>(fn: () => T): T {
    this.ensureOpen();
    return this.storage.transactionSync(fn);
  }

  public async backupToFile(_destPath: string): Promise<void> {
    throw new PcmError(
      'INVALID_INPUT',
      'Local filesystem snapshot backup is unavailable on Cloudflare Workers. Use pcm_context_bundle_get with include_all_project_entities=true for portable audits.'
    );
  }

  public checkpoint(): void {
    // Managed by Cloudflare Durable Object SQLite storage engine.
  }

  public close(): void {
    this.open = false;
  }
}
