export interface RunResult {
  changes: number;
  lastInsertRowid: number;
}

export type SqlParam = string | number | bigint | Uint8Array | null;

/**
 * Storage driver abstraction backed by SQLite WAL (node:sqlite) by default.
 * Designed so a PostgreSQL adapter implementing the same SQL-parameterized contract
 * can be plugged in later via DATABASE_URL without modifying PCM domain/service invariants.
 */
export interface DatabaseDriver {
  readonly engine: 'sqlite' | 'postgres';
  readonly location: string;
  isOpen(): boolean;
  version(): string;
  exec(sql: string): void;
  run(sql: string, params?: unknown[]): RunResult;
  all<T = Record<string, unknown>>(sql: string, params?: unknown[]): T[];
  get<T = Record<string, unknown>>(sql: string, params?: unknown[]): T | undefined;
  backupToFile(destPath: string): Promise<void>;
  checkpoint(): void;
  runInTransaction?<T>(fn: () => T): T;
  close(): void;
}
