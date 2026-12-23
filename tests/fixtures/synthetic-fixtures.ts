import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { type PcmConfig, loadConfig } from '../../src/config.js';
import { PcmService } from '../../src/services/pcm-service.js';
import { SqliteDatabase } from '../../src/storage/database.js';
import type { DatabaseDriver, RunResult } from '../../src/storage/driver.js';
import { NodeSqliteDriver } from '../../src/storage/sqlite-driver.js';

export class FaultInjectingDriver implements DatabaseDriver {
  public readonly engine = 'sqlite' as const;
  public readonly location: string;
  public failOnSqlMatch: RegExp | null = null;
  private readonly inner: NodeSqliteDriver;

  constructor(dbPath: string) {
    this.inner = new NodeSqliteDriver(dbPath);
    this.location = this.inner.location;
  }

  public isOpen(): boolean { return this.inner.isOpen(); }
  public version(): string { return this.inner.version(); }
  public exec(sql: string): void { this.inner.exec(sql); }
  public run(sql: string, params: unknown[] = []): RunResult {
    if (this.failOnSqlMatch && this.failOnSqlMatch.test(sql)) {
      throw new Error('Injected test fault during SQL write');
    }
    return this.inner.run(sql, params);
  }
  public all<T = Record<string, unknown>>(sql: string, params: unknown[] = []): T[] {
    return this.inner.all<T>(sql, params);
  }
  public get<T = Record<string, unknown>>(sql: string, params: unknown[] = []): T | undefined {
    return this.inner.get<T>(sql, params);
  }
  public async backupToFile(destPath: string): Promise<void> {
    await this.inner.backupToFile(destPath);
  }
  public checkpoint(): void { this.inner.checkpoint(); }
  public close(): void { this.inner.close(); }
}

export interface IsolatedTestEnv {
  tempRoot: string;
  config: PcmConfig;
  driver: FaultInjectingDriver;
  db: SqliteDatabase;
  service: PcmService;
  cleanup: () => void;
}

export function createIsolatedTestEnv(
  namespace = 'test_ns',
  options?: { exposeHostPaths?: boolean }
): IsolatedTestEnv {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'pcm-test-'));
  const dataDir = path.join(tempRoot, 'data');
  const artifactRoot = path.join(tempRoot, 'artifacts');
  const exportDir = path.join(tempRoot, 'exports');
  fs.mkdirSync(dataDir, { recursive: true });
  fs.mkdirSync(artifactRoot, { recursive: true });
  fs.mkdirSync(exportDir, { recursive: true });

  const config = loadConfig({
    dataDir,
    namespace,
    artifactRoot,
    exportDir,
    logLevel: 'silent',
    transport: 'http',
  });

  const driver = new FaultInjectingDriver(config.dbPath);
  const db = new SqliteDatabase(driver);
  db.runMigrations();
  const service = new PcmService(db, config, undefined, {
    namespace,
    exposeHostPaths: options?.exposeHostPaths ?? false,
  });

  return {
    tempRoot,
    config,
    driver,
    db,
    service,
    cleanup: () => {
      try { db.close(); } catch { /* ignore */ }
      try { fs.rmSync(tempRoot, { recursive: true, force: true }); } catch { /* ignore */ }
    },
  };
}

export const SYNTHETIC_FIXTURES = {
  projectAlpha: {
    name: 'ZyroG2i Xlyo Runtime Core',
    description: 'Compact runtime stack and Task Maxer deployment verification project',
    objectives: ['Persist authoritative operational state across restarts', 'Provide bounded context bundles'],
    constraints: ['Durable SQLite WAL persistence', 'Strict tenant isolation'],
    status: 'active' as const,
  },
  projectUnrelated: {
    name: 'Unrelated Secondary Initiative',
    description: 'Separate project used to verify context bundle isolation',
    objectives: ['Stay excluded from Project Alpha worker context views'],
    constraints: ['Strict isolation'],
    status: 'active' as const,
  },
  taskPrimary: {
    title: 'Implement PCM SQLite Migration & Receipt Ledger',
    initial_request_summary: 'Build transactional migrations and atomic receipt recording',
    confirmed_specification: {
      storage_engine: 'SQLite3 WAL with foreign_keys=ON',
      concurrency_control: 'Optimistic locking via expected_version',
      receipt_policy: 'Atomic commit with entity mutation',
    },
    constraints: ['Never fall back to in-memory database', 'Use parameterized queries'],
    assumptions: ['Local POSIX volume supports WAL locking'],
    acceptance_criteria: [
      { id: 'ac_fk', description: 'Foreign keys enabled', mandatory: true, met: false },
      { id: 'ac_atomic', description: 'Atomic mutations and receipts', mandatory: true, met: false },
    ],
    status: 'draft' as const,
    priority: 'high' as const,
    current_stage: 'specification_confirmed',
    assignments: [{ worker_id: 'zyro-worker-01', role: 'backend-implementer' }],
    dependency_refs: ['dep_schema_v1'],
    open_questions: [{ id: 'oq_backup', question: 'Use online backup API?', resolved: false }],
    blockers: [{ id: 'blk_audit', description: 'Awaiting security review', resolved: false }],
    verification_status: 'not_started' as const,
  },
  decisionLayaSample: {
    state_version_observed: 1,
    objective: 'Select snapshot consistency mechanism',
    options: [
      {
        option_id: 'opt_sqlite_backup_api',
        description: 'Use node:sqlite online backup API',
        selection_probability: 0.82,
        suitability_score: 0.94,
        route_status: 'viable',
        evidence_refs: ['ev_sqlite_docs_backup'],
      },
      {
        option_id: 'opt_raw_file_cp',
        description: 'Copy raw SQLite file directly',
        selection_probability: 0.18,
        suitability_score: 0.15,
        route_status: 'failed',
        evidence_refs: ['ev_corruption_risk'],
      },
    ],
    chosen_option: 'opt_sqlite_backup_api',
    selection_basis: 'Point-in-time transactional consistency',
    assessment_confidence: 0.91,
    evidence_refs: ['ev_sqlite_docs_backup'],
  },
};
