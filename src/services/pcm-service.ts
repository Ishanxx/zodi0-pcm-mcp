import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import type { PcmConfig, StderrLogger } from '../config.js';
import { StderrLogger as DefaultLogger } from '../config.js';
import { PcmError } from '../domain/errors.js';
import {
  ARTIFACT_VERIFICATION_VALUES,
  ASSUMPTION_HANDLING_VALUES,
  AUTONOMY_VALUES,
  type AcceptanceCriterion,
  type ArtifactRecord,
  CAPABILITY_OBSERVATION_KINDS,
  CLARIFICATION_STRICTNESS_VALUES,
  type CapabilityObservationRecord,
  type DecisionOption,
  type DecisionRecord,
  EXPERTISE_MODE_VALUES,
  type KnowledgeNavigationRecord,
  MAX_ARRAY_ITEMS,
  MAX_POINTER_TEXT_LENGTH,
  MAX_SHORT_TEXT_LENGTH,
  MAX_TEXT_LENGTH,
  MEMORY_SCOPES,
  MEMORY_STATUS_VALUES,
  MEMORY_TYPES,
  type MemoryRecord,
  PRIVACY_CLASSIFICATIONS,
  PROFILE_ALLOWLIST_FIELDS,
  PROJECT_STATUS_VALUES,
  type ProjectRecord,
  type ProvenanceInfo,
  RECEIPT_OUTCOME_VALUES,
  RISK_TOLERANCE_VALUES,
  RUNTIME_ROUTE_STATUS_VALUES,
  type ReceiptRecord,
  type RuntimeRouteRecord,
  TASK_PRIORITY_VALUES,
  TASK_STATUS_VALUES,
  TASK_VERIFICATION_VALUES,
  TONE_VALUES,
  type TaskAssignment,
  type TaskBlocker,
  type TaskOpenQuestion,
  type TaskRecord,
  type UserProfile,
  VERBOSITY_VALUES,
  VERIFICATION_EFFORT_VALUES,
  assertEnum,
  assertExpectedVersion,
  assertNoCallerNamespaceSpoofing,
  assertNoSecrets,
  assertNonEmptyString,
  assertObject,
  assertOptionalString,
  assertStringArray,
  assertUnitInterval,
  canonicalizeJson,
  computePayloadHash,
  escapeLikePattern,
  redactSecrets,
  validateArtifactReference,
  validatePagination,
  validateTaskStatusTransition,
} from '../domain/schemas.js';
import type { SqliteDatabase } from '../storage/database.js';
import {
  mapArtifactRow,
  mapCapabilityObservationRow,
  mapDecisionRow,
  mapKnowledgeNavigationRow,
  mapMemoryRow,
  mapProfileRow,
  mapProjectRow,
  mapReceiptRow,
  mapRuntimeRouteRow,
  mapTaskRow,
} from '../storage/repositories/index.js';

export interface PaginatedResult<T> {
  items: T[];
  total_count: number;
  limit: number;
  offset: number;
  has_more: boolean;
}

export interface MutationResult<T> {
  entity: T;
  receipt: ReceiptRecord;
  idempotent_replay: boolean;
}

export interface VerifiedActorIdentity {
  display: string;
  auth_method: 'oauth' | 'api_key' | 'stdio' | 'system';
  session_client_name?: string | null;
  client_name?: string | null;
  client_id?: string | null;
  credential_id?: string | null;
  api_key_label?: string | null;
  user_email?: string | null;
}

export interface PcmServiceOptions {
  namespace?: string;
  exposeHostPaths?: boolean;
  actorIdentity?: VerifiedActorIdentity;
}

const DEFAULT_STALE_THRESHOLDS_SECONDS: Record<string, number> = {
  last_known_availability: 300,
  measured_performance: 86400,
  static_capability: 604800,
};

const ALLOWED_ENTITY_TABLES = new Set([
  'projects',
  'tasks',
  'memories',
  'decisions',
  'artifacts',
  'runtime_routes',
  'capability_observations',
  'receipts',
  'knowledge_navigation',
]);

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function computeChangedFields(
  before: Record<string, unknown>,
  after: Record<string, unknown>,
  keys: readonly string[]
): string[] {
  const changed: string[] = [];
  for (const key of keys) {
    if (canonicalizeJson(before[key]) !== canonicalizeJson(after[key])) {
      changed.push(key);
    }
  }
  return changed;
}

export class PcmService {
  public readonly db: SqliteDatabase;
  public readonly config: PcmConfig;
  public readonly logger: StderrLogger;
  public readonly actorIdentity: VerifiedActorIdentity;
  private readonly boundNamespace: string;
  private readonly exposeHostPaths: boolean;

  constructor(
    db: SqliteDatabase,
    config: PcmConfig,
    logger?: StderrLogger,
    options?: PcmServiceOptions
  ) {
    this.db = db;
    this.config = config;
    this.boundNamespace = options?.namespace ?? config.namespace;
    this.exposeHostPaths = options?.exposeHostPaths ?? config.transport === 'stdio';
    this.logger = logger ?? new DefaultLogger(config.logLevel, this.boundNamespace);
    this.actorIdentity = options?.actorIdentity ?? {
      display: this.exposeHostPaths ? 'stdio:local' : 'system:internal',
      auth_method: this.exposeHostPaths ? 'stdio' : 'system',
    };
  }

  public get namespace(): string {
    return this.boundNamespace;
  }

  private nowIso(): string {
    return new Date().toISOString();
  }

  private newId(prefix?: string): string {
    const uuid = crypto.randomUUID();
    return prefix ? `${prefix}_${uuid}` : uuid;
  }

  private get artifactRootForNamespace(): string {
    return this.boundNamespace === this.config.namespace
      ? this.config.artifactRoot
      : path.join(this.config.artifactRoot, this.boundNamespace);
  }

  private get exportDirForNamespace(): string {
    return this.boundNamespace === this.config.namespace
      ? this.config.exportDir
      : path.join(this.config.exportDir, this.boundNamespace);
  }

  private resolveActorAttribution(rawInput: Record<string, unknown>): string {
    const callerLabel = assertOptionalString(rawInput.actor_attribution, 'actor_attribution', MAX_SHORT_TEXT_LENGTH);
    if (callerLabel && callerLabel.trim().length > 0) {
      return callerLabel.trim();
    }
    return this.actorIdentity.display;
  }

  private buildVerifiedActorMetadata(): Record<string, unknown> {
    const meta: Record<string, unknown> = {
      auth_method: this.actorIdentity.auth_method,
      display: this.actorIdentity.display,
    };
    if (this.actorIdentity.session_client_name) {
      meta.mcp_client_name = this.actorIdentity.session_client_name;
    }
    if (this.actorIdentity.client_name) {
      meta.client_name = this.actorIdentity.client_name;
    }
    if (this.actorIdentity.client_id) {
      meta.client_id = this.actorIdentity.client_id;
    }
    if (this.actorIdentity.api_key_label) {
      meta.api_key_label = this.actorIdentity.api_key_label;
    }
    if (this.actorIdentity.credential_id) {
      meta.credential_id = this.actorIdentity.credential_id;
    }
    return meta;
  }

  private validateProvenance(raw: unknown): ProvenanceInfo | null {
    if (raw === undefined || raw === null) return null;
    const obj = assertObject(raw, 'provenance');
    assertNoSecrets(obj, 'provenance');
    return {
      ...(obj.source !== undefined
        ? { source: assertNonEmptyString(obj.source, 'provenance.source', MAX_SHORT_TEXT_LENGTH) }
        : {}),
      ...(obj.actor !== undefined
        ? { actor: assertNonEmptyString(obj.actor, 'provenance.actor', MAX_SHORT_TEXT_LENGTH) }
        : {}),
      ...(obj.recorded_reason !== undefined
        ? {
            recorded_reason: assertNonEmptyString(
              obj.recorded_reason,
              'provenance.recorded_reason',
              MAX_SHORT_TEXT_LENGTH
            ),
          }
        : {}),
      ...(obj.external_ref !== undefined
        ? {
            external_ref: assertNonEmptyString(
              obj.external_ref,
              'provenance.external_ref',
              MAX_SHORT_TEXT_LENGTH
            ),
          }
        : {}),
    };
  }

  private applyCreateProvenance(raw: unknown): ProvenanceInfo {
    const base = this.validateProvenance(raw) ?? {};
    return {
      ...base,
      created_by: this.actorIdentity.display,
      last_updated_by: this.actorIdentity.display,
    };
  }

  private applyUpdateProvenance(existing: ProvenanceInfo | null, raw: unknown): ProvenanceInfo {
    const validated = raw !== undefined ? this.validateProvenance(raw) : null;
    const createdBy = existing?.created_by ?? this.actorIdentity.display;
    return {
      ...(existing ?? {}),
      ...(validated ?? {}),
      created_by: createdBy,
      last_updated_by: this.actorIdentity.display,
    };
  }

  /**
   * Multi-tenant invariant: ALWAYS return NOT_FOUND if an entity does not exist in THIS namespace.
   * Never distinguish "exists in another namespace" from "does not exist" (closes ID enumeration oracle).
   */
  private assertEntityInNamespace(table: string, id: string, entityLabel: string): void {
    if (!ALLOWED_ENTITY_TABLES.has(table)) {
      throw new PcmError('INTERNAL_ERROR', `Invalid entity table "${table}"`);
    }
    const row = this.db.get<{ id: string }>(
      `SELECT id FROM ${table} WHERE id = ? AND namespace_id = ?`,
      [id, this.namespace]
    );
    if (!row) {
      throw new PcmError('NOT_FOUND', `${entityLabel} "${id}" was not found`, {
        entity: entityLabel,
        id,
      });
    }
  }

  private assertIdAvailable(table: string, id: string): void {
    if (!ALLOWED_ENTITY_TABLES.has(table)) {
      throw new PcmError('INTERNAL_ERROR', `Invalid entity table "${table}"`);
    }
    const existing = this.db.get(`SELECT 1 FROM ${table} WHERE id = ?`, [id]);
    if (existing) {
      throw new PcmError('CONFLICT', `Identifier "${id}" is unavailable`);
    }
  }

  private executeWriteWithReceipt<T>(params: {
    operation: string;
    eventType: string;
    rawInput: Record<string, unknown>;
    mutate: (now: string) => {
      entity: T;
      entityId?: string | null;
      taskId?: string | null;
      projectId?: string | null;
      summary: string;
      evidenceRefs?: string[];
      artifactRefs?: string[];
      stateVersions?: Record<string, number>;
      metadata?: Record<string, unknown>;
      changedFields?: string[];
      changeSummary?: string | null;
    };
  }): MutationResult<T> {
    const { operation, eventType, rawInput, mutate } = params;
    assertNoCallerNamespaceSpoofing(rawInput, this.namespace);

    const idempotencyKey = assertOptionalString(rawInput.idempotency_key, 'idempotency_key', MAX_SHORT_TEXT_LENGTH);
    const correlationId = assertOptionalString(rawInput.correlation_id, 'correlation_id', MAX_SHORT_TEXT_LENGTH);
    const actorAttribution = this.resolveActorAttribution(rawInput);
    const callerChangeSummary = assertOptionalString(rawInput.change_summary, 'change_summary', MAX_POINTER_TEXT_LENGTH);
    if (callerChangeSummary) {
      assertNoSecrets(callerChangeSummary, 'change_summary');
    }
    const payloadHash = idempotencyKey ? computePayloadHash(operation, rawInput) : null;

    return this.db.transaction(() => {
      if (idempotencyKey && payloadHash) {
        const existingKey = this.db.get<{
          operation: string;
          payload_hash: string;
          response_json: string;
        }>(
          `SELECT operation, payload_hash, response_json
           FROM idempotency_keys
           WHERE namespace_id = ? AND idempotency_key = ?`,
          [this.namespace, idempotencyKey]
        );
        if (existingKey) {
          if (existingKey.operation !== operation || existingKey.payload_hash !== payloadHash) {
            throw new PcmError(
              'DUPLICATE_IDEMPOTENCY_KEY',
              `Idempotency key "${idempotencyKey}" was already used with a different operation or payload`,
              { idempotency_key: idempotencyKey, existing_operation: existingKey.operation, requested_operation: operation }
            );
          }
          const cached = JSON.parse(existingKey.response_json) as { entity: T; receipt: ReceiptRecord };
          return { entity: cached.entity, receipt: cached.receipt, idempotent_replay: true };
        }
      }

      const now = this.nowIso();
      const mutationOut = mutate(now);

      const receiptId = this.newId('rcpt');
      const safeSummary = redactSecrets(mutationOut.summary);
      const baseMeta = mutationOut.metadata ? redactSecrets(mutationOut.metadata) : {};
      const finalChangeSummary = callerChangeSummary
        ? redactSecrets(callerChangeSummary)
        : mutationOut.changeSummary
          ? redactSecrets(mutationOut.changeSummary)
          : null;
      const mergedMetadata: Record<string, unknown> = {
        ...baseMeta,
        ...(mutationOut.changedFields && mutationOut.changedFields.length > 0
          ? { changed_fields: mutationOut.changedFields }
          : {}),
        ...(finalChangeSummary ? { change_summary: finalChangeSummary } : {}),
        // Always last so caller-supplied metadata or actor_attribution can never overwrite/hide server-verified identity.
        verified_actor: this.buildVerifiedActorMetadata(),
      };

      this.db.run(
        `INSERT INTO receipts (
          id, namespace_id, task_id, project_id, correlation_id, idempotency_key,
          event_type, operation, actor_attribution, timestamp, outcome, summary,
          evidence_refs_json, artifact_refs_json, state_versions_json, metadata_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          receiptId,
          this.namespace,
          mutationOut.taskId ?? null,
          mutationOut.projectId ?? null,
          correlationId,
          idempotencyKey,
          eventType,
          operation,
          actorAttribution,
          now,
          'success',
          safeSummary,
          JSON.stringify(mutationOut.evidenceRefs ?? []),
          JSON.stringify(mutationOut.artifactRefs ?? []),
          mutationOut.stateVersions ? JSON.stringify(mutationOut.stateVersions) : null,
          JSON.stringify(mergedMetadata),
        ]
      );

      const receiptRow = this.db.get('SELECT * FROM receipts WHERE id = ? AND namespace_id = ?', [
        receiptId,
        this.namespace,
      ]);
      if (!receiptRow) {
        throw new PcmError('INTERNAL_ERROR', 'Failed to read committed receipt');
      }
      const receipt = mapReceiptRow(receiptRow);

      if (idempotencyKey && payloadHash) {
        this.db.run(
          `INSERT INTO idempotency_keys (
            namespace_id, idempotency_key, operation, payload_hash, receipt_id, response_json, created_at, entity_id
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            this.namespace,
            idempotencyKey,
            operation,
            payloadHash,
            receiptId,
            JSON.stringify({ entity: mutationOut.entity, receipt }),
            now,
            mutationOut.entityId ?? null,
          ]
        );
      }

      return { entity: mutationOut.entity, receipt, idempotent_replay: false };
    });
  }

  // ==========================================================================
  // 1. Health & Readiness
  // ==========================================================================

  public health(rawInput: Record<string, unknown> = {}): Record<string, unknown> {
    assertNoCallerNamespaceSpoofing(rawInput, this.namespace);
    if (!this.db.isOpen()) {
      throw new PcmError('STORAGE_UNAVAILABLE', 'Database is not open');
    }
    const probe = this.db.get<{ ok: number }>('SELECT 1 as ok');
    const schema = this.db.getSchemaStatus();
    if (!probe || Number(probe.ok) !== 1 || !schema.foreign_keys_enabled || !schema.is_up_to_date) {
      throw new PcmError('STORAGE_UNAVAILABLE', 'Database readiness check failed');
    }

    const count = (table: string): number =>
      Number(
        this.db.get<{ cnt: number }>(`SELECT COUNT(*) as cnt FROM ${table} WHERE namespace_id = ?`, [
          this.namespace,
        ])?.cnt ?? 0
      );

    return {
      status: 'ready',
      service: 'zyrog2i-pcm-deployment-mcp',
      version: '3.0.0',
      namespace: this.namespace,
      timestamp: this.nowIso(),
      schema,
      storage: {
        engine: this.db.driver.engine,
        ...(this.exposeHostPaths
          ? {
              db_path: this.config.dbPath,
              artifact_root: this.artifactRootForNamespace,
              export_dir: this.exportDirForNamespace,
            }
          : {}),
      },
      namespace_counts: {
        projects: count('projects'),
        tasks: count('tasks'),
        memories: count('memories'),
        decisions: count('decisions'),
        artifacts: count('artifacts'),
        runtime_routes: count('runtime_routes'),
        capability_observations: count('capability_observations'),
        receipts: count('receipts'),
      },
    };
  }

  // ==========================================================================
  // 2. User Profile
  // ==========================================================================

  private ensureDefaultProfile(): UserProfile {
    const existing = this.db.get('SELECT * FROM profiles WHERE namespace_id = ?', [this.namespace]);
    if (existing) return mapProfileRow(existing);
    const now = this.nowIso();
    const id = `profile_${this.namespace}`;
    this.db.run(
      `INSERT OR IGNORE INTO profiles (
        id, namespace_id, clarification_strictness, risk_tolerance, tone, verbosity,
        expertise_mode, assumption_handling, verification_effort, autonomy,
        version, created_at, updated_at
      ) VALUES (?, ?, 'medium', 'moderate', 'direct', 'concise', 'expert', 'state_explicitly', 'strict', 'collaborative', 1, ?, ?)`,
      [id, this.namespace, now, now]
    );
    const created = this.db.get('SELECT * FROM profiles WHERE namespace_id = ?', [this.namespace]);
    if (!created) throw new PcmError('INTERNAL_ERROR', 'Failed to initialize default profile');
    return mapProfileRow(created);
  }

  public profileGet(rawInput: Record<string, unknown> = {}): UserProfile {
    assertNoCallerNamespaceSpoofing(rawInput, this.namespace);
    return this.ensureDefaultProfile();
  }

  public profileUpdate(rawInput: Record<string, unknown>): MutationResult<UserProfile> {
    const input = assertObject(rawInput, 'profile_update');
    assertNoCallerNamespaceSpoofing(input, this.namespace);
    assertNoSecrets(input, 'profile_update');

    const expectedVersion = assertExpectedVersion(input.expected_version);
    const allowedTopLevelKeys = new Set<string>([
      ...PROFILE_ALLOWLIST_FIELDS,
      'expected_version',
      'idempotency_key',
      'correlation_id',
      'actor_attribution',
    ]);
    for (const key of Object.keys(input)) {
      if (!allowedTopLevelKeys.has(key)) {
        throw new PcmError(
          'INVALID_INPUT',
          `Unapproved profile field "${key}". Only allowlisted interaction preferences are accepted.`,
          { field: key, reason: 'UNAPPROVED_PROFILE_FIELD', allowed_fields: PROFILE_ALLOWLIST_FIELDS }
        );
      }
    }

    const touchedFields = PROFILE_ALLOWLIST_FIELDS.filter((k) => input[k] !== undefined);
    if (touchedFields.length === 0) {
      throw new PcmError('INVALID_INPUT', 'At least one allowlisted profile field must be provided', {
        allowed_fields: PROFILE_ALLOWLIST_FIELDS,
      });
    }

    return this.executeWriteWithReceipt({
      operation: 'profile_update',
      eventType: 'profile.updated',
      rawInput: input,
      mutate: (now) => {
        const current = this.ensureDefaultProfile();
        if (current.version !== expectedVersion) {
          throw new PcmError(
            'VERSION_CONFLICT',
            `Profile version conflict: expected=${expectedVersion}, actual=${current.version}`,
            { expected_version: expectedVersion, actual_version: current.version }
          );
        }

        const next: UserProfile = {
          ...current,
          clarification_strictness:
            input.clarification_strictness !== undefined
              ? assertEnum(input.clarification_strictness, CLARIFICATION_STRICTNESS_VALUES, 'clarification_strictness')
              : current.clarification_strictness,
          risk_tolerance:
            input.risk_tolerance !== undefined
              ? assertEnum(input.risk_tolerance, RISK_TOLERANCE_VALUES, 'risk_tolerance')
              : current.risk_tolerance,
          tone: input.tone !== undefined ? assertEnum(input.tone, TONE_VALUES, 'tone') : current.tone,
          verbosity:
            input.verbosity !== undefined ? assertEnum(input.verbosity, VERBOSITY_VALUES, 'verbosity') : current.verbosity,
          expertise_mode:
            input.expertise_mode !== undefined
              ? assertEnum(input.expertise_mode, EXPERTISE_MODE_VALUES, 'expertise_mode')
              : current.expertise_mode,
          assumption_handling:
            input.assumption_handling !== undefined
              ? assertEnum(input.assumption_handling, ASSUMPTION_HANDLING_VALUES, 'assumption_handling')
              : current.assumption_handling,
          verification_effort:
            input.verification_effort !== undefined
              ? assertEnum(input.verification_effort, VERIFICATION_EFFORT_VALUES, 'verification_effort')
              : current.verification_effort,
          autonomy:
            input.autonomy !== undefined ? assertEnum(input.autonomy, AUTONOMY_VALUES, 'autonomy') : current.autonomy,
          version: current.version + 1,
          updated_at: now,
        };

        const res = this.db.run(
          `UPDATE profiles
           SET clarification_strictness = ?, risk_tolerance = ?, tone = ?, verbosity = ?,
               expertise_mode = ?, assumption_handling = ?, verification_effort = ?, autonomy = ?,
               version = ?, updated_at = ?
           WHERE namespace_id = ? AND version = ?`,
          [
            next.clarification_strictness,
            next.risk_tolerance,
            next.tone,
            next.verbosity,
            next.expertise_mode,
            next.assumption_handling,
            next.verification_effort,
            next.autonomy,
            next.version,
            next.updated_at,
            this.namespace,
            expectedVersion,
          ]
        );
        if (res.changes !== 1) throw new PcmError('VERSION_CONFLICT', 'Profile update conflicted concurrently');

        return {
          entity: next,
          entityId: next.id,
          summary: `Updated user profile (${touchedFields.join(', ')}) to v${next.version}`,
          stateVersions: { profile: next.version },
          metadata: { updated_fields: touchedFields },
          changedFields: touchedFields,
          changeSummary: `Updated profile fields: ${touchedFields.join(', ')}`,
        };
      },
    });
  }

  // ==========================================================================
  // 3. Memory Operations
  // ==========================================================================

  private upsertMemorySearchIndex(memory: MemoryRecord): void {
    const searchable = [memory.content, memory.type, memory.scope, memory.source_type ?? '', memory.source_ref ?? '']
      .join(' ')
      .toLowerCase();
    const tagsText = memory.tags.join(' ').toLowerCase();
    this.db.run(
      `INSERT INTO memories_search_index (memory_id, namespace_id, searchable_text, tags_text, updated_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(memory_id) DO UPDATE SET
         searchable_text = excluded.searchable_text,
         tags_text = excluded.tags_text,
         updated_at = excluded.updated_at`,
      [memory.id, this.namespace, searchable, tagsText, memory.updated_at]
    );
  }

  public memoryCreate(rawInput: Record<string, unknown>): MutationResult<MemoryRecord> {
    const input = assertObject(rawInput, 'memory_create');
    assertNoCallerNamespaceSpoofing(input, this.namespace);
    assertNoSecrets(input, 'memory_create');

    const content = assertNonEmptyString(input.content, 'content', MAX_TEXT_LENGTH);
    const type = assertEnum(input.type, MEMORY_TYPES, 'type');
    const scope = assertEnum(input.scope, MEMORY_SCOPES, 'scope');
    const projectId = assertOptionalString(input.project_id, 'project_id', MAX_SHORT_TEXT_LENGTH);
    const taskId = assertOptionalString(input.task_id, 'task_id', MAX_SHORT_TEXT_LENGTH);
    if (scope === 'project' && !projectId) {
      throw new PcmError('INVALID_INPUT', 'project_id is required when memory scope is "project"');
    }
    if (scope === 'task' && !taskId) {
      throw new PcmError('INVALID_INPUT', 'task_id is required when memory scope is "task"');
    }
    const tags = assertStringArray(input.tags, 'tags', 50, 128);
    const sourceType = assertOptionalString(input.source_type, 'source_type', MAX_SHORT_TEXT_LENGTH);
    const sourceRef = assertOptionalString(input.source_ref, 'source_ref', MAX_SHORT_TEXT_LENGTH);
    const confidence = assertUnitInterval(input.confidence, 'confidence');
    const privacyClassification =
      input.privacy_classification !== undefined
        ? assertEnum(input.privacy_classification, PRIVACY_CLASSIFICATIONS, 'privacy_classification')
        : 'internal';
    const expiresAt = assertOptionalString(input.expires_at, 'expires_at', 64);
    const provenance = this.applyCreateProvenance(input.provenance);

    return this.executeWriteWithReceipt({
      operation: 'memory_create',
      eventType: 'memory.created',
      rawInput: input,
      mutate: (now) => {
        if (projectId) this.assertEntityInNamespace('projects', projectId, 'Project');
        if (taskId) this.assertEntityInNamespace('tasks', taskId, 'Task');

        const id =
          input.id !== undefined ? assertNonEmptyString(input.id, 'id', MAX_SHORT_TEXT_LENGTH) : this.newId('mem');
        this.assertIdAvailable('memories', id);

        const record: MemoryRecord = {
          id,
          namespace_id: this.namespace,
          content,
          type,
          scope,
          project_id: projectId,
          task_id: taskId,
          tags,
          source_type: sourceType,
          source_ref: sourceRef,
          confidence,
          privacy_classification: privacyClassification,
          expires_at: expiresAt,
          status: 'active',
          version: 1,
          provenance,
          created_at: now,
          updated_at: now,
        };

        this.db.run(
          `INSERT INTO memories (
            id, namespace_id, content, type, scope, project_id, task_id, tags_json,
            source_type, source_ref, confidence, privacy_classification, expires_at,
            status, version, provenance_json, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            record.id,
            record.namespace_id,
            record.content,
            record.type,
            record.scope,
            record.project_id,
            record.task_id,
            JSON.stringify(record.tags),
            record.source_type,
            record.source_ref,
            record.confidence,
            record.privacy_classification,
            record.expires_at,
            record.status,
            record.version,
            JSON.stringify(record.provenance),
            record.created_at,
            record.updated_at,
          ]
        );
        this.upsertMemorySearchIndex(record);

        return {
          entity: record,
          entityId: record.id,
          taskId: record.task_id,
          projectId: record.project_id,
          summary: `Created ${record.type} memory ${record.id} (scope=${record.scope})`,
          stateVersions: { [`memory:${record.id}`]: record.version },
          metadata: {
            memory_id: record.id,
            type: record.type,
            scope: record.scope,
            content_length: record.content.length,
            tags_count: record.tags.length,
          },
          changedFields: ['content', 'type', 'scope', ...(projectId ? ['project_id'] : []), ...(taskId ? ['task_id'] : []), ...(tags.length > 0 ? ['tags'] : [])],
        };
      },
    });
  }

  public memorySearch(rawInput: Record<string, unknown> = {}): PaginatedResult<MemoryRecord> {
    const input = assertObject(rawInput, 'memory_search');
    assertNoCallerNamespaceSpoofing(input, this.namespace);
    const { limit, offset } = validatePagination(input);

    const query = assertOptionalString(input.query, 'query', MAX_SHORT_TEXT_LENGTH);
    const type = input.type !== undefined ? assertEnum(input.type, MEMORY_TYPES, 'type') : null;
    const scope = input.scope !== undefined ? assertEnum(input.scope, MEMORY_SCOPES, 'scope') : null;
    const projectId = assertOptionalString(input.project_id, 'project_id', MAX_SHORT_TEXT_LENGTH);
    const taskId = assertOptionalString(input.task_id, 'task_id', MAX_SHORT_TEXT_LENGTH);
    const tag = assertOptionalString(input.tag, 'tag', 128);
    const status = input.status !== undefined ? assertEnum(input.status, MEMORY_STATUS_VALUES, 'status') : 'active';
    const includeExpired = input.include_expired === true;

    const whereClauses: string[] = ['m.namespace_id = ?'];
    const params: unknown[] = [this.namespace];
    if (input.include_all_statuses !== true) {
      whereClauses.push('m.status = ?');
      params.push(status);
    }
    if (type) {
      whereClauses.push('m.type = ?');
      params.push(type);
    }
    if (scope) {
      whereClauses.push('m.scope = ?');
      params.push(scope);
    }
    if (projectId) {
      whereClauses.push('m.project_id = ?');
      params.push(projectId);
    }
    if (taskId) {
      whereClauses.push('m.task_id = ?');
      params.push(taskId);
    }
    if (!includeExpired) {
      whereClauses.push('(m.expires_at IS NULL OR m.expires_at > ?)');
      params.push(this.nowIso());
    }
    if (query) {
      whereClauses.push("idx.searchable_text LIKE ? ESCAPE '\\'");
      params.push(`%${escapeLikePattern(query.toLowerCase())}%`);
    }
    if (tag) {
      whereClauses.push("idx.tags_text LIKE ? ESCAPE '\\'");
      params.push(`%${escapeLikePattern(tag.toLowerCase())}%`);
    }

    const whereSql = whereClauses.join(' AND ');
    const countRow = this.db.get<{ cnt: number }>(
      `SELECT COUNT(*) as cnt
       FROM memories m
       INNER JOIN memories_search_index idx ON idx.memory_id = m.id
       WHERE ${whereSql}`,
      params
    );
    const totalCount = countRow ? Number(countRow.cnt) : 0;

    const rows = this.db.all(
      `SELECT m.*
       FROM memories m
       INNER JOIN memories_search_index idx ON idx.memory_id = m.id
       WHERE ${whereSql}
       ORDER BY m.updated_at DESC, m.id ASC
       LIMIT ? OFFSET ?`,
      [...params, limit, offset]
    );
    const items = rows.map(mapMemoryRow);
    return { items, total_count: totalCount, limit, offset, has_more: offset + items.length < totalCount };
  }

  public memoryUpdate(rawInput: Record<string, unknown>): MutationResult<MemoryRecord> {
    const input = assertObject(rawInput, 'memory_update');
    assertNoCallerNamespaceSpoofing(input, this.namespace);
    assertNoSecrets(input, 'memory_update');

    const id = assertNonEmptyString(input.id, 'id', MAX_SHORT_TEXT_LENGTH);
    const expectedVersion = assertExpectedVersion(input.expected_version);

    return this.executeWriteWithReceipt({
      operation: 'memory_update',
      eventType: 'memory.updated',
      rawInput: input,
      mutate: (now) => {
        this.assertEntityInNamespace('memories', id, 'Memory');
        const row = this.db.get('SELECT * FROM memories WHERE id = ? AND namespace_id = ?', [id, this.namespace]);
        if (!row) throw new PcmError('NOT_FOUND', `Memory "${id}" was not found`);
        const current = mapMemoryRow(row);
        if (current.version !== expectedVersion) {
          throw new PcmError(
            'VERSION_CONFLICT',
            `Memory "${id}" version conflict: expected=${expectedVersion}, actual=${current.version}`,
            { id, expected_version: expectedVersion, actual_version: current.version }
          );
        }

        const updated: MemoryRecord = {
          ...current,
          content: input.content !== undefined ? assertNonEmptyString(input.content, 'content', MAX_TEXT_LENGTH) : current.content,
          type: input.type !== undefined ? assertEnum(input.type, MEMORY_TYPES, 'type') : current.type,
          tags: input.tags !== undefined ? assertStringArray(input.tags, 'tags', 50, 128) : current.tags,
          confidence: input.confidence !== undefined ? assertUnitInterval(input.confidence, 'confidence') : current.confidence,
          status: input.status !== undefined ? assertEnum(input.status, MEMORY_STATUS_VALUES, 'status') : current.status,
          privacy_classification:
            input.privacy_classification !== undefined
              ? assertEnum(input.privacy_classification, PRIVACY_CLASSIFICATIONS, 'privacy_classification')
              : current.privacy_classification,
          expires_at: input.expires_at !== undefined ? assertOptionalString(input.expires_at, 'expires_at', 64) : current.expires_at,
          source_type:
            input.source_type !== undefined ? assertOptionalString(input.source_type, 'source_type', MAX_SHORT_TEXT_LENGTH) : current.source_type,
          source_ref:
            input.source_ref !== undefined ? assertOptionalString(input.source_ref, 'source_ref', MAX_SHORT_TEXT_LENGTH) : current.source_ref,
          provenance: this.applyUpdateProvenance(current.provenance, input.provenance),
          version: current.version + 1,
          updated_at: now,
        };
        const changedFields = computeChangedFields(
          current as unknown as Record<string, unknown>,
          updated as unknown as Record<string, unknown>,
          ['content', 'type', 'tags', 'confidence', 'status', 'privacy_classification', 'expires_at', 'source_type', 'source_ref']
        );

        const res = this.db.run(
          `UPDATE memories
           SET content = ?, type = ?, tags_json = ?, confidence = ?, status = ?,
               privacy_classification = ?, expires_at = ?, source_type = ?, source_ref = ?,
               provenance_json = ?, version = ?, updated_at = ?
           WHERE id = ? AND namespace_id = ? AND version = ?`,
          [
            updated.content,
            updated.type,
            JSON.stringify(updated.tags),
            updated.confidence,
            updated.status,
            updated.privacy_classification,
            updated.expires_at,
            updated.source_type,
            updated.source_ref,
            JSON.stringify(updated.provenance),
            updated.version,
            updated.updated_at,
            id,
            this.namespace,
            expectedVersion,
          ]
        );
        if (res.changes !== 1) throw new PcmError('VERSION_CONFLICT', `Memory "${id}" concurrent update conflict`);
        this.upsertMemorySearchIndex(updated);

        return {
          entity: updated,
          entityId: updated.id,
          taskId: updated.task_id,
          projectId: updated.project_id,
          summary: `Updated memory ${updated.id} to v${updated.version} (status=${updated.status})`,
          stateVersions: { [`memory:${updated.id}`]: updated.version },
          metadata: {
            memory_id: updated.id,
            type: updated.type,
            status: updated.status,
            content_length: updated.content.length,
          },
          changedFields,
          changeSummary:
            changedFields.length > 0
              ? `Updated fields: ${changedFields.join(', ')}${current.status !== updated.status ? ` (status ${current.status}->${updated.status})` : ''}`
              : 'No content field changes (version bumped)',
        };
      },
    });
  }

  public memoryArchive(rawInput: Record<string, unknown>): MutationResult<MemoryRecord> {
    const input = assertObject(rawInput, 'memory_archive');
    return this.memoryUpdate({ ...input, status: 'archived' });
  }

  public memoryForget(rawInput: Record<string, unknown>): MutationResult<{ forgotten_id: string; purged: true }> {
    const input = assertObject(rawInput, 'memory_forget');
    assertNoCallerNamespaceSpoofing(input, this.namespace);
    const id = assertNonEmptyString(input.id, 'id', MAX_SHORT_TEXT_LENGTH);

    if (input.confirm_permanent_delete !== true || input.confirmation_phrase !== 'PERMANENTLY_FORGET') {
      throw new PcmError(
        'CONFIRMATION_REQUIRED',
        'Permanent memory forgetting requires confirm_permanent_delete=true and confirmation_phrase="PERMANENTLY_FORGET".',
        { id, required_fields: { confirm_permanent_delete: true, confirmation_phrase: 'PERMANENTLY_FORGET' } }
      );
    }

    const expectedVersion =
      input.expected_version !== undefined ? assertExpectedVersion(input.expected_version) : undefined;

    return this.executeWriteWithReceipt({
      operation: 'memory_forget',
      eventType: 'memory.permanently_forgotten',
      rawInput: input,
      mutate: () => {
        this.assertEntityInNamespace('memories', id, 'Memory');
        const row = this.db.get('SELECT * FROM memories WHERE id = ? AND namespace_id = ?', [id, this.namespace]);
        if (!row) throw new PcmError('NOT_FOUND', `Memory "${id}" was not found`);
        const current = mapMemoryRow(row);
        if (expectedVersion !== undefined && current.version !== expectedVersion) {
          throw new PcmError(
            'VERSION_CONFLICT',
            `Memory "${id}" version conflict: expected=${expectedVersion}, actual=${current.version}`,
            { id, expected_version: expectedVersion, actual_version: current.version }
          );
        }

        // 1. Purge search index
        this.db.run('DELETE FROM memories_search_index WHERE memory_id = ? AND namespace_id = ?', [id, this.namespace]);

        // 2. Purge active memory record
        this.db.run('DELETE FROM memories WHERE id = ? AND namespace_id = ?', [id, this.namespace]);

        // 3. Purge cached idempotency responses containing this memory (precise entity_id + legacy fallback)
        this.db.run(
          `DELETE FROM idempotency_keys
           WHERE namespace_id = ?
             AND (entity_id = ? OR (operation IN ('memory_create', 'memory_update', 'memory_archive') AND instr(response_json, ?) > 0))`,
          [this.namespace, id, `"id":${JSON.stringify(id)}`]
        );

        // 4. Scrub only exact matching prior receipts (no wildcard LIKE false positives like mem_1 hitting mem_10)
        const exactJsonNeedle = new RegExp(`(^|[^a-zA-Z0-9._-])${escapeRegExp(id)}([^a-zA-Z0-9._-]|$)`);
        const candidateReceipts = this.db.all<{ id: string; summary: string; metadata_json: string | null }>(
          'SELECT id, summary, metadata_json FROM receipts WHERE namespace_id = ? AND operation IN (?, ?, ?)',
          [this.namespace, 'memory_create', 'memory_update', 'memory_archive']
        );
        for (const r of candidateReceipts) {
          let match = false;
          if (r.metadata_json) {
            try {
              const meta = JSON.parse(r.metadata_json) as Record<string, unknown>;
              if (meta.memory_id === id || meta.forgotten_memory_id === id) match = true;
            } catch {
              if (exactJsonNeedle.test(r.metadata_json)) match = true;
            }
          }
          if (!match && exactJsonNeedle.test(r.summary)) match = true;
          if (match) {
            this.db.run(
              `UPDATE receipts
               SET summary = ?, metadata_json = ?
               WHERE id = ? AND namespace_id = ?`,
              [
                `[REDACTED: permanently forgotten memory ${id}]`,
                JSON.stringify({ memory_id: id, purged: true }),
                r.id,
                this.namespace,
              ]
            );
          }
        }

        return {
          entity: { forgotten_id: id, purged: true as const },
          entityId: id,
          taskId: current.task_id,
          projectId: current.project_id,
          summary: `Permanently forgot memory ${id} (storage, search index, idempotency cache, and receipts purged)`,
          metadata: { forgotten_memory_id: id, purged: true },
        };
      },
    });
  }

  // ==========================================================================
  // 4. Project Operations
  // ==========================================================================

  public projectCreate(rawInput: Record<string, unknown>): MutationResult<ProjectRecord> {
    const input = assertObject(rawInput, 'project_create');
    assertNoCallerNamespaceSpoofing(input, this.namespace);
    assertNoSecrets(input, 'project_create');

    const name = assertNonEmptyString(input.name, 'name', MAX_SHORT_TEXT_LENGTH);
    const description = assertOptionalString(input.description, 'description', MAX_TEXT_LENGTH);
    const objectives = assertStringArray(input.objectives, 'objectives');
    const constraints = assertStringArray(input.constraints, 'constraints');
    const status = input.status !== undefined ? assertEnum(input.status, PROJECT_STATUS_VALUES, 'status') : 'active';
    const provenance = this.applyCreateProvenance(input.provenance);

    return this.executeWriteWithReceipt({
      operation: 'project_create',
      eventType: 'project.created',
      rawInput: input,
      mutate: (now) => {
        const id =
          input.id !== undefined ? assertNonEmptyString(input.id, 'id', MAX_SHORT_TEXT_LENGTH) : this.newId('proj');
        this.assertIdAvailable('projects', id);

        const record: ProjectRecord = {
          id,
          namespace_id: this.namespace,
          name,
          description,
          objectives,
          constraints,
          status,
          version: 1,
          provenance,
          created_at: now,
          updated_at: now,
        };
        this.db.run(
          `INSERT INTO projects (
            id, namespace_id, name, description, objectives_json, constraints_json,
            status, version, provenance_json, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            record.id,
            record.namespace_id,
            record.name,
            record.description,
            JSON.stringify(record.objectives),
            JSON.stringify(record.constraints),
            record.status,
            record.version,
            JSON.stringify(record.provenance),
            record.created_at,
            record.updated_at,
          ]
        );
        return {
          entity: record,
          entityId: record.id,
          projectId: record.id,
          summary: `Created project "${record.name}" (${record.id}) v1`,
          stateVersions: { [`project:${record.id}`]: record.version },
          changedFields: ['name', 'status', ...(description ? ['description'] : []), ...(objectives.length > 0 ? ['objectives'] : []), ...(constraints.length > 0 ? ['constraints'] : [])],
          changeSummary: `Created project "${record.name}"`,
        };
      },
    });
  }

  public projectGet(
    rawInput: Record<string, unknown>
  ): ProjectRecord & { task_ids: string[]; artifact_ids: string[] } {
    const input = assertObject(rawInput, 'project_get');
    assertNoCallerNamespaceSpoofing(input, this.namespace);
    const id = assertNonEmptyString(input.id, 'id', MAX_SHORT_TEXT_LENGTH);

    this.assertEntityInNamespace('projects', id, 'Project');
    const row = this.db.get('SELECT * FROM projects WHERE id = ? AND namespace_id = ?', [id, this.namespace]);
    if (!row) throw new PcmError('NOT_FOUND', `Project "${id}" was not found`);
    const project = mapProjectRow(row);
    const taskRows = this.db.all<{ id: string }>(
      'SELECT id FROM tasks WHERE namespace_id = ? AND project_id = ? ORDER BY created_at ASC',
      [this.namespace, id]
    );
    const artifactRows = this.db.all<{ id: string }>(
      'SELECT id FROM artifacts WHERE namespace_id = ? AND project_id = ? ORDER BY created_at ASC',
      [this.namespace, id]
    );
    return { ...project, task_ids: taskRows.map((r) => r.id), artifact_ids: artifactRows.map((r) => r.id) };
  }

  public projectList(rawInput: Record<string, unknown> = {}): PaginatedResult<ProjectRecord> {
    const input = assertObject(rawInput, 'project_list');
    assertNoCallerNamespaceSpoofing(input, this.namespace);
    const { limit, offset } = validatePagination(input);
    const status = input.status !== undefined ? assertEnum(input.status, PROJECT_STATUS_VALUES, 'status') : null;

    const whereClauses = ['namespace_id = ?'];
    const params: unknown[] = [this.namespace];
    if (status) {
      whereClauses.push('status = ?');
      params.push(status);
    }
    const whereSql = whereClauses.join(' AND ');
    const totalCount = Number(
      this.db.get<{ cnt: number }>(`SELECT COUNT(*) as cnt FROM projects WHERE ${whereSql}`, params)?.cnt ?? 0
    );
    const rows = this.db.all(
      `SELECT * FROM projects WHERE ${whereSql} ORDER BY updated_at DESC, id ASC LIMIT ? OFFSET ?`,
      [...params, limit, offset]
    );
    const items = rows.map(mapProjectRow);
    return { items, total_count: totalCount, limit, offset, has_more: offset + items.length < totalCount };
  }

  public projectUpdate(rawInput: Record<string, unknown>): MutationResult<ProjectRecord> {
    const input = assertObject(rawInput, 'project_update');
    assertNoCallerNamespaceSpoofing(input, this.namespace);
    assertNoSecrets(input, 'project_update');
    const id = assertNonEmptyString(input.id, 'id', MAX_SHORT_TEXT_LENGTH);
    const expectedVersion = assertExpectedVersion(input.expected_version);

    return this.executeWriteWithReceipt({
      operation: 'project_update',
      eventType: 'project.updated',
      rawInput: input,
      mutate: (now) => {
        this.assertEntityInNamespace('projects', id, 'Project');
        const row = this.db.get('SELECT * FROM projects WHERE id = ? AND namespace_id = ?', [id, this.namespace]);
        if (!row) throw new PcmError('NOT_FOUND', `Project "${id}" was not found`);
        const current = mapProjectRow(row);
        if (current.version !== expectedVersion) {
          throw new PcmError(
            'VERSION_CONFLICT',
            `Project "${id}" version conflict: expected=${expectedVersion}, actual=${current.version}`,
            { id, expected_version: expectedVersion, actual_version: current.version }
          );
        }

        const updated: ProjectRecord = {
          ...current,
          name: input.name !== undefined ? assertNonEmptyString(input.name, 'name', MAX_SHORT_TEXT_LENGTH) : current.name,
          description:
            input.description !== undefined ? assertOptionalString(input.description, 'description', MAX_TEXT_LENGTH) : current.description,
          objectives: input.objectives !== undefined ? assertStringArray(input.objectives, 'objectives') : current.objectives,
          constraints: input.constraints !== undefined ? assertStringArray(input.constraints, 'constraints') : current.constraints,
          status: input.status !== undefined ? assertEnum(input.status, PROJECT_STATUS_VALUES, 'status') : current.status,
          provenance: this.applyUpdateProvenance(current.provenance, input.provenance),
          version: current.version + 1,
          updated_at: now,
        };
        const changedFields = computeChangedFields(
          current as unknown as Record<string, unknown>,
          updated as unknown as Record<string, unknown>,
          ['name', 'description', 'objectives', 'constraints', 'status']
        );
        const res = this.db.run(
          `UPDATE projects
           SET name = ?, description = ?, objectives_json = ?, constraints_json = ?,
               status = ?, provenance_json = ?, version = ?, updated_at = ?
           WHERE id = ? AND namespace_id = ? AND version = ?`,
          [
            updated.name,
            updated.description,
            JSON.stringify(updated.objectives),
            JSON.stringify(updated.constraints),
            updated.status,
            JSON.stringify(updated.provenance),
            updated.version,
            updated.updated_at,
            id,
            this.namespace,
            expectedVersion,
          ]
        );
        if (res.changes !== 1) throw new PcmError('VERSION_CONFLICT', `Project "${id}" concurrent update conflict`);

        return {
          entity: updated,
          entityId: updated.id,
          projectId: updated.id,
          summary: `Updated project "${updated.name}" (${updated.id}) to v${updated.version}`,
          stateVersions: { [`project:${updated.id}`]: updated.version },
          changedFields,
          changeSummary:
            changedFields.length > 0
              ? `Updated project fields: ${changedFields.join(', ')}${current.status !== updated.status ? ` (status ${current.status}->${updated.status})` : ''}`
              : 'No project field changes (version bumped)',
        };
      },
    });
  }

  // ==========================================================================
  // 5. Task Maxer Operations
  // ==========================================================================

  private normalizeAcceptanceCriteria(raw: unknown): AcceptanceCriterion[] {
    if (raw === undefined || raw === null) return [];
    if (!Array.isArray(raw) || raw.length > MAX_ARRAY_ITEMS) {
      throw new PcmError('INVALID_INPUT', `acceptance_criteria must be an array (<= ${MAX_ARRAY_ITEMS})`);
    }
    return raw.map((item, idx) => {
      if (typeof item === 'string') {
        return { id: `ac_${idx + 1}`, description: assertNonEmptyString(item, `acceptance_criteria[${idx}]`, MAX_SHORT_TEXT_LENGTH), mandatory: true, met: false };
      }
      const obj = assertObject(item, `acceptance_criteria[${idx}]`);
      return {
        id: obj.id !== undefined ? assertNonEmptyString(obj.id, `acceptance_criteria[${idx}].id`, 128) : `ac_${idx + 1}`,
        description: assertNonEmptyString(obj.description, `acceptance_criteria[${idx}].description`, MAX_SHORT_TEXT_LENGTH),
        mandatory: obj.mandatory !== undefined ? Boolean(obj.mandatory) : true,
        met: obj.met !== undefined ? Boolean(obj.met) : false,
        ...(obj.evidence_ref !== undefined
          ? { evidence_ref: assertNonEmptyString(obj.evidence_ref, `acceptance_criteria[${idx}].evidence_ref`, MAX_SHORT_TEXT_LENGTH) }
          : {}),
      };
    });
  }

  private normalizeAssignments(raw: unknown): TaskAssignment[] {
    if (raw === undefined || raw === null) return [];
    if (!Array.isArray(raw) || raw.length > MAX_ARRAY_ITEMS) {
      throw new PcmError('INVALID_INPUT', 'assignments must be an array');
    }
    return raw.map((item, idx) => {
      if (typeof item === 'string') {
        return { worker_id: assertNonEmptyString(item, `assignments[${idx}]`, 128) };
      }
      const obj = assertObject(item, `assignments[${idx}]`);
      return {
        worker_id: assertNonEmptyString(obj.worker_id ?? obj.agent_or_worker_id ?? obj.assignee, `assignments[${idx}].worker_id`, 128),
        ...(obj.role !== undefined ? { role: assertNonEmptyString(obj.role, `assignments[${idx}].role`, 128) } : {}),
        ...(obj.assigned_at !== undefined ? { assigned_at: assertNonEmptyString(obj.assigned_at, `assignments[${idx}].assigned_at`, 64) } : {}),
      };
    });
  }

  private normalizeOpenQuestions(raw: unknown): TaskOpenQuestion[] {
    if (raw === undefined || raw === null) return [];
    if (!Array.isArray(raw) || raw.length > MAX_ARRAY_ITEMS) {
      throw new PcmError('INVALID_INPUT', 'open_questions must be an array');
    }
    return raw.map((item, idx) => {
      if (typeof item === 'string') {
        return { id: `oq_${idx + 1}`, question: assertNonEmptyString(item, `open_questions[${idx}]`, MAX_SHORT_TEXT_LENGTH), resolved: false };
      }
      const obj = assertObject(item, `open_questions[${idx}]`);
      return {
        id: obj.id !== undefined ? assertNonEmptyString(obj.id, `open_questions[${idx}].id`, 128) : `oq_${idx + 1}`,
        question: assertNonEmptyString(obj.question, `open_questions[${idx}].question`, MAX_SHORT_TEXT_LENGTH),
        resolved: obj.resolved === true,
        ...(obj.resolution !== undefined && obj.resolution !== null
          ? { resolution: assertNonEmptyString(obj.resolution, `open_questions[${idx}].resolution`, MAX_SHORT_TEXT_LENGTH) }
          : {}),
      };
    });
  }

  private normalizeBlockers(raw: unknown): TaskBlocker[] {
    if (raw === undefined || raw === null) return [];
    if (!Array.isArray(raw) || raw.length > MAX_ARRAY_ITEMS) {
      throw new PcmError('INVALID_INPUT', 'blockers must be an array');
    }
    return raw.map((item, idx) => {
      if (typeof item === 'string') {
        return { id: `blk_${idx + 1}`, description: assertNonEmptyString(item, `blockers[${idx}]`, MAX_SHORT_TEXT_LENGTH), resolved: false };
      }
      const obj = assertObject(item, `blockers[${idx}]`);
      return {
        id: obj.id !== undefined ? assertNonEmptyString(obj.id, `blockers[${idx}].id`, 128) : `blk_${idx + 1}`,
        description: assertNonEmptyString(obj.description, `blockers[${idx}].description`, MAX_SHORT_TEXT_LENGTH),
        resolved: obj.resolved === true,
        ...(obj.resolution !== undefined && obj.resolution !== null
          ? { resolution: assertNonEmptyString(obj.resolution, `blockers[${idx}].resolution`, MAX_SHORT_TEXT_LENGTH) }
          : {}),
      };
    });
  }

  private validateConfirmedSpec(raw: unknown): Record<string, unknown> | string {
    if (typeof raw === 'string') return assertNonEmptyString(raw, 'confirmed_specification', MAX_TEXT_LENGTH);
    if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
      if (Object.keys(raw as Record<string, unknown>).length === 0) {
        throw new PcmError('INVALID_INPUT', 'confirmed_specification object must not be empty');
      }
      return raw as Record<string, unknown>;
    }
    throw new PcmError('INVALID_INPUT', 'confirmed_specification must be a non-empty string or object');
  }

  public taskCreate(rawInput: Record<string, unknown>): MutationResult<TaskRecord> {
    const input = assertObject(rawInput, 'task_create');
    assertNoCallerNamespaceSpoofing(input, this.namespace);
    assertNoSecrets(input, 'task_create');

    const title = assertNonEmptyString(input.title, 'title', MAX_SHORT_TEXT_LENGTH);
    const projectId = assertOptionalString(input.project_id, 'project_id', MAX_SHORT_TEXT_LENGTH);
    const initialRequestSummary = assertOptionalString(input.initial_request_summary, 'initial_request_summary', MAX_TEXT_LENGTH);
    const confirmedSpecification = this.validateConfirmedSpec(input.confirmed_specification);
    const constraints = assertStringArray(input.constraints, 'constraints');
    const assumptions = assertStringArray(input.assumptions, 'assumptions');
    const acceptanceCriteria = this.normalizeAcceptanceCriteria(input.acceptance_criteria);
    const status = input.status !== undefined ? assertEnum(input.status, TASK_STATUS_VALUES, 'status') : 'draft';
    const priority = input.priority !== undefined ? assertEnum(input.priority, TASK_PRIORITY_VALUES, 'priority') : 'medium';
    const currentStage = assertOptionalString(input.current_stage, 'current_stage', MAX_SHORT_TEXT_LENGTH);
    const assignments = this.normalizeAssignments(input.assignments);
    const dependencyRefs = assertStringArray(input.dependency_refs, 'dependency_refs');
    const openQuestions = this.normalizeOpenQuestions(input.open_questions);
    const blockers = this.normalizeBlockers(input.blockers);
    const verificationStatus =
      input.verification_status !== undefined ? assertEnum(input.verification_status, TASK_VERIFICATION_VALUES, 'verification_status') : 'not_started';
    const provenance = this.applyCreateProvenance(input.provenance);

    if (status === 'completed') {
      validateTaskStatusTransition('active', 'completed', verificationStatus, acceptanceCriteria, blockers);
    }

    return this.executeWriteWithReceipt({
      operation: 'task_create',
      eventType: 'task.created',
      rawInput: input,
      mutate: (now) => {
        if (projectId) this.assertEntityInNamespace('projects', projectId, 'Project');
        const id = input.id !== undefined ? assertNonEmptyString(input.id, 'id', MAX_SHORT_TEXT_LENGTH) : this.newId('task');
        this.assertIdAvailable('tasks', id);

        const record: TaskRecord = {
          id,
          namespace_id: this.namespace,
          project_id: projectId,
          title,
          initial_request_summary: initialRequestSummary,
          confirmed_specification: confirmedSpecification,
          constraints,
          assumptions,
          acceptance_criteria: acceptanceCriteria,
          status,
          priority,
          current_stage: currentStage,
          assignments,
          dependency_refs: dependencyRefs,
          open_questions: openQuestions,
          blockers,
          verification_status: verificationStatus,
          version: 1,
          provenance,
          created_at: now,
          updated_at: now,
        };
        this.db.run(
          `INSERT INTO tasks (
            id, namespace_id, project_id, title, initial_request_summary,
            confirmed_specification_json, constraints_json, assumptions_json,
            acceptance_criteria_json, status, priority, current_stage,
            assignments_json, dependency_refs_json, open_questions_json,
            blockers_json, verification_status, version, provenance_json, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            record.id,
            record.namespace_id,
            record.project_id,
            record.title,
            record.initial_request_summary,
            JSON.stringify(record.confirmed_specification),
            JSON.stringify(record.constraints),
            JSON.stringify(record.assumptions),
            JSON.stringify(record.acceptance_criteria),
            record.status,
            record.priority,
            record.current_stage,
            JSON.stringify(record.assignments),
            JSON.stringify(record.dependency_refs),
            JSON.stringify(record.open_questions),
            JSON.stringify(record.blockers),
            record.verification_status,
            record.version,
            JSON.stringify(record.provenance),
            record.created_at,
            record.updated_at,
          ]
        );
        return {
          entity: record,
          entityId: record.id,
          taskId: record.id,
          projectId: record.project_id,
          summary: `Created task "${record.title}" (${record.id}) v1 [status=${record.status}]`,
          stateVersions: { [`task:${record.id}`]: record.version },
          changedFields: ['title', 'confirmed_specification', 'status', 'priority', ...(record.project_id ? ['project_id'] : []), ...(constraints.length > 0 ? ['constraints'] : []), ...(assumptions.length > 0 ? ['assumptions'] : [])],
          changeSummary: `Created task "${record.title}" [status=${record.status}]`,
        };
      },
    });
  }

  public taskGet(rawInput: Record<string, unknown>): TaskRecord {
    const input = assertObject(rawInput, 'task_get');
    assertNoCallerNamespaceSpoofing(input, this.namespace);
    const id = assertNonEmptyString(input.id, 'id', MAX_SHORT_TEXT_LENGTH);
    this.assertEntityInNamespace('tasks', id, 'Task');
    const row = this.db.get('SELECT * FROM tasks WHERE id = ? AND namespace_id = ?', [id, this.namespace]);
    if (!row) throw new PcmError('NOT_FOUND', `Task "${id}" was not found`);
    return mapTaskRow(row);
  }

  public taskList(rawInput: Record<string, unknown> = {}): PaginatedResult<TaskRecord> {
    const input = assertObject(rawInput, 'task_list');
    assertNoCallerNamespaceSpoofing(input, this.namespace);
    const { limit, offset } = validatePagination(input);
    const projectId = assertOptionalString(input.project_id, 'project_id', MAX_SHORT_TEXT_LENGTH);
    const status = input.status !== undefined ? assertEnum(input.status, TASK_STATUS_VALUES, 'status') : null;
    const priority = input.priority !== undefined ? assertEnum(input.priority, TASK_PRIORITY_VALUES, 'priority') : null;

    const whereClauses = ['namespace_id = ?'];
    const params: unknown[] = [this.namespace];
    if (projectId) {
      whereClauses.push('project_id = ?');
      params.push(projectId);
    }
    if (status) {
      whereClauses.push('status = ?');
      params.push(status);
    }
    if (priority) {
      whereClauses.push('priority = ?');
      params.push(priority);
    }
    const whereSql = whereClauses.join(' AND ');
    const totalCount = Number(
      this.db.get<{ cnt: number }>(`SELECT COUNT(*) as cnt FROM tasks WHERE ${whereSql}`, params)?.cnt ?? 0
    );
    const rows = this.db.all(
      `SELECT * FROM tasks WHERE ${whereSql} ORDER BY updated_at DESC, id ASC LIMIT ? OFFSET ?`,
      [...params, limit, offset]
    );
    const items = rows.map(mapTaskRow);
    return { items, total_count: totalCount, limit, offset, has_more: offset + items.length < totalCount };
  }

  public taskUpdate(rawInput: Record<string, unknown>): MutationResult<TaskRecord> {
    const input = assertObject(rawInput, 'task_update');
    assertNoCallerNamespaceSpoofing(input, this.namespace);
    assertNoSecrets(input, 'task_update');
    const id = assertNonEmptyString(input.id, 'id', MAX_SHORT_TEXT_LENGTH);
    const expectedVersion = assertExpectedVersion(input.expected_version);

    return this.executeWriteWithReceipt({
      operation: 'task_update',
      eventType: 'task.updated',
      rawInput: input,
      mutate: (now) => {
        this.assertEntityInNamespace('tasks', id, 'Task');
        const row = this.db.get('SELECT * FROM tasks WHERE id = ? AND namespace_id = ?', [id, this.namespace]);
        if (!row) throw new PcmError('NOT_FOUND', `Task "${id}" was not found`);
        const current = mapTaskRow(row);
        if (current.version !== expectedVersion) {
          throw new PcmError(
            'VERSION_CONFLICT',
            `Task "${id}" version conflict: expected=${expectedVersion}, actual=${current.version}`,
            { id, expected_version: expectedVersion, actual_version: current.version }
          );
        }

        const nextProjectId =
          input.project_id !== undefined ? assertOptionalString(input.project_id, 'project_id', MAX_SHORT_TEXT_LENGTH) : current.project_id;
        if (nextProjectId) this.assertEntityInNamespace('projects', nextProjectId, 'Project');

        const nextAcceptanceCriteria =
          input.acceptance_criteria !== undefined ? this.normalizeAcceptanceCriteria(input.acceptance_criteria) : current.acceptance_criteria;

        let nextBlockers = current.blockers;
        if (input.blockers !== undefined) {
          nextBlockers = this.normalizeBlockers(input.blockers);
          const nextMap = new Map(nextBlockers.map((b) => [b.id, b]));
          for (const b of current.blockers) {
            if (!b.resolved && !nextMap.has(b.id)) {
              throw new PcmError(
                'INVALID_INPUT',
                `Cannot silently discard unresolved blocker "${b.id}". Resolve it explicitly (resolved=true).`,
                { blocker_id: b.id, reason: 'UNRESOLVED_BLOCKER_DISCARDED' }
              );
            }
          }
        }

        let nextOpenQuestions = current.open_questions;
        if (input.open_questions !== undefined) {
          nextOpenQuestions = this.normalizeOpenQuestions(input.open_questions);
          const nextMap = new Map(nextOpenQuestions.map((q) => [q.id, q]));
          for (const q of current.open_questions) {
            if (!q.resolved && !nextMap.has(q.id)) {
              throw new PcmError(
                'INVALID_INPUT',
                `Cannot silently discard unresolved open question "${q.id}". Mark resolved=true.`,
                { question_id: q.id, reason: 'UNRESOLVED_QUESTION_DISCARDED' }
              );
            }
          }
        }

        let nextDependencyRefs = current.dependency_refs;
        if (input.dependency_refs !== undefined) {
          nextDependencyRefs = assertStringArray(input.dependency_refs, 'dependency_refs');
          if (input.allow_dependency_removal !== true) {
            const nextSet = new Set(nextDependencyRefs);
            for (const dep of current.dependency_refs) {
              if (!nextSet.has(dep)) {
                throw new PcmError(
                  'INVALID_INPUT',
                  `Cannot silently discard dependency "${dep}" without allow_dependency_removal=true`,
                  { dependency_ref: dep, reason: 'DEPENDENCY_DISCARDED' }
                );
              }
            }
          }
        }

        const nextStatus = input.status !== undefined ? assertEnum(input.status, TASK_STATUS_VALUES, 'status') : current.status;
        const nextVerificationStatus =
          input.verification_status !== undefined
            ? assertEnum(input.verification_status, TASK_VERIFICATION_VALUES, 'verification_status')
            : current.verification_status;
        validateTaskStatusTransition(current.status, nextStatus, nextVerificationStatus, nextAcceptanceCriteria, nextBlockers);

        const updated: TaskRecord = {
          ...current,
          project_id: nextProjectId,
          title: input.title !== undefined ? assertNonEmptyString(input.title, 'title', MAX_SHORT_TEXT_LENGTH) : current.title,
          initial_request_summary:
            input.initial_request_summary !== undefined
              ? assertOptionalString(input.initial_request_summary, 'initial_request_summary', MAX_TEXT_LENGTH)
              : current.initial_request_summary,
          confirmed_specification:
            input.confirmed_specification !== undefined ? this.validateConfirmedSpec(input.confirmed_specification) : current.confirmed_specification,
          constraints: input.constraints !== undefined ? assertStringArray(input.constraints, 'constraints') : current.constraints,
          assumptions: input.assumptions !== undefined ? assertStringArray(input.assumptions, 'assumptions') : current.assumptions,
          acceptance_criteria: nextAcceptanceCriteria,
          status: nextStatus,
          priority: input.priority !== undefined ? assertEnum(input.priority, TASK_PRIORITY_VALUES, 'priority') : current.priority,
          current_stage:
            input.current_stage !== undefined ? assertOptionalString(input.current_stage, 'current_stage', MAX_SHORT_TEXT_LENGTH) : current.current_stage,
          assignments: input.assignments !== undefined ? this.normalizeAssignments(input.assignments) : current.assignments,
          dependency_refs: nextDependencyRefs,
          open_questions: nextOpenQuestions,
          blockers: nextBlockers,
          verification_status: nextVerificationStatus,
          provenance: this.applyUpdateProvenance(current.provenance, input.provenance),
          version: current.version + 1,
          updated_at: now,
        };
        const changedFields = computeChangedFields(
          current as unknown as Record<string, unknown>,
          updated as unknown as Record<string, unknown>,
          [
            'project_id',
            'title',
            'initial_request_summary',
            'confirmed_specification',
            'constraints',
            'assumptions',
            'acceptance_criteria',
            'status',
            'priority',
            'current_stage',
            'assignments',
            'dependency_refs',
            'open_questions',
            'blockers',
            'verification_status',
          ]
        );

        const res = this.db.run(
          `UPDATE tasks
           SET project_id = ?, title = ?, initial_request_summary = ?, confirmed_specification_json = ?,
               constraints_json = ?, assumptions_json = ?, acceptance_criteria_json = ?, status = ?,
               priority = ?, current_stage = ?, assignments_json = ?, dependency_refs_json = ?,
               open_questions_json = ?, blockers_json = ?, verification_status = ?, provenance_json = ?,
               version = ?, updated_at = ?
           WHERE id = ? AND namespace_id = ? AND version = ?`,
          [
            updated.project_id,
            updated.title,
            updated.initial_request_summary,
            JSON.stringify(updated.confirmed_specification),
            JSON.stringify(updated.constraints),
            JSON.stringify(updated.assumptions),
            JSON.stringify(updated.acceptance_criteria),
            updated.status,
            updated.priority,
            updated.current_stage,
            JSON.stringify(updated.assignments),
            JSON.stringify(updated.dependency_refs),
            JSON.stringify(updated.open_questions),
            JSON.stringify(updated.blockers),
            updated.verification_status,
            JSON.stringify(updated.provenance),
            updated.version,
            updated.updated_at,
            id,
            this.namespace,
            expectedVersion,
          ]
        );
        if (res.changes !== 1) throw new PcmError('VERSION_CONFLICT', `Task "${id}" concurrent update conflict`);

        return {
          entity: updated,
          entityId: updated.id,
          taskId: updated.id,
          projectId: updated.project_id,
          summary: `Updated task "${updated.title}" (${updated.id}) v${current.version}->v${updated.version} [${current.status}->${updated.status}]`,
          stateVersions: { [`task:${updated.id}`]: updated.version },
          changedFields,
          changeSummary:
            changedFields.length > 0
              ? `Updated task fields: ${changedFields.join(', ')}${current.status !== updated.status ? ` (status ${current.status}->${updated.status})` : ''}`
              : 'No task field changes (version bumped)',
        };
      },
    });
  }

  // ==========================================================================
  // 6. Decisions
  // ==========================================================================

  public decisionAppend(rawInput: Record<string, unknown>): MutationResult<DecisionRecord> {
    const input = assertObject(rawInput, 'decision_append');
    assertNoCallerNamespaceSpoofing(input, this.namespace);
    assertNoSecrets(input, 'decision_append');
    const taskId = assertNonEmptyString(input.task_id, 'task_id', MAX_SHORT_TEXT_LENGTH);
    const stateVersionObserved = assertExpectedVersion(input.state_version_observed, 'state_version_observed');
    if (stateVersionObserved < 1) throw new PcmError('INVALID_INPUT', 'state_version_observed must be >= 1');
    const objective = assertNonEmptyString(input.objective, 'objective', MAX_TEXT_LENGTH);
    if (!Array.isArray(input.options) || input.options.length === 0 || input.options.length > 50) {
      throw new PcmError('INVALID_INPUT', 'options must be a non-empty array (1..50 items)');
    }
    const optionIds = new Set<string>();
    const options: DecisionOption[] = input.options.map((rawOpt, idx) => {
      const opt = assertObject(rawOpt, `options[${idx}]`);
      const optionId = assertNonEmptyString(opt.option_id, `options[${idx}].option_id`, 128);
      if (optionIds.has(optionId)) throw new PcmError('INVALID_INPUT', `Duplicate option_id "${optionId}"`);
      optionIds.add(optionId);
      return {
        option_id: optionId,
        description: assertNonEmptyString(opt.description, `options[${idx}].description`, MAX_TEXT_LENGTH),
        selection_probability: assertUnitInterval(opt.selection_probability, `options[${idx}].selection_probability`),
        suitability_score: assertUnitInterval(opt.suitability_score, `options[${idx}].suitability_score`),
        route_status: assertOptionalString(opt.route_status, `options[${idx}].route_status`, 128),
        evidence_refs: assertStringArray(opt.evidence_refs, `options[${idx}].evidence_refs`),
      };
    });
    const chosenOption = assertNonEmptyString(input.chosen_option, 'chosen_option', 128);
    if (!optionIds.has(chosenOption)) {
      throw new PcmError('INVALID_INPUT', `chosen_option "${chosenOption}" must match options[].option_id`);
    }
    const selectionBasis = assertOptionalString(input.selection_basis, 'selection_basis', MAX_TEXT_LENGTH);
    const assessmentConfidence = assertUnitInterval(input.assessment_confidence, 'assessment_confidence');
    const escalation = assertOptionalString(input.escalation, 'escalation', MAX_TEXT_LENGTH);
    const evidenceRefs = assertStringArray(input.evidence_refs, 'evidence_refs');
    const provenance = this.validateProvenance(input.provenance);

    return this.executeWriteWithReceipt({
      operation: 'decision_append',
      eventType: 'decision.recorded',
      rawInput: input,
      mutate: (now) => {
        this.assertEntityInNamespace('tasks', taskId, 'Task');
        const taskRow = this.db.get<{ project_id: string | null }>('SELECT project_id FROM tasks WHERE id = ? AND namespace_id = ?', [taskId, this.namespace]);
        const id = input.id !== undefined ? assertNonEmptyString(input.id, 'id', MAX_SHORT_TEXT_LENGTH) : this.newId('dec');
        this.assertIdAvailable('decisions', id);

        const record: DecisionRecord = {
          id,
          namespace_id: this.namespace,
          task_id: taskId,
          state_version_observed: stateVersionObserved,
          objective,
          options,
          chosen_option: chosenOption,
          selection_basis: selectionBasis,
          assessment_confidence: assessmentConfidence,
          escalation,
          evidence_refs: evidenceRefs,
          provenance,
          created_at: now,
        };
        this.db.run(
          `INSERT INTO decisions (
            id, namespace_id, task_id, state_version_observed, objective, options_json,
            chosen_option, selection_basis, assessment_confidence, escalation,
            evidence_refs_json, provenance_json, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            record.id,
            record.namespace_id,
            record.task_id,
            record.state_version_observed,
            record.objective,
            JSON.stringify(record.options),
            record.chosen_option,
            record.selection_basis,
            record.assessment_confidence,
            record.escalation,
            JSON.stringify(record.evidence_refs),
            record.provenance ? JSON.stringify(record.provenance) : null,
            record.created_at,
          ]
        );
        return {
          entity: record,
          entityId: record.id,
          taskId: record.task_id,
          projectId: taskRow?.project_id ?? null,
          summary: `Recorded decision ${record.id} for task ${record.task_id}: "${record.chosen_option}"`,
          evidenceRefs: record.evidence_refs,
          stateVersions: { [`task:${record.task_id}:observed`]: record.state_version_observed },
        };
      },
    });
  }

  public decisionList(rawInput: Record<string, unknown>): PaginatedResult<DecisionRecord> {
    const input = assertObject(rawInput, 'decision_list');
    assertNoCallerNamespaceSpoofing(input, this.namespace);
    const { limit, offset } = validatePagination(input);
    const taskId = assertNonEmptyString(input.task_id, 'task_id', MAX_SHORT_TEXT_LENGTH);
    this.assertEntityInNamespace('tasks', taskId, 'Task');

    const totalCount = Number(
      this.db.get<{ cnt: number }>('SELECT COUNT(*) as cnt FROM decisions WHERE namespace_id = ? AND task_id = ?', [this.namespace, taskId])?.cnt ?? 0
    );
    const rows = this.db.all(
      'SELECT * FROM decisions WHERE namespace_id = ? AND task_id = ? ORDER BY created_at DESC, id ASC LIMIT ? OFFSET ?',
      [this.namespace, taskId, limit, offset]
    );
    const items = rows.map(mapDecisionRow);
    return { items, total_count: totalCount, limit, offset, has_more: offset + items.length < totalCount };
  }

  // ==========================================================================
  // 7. Artifacts
  // ==========================================================================

  public artifactRegister(rawInput: Record<string, unknown>): MutationResult<ArtifactRecord> {
    const input = assertObject(rawInput, 'artifact_register');
    assertNoCallerNamespaceSpoofing(input, this.namespace);
    assertNoSecrets(input, 'artifact_register');
    const taskId = assertOptionalString(input.task_id, 'task_id', MAX_SHORT_TEXT_LENGTH);
    const projectId = assertOptionalString(input.project_id, 'project_id', MAX_SHORT_TEXT_LENGTH);
    if (!taskId && !projectId) {
      throw new PcmError('INVALID_INPUT', 'Artifact registration requires task_id or project_id');
    }
    const name = assertNonEmptyString(input.name, 'name', MAX_SHORT_TEXT_LENGTH);
    const description = assertOptionalString(input.description, 'description', MAX_TEXT_LENGTH);
    const type = assertNonEmptyString(input.type, 'type', 128);
    const rawRef = assertNonEmptyString(input.relative_path_or_external_reference, 'relative_path_or_external_reference', MAX_POINTER_TEXT_LENGTH);
    const { normalizedRef } = validateArtifactReference(rawRef, this.artifactRootForNamespace);
    const mimeType = assertOptionalString(input.mime_type, 'mime_type', 128);
    let sizeBytes: number | null = null;
    if (input.size_bytes !== undefined && input.size_bytes !== null) {
      if (typeof input.size_bytes !== 'number' || !Number.isInteger(input.size_bytes) || input.size_bytes < 0) {
        throw new PcmError('INVALID_INPUT', 'size_bytes must be a non-negative integer');
      }
      sizeBytes = input.size_bytes;
    }
    const checksum = assertOptionalString(input.checksum, 'checksum', 256);
    const provenance = this.validateProvenance(input.provenance);
    const verificationStatus =
      input.verification_status !== undefined ? assertEnum(input.verification_status, ARTIFACT_VERIFICATION_VALUES, 'verification_status') : 'unverified';

    return this.executeWriteWithReceipt({
      operation: 'artifact_register',
      eventType: 'artifact.registered',
      rawInput: input,
      mutate: (now) => {
        if (taskId) this.assertEntityInNamespace('tasks', taskId, 'Task');
        if (projectId) this.assertEntityInNamespace('projects', projectId, 'Project');
        const id = input.id !== undefined ? assertNonEmptyString(input.id, 'id', MAX_SHORT_TEXT_LENGTH) : this.newId('art');
        this.assertIdAvailable('artifacts', id);

        const record: ArtifactRecord = {
          id,
          namespace_id: this.namespace,
          task_id: taskId,
          project_id: projectId,
          name,
          description,
          type,
          relative_path_or_external_reference: normalizedRef,
          mime_type: mimeType,
          size_bytes: sizeBytes,
          checksum,
          provenance,
          verification_status: verificationStatus,
          created_at: now,
        };
        this.db.run(
          `INSERT INTO artifacts (
            id, namespace_id, task_id, project_id, name, description, type,
            relative_path_or_external_reference, mime_type, size_bytes,
            checksum, provenance_json, verification_status, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            record.id,
            record.namespace_id,
            record.task_id,
            record.project_id,
            record.name,
            record.description,
            record.type,
            record.relative_path_or_external_reference,
            record.mime_type,
            record.size_bytes,
            record.checksum,
            record.provenance ? JSON.stringify(record.provenance) : null,
            record.verification_status,
            record.created_at,
          ]
        );
        return {
          entity: record,
          entityId: record.id,
          taskId: record.task_id,
          projectId: record.project_id,
          summary: `Registered artifact "${record.name}" (${record.id}) [${record.verification_status}]`,
          artifactRefs: [record.id],
        };
      },
    });
  }

  public artifactList(rawInput: Record<string, unknown> = {}): PaginatedResult<ArtifactRecord> {
    const input = assertObject(rawInput, 'artifact_list');
    assertNoCallerNamespaceSpoofing(input, this.namespace);
    const { limit, offset } = validatePagination(input);
    const taskId = assertOptionalString(input.task_id, 'task_id', MAX_SHORT_TEXT_LENGTH);
    const projectId = assertOptionalString(input.project_id, 'project_id', MAX_SHORT_TEXT_LENGTH);

    const whereClauses = ['namespace_id = ?'];
    const params: unknown[] = [this.namespace];
    if (taskId) {
      whereClauses.push('task_id = ?');
      params.push(taskId);
    }
    if (projectId) {
      whereClauses.push('project_id = ?');
      params.push(projectId);
    }
    const whereSql = whereClauses.join(' AND ');
    const totalCount = Number(
      this.db.get<{ cnt: number }>(`SELECT COUNT(*) as cnt FROM artifacts WHERE ${whereSql}`, params)?.cnt ?? 0
    );
    const rows = this.db.all(
      `SELECT * FROM artifacts WHERE ${whereSql} ORDER BY created_at DESC, id ASC LIMIT ? OFFSET ?`,
      [...params, limit, offset]
    );
    const items = rows.map(mapArtifactRow);
    return { items, total_count: totalCount, limit, offset, has_more: offset + items.length < totalCount };
  }

  // ==========================================================================
  // 8. Runtime Routes
  // ==========================================================================

  public runtimeRouteAppend(rawInput: Record<string, unknown>): MutationResult<RuntimeRouteRecord> {
    const input = assertObject(rawInput, 'runtime_route_append');
    assertNoCallerNamespaceSpoofing(input, this.namespace);
    assertNoSecrets(input, 'runtime_route_append');
    const taskId = assertNonEmptyString(input.task_id, 'task_id', MAX_SHORT_TEXT_LENGTH);
    const routeSummary = assertNonEmptyString(input.route_summary, 'route_summary', MAX_TEXT_LENGTH);
    const status = assertEnum(input.status, RUNTIME_ROUTE_STATUS_VALUES, 'status');
    const assessmentConfidence = assertUnitInterval(input.assessment_confidence, 'assessment_confidence');
    const selectionProbability = assertUnitInterval(input.selection_probability, 'selection_probability');
    const suitabilityScore = assertUnitInterval(input.suitability_score, 'suitability_score');
    const observations = assertStringArray(input.observations, 'observations', MAX_ARRAY_ITEMS, MAX_TEXT_LENGTH);
    const evidenceRefs = assertStringArray(input.evidence_refs, 'evidence_refs');
    const nextAction = assertOptionalString(input.next_action, 'next_action', MAX_TEXT_LENGTH);

    return this.executeWriteWithReceipt({
      operation: 'runtime_route_append',
      eventType: 'runtime_route.recorded',
      rawInput: input,
      mutate: (now) => {
        this.assertEntityInNamespace('tasks', taskId, 'Task');
        const taskRow = this.db.get<{ project_id: string | null }>('SELECT project_id FROM tasks WHERE id = ? AND namespace_id = ?', [taskId, this.namespace]);
        const id = input.id !== undefined ? assertNonEmptyString(input.id, 'id', MAX_SHORT_TEXT_LENGTH) : this.newId('route');
        this.assertIdAvailable('runtime_routes', id);

        const record: RuntimeRouteRecord = {
          id,
          namespace_id: this.namespace,
          task_id: taskId,
          route_summary: routeSummary,
          status,
          assessment_confidence: assessmentConfidence,
          selection_probability: selectionProbability,
          suitability_score: suitabilityScore,
          observations,
          evidence_refs: evidenceRefs,
          next_action: nextAction,
          created_at: now,
        };
        this.db.run(
          `INSERT INTO runtime_routes (
            id, namespace_id, task_id, route_summary, status,
            assessment_confidence, selection_probability, suitability_score,
            observations_json, evidence_refs_json, next_action, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            record.id,
            record.namespace_id,
            record.task_id,
            record.route_summary,
            record.status,
            record.assessment_confidence,
            record.selection_probability,
            record.suitability_score,
            JSON.stringify(record.observations),
            JSON.stringify(record.evidence_refs),
            record.next_action,
            record.created_at,
          ]
        );
        return {
          entity: record,
          entityId: record.id,
          taskId: record.task_id,
          projectId: taskRow?.project_id ?? null,
          summary: `Recorded runtime route ${record.id} for task ${record.task_id} [${record.status}]`,
          evidenceRefs: record.evidence_refs,
        };
      },
    });
  }

  public runtimeRouteList(rawInput: Record<string, unknown>): PaginatedResult<RuntimeRouteRecord> {
    const input = assertObject(rawInput, 'runtime_route_list');
    assertNoCallerNamespaceSpoofing(input, this.namespace);
    const { limit, offset } = validatePagination(input);
    const taskId = assertNonEmptyString(input.task_id, 'task_id', MAX_SHORT_TEXT_LENGTH);
    const status = input.status !== undefined ? assertEnum(input.status, RUNTIME_ROUTE_STATUS_VALUES, 'status') : null;
    this.assertEntityInNamespace('tasks', taskId, 'Task');

    const whereClauses = ['namespace_id = ?', 'task_id = ?'];
    const params: unknown[] = [this.namespace, taskId];
    if (status) {
      whereClauses.push('status = ?');
      params.push(status);
    }
    const whereSql = whereClauses.join(' AND ');
    const totalCount = Number(
      this.db.get<{ cnt: number }>(`SELECT COUNT(*) as cnt FROM runtime_routes WHERE ${whereSql}`, params)?.cnt ?? 0
    );
    const rows = this.db.all(
      `SELECT * FROM runtime_routes WHERE ${whereSql} ORDER BY created_at DESC, id ASC LIMIT ? OFFSET ?`,
      [...params, limit, offset]
    );
    const items = rows.map(mapRuntimeRouteRow);
    return { items, total_count: totalCount, limit, offset, has_more: offset + items.length < totalCount };
  }

  // ==========================================================================
  // 9. Capability Observations
  // ==========================================================================

  private attachFreshness(record: CapabilityObservationRecord, evaluatedAtIso: string): CapabilityObservationRecord {
    const evalMs = Date.parse(evaluatedAtIso);
    const measuredMs = Date.parse(record.measured_at);
    const ageSeconds = Number.isFinite(measuredMs) ? Math.max(0, Math.round((evalMs - measuredMs) / 1000)) : 0;
    let isStale = false;
    let status: 'fresh' | 'stale' | 'expired' = 'fresh';
    if (record.valid_until) {
      const validUntilMs = Date.parse(record.valid_until);
      if (Number.isFinite(validUntilMs) && evalMs > validUntilMs) {
        isStale = true;
        status = 'expired';
      }
    }
    if (!isStale && ageSeconds > (DEFAULT_STALE_THRESHOLDS_SECONDS[record.kind] ?? 3600)) {
      isStale = true;
      status = 'stale';
    }
    return { ...record, freshness: { is_stale: isStale, status, age_seconds: ageSeconds, evaluated_at: evaluatedAtIso } };
  }

  public capabilityObservationRecord(rawInput: Record<string, unknown>): MutationResult<CapabilityObservationRecord> {
    const input = assertObject(rawInput, 'capability_observation_record');
    assertNoCallerNamespaceSpoofing(input, this.namespace);
    assertNoSecrets(input, 'capability_observation_record');

    const machineOrRuntimeId = assertNonEmptyString(input.machine_or_runtime_id, 'machine_or_runtime_id', MAX_SHORT_TEXT_LENGTH);
    const kind = assertEnum(input.kind, CAPABILITY_OBSERVATION_KINDS, 'kind');
    const backend = assertOptionalString(input.backend, 'backend', 128);
    const observations = assertObject(input.observations, 'observations');
    if (Object.keys(observations).length === 0) throw new PcmError('INVALID_INPUT', 'observations must not be empty');
    const measurementMethod = assertOptionalString(input.measurement_method, 'measurement_method', MAX_SHORT_TEXT_LENGTH);
    const measuredAt = assertNonEmptyString(input.measured_at, 'measured_at', 64);
    if (Number.isNaN(Date.parse(measuredAt))) throw new PcmError('INVALID_INPUT', 'measured_at must be valid ISO-8601');
    const validUntil = assertOptionalString(input.valid_until, 'valid_until', 64);
    if (validUntil && Number.isNaN(Date.parse(validUntil))) throw new PcmError('INVALID_INPUT', 'valid_until must be valid ISO-8601');
    const sourceReceiptId = assertOptionalString(input.source_receipt_id, 'source_receipt_id', MAX_SHORT_TEXT_LENGTH);

    return this.executeWriteWithReceipt({
      operation: 'capability_observation_record',
      eventType: 'capability_observation.recorded',
      rawInput: input,
      mutate: (now) => {
        if (sourceReceiptId) this.assertEntityInNamespace('receipts', sourceReceiptId, 'Receipt');
        const id = input.id !== undefined ? assertNonEmptyString(input.id, 'id', MAX_SHORT_TEXT_LENGTH) : this.newId('cap');
        this.assertIdAvailable('capability_observations', id);

        const baseRecord: CapabilityObservationRecord = {
          id,
          namespace_id: this.namespace,
          machine_or_runtime_id: machineOrRuntimeId,
          kind,
          backend,
          observations,
          measurement_method: measurementMethod,
          measured_at: measuredAt,
          valid_until: validUntil,
          source_receipt_id: sourceReceiptId,
          created_at: now,
        };
        this.db.run(
          `INSERT INTO capability_observations (
            id, namespace_id, machine_or_runtime_id, kind, backend,
            observations_json, measurement_method, measured_at, valid_until, source_receipt_id, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            baseRecord.id,
            baseRecord.namespace_id,
            baseRecord.machine_or_runtime_id,
            baseRecord.kind,
            baseRecord.backend,
            JSON.stringify(baseRecord.observations),
            baseRecord.measurement_method,
            baseRecord.measured_at,
            baseRecord.valid_until,
            baseRecord.source_receipt_id,
            baseRecord.created_at,
          ]
        );
        return {
          entity: this.attachFreshness(baseRecord, now),
          entityId: baseRecord.id,
          summary: `Recorded ${baseRecord.kind} observation ${baseRecord.id} for "${baseRecord.machine_or_runtime_id}"`,
        };
      },
    });
  }

  public capabilityObservationGet(rawInput: Record<string, unknown> = {}): PaginatedResult<CapabilityObservationRecord> {
    const input = assertObject(rawInput, 'capability_observation_get');
    assertNoCallerNamespaceSpoofing(input, this.namespace);
    const { limit, offset } = validatePagination(input);
    const machineOrRuntimeId = assertOptionalString(input.machine_or_runtime_id, 'machine_or_runtime_id', MAX_SHORT_TEXT_LENGTH);
    const kind = input.kind !== undefined ? assertEnum(input.kind, CAPABILITY_OBSERVATION_KINDS, 'kind') : null;
    const backend = assertOptionalString(input.backend, 'backend', 128);
    const evaluatedAt = assertOptionalString(input.as_of, 'as_of', 64) ?? this.nowIso();

    const whereClauses = ['namespace_id = ?'];
    const params: unknown[] = [this.namespace];
    if (machineOrRuntimeId) {
      whereClauses.push('machine_or_runtime_id = ?');
      params.push(machineOrRuntimeId);
    }
    if (kind) {
      whereClauses.push('kind = ?');
      params.push(kind);
    }
    if (backend) {
      whereClauses.push('backend = ?');
      params.push(backend);
    }
    const whereSql = whereClauses.join(' AND ');
    const totalCount = Number(
      this.db.get<{ cnt: number }>(`SELECT COUNT(*) as cnt FROM capability_observations WHERE ${whereSql}`, params)?.cnt ?? 0
    );
    const rows = this.db.all(
      `SELECT * FROM capability_observations WHERE ${whereSql} ORDER BY measured_at DESC, id ASC LIMIT ? OFFSET ?`,
      [...params, limit, offset]
    );
    const items = rows.map((r) => this.attachFreshness(mapCapabilityObservationRow(r), evaluatedAt));
    return { items, total_count: totalCount, limit, offset, has_more: offset + items.length < totalCount };
  }

  // ==========================================================================
  // 10. Operational Receipts
  // ==========================================================================

  public receiptAppend(rawInput: Record<string, unknown>): ReceiptRecord {
    const input = assertObject(rawInput, 'receipt_append');
    assertNoCallerNamespaceSpoofing(input, this.namespace);
    assertNoSecrets(input, 'receipt_append');

    const taskId = assertOptionalString(input.task_id, 'task_id', MAX_SHORT_TEXT_LENGTH);
    const projectId = assertOptionalString(input.project_id, 'project_id', MAX_SHORT_TEXT_LENGTH);
    const correlationId = assertOptionalString(input.correlation_id, 'correlation_id', MAX_SHORT_TEXT_LENGTH);
    const idempotencyKey = assertOptionalString(input.idempotency_key, 'idempotency_key', MAX_SHORT_TEXT_LENGTH);
    const eventType = assertNonEmptyString(input.event_type, 'event_type', 128);
    const operation = assertNonEmptyString(input.operation, 'operation', 128);
    const actorAttribution = this.resolveActorAttribution(input);
    const outcome = assertEnum(input.outcome, RECEIPT_OUTCOME_VALUES, 'outcome');
    const summary = assertNonEmptyString(input.summary, 'summary', MAX_TEXT_LENGTH);
    const evidenceRefs = assertStringArray(input.evidence_refs, 'evidence_refs');
    const artifactRefs = assertStringArray(input.artifact_refs, 'artifact_refs');

    let stateVersions: Record<string, number> | null = null;
    if (input.state_versions !== undefined && input.state_versions !== null) {
      const svObj = assertObject(input.state_versions, 'state_versions');
      stateVersions = {};
      for (const [k, v] of Object.entries(svObj)) {
        if (typeof v !== 'number' || !Number.isInteger(v)) {
          throw new PcmError('INVALID_INPUT', `state_versions["${k}"] must be an integer`);
        }
        stateVersions[k] = v;
      }
    }
    const rawMeta =
      input.metadata !== undefined && input.metadata !== null ? redactSecrets(assertObject(input.metadata, 'metadata')) : {};
    const metadata: Record<string, unknown> = {
      ...rawMeta,
      verified_actor: this.buildVerifiedActorMetadata(),
    };
    const payloadHash = idempotencyKey ? computePayloadHash('receipt_append', input) : null;

    return this.db.transaction(() => {
      if (idempotencyKey && payloadHash) {
        const existingKey = this.db.get<{ operation: string; payload_hash: string; response_json: string }>(
          'SELECT operation, payload_hash, response_json FROM idempotency_keys WHERE namespace_id = ? AND idempotency_key = ?',
          [this.namespace, idempotencyKey]
        );
        if (existingKey) {
          if (existingKey.operation !== 'receipt_append' || existingKey.payload_hash !== payloadHash) {
            throw new PcmError('DUPLICATE_IDEMPOTENCY_KEY', `Idempotency key "${idempotencyKey}" already used with different payload`);
          }
          return JSON.parse(existingKey.response_json) as ReceiptRecord;
        }
      }
      if (taskId) this.assertEntityInNamespace('tasks', taskId, 'Task');
      if (projectId) this.assertEntityInNamespace('projects', projectId, 'Project');
      const id = input.id !== undefined ? assertNonEmptyString(input.id, 'id', MAX_SHORT_TEXT_LENGTH) : this.newId('rcpt');
      this.assertIdAvailable('receipts', id);
      const now = this.nowIso();

      const record: ReceiptRecord = {
        id,
        namespace_id: this.namespace,
        task_id: taskId,
        project_id: projectId,
        correlation_id: correlationId,
        idempotency_key: idempotencyKey,
        event_type: eventType,
        operation,
        actor_attribution: actorAttribution,
        timestamp: now,
        outcome,
        summary: redactSecrets(summary),
        evidence_refs: evidenceRefs,
        artifact_refs: artifactRefs,
        state_versions: stateVersions,
        metadata,
      };
      this.db.run(
        `INSERT INTO receipts (
          id, namespace_id, task_id, project_id, correlation_id, idempotency_key,
          event_type, operation, actor_attribution, timestamp, outcome, summary,
          evidence_refs_json, artifact_refs_json, state_versions_json, metadata_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          record.id,
          record.namespace_id,
          record.task_id,
          record.project_id,
          record.correlation_id,
          record.idempotency_key,
          record.event_type,
          record.operation,
          record.actor_attribution,
          record.timestamp,
          record.outcome,
          record.summary,
          JSON.stringify(record.evidence_refs),
          JSON.stringify(record.artifact_refs),
          record.state_versions ? JSON.stringify(record.state_versions) : null,
          record.metadata ? JSON.stringify(record.metadata) : null,
        ]
      );
      if (idempotencyKey && payloadHash) {
        this.db.run(
          `INSERT INTO idempotency_keys (
            namespace_id, idempotency_key, operation, payload_hash, receipt_id, response_json, created_at, entity_id
          ) VALUES (?, ?, 'receipt_append', ?, ?, ?, ?, ?)`,
          [this.namespace, idempotencyKey, payloadHash, record.id, JSON.stringify(record), now, record.id]
        );
      }
      return record;
    });
  }

  public receiptSearch(rawInput: Record<string, unknown> = {}): PaginatedResult<ReceiptRecord> {
    const input = assertObject(rawInput, 'receipt_search');
    assertNoCallerNamespaceSpoofing(input, this.namespace);
    const { limit, offset } = validatePagination(input);

    const whereClauses = ['namespace_id = ?'];
    const params: unknown[] = [this.namespace];
    const filters: Array<[string, unknown, number]> = [
      ['task_id', input.task_id, MAX_SHORT_TEXT_LENGTH],
      ['project_id', input.project_id, MAX_SHORT_TEXT_LENGTH],
      ['operation', input.operation, 128],
      ['event_type', input.event_type, 128],
      ['correlation_id', input.correlation_id, MAX_SHORT_TEXT_LENGTH],
    ];
    for (const [col, raw, max] of filters) {
      const val = assertOptionalString(raw, col, max);
      if (val) {
        whereClauses.push(`${col} = ?`);
        params.push(val);
      }
    }
    if (input.outcome !== undefined) {
      whereClauses.push('outcome = ?');
      params.push(assertEnum(input.outcome, RECEIPT_OUTCOME_VALUES, 'outcome'));
    }

    const whereSql = whereClauses.join(' AND ');
    const totalCount = Number(
      this.db.get<{ cnt: number }>(`SELECT COUNT(*) as cnt FROM receipts WHERE ${whereSql}`, params)?.cnt ?? 0
    );
    const rows = this.db.all(
      `SELECT * FROM receipts WHERE ${whereSql} ORDER BY timestamp DESC, id ASC LIMIT ? OFFSET ?`,
      [...params, limit, offset]
    );
    const items = rows.map(mapReceiptRow);
    return { items, total_count: totalCount, limit, offset, has_more: offset + items.length < totalCount };
  }

  // ==========================================================================
  // 11. Knowledge Navigation (dedicated get + update; combined duplicate removed)
  // ==========================================================================

  public knowledgeNavigationGet(rawInput: Record<string, unknown>): KnowledgeNavigationRecord | null {
    const input = assertObject(rawInput, 'knowledge_navigation_get');
    assertNoCallerNamespaceSpoofing(input, this.namespace);
    const taskId = assertNonEmptyString(input.task_id, 'task_id', MAX_SHORT_TEXT_LENGTH);
    this.assertEntityInNamespace('tasks', taskId, 'Task');
    const row = this.db.get(
      'SELECT * FROM knowledge_navigation WHERE namespace_id = ? AND task_id = ?',
      [this.namespace, taskId]
    );
    return row ? mapKnowledgeNavigationRow(row) : null;
  }

  public knowledgeNavigationUpdate(rawInput: Record<string, unknown>): MutationResult<KnowledgeNavigationRecord> {
    const input = assertObject(rawInput, 'knowledge_navigation_update');
    assertNoCallerNamespaceSpoofing(input, this.namespace);
    assertNoSecrets(input, 'knowledge_navigation_update');

    const taskId = assertNonEmptyString(input.task_id, 'task_id', MAX_SHORT_TEXT_LENGTH);
    const expectedVersion = assertExpectedVersion(input.expected_version);
    const domain = assertNonEmptyString(input.domain, 'domain', MAX_SHORT_TEXT_LENGTH);
    const subject = assertNonEmptyString(input.subject, 'subject', MAX_SHORT_TEXT_LENGTH);
    const chapterOrConcept = assertNonEmptyString(input.chapter_or_concept, 'chapter_or_concept', MAX_SHORT_TEXT_LENGTH);
    const currentPosition = assertNonEmptyString(input.current_position, 'current_position', MAX_POINTER_TEXT_LENGTH);
    const prerequisiteRefs = assertStringArray(input.prerequisite_refs, 'prerequisite_refs', 50, MAX_SHORT_TEXT_LENGTH);
    const sourceRefs = assertStringArray(input.source_refs, 'source_refs', 50, MAX_SHORT_TEXT_LENGTH);
    const unresolvedItems = assertStringArray(input.unresolved_items, 'unresolved_items', 50, MAX_SHORT_TEXT_LENGTH);

    return this.executeWriteWithReceipt({
      operation: 'knowledge_navigation_update',
      eventType: 'knowledge_navigation.updated',
      rawInput: input,
      mutate: (now) => {
        this.assertEntityInNamespace('tasks', taskId, 'Task');
        const taskRow = this.db.get<{ project_id: string | null }>('SELECT project_id FROM tasks WHERE id = ? AND namespace_id = ?', [taskId, this.namespace]);
        const existingRow = this.db.get(
          'SELECT * FROM knowledge_navigation WHERE namespace_id = ? AND task_id = ?',
          [this.namespace, taskId]
        );
        if (!existingRow) {
          if (expectedVersion !== 0) {
            throw new PcmError(
              'VERSION_CONFLICT',
              `Knowledge navigation for task "${taskId}" does not exist yet; expected_version must be 0`,
              { task_id: taskId, expected_version: expectedVersion, actual_version: 0 }
            );
          }
          const created: KnowledgeNavigationRecord = {
            id: this.newId('knav'),
            namespace_id: this.namespace,
            task_id: taskId,
            domain,
            subject,
            chapter_or_concept: chapterOrConcept,
            prerequisite_refs: prerequisiteRefs,
            source_refs: sourceRefs,
            current_position: currentPosition,
            unresolved_items: unresolvedItems,
            version: 1,
            created_at: now,
            updated_at: now,
          };
          this.db.run(
            `INSERT INTO knowledge_navigation (
              id, namespace_id, task_id, domain, subject, chapter_or_concept,
              prerequisite_refs_json, source_refs_json, current_position,
              unresolved_items_json, version, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`,
            [
              created.id,
              created.namespace_id,
              created.task_id,
              created.domain,
              created.subject,
              created.chapter_or_concept,
              JSON.stringify(created.prerequisite_refs),
              JSON.stringify(created.source_refs),
              created.current_position,
              JSON.stringify(created.unresolved_items),
              created.created_at,
              created.updated_at,
            ]
          );
          return {
            entity: created,
            entityId: created.id,
            taskId,
            projectId: taskRow?.project_id ?? null,
            summary: `Initialized knowledge navigation for task ${taskId} (${domain}/${subject}) v1`,
            stateVersions: { [`knowledge_navigation:${taskId}`]: 1 },
          };
        }

        const current = mapKnowledgeNavigationRow(existingRow);
        if (current.version !== expectedVersion) {
          throw new PcmError(
            'VERSION_CONFLICT',
            `Knowledge navigation version conflict for "${taskId}": expected=${expectedVersion}, actual=${current.version}`,
            { task_id: taskId, expected_version: expectedVersion, actual_version: current.version }
          );
        }
        const updated: KnowledgeNavigationRecord = {
          ...current,
          domain,
          subject,
          chapter_or_concept: chapterOrConcept,
          prerequisite_refs: prerequisiteRefs,
          source_refs: sourceRefs,
          current_position: currentPosition,
          unresolved_items: unresolvedItems,
          version: current.version + 1,
          updated_at: now,
        };
        const res = this.db.run(
          `UPDATE knowledge_navigation
           SET domain = ?, subject = ?, chapter_or_concept = ?, prerequisite_refs_json = ?,
               source_refs_json = ?, current_position = ?, unresolved_items_json = ?, version = ?, updated_at = ?
           WHERE namespace_id = ? AND task_id = ? AND version = ?`,
          [
            updated.domain,
            updated.subject,
            updated.chapter_or_concept,
            JSON.stringify(updated.prerequisite_refs),
            JSON.stringify(updated.source_refs),
            updated.current_position,
            JSON.stringify(updated.unresolved_items),
            updated.version,
            updated.updated_at,
            this.namespace,
            taskId,
            expectedVersion,
          ]
        );
        if (res.changes !== 1) throw new PcmError('VERSION_CONFLICT', 'Knowledge navigation concurrent update conflict');
        return {
          entity: updated,
          entityId: updated.id,
          taskId,
          projectId: taskRow?.project_id ?? null,
          summary: `Updated knowledge navigation for task ${taskId} to v${updated.version}`,
          stateVersions: { [`knowledge_navigation:${taskId}`]: updated.version },
        };
      },
    });
  }

  // ==========================================================================
  // 12. Bounded Worker Context Bundle
  // ==========================================================================

  public contextBundleGet(rawInput: Record<string, unknown>): Record<string, unknown> {
    const input = assertObject(rawInput, 'context_bundle_get');
    assertNoCallerNamespaceSpoofing(input, this.namespace);
    const taskId = assertOptionalString(input.task_id, 'task_id', MAX_SHORT_TEXT_LENGTH);
    let projectId = assertOptionalString(input.project_id, 'project_id', MAX_SHORT_TEXT_LENGTH);
    if (!taskId && !projectId) {
      throw new PcmError('INVALID_INPUT', 'context_bundle_get requires task_id or project_id');
    }

    const clampBound = (val: unknown, def: number, max: number): number => {
      if (val === undefined || val === null) return def;
      if (typeof val !== 'number' || !Number.isInteger(val) || val < 1 || val > max) {
        throw new PcmError('INVALID_INPUT', `Section limit must be an integer 1..${max}`);
      }
      return val;
    };
    const maxDecisions = clampBound(input.max_decisions, 5, 25);
    const maxArtifacts = clampBound(input.max_artifacts, 10, 25);
    const maxRoutes = clampBound(input.max_routes, 5, 25);
    const maxReceipts = clampBound(input.max_receipts, 5, 25);
    const maxMemories = clampBound(input.max_memories, 10, 25);

    const profile = this.ensureDefaultProfile();
    let task: TaskRecord | null = null;
    if (taskId) {
      task = this.taskGet({ id: taskId });
      if (projectId && task.project_id && task.project_id !== projectId) {
        throw new PcmError('INVALID_INPUT', `Task "${taskId}" belongs to a different project`);
      }
      if (!projectId && task.project_id) projectId = task.project_id;
    }

    const project = projectId ? this.projectGet({ id: projectId }) : null;
    const knowledgeNav = task ? this.knowledgeNavigationGet({ task_id: task.id }) : null;
    const decisionsResult = task ? this.decisionList({ task_id: task.id, limit: maxDecisions, offset: 0 }) : { items: [], total_count: 0 };
    const routesResult = task ? this.runtimeRouteList({ task_id: task.id, limit: maxRoutes, offset: 0 }) : { items: [], total_count: 0 };

    const artRes = task
      ? this.artifactList({ task_id: task.id, limit: maxArtifacts, offset: 0 })
      : project
        ? this.artifactList({ project_id: project.id, limit: maxArtifacts, offset: 0 })
        : { items: [], total_count: 0 };

    const rcptRes = task
      ? this.receiptSearch({ task_id: task.id, limit: maxReceipts, offset: 0 })
      : project
        ? this.receiptSearch({ project_id: project.id, limit: maxReceipts, offset: 0 })
        : { items: [], total_count: 0 };

    const now = this.nowIso();
    const memWhere = ['namespace_id = ?', "status = 'active'", '(expires_at IS NULL OR expires_at > ?)'];
    const memParams: unknown[] = [this.namespace, now];
    if (task && project) {
      memWhere.push("(scope = 'user' OR (scope = 'project' AND project_id = ?) OR (scope = 'task' AND task_id = ?))");
      memParams.push(project.id, task.id);
    } else if (task) {
      memWhere.push("(scope = 'user' OR (scope = 'task' AND task_id = ?))");
      memParams.push(task.id);
    } else if (project) {
      memWhere.push("(scope = 'user' OR (scope = 'project' AND project_id = ?))");
      memParams.push(project.id);
    }
    const memWhereSql = memWhere.join(' AND ');
    const memoriesTotal = Number(
      this.db.get<{ cnt: number }>(`SELECT COUNT(*) as cnt FROM memories WHERE ${memWhereSql}`, memParams)?.cnt ?? 0
    );
    const memoryItems = this.db
      .all(`SELECT * FROM memories WHERE ${memWhereSql} ORDER BY updated_at DESC, id ASC LIMIT ?`, [...memParams, maxMemories])
      .map(mapMemoryRow);

    const decisionsOmitted = Math.max(0, decisionsResult.total_count - decisionsResult.items.length);
    const artifactsOmitted = Math.max(0, artRes.total_count - artRes.items.length);
    const routesOmitted = Math.max(0, routesResult.total_count - routesResult.items.length);
    const receiptsOmitted = Math.max(0, rcptRes.total_count - rcptRes.items.length);
    const memoriesOmitted = Math.max(0, memoriesTotal - memoryItems.length);

    return {
      namespace_id: this.namespace,
      generated_at: now,
      bounded: true,
      bounds: {
        max_decisions: maxDecisions,
        max_artifacts: maxArtifacts,
        max_routes: maxRoutes,
        max_receipts: maxReceipts,
        max_memories: maxMemories,
      },
      entity_versions: {
        profile: profile.version,
        ...(project ? { [`project:${project.id}`]: project.version } : {}),
        ...(task ? { [`task:${task.id}`]: task.version } : {}),
        ...(knowledgeNav ? { [`knowledge_navigation:${task!.id}`]: knowledgeNav.version } : {}),
      },
      omitted_sections: {
        decisions_omitted: decisionsOmitted,
        artifacts_omitted: artifactsOmitted,
        runtime_routes_omitted: routesOmitted,
        receipts_omitted: receiptsOmitted,
        memories_omitted: memoriesOmitted,
        unrelated_projects_excluded: true,
        unrelated_tasks_excluded: true,
        archived_memories_excluded: true,
        full_receipt_history_excluded: true,
      },
      profile,
      project,
      task: task
        ? {
            id: task.id,
            project_id: task.project_id,
            title: task.title,
            confirmed_specification: task.confirmed_specification,
            constraints: task.constraints,
            assumptions: task.assumptions,
            acceptance_criteria: task.acceptance_criteria,
            status: task.status,
            priority: task.priority,
            current_stage: task.current_stage,
            assignments: task.assignments,
            dependency_refs: task.dependency_refs,
            open_questions: task.open_questions,
            blockers: task.blockers,
            verification_status: task.verification_status,
            version: task.version,
            updated_at: task.updated_at,
          }
        : null,
      knowledge_navigation: knowledgeNav,
      relevant_memories: { items: memoryItems, total_count: memoriesTotal, returned_count: memoryItems.length, omitted_count: memoriesOmitted, truncated: memoriesOmitted > 0 },
      decisions: { items: decisionsResult.items, total_count: decisionsResult.total_count, returned_count: decisionsResult.items.length, omitted_count: decisionsOmitted, truncated: decisionsOmitted > 0 },
      artifacts: { items: artRes.items, total_count: artRes.total_count, returned_count: artRes.items.length, omitted_count: artifactsOmitted, truncated: artifactsOmitted > 0 },
      runtime_routes: { items: routesResult.items, total_count: routesResult.total_count, returned_count: routesResult.items.length, omitted_count: routesOmitted, truncated: routesOmitted > 0 },
      recent_receipts: { items: rcptRes.items, total_count: rcptRes.total_count, returned_count: rcptRes.items.length, omitted_count: receiptsOmitted, truncated: receiptsOmitted > 0 },
    };
  }

  // ==========================================================================
  // 13. Consistent Namespace-Scoped Snapshot Export (async online backup)
  // ==========================================================================

  public async snapshotExport(rawInput: Record<string, unknown> = {}): Promise<Record<string, unknown>> {
    const input = assertObject(rawInput, 'snapshot_export');
    assertNoCallerNamespaceSpoofing(input, this.namespace);
    if (input.output_path !== undefined || input.path !== undefined || input.file_path !== undefined) {
      throw new PcmError('PATH_NOT_ALLOWED', 'Caller-supplied file paths are forbidden for snapshot export');
    }

    let safeLabel = 'snapshot';
    if (input.label !== undefined && input.label !== null) {
      const rawLabel = assertNonEmptyString(input.label, 'label', 64);
      if (!/^[a-zA-Z0-9_-]{1,64}$/.test(rawLabel)) {
        throw new PcmError('PATH_NOT_ALLOWED', 'Snapshot label may only contain [a-zA-Z0-9_-]');
      }
      safeLabel = rawLabel;
    }

    const exportDir = path.resolve(this.exportDirForNamespace);
    fs.mkdirSync(exportDir, { recursive: true });
    const realExportDir = fs.realpathSync(exportDir);

    const now = this.nowIso();
    const safeTs = now.replace(/[:.]/g, '-');
    const shortId = crypto.randomUUID().slice(0, 8);
    const tempSqliteSnapshotPath = path.join(realExportDir, `.tmp-backup-${this.namespace}-${safeTs}-${shortId}.sqlite`);

    await this.db.backupToFile(tempSqliteSnapshotPath);

    const { SqliteDatabase: SnapshotDb } = await import('../storage/database.js');
    let snapshotDb: SqliteDatabase | null = null;
    try {
      snapshotDb = new SnapshotDb(tempSqliteSnapshotPath);
      const schemaStatus = snapshotDb.getSchemaStatus();

      const profileRows = snapshotDb.all('SELECT * FROM profiles WHERE namespace_id = ?', [this.namespace]).map(mapProfileRow);
      const projects = snapshotDb.all('SELECT * FROM projects WHERE namespace_id = ? ORDER BY created_at ASC', [this.namespace]).map(mapProjectRow);
      const tasks = snapshotDb.all('SELECT * FROM tasks WHERE namespace_id = ? ORDER BY created_at ASC', [this.namespace]).map(mapTaskRow);
      const memories = snapshotDb.all('SELECT * FROM memories WHERE namespace_id = ? ORDER BY created_at ASC', [this.namespace]).map(mapMemoryRow);
      const decisions = snapshotDb.all('SELECT * FROM decisions WHERE namespace_id = ? ORDER BY created_at ASC', [this.namespace]).map(mapDecisionRow);
      const artifacts = snapshotDb.all('SELECT * FROM artifacts WHERE namespace_id = ? ORDER BY created_at ASC', [this.namespace]).map(mapArtifactRow);
      const runtimeRoutes = snapshotDb.all('SELECT * FROM runtime_routes WHERE namespace_id = ? ORDER BY created_at ASC', [this.namespace]).map(mapRuntimeRouteRow);
      const capabilityObservations = snapshotDb
        .all('SELECT * FROM capability_observations WHERE namespace_id = ? ORDER BY measured_at ASC', [this.namespace])
        .map((r) => this.attachFreshness(mapCapabilityObservationRow(r), now));
      const knowledgeNavigation = snapshotDb.all('SELECT * FROM knowledge_navigation WHERE namespace_id = ? ORDER BY updated_at ASC', [this.namespace]).map(mapKnowledgeNavigationRow);
      const receipts = snapshotDb.all('SELECT * FROM receipts WHERE namespace_id = ? ORDER BY timestamp ASC', [this.namespace]).map(mapReceiptRow);

      const redactedData = redactSecrets({
        profile: profileRows[0] ?? null,
        projects,
        tasks,
        memories,
        decisions,
        artifacts,
        runtime_routes: runtimeRoutes,
        capability_observations: capabilityObservations,
        knowledge_navigation: knowledgeNavigation,
        receipts,
      });

      const dataChecksum = crypto.createHash('sha256').update(canonicalizeJson(redactedData), 'utf8').digest('hex');

      const manifest = {
        format: 'ZyroG2i_PCM_Namespace_Snapshot',
        format_version: '3.0.0',
        schema_version: schemaStatus.current_version,
        sqlite_version: schemaStatus.sqlite_version,
        applied_migrations: schemaStatus.applied_migrations,
        consistent_snapshot_method: 'node_sqlite_online_backup_api',
        namespace_id: this.namespace,
        exported_at: now,
        redaction_applied: true,
        auto_upload: false,
        data_checksum_sha256: dataChecksum,
        entity_counts: {
          profiles: profileRows.length,
          projects: projects.length,
          tasks: tasks.length,
          memories: memories.length,
          decisions: decisions.length,
          artifacts: artifacts.length,
          runtime_routes: runtimeRoutes.length,
          capability_observations: capabilityObservations.length,
          knowledge_navigation: knowledgeNavigation.length,
          receipts: receipts.length,
        },
      };

      const filename = `pcm-snapshot-${this.namespace}-${safeLabel}-${safeTs}-${shortId}.json`;
      const finalFilePath = path.resolve(realExportDir, filename);
      if (!finalFilePath.startsWith(realExportDir + path.sep)) {
        throw new PcmError('PATH_NOT_ALLOWED', 'Resolved export path escapes PCM_EXPORT_DIR');
      }
      const tempJsonPath = `${finalFilePath}.tmp`;
      fs.writeFileSync(tempJsonPath, JSON.stringify({ manifest, data: redactedData }, null, 2), { encoding: 'utf8', mode: 0o600 });
      fs.renameSync(tempJsonPath, finalFilePath);

      const receipt = this.receiptAppend({
        event_type: 'snapshot.exported',
        operation: 'snapshot_export',
        outcome: 'success',
        summary: `Exported consistent namespace snapshot "${filename}" (${dataChecksum.slice(0, 12)})`,
        metadata: { filename, schema_version: manifest.schema_version, entity_counts: manifest.entity_counts, data_checksum_sha256: dataChecksum },
      });

      return {
        filename,
        ...(this.exposeHostPaths ? { export_path: finalFilePath } : {}),
        manifest,
        receipt_id: receipt.id,
      };
    } finally {
      if (snapshotDb) snapshotDb.close();
      for (const suffix of ['', '-wal', '-shm', '-journal']) {
        const p = `${tempSqliteSnapshotPath}${suffix}`;
        if (fs.existsSync(p)) {
          try {
            fs.unlinkSync(p);
          } catch {
            // ignore cleanup errors
          }
        }
      }
    }
  }
}
