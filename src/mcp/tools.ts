import type { ToolProfile } from '../config.js';
import { PcmError, normalizeError } from '../domain/errors.js';
import {
  ARTIFACT_VERIFICATION_VALUES,
  ASSUMPTION_HANDLING_VALUES,
  AUTONOMY_VALUES,
  CAPABILITY_OBSERVATION_KINDS,
  CLARIFICATION_STRICTNESS_VALUES,
  EXPERTISE_MODE_VALUES,
  MEMORY_SCOPES,
  MEMORY_STATUS_VALUES,
  MEMORY_TYPES,
  PRIVACY_CLASSIFICATIONS,
  PROJECT_STATUS_VALUES,
  RECEIPT_OUTCOME_VALUES,
  RISK_TOLERANCE_VALUES,
  RUNTIME_ROUTE_STATUS_VALUES,
  TASK_PRIORITY_VALUES,
  TASK_STATUS_VALUES,
  TASK_VERIFICATION_VALUES,
  TONE_VALUES,
  VERBOSITY_VALUES,
  VERIFICATION_EFFORT_VALUES,
} from '../domain/schemas.js';
import type { PcmService } from '../services/pcm-service.js';
import { type PcmScope, hasRequiredScope } from './scopes.js';

export interface ToolFilterOverrides {
  extraTools?: readonly string[];
  disabledTools?: readonly string[];
}

export interface McpToolDefinition {
  name: string;
  description: string;
  readOnlyHint: boolean;
  requiredScope: PcmScope;
  minProfile: ToolProfile;
  inputSchema: {
    type: 'object';
    properties: Record<string, unknown>;
    required?: string[];
    additionalProperties?: boolean;
  };
  handler: (service: PcmService, args: Record<string, unknown>) => unknown | Promise<unknown>;
}

const WRITE_METADATA_PROPS = {
  idempotency_key: { type: 'string', description: 'Optional idempotency key for safe retries.' },
  correlation_id: { type: 'string', description: 'Optional receipt correlation ID.' },
  actor_attribution: { type: 'string', description: 'Optional actor label (server auto-fills and always records verified_actor separately).' },
  change_summary: { type: 'string', description: 'Optional compact summary of what changed for receipt diffs.' },
};

const PAGINATION_PROPS = {
  limit: { type: 'integer', minimum: 1, maximum: 100, default: 20 },
  offset: { type: 'integer', minimum: 0, default: 0 },
};

/**
 * 32 concise, pcm_* namespaced tools (duplicate pcm_knowledge_navigation_get_update removed).
 * Tiers:
 * - core (8 tools): daily context/task/memory essentials
 * - standard (14 tools): core + pcm_project_create/merge/batch_update + pcm_memory_update/archive/forget
 * - full (32 tools): all tools
 */
export const PCM_TOOLS: McpToolDefinition[] = [
  // 1. Health
  {
    name: 'pcm_health',
    description: 'Check PCM readiness, namespace, schema version, and record counts.',
    readOnlyHint: true,
    requiredScope: 'pcm:read',
    minProfile: 'core',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    handler: (service, args) => service.health(args),
  },

  // 2. Bounded Context Bundle / Full Project Audit
  {
    name: 'pcm_context_bundle_get',
    description: 'Resume a task or project with bounded context, or set include_all_project_entities=true for full project audit with exact versions and truncation flags.',
    readOnlyHint: true,
    requiredScope: 'pcm:read',
    minProfile: 'core',
    inputSchema: {
      type: 'object',
      properties: {
        task_id: { type: 'string' },
        project_id: { type: 'string' },
        include_all_project_entities: { type: 'boolean', default: false },
        max_decisions: { type: 'integer', minimum: 1, maximum: 25, default: 5 },
        max_artifacts: { type: 'integer', minimum: 1, maximum: 25, default: 10 },
        max_routes: { type: 'integer', minimum: 1, maximum: 25, default: 5 },
        max_receipts: { type: 'integer', minimum: 1, maximum: 25, default: 5 },
        max_memories: { type: 'integer', minimum: 1, maximum: 25, default: 10 },
      },
      additionalProperties: false,
    },
    handler: (service, args) => service.contextBundleGet(args),
  },

  // 3. Profile
  {
    name: 'pcm_profile_get',
    description: 'Get the user interaction preference profile for this workspace.',
    readOnlyHint: true,
    requiredScope: 'pcm:read',
    minProfile: 'full',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    handler: (service, args) => service.profileGet(args),
  },
  {
    name: 'pcm_profile_update',
    description: 'Update allowlisted interaction preferences with expected_version.',
    readOnlyHint: false,
    requiredScope: 'pcm:write',
    minProfile: 'full',
    inputSchema: {
      type: 'object',
      properties: {
        expected_version: { type: 'integer', minimum: 1 },
        clarification_strictness: { type: 'string', enum: [...CLARIFICATION_STRICTNESS_VALUES] },
        risk_tolerance: { type: 'string', enum: [...RISK_TOLERANCE_VALUES] },
        tone: { type: 'string', enum: [...TONE_VALUES] },
        verbosity: { type: 'string', enum: [...VERBOSITY_VALUES] },
        expertise_mode: { type: 'string', enum: [...EXPERTISE_MODE_VALUES] },
        assumption_handling: { type: 'string', enum: [...ASSUMPTION_HANDLING_VALUES] },
        verification_effort: { type: 'string', enum: [...VERIFICATION_EFFORT_VALUES] },
        autonomy: { type: 'string', enum: [...AUTONOMY_VALUES] },
        ...WRITE_METADATA_PROPS,
      },
      required: ['expected_version'],
      additionalProperties: false,
    },
    handler: (service, args) => service.profileUpdate(args),
  },

  // 4. Memories
  {
    name: 'pcm_memory_create',
    description: 'Save a durable memory (fact, assumption, model_claim, preference, or working_note). Rejects secrets.',
    readOnlyHint: false,
    requiredScope: 'pcm:write',
    minProfile: 'core',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string' },
        content: { type: 'string' },
        type: { type: 'string', enum: [...MEMORY_TYPES] },
        scope: {
          type: 'string',
          enum: [...MEMORY_SCOPES],
          description: 'Optional; defaults to task if task_id is set, project if project_id is set, else user. scope="user" is strictly global.',
        },
        project_id: { type: 'string' },
        task_id: { type: 'string' },
        tags: { type: 'array', items: { type: 'string' } },
        source_type: { type: 'string' },
        source_ref: { type: 'string' },
        confidence: { type: 'number', minimum: 0, maximum: 1 },
        privacy_classification: { type: 'string', enum: [...PRIVACY_CLASSIFICATIONS] },
        expires_at: { type: 'string' },
        provenance: { type: 'object' },
        ...WRITE_METADATA_PROPS,
      },
      required: ['content', 'type'],
      additionalProperties: false,
    },
    handler: (service, args) => service.memoryCreate(args),
  },
  {
    name: 'pcm_memory_search',
    description: 'Search saved memories by text, tag, type, scope, project, or task.',
    readOnlyHint: true,
    requiredScope: 'pcm:read',
    minProfile: 'core',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string' },
        type: { type: 'string', enum: [...MEMORY_TYPES] },
        scope: { type: 'string', enum: [...MEMORY_SCOPES] },
        project_id: { type: 'string' },
        task_id: { type: 'string' },
        tag: { type: 'string' },
        status: { type: 'string', enum: [...MEMORY_STATUS_VALUES], default: 'active' },
        include_expired: { type: 'boolean', default: false },
        include_all_statuses: { type: 'boolean', default: false },
        ...PAGINATION_PROPS,
      },
      additionalProperties: false,
    },
    handler: (service, args) => service.memorySearch(args),
  },
  {
    name: 'pcm_memory_update',
    description: 'Update a memory record using expected_version.',
    readOnlyHint: false,
    requiredScope: 'pcm:write',
    minProfile: 'standard',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string' },
        expected_version: { type: 'integer', minimum: 1 },
        content: { type: 'string' },
        type: { type: 'string', enum: [...MEMORY_TYPES] },
        tags: { type: 'array', items: { type: 'string' } },
        confidence: { type: 'number', minimum: 0, maximum: 1 },
        privacy_classification: { type: 'string', enum: [...PRIVACY_CLASSIFICATIONS] },
        expires_at: { type: ['string', 'null'] },
        source_type: { type: ['string', 'null'] },
        source_ref: { type: ['string', 'null'] },
        status: { type: 'string', enum: [...MEMORY_STATUS_VALUES] },
        ...WRITE_METADATA_PROPS,
      },
      required: ['id', 'expected_version'],
      additionalProperties: false,
    },
    handler: (service, args) => service.memoryUpdate(args),
  },
  {
    name: 'pcm_memory_archive',
    description: 'Soft-archive a memory record using expected_version.',
    readOnlyHint: false,
    requiredScope: 'pcm:write',
    minProfile: 'standard',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string' },
        expected_version: { type: 'integer', minimum: 1 },
        ...WRITE_METADATA_PROPS,
      },
      required: ['id', 'expected_version'],
      additionalProperties: false,
    },
    handler: (service, args) => service.memoryArchive(args),
  },
  {
    name: 'pcm_memory_forget',
    description: 'Permanently purge a memory from storage, index, idempotency cache, and receipts. Requires confirmation_phrase="PERMANENTLY_FORGET".',
    readOnlyHint: false,
    requiredScope: 'pcm:write',
    minProfile: 'standard',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string' },
        expected_version: { type: 'integer', minimum: 1 },
        confirm_permanent_delete: { type: 'boolean' },
        confirmation_phrase: { type: 'string' },
        ...WRITE_METADATA_PROPS,
      },
      required: ['id', 'confirm_permanent_delete', 'confirmation_phrase'],
      additionalProperties: false,
    },
    handler: (service, args) => service.memoryForget(args),
  },

  // 5. Projects
  {
    name: 'pcm_project_create',
    description: 'Create a project grouping tasks and artifact references.',
    readOnlyHint: false,
    requiredScope: 'pcm:write',
    minProfile: 'standard',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string' },
        name: { type: 'string' },
        description: { type: 'string' },
        objectives: { type: 'array', items: { type: 'string' } },
        constraints: { type: 'array', items: { type: 'string' } },
        status: { type: 'string', enum: [...PROJECT_STATUS_VALUES], default: 'active' },
        provenance: { type: 'object' },
        ...WRITE_METADATA_PROPS,
      },
      required: ['name'],
      additionalProperties: false,
    },
    handler: (service, args) => service.projectCreate(args),
  },
  {
    name: 'pcm_project_get',
    description: 'Get a project with its linked task and artifact IDs.',
    readOnlyHint: true,
    requiredScope: 'pcm:read',
    minProfile: 'full',
    inputSchema: {
      type: 'object',
      properties: { id: { type: 'string' } },
      required: ['id'],
      additionalProperties: false,
    },
    handler: (service, args) => service.projectGet(args),
  },
  {
    name: 'pcm_project_list',
    description: 'List projects in this workspace with optional status filter.',
    readOnlyHint: true,
    requiredScope: 'pcm:read',
    minProfile: 'core',
    inputSchema: {
      type: 'object',
      properties: {
        status: { type: 'string', enum: [...PROJECT_STATUS_VALUES] },
        ...PAGINATION_PROPS,
      },
      additionalProperties: false,
    },
    handler: (service, args) => service.projectList(args),
  },
  {
    name: 'pcm_project_update',
    description: 'Update a project record using expected_version.',
    readOnlyHint: false,
    requiredScope: 'pcm:write',
    minProfile: 'full',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string' },
        expected_version: { type: 'integer', minimum: 1 },
        name: { type: 'string' },
        description: { type: ['string', 'null'] },
        objectives: { type: 'array', items: { type: 'string' } },
        constraints: { type: 'array', items: { type: 'string' } },
        status: { type: 'string', enum: [...PROJECT_STATUS_VALUES] },
        provenance: { type: 'object' },
        ...WRITE_METADATA_PROPS,
      },
      required: ['id', 'expected_version'],
      additionalProperties: false,
    },
    handler: (service, args) => service.projectUpdate(args),
  },
  {
    name: 'pcm_project_merge',
    description: 'Transactionally merge source project into target project, re-parenting all linked records and archiving the source with lineage metadata.',
    readOnlyHint: false,
    requiredScope: 'pcm:write',
    minProfile: 'standard',
    inputSchema: {
      type: 'object',
      properties: {
        source_project_id: { type: 'string' },
        target_project_id: { type: 'string' },
        expected_source_version: { type: 'integer', minimum: 1 },
        expected_target_version: { type: 'integer', minimum: 1 },
        merge_objectives: { type: 'boolean', default: true },
        merge_constraints: { type: 'boolean', default: true },
        ...WRITE_METADATA_PROPS,
      },
      required: ['source_project_id', 'target_project_id', 'expected_source_version', 'expected_target_version'],
      additionalProperties: false,
    },
    handler: (service, args) => service.projectMerge(args),
  },
  {
    name: 'pcm_project_batch_update',
    description: 'Two-phase project-wide update. mode="plan" validates diffs and returns a short-lived approval_token; mode="apply" commits atomically with full rollback on drift.',
    readOnlyHint: false,
    requiredScope: 'pcm:write',
    minProfile: 'standard',
    inputSchema: {
      type: 'object',
      properties: {
        mode: { type: 'string', enum: ['plan', 'apply'] },
        project_id: { type: 'string' },
        approval_token: { type: 'string', description: 'Required when mode="apply"; returned by mode="plan".' },
        plan_ttl_seconds: { type: 'integer', minimum: 60, maximum: 3600, default: 900 },
        project_update: { type: 'object', description: 'Optional project patch requiring expected_version.' },
        task_updates: { type: 'array', items: { type: 'object' }, description: 'Optional task patches within project_id, each requiring id and expected_version.' },
        memory_updates: { type: 'array', items: { type: 'object' }, description: 'Optional project/task-scoped memory patches, each requiring id and expected_version.' },
        ...WRITE_METADATA_PROPS,
      },
      required: ['mode', 'project_id'],
      additionalProperties: false,
    },
    handler: (service, args) => service.projectBatchUpdate(args),
  },

  // 6. Tasks (Task Maxer)
  {
    name: 'pcm_task_create',
    description: 'Create a Task Maxer task with confirmed_specification, constraints, blockers, and acceptance criteria.',
    readOnlyHint: false,
    requiredScope: 'pcm:write',
    minProfile: 'core',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string' },
        project_id: { type: 'string' },
        title: { type: 'string' },
        initial_request_summary: { type: 'string' },
        confirmed_specification: { type: ['object', 'string'] },
        constraints: { type: 'array', items: { type: 'string' } },
        assumptions: { type: 'array', items: { type: 'string' } },
        acceptance_criteria: { type: 'array' },
        status: { type: 'string', enum: [...TASK_STATUS_VALUES], default: 'draft' },
        priority: { type: 'string', enum: [...TASK_PRIORITY_VALUES], default: 'medium' },
        current_stage: { type: 'string' },
        assignments: { type: 'array' },
        dependency_refs: { type: 'array', items: { type: 'string' } },
        open_questions: { type: 'array' },
        blockers: { type: 'array' },
        verification_status: { type: 'string', enum: [...TASK_VERIFICATION_VALUES], default: 'not_started' },
        provenance: { type: 'object' },
        ...WRITE_METADATA_PROPS,
      },
      required: ['title', 'confirmed_specification'],
      additionalProperties: false,
    },
    handler: (service, args) => service.taskCreate(args),
  },
  {
    name: 'pcm_task_get',
    description: 'Get a Task Maxer task by ID.',
    readOnlyHint: true,
    requiredScope: 'pcm:read',
    minProfile: 'full',
    inputSchema: {
      type: 'object',
      properties: { id: { type: 'string' } },
      required: ['id'],
      additionalProperties: false,
    },
    handler: (service, args) => service.taskGet(args),
  },
  {
    name: 'pcm_task_list',
    description: 'List Task Maxer tasks with optional project, status, and priority filters.',
    readOnlyHint: true,
    requiredScope: 'pcm:read',
    minProfile: 'core',
    inputSchema: {
      type: 'object',
      properties: {
        project_id: { type: 'string' },
        status: { type: 'string', enum: [...TASK_STATUS_VALUES] },
        priority: { type: 'string', enum: [...TASK_PRIORITY_VALUES] },
        ...PAGINATION_PROPS,
      },
      additionalProperties: false,
    },
    handler: (service, args) => service.taskList(args),
  },
  {
    name: 'pcm_task_update',
    description: 'Checkpoint/update a task with expected_version. Enforces transitions and protects unresolved blockers/questions/dependencies.',
    readOnlyHint: false,
    requiredScope: 'pcm:write',
    minProfile: 'core',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string' },
        expected_version: { type: 'integer', minimum: 1 },
        project_id: { type: ['string', 'null'] },
        title: { type: 'string' },
        initial_request_summary: { type: ['string', 'null'] },
        confirmed_specification: { type: ['object', 'string'] },
        constraints: { type: 'array', items: { type: 'string' } },
        assumptions: { type: 'array', items: { type: 'string' } },
        acceptance_criteria: { type: 'array' },
        status: { type: 'string', enum: [...TASK_STATUS_VALUES] },
        priority: { type: 'string', enum: [...TASK_PRIORITY_VALUES] },
        current_stage: { type: ['string', 'null'] },
        assignments: { type: 'array' },
        dependency_refs: { type: 'array', items: { type: 'string' } },
        allow_dependency_removal: { type: 'boolean' },
        open_questions: { type: 'array' },
        blockers: { type: 'array' },
        verification_status: { type: 'string', enum: [...TASK_VERIFICATION_VALUES] },
        provenance: { type: 'object' },
        ...WRITE_METADATA_PROPS,
      },
      required: ['id', 'expected_version'],
      additionalProperties: false,
    },
    handler: (service, args) => service.taskUpdate(args),
  },

  // 7. Decisions
  {
    name: 'pcm_decision_append',
    description: 'Record a structured decision with options and chosen_option without inventing scores.',
    readOnlyHint: false,
    requiredScope: 'pcm:write',
    minProfile: 'full',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string' },
        task_id: { type: 'string' },
        project_id: { type: 'string', description: 'Optional; inherited from task_id if omitted. Must match task project_id when both are set.' },
        state_version_observed: { type: 'integer', minimum: 1 },
        objective: { type: 'string' },
        options: {
          type: 'array',
          items: {
            type: 'object',
            properties: {
              option_id: { type: 'string' },
              description: { type: 'string' },
              selection_probability: { type: 'number', minimum: 0, maximum: 1 },
              suitability_score: { type: 'number', minimum: 0, maximum: 1 },
              route_status: { type: 'string' },
              evidence_refs: { type: 'array', items: { type: 'string' } },
            },
            required: ['option_id', 'description'],
          },
        },
        chosen_option: { type: 'string' },
        selection_basis: { type: 'string' },
        assessment_confidence: { type: 'number', minimum: 0, maximum: 1 },
        escalation: { type: 'string' },
        evidence_refs: { type: 'array', items: { type: 'string' } },
        provenance: { type: 'object' },
        ...WRITE_METADATA_PROPS,
      },
      required: ['task_id', 'state_version_observed', 'objective', 'options', 'chosen_option'],
      additionalProperties: false,
    },
    handler: (service, args) => service.decisionAppend(args),
  },
  {
    name: 'pcm_decision_list',
    description: 'List structured decisions for a task.',
    readOnlyHint: true,
    requiredScope: 'pcm:read',
    minProfile: 'full',
    inputSchema: {
      type: 'object',
      properties: { task_id: { type: 'string' }, ...PAGINATION_PROPS },
      required: ['task_id'],
      additionalProperties: false,
    },
    handler: (service, args) => service.decisionList(args),
  },

  // 8. Artifacts
  {
    name: 'pcm_artifact_register',
    description: 'Register artifact metadata with a validated relative path or passive external URI. Rejects traversal/symlinks.',
    readOnlyHint: false,
    requiredScope: 'pcm:write',
    minProfile: 'full',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string' },
        task_id: { type: 'string' },
        project_id: { type: 'string' },
        name: { type: 'string' },
        description: { type: 'string' },
        type: { type: 'string' },
        relative_path_or_external_reference: { type: 'string' },
        mime_type: { type: 'string' },
        size_bytes: { type: 'integer', minimum: 0 },
        checksum: { type: 'string' },
        provenance: { type: 'object' },
        verification_status: { type: 'string', enum: [...ARTIFACT_VERIFICATION_VALUES], default: 'unverified' },
        ...WRITE_METADATA_PROPS,
      },
      required: ['name', 'type', 'relative_path_or_external_reference'],
      additionalProperties: false,
    },
    handler: (service, args) => service.artifactRegister(args),
  },
  {
    name: 'pcm_artifact_list',
    description: 'List artifact metadata records for a task or project.',
    readOnlyHint: true,
    requiredScope: 'pcm:read',
    minProfile: 'full',
    inputSchema: {
      type: 'object',
      properties: { task_id: { type: 'string' }, project_id: { type: 'string' }, ...PAGINATION_PROPS },
      additionalProperties: false,
    },
    handler: (service, args) => service.artifactList(args),
  },

  // 9. Receipts
  {
    name: 'pcm_receipt_append',
    description: 'Append an immutable operational receipt.',
    readOnlyHint: false,
    requiredScope: 'pcm:write',
    minProfile: 'full',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string' },
        task_id: { type: 'string' },
        project_id: { type: 'string' },
        event_type: { type: 'string' },
        operation: { type: 'string' },
        outcome: { type: 'string', enum: [...RECEIPT_OUTCOME_VALUES] },
        summary: { type: 'string' },
        evidence_refs: { type: 'array', items: { type: 'string' } },
        artifact_refs: { type: 'array', items: { type: 'string' } },
        state_versions: { type: 'object' },
        metadata: { type: 'object' },
        ...WRITE_METADATA_PROPS,
      },
      required: ['event_type', 'operation', 'outcome', 'summary'],
      additionalProperties: false,
    },
    handler: (service, args) => service.receiptAppend(args),
  },
  {
    name: 'pcm_receipt_search',
    description: 'Search immutable operational receipts.',
    readOnlyHint: true,
    requiredScope: 'pcm:read',
    minProfile: 'full',
    inputSchema: {
      type: 'object',
      properties: {
        task_id: { type: 'string' },
        project_id: { type: 'string' },
        operation: { type: 'string' },
        event_type: { type: 'string' },
        outcome: { type: 'string', enum: [...RECEIPT_OUTCOME_VALUES] },
        correlation_id: { type: 'string' },
        ...PAGINATION_PROPS,
      },
      additionalProperties: false,
    },
    handler: (service, args) => service.receiptSearch(args),
  },

  // 10. Runtime Routes
  {
    name: 'pcm_runtime_route_append',
    description: 'Append a runtime route record keeping status, confidence, probability, and suitability distinct.',
    readOnlyHint: false,
    requiredScope: 'pcm:write',
    minProfile: 'full',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string' },
        task_id: { type: 'string' },
        project_id: { type: 'string', description: 'Optional; inherited from task_id if omitted. Must match task project_id when both are set.' },
        route_summary: { type: 'string' },
        status: { type: 'string', enum: [...RUNTIME_ROUTE_STATUS_VALUES] },
        assessment_confidence: { type: 'number', minimum: 0, maximum: 1 },
        selection_probability: { type: 'number', minimum: 0, maximum: 1 },
        suitability_score: { type: 'number', minimum: 0, maximum: 1 },
        observations: { type: 'array', items: { type: 'string' } },
        evidence_refs: { type: 'array', items: { type: 'string' } },
        next_action: { type: 'string' },
        ...WRITE_METADATA_PROPS,
      },
      required: ['task_id', 'route_summary', 'status'],
      additionalProperties: false,
    },
    handler: (service, args) => service.runtimeRouteAppend(args),
  },
  {
    name: 'pcm_runtime_route_list',
    description: 'List runtime route records for a task.',
    readOnlyHint: true,
    requiredScope: 'pcm:read',
    minProfile: 'full',
    inputSchema: {
      type: 'object',
      properties: {
        task_id: { type: 'string' },
        status: { type: 'string', enum: [...RUNTIME_ROUTE_STATUS_VALUES] },
        ...PAGINATION_PROPS,
      },
      required: ['task_id'],
      additionalProperties: false,
    },
    handler: (service, args) => service.runtimeRouteList(args),
  },

  // 11. Capability Observations
  {
    name: 'pcm_capability_observation_record',
    description: 'Record a supplied runtime capability observation (PCM never probes hardware).',
    readOnlyHint: false,
    requiredScope: 'pcm:write',
    minProfile: 'full',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string' },
        project_id: { type: 'string', description: 'Optional project association for project-scoped isolation and merge lineage.' },
        machine_or_runtime_id: { type: 'string' },
        kind: { type: 'string', enum: [...CAPABILITY_OBSERVATION_KINDS] },
        backend: { type: 'string' },
        observations: { type: 'object' },
        measurement_method: { type: 'string' },
        measured_at: { type: 'string' },
        valid_until: { type: 'string' },
        source_receipt_id: { type: 'string' },
        ...WRITE_METADATA_PROPS,
      },
      required: ['machine_or_runtime_id', 'kind', 'observations', 'measured_at'],
      additionalProperties: false,
    },
    handler: (service, args) => service.capabilityObservationRecord(args),
  },
  {
    name: 'pcm_capability_observation_get',
    description: 'Retrieve supplied capability observations with freshness/staleness flags.',
    readOnlyHint: true,
    requiredScope: 'pcm:read',
    minProfile: 'full',
    inputSchema: {
      type: 'object',
      properties: {
        project_id: { type: 'string' },
        machine_or_runtime_id: { type: 'string' },
        kind: { type: 'string', enum: [...CAPABILITY_OBSERVATION_KINDS] },
        backend: { type: 'string' },
        as_of: { type: 'string' },
        ...PAGINATION_PROPS,
      },
      additionalProperties: false,
    },
    handler: (service, args) => service.capabilityObservationGet(args),
  },

  // 12. Knowledge Navigation (2 dedicated tools; duplicate combined tool removed)
  {
    name: 'pcm_knowledge_navigation_get',
    description: 'Get task-scoped domain/subject/concept pointers and unresolved items.',
    readOnlyHint: true,
    requiredScope: 'pcm:read',
    minProfile: 'full',
    inputSchema: {
      type: 'object',
      properties: { task_id: { type: 'string' } },
      required: ['task_id'],
      additionalProperties: false,
    },
    handler: (service, args) => service.knowledgeNavigationGet(args),
  },
  {
    name: 'pcm_knowledge_navigation_update',
    description: 'Create (expected_version=0) or update task-scoped knowledge navigation pointers.',
    readOnlyHint: false,
    requiredScope: 'pcm:write',
    minProfile: 'full',
    inputSchema: {
      type: 'object',
      properties: {
        task_id: { type: 'string' },
        expected_version: { type: 'integer', minimum: 0 },
        domain: { type: 'string' },
        subject: { type: 'string' },
        chapter_or_concept: { type: 'string' },
        current_position: { type: 'string' },
        prerequisite_refs: { type: 'array', items: { type: 'string' } },
        source_refs: { type: 'array', items: { type: 'string' } },
        unresolved_items: { type: 'array', items: { type: 'string' } },
        ...WRITE_METADATA_PROPS,
      },
      required: ['task_id', 'expected_version', 'domain', 'subject', 'chapter_or_concept', 'current_position'],
      additionalProperties: false,
    },
    handler: (service, args) => service.knowledgeNavigationUpdate(args),
  },

  // 13. Consistent Snapshot Export
  {
    name: 'pcm_snapshot_export',
    description: 'Export a consistent, redacted, namespace-scoped JSON snapshot using SQLite online backup.',
    readOnlyHint: false,
    requiredScope: 'pcm:write',
    minProfile: 'full',
    inputSchema: {
      type: 'object',
      properties: {
        label: { type: 'string', description: 'Optional alphanumeric snapshot label.' },
      },
      additionalProperties: false,
    },
    handler: (service, args) => service.snapshotExport(args),
  },
];

const PROFILE_RANK: Record<ToolProfile, number> = {
  core: 0,
  standard: 1,
  full: 2,
};

function normalizeToolSet(list?: readonly string[]): Set<string> {
  if (!list || list.length === 0) return new Set();
  return new Set(list.map((s) => s.trim().toLowerCase()).filter((s) => s.length > 0));
}

export function getToolsForProfile(
  profile: ToolProfile,
  overrides?: ToolFilterOverrides
): McpToolDefinition[] {
  const rank = PROFILE_RANK[profile] ?? PROFILE_RANK.full;
  const extra = normalizeToolSet(overrides?.extraTools);
  const disabled = normalizeToolSet(overrides?.disabledTools);

  return PCM_TOOLS.filter((tool) => {
    if (disabled.has(tool.name)) return false;
    return PROFILE_RANK[tool.minProfile] <= rank || extra.has(tool.name);
  });
}

export async function executeToolCall(
  service: PcmService,
  toolName: string,
  rawArgs: unknown,
  options?: {
    profile?: ToolProfile;
    extraTools?: readonly string[];
    disabledTools?: readonly string[];
    grantedScopes?: readonly string[];
  }
): Promise<{
  isError: boolean;
  content: Array<{ type: 'text'; text: string }>;
}> {
  const tool = PCM_TOOLS.find((t) => t.name === toolName);
  if (!tool) {
    const errPayload = {
      ok: false,
      tool: toolName,
      error: { code: 'INVALID_INPUT', message: `Unknown PCM tool: "${toolName}"` },
    };
    return { isError: true, content: [{ type: 'text', text: JSON.stringify(errPayload) }] };
  }

  const effectiveProfile = options?.profile ?? service.config.toolProfile;
  const effectiveExtra = options?.extraTools ?? service.config.extraTools;
  const effectiveDisabled = options?.disabledTools ?? service.config.disabledTools;
  const disabledSet = normalizeToolSet(effectiveDisabled);

  if (disabledSet.has(tool.name)) {
    const errPayload = {
      ok: false,
      tool: toolName,
      error: {
        code: 'INVALID_INPUT',
        message: `Tool "${toolName}" is disabled by PCM_DISABLED_TOOLS.`,
      },
    };
    return { isError: true, content: [{ type: 'text', text: JSON.stringify(errPayload) }] };
  }

  const allowed = getToolsForProfile(effectiveProfile, {
    extraTools: effectiveExtra,
    disabledTools: effectiveDisabled,
  });
  if (!allowed.some((t) => t.name === tool.name)) {
    const errPayload = {
      ok: false,
      tool: toolName,
      error: {
        code: 'INVALID_INPUT',
        message: `Tool "${toolName}" is not exposed under profile=${effectiveProfile}. Reconnect with ?profile=standard or ?profile=full, or add it via PCM_EXTRA_TOOLS.`,
      },
    };
    return { isError: true, content: [{ type: 'text', text: JSON.stringify(errPayload) }] };
  }

  if (options?.grantedScopes && !hasRequiredScope(options.grantedScopes, tool.requiredScope)) {
    const errPayload = {
      ok: false,
      tool: toolName,
      error: {
        code: 'PERMISSION_DENIED',
        message: `Missing required OAuth scope "${tool.requiredScope}" for tool "${toolName}".`,
      },
    };
    return { isError: true, content: [{ type: 'text', text: JSON.stringify(errPayload) }] };
  }

  try {
    let argsObj: Record<string, unknown>;
    if (rawArgs === undefined || rawArgs === null) {
      argsObj = {};
    } else if (typeof rawArgs === 'object' && !Array.isArray(rawArgs)) {
      argsObj = rawArgs as Record<string, unknown>;
    } else {
      throw new PcmError('INVALID_INPUT', 'Tool arguments must be a JSON object');
    }

    const data = await tool.handler(service, argsObj);
    const okPayload = { ok: true, tool: toolName, data };
    // Omit structuredContent per MCP 2025-11-25 because tools do not declare outputSchema.
    return { isError: false, content: [{ type: 'text', text: JSON.stringify(okPayload) }] };
  } catch (err) {
    const pcmErr = normalizeError(err);
    service.logger.warn(`Tool "${toolName}" failed with ${pcmErr.code}: ${pcmErr.message}`, {
      tool: toolName,
      code: pcmErr.code,
    });
    const errPayload = { ok: false, tool: toolName, error: pcmErr.toJSON() };
    return { isError: true, content: [{ type: 'text', text: JSON.stringify(errPayload) }] };
  }
}
