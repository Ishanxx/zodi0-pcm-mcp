export const SUPPORTED_SCOPES = ['pcm:read', 'pcm:write', 'pcm:admin', 'offline_access'] as const;
export type PcmScope = (typeof SUPPORTED_SCOPES)[number];

export const DEFAULT_OAUTH_SCOPES: readonly PcmScope[] = ['pcm:read', 'pcm:write', 'offline_access'];

export interface AgentCapabilityItem {
  scope: PcmScope | 'invariant';
  text: string;
}

export const AGENT_CAPABILITY_SUMMARY: readonly AgentCapabilityItem[] = [
  {
    scope: 'pcm:read',
    text: 'Resume projects and Task Maxer tasks with bounded context bundles across chats and restarts',
  },
  {
    scope: 'pcm:read',
    text: 'Search saved memories, structured decisions, runtime routes, artifacts, and audit receipts',
  },
  {
    scope: 'pcm:write',
    text: 'Create and update projects, tasks, blockers, open questions, and verification state with version checks',
  },
  {
    scope: 'pcm:write',
    text: 'Save durable facts, assumptions, preferences, and working notes (secrets are automatically rejected)',
  },
  {
    scope: 'pcm:write',
    text: 'Export consistent, redacted, workspace-scoped snapshots',
  },
  {
    scope: 'offline_access',
    text: 'Stay connected across sessions via rotating refresh tokens (revocable anytime below)',
  },
  {
    scope: 'invariant',
    text: 'Never stores passwords, API keys, or tokens inside PCM records or bypasses namespace isolation',
  },
];

export function parseScopeString(raw: string | undefined | null): PcmScope[] {
  if (!raw || raw.trim() === '') {
    return [...DEFAULT_OAUTH_SCOPES];
  }
  const supported = new Set<string>(SUPPORTED_SCOPES);
  const parsed = raw
    .split(/\s+/)
    .map((s) => s.trim())
    .filter((s): s is PcmScope => supported.has(s));
  return Array.from(new Set(parsed));
}

export function formatScopes(scopes: readonly string[]): string {
  return Array.from(new Set(scopes)).join(' ');
}

export function hasRequiredScope(granted: readonly string[], required: PcmScope): boolean {
  if (granted.includes('pcm:admin')) return true;
  if (required === 'pcm:read' && granted.includes('pcm:write')) return true;
  return granted.includes(required);
}
