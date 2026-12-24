import { bindings, defineConfig, exports } from 'cf/config';
import * as entrypoint from './dist-cf/worker.js' with { type: 'cf-worker' };

/**
 * Cloudflare CLI (`cf`) configuration for Zodi0 PCM MCP.
 *
 * Uses SQLite-backed Durable Objects (available on Workers Free & Paid plans)
 * for strongly consistent, ACID-transactional persistence with zero cold-start
 * external database round-trips.
 *
 * Build the bundle first:
 *   npm run build:cloudflare
 *
 * Deploy:
 *   npx cf deploy
 *
 * Set secrets (never commit secret values):
 *   npx wrangler secret put PCM_ADMIN_PASSWORD --name zodi0-pcm-mcp
 *   (or add PCM_ADMIN_PASSWORD in Cloudflare Dashboard -> Workers -> zodi0-pcm-mcp -> Settings -> Variables and Secrets)
 */
export default defineConfig({
  accountId: '61aa5f975e84909d5db1aa18fbb48bc6',
  worker: {
    name: 'zodi0-pcm-mcp',
    entrypoint,
    compatibilityDate: '2026-12-23',
    compatibilityFlags: ['nodejs_compat'],
    observability: {
      enabled: true,
      redactQueryString: true,
      logs: { enabled: true },
      traces: { enabled: true, headSamplingRate: 0.05 },
      issues: { enabled: true },
    },
    exports: {
      PcmDurableObject: exports.durableObject({ storage: 'sqlite' }),
    },
    env: {
      PCM_DO: bindings.durableObject({
        worker: 'zodi0-pcm-mcp',
        exportName: 'PcmDurableObject',
      }),
      PCM_PUBLIC_URL: bindings.text('https://zodi0-pcm-mcp.task-maxer-pcm.workers.dev'),
      PCM_TOOL_PROFILE: bindings.text('standard'),
      PCM_NAMESPACE: bindings.text('default'),
      PCM_ADMIN_EMAIL: bindings.text('ishan.husain.07@gmail.com'),
      PCM_ADMIN_WORKSPACE: bindings.text('default'),
      PCM_ENABLE_SSE_STREAM: bindings.text('false'),
      PCM_LOG_LEVEL: bindings.text('info'),
    },
  },
});
