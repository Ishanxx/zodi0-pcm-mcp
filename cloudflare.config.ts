import { bindings, defineConfig, exports } from 'cf/config';

/**
 * Cloudflare CLI (`cf`) configuration for ZyroG²i PCM Deployment MCP.
 *
 * Uses SQLite-backed Durable Objects (available on Workers Free & Paid plans)
 * for strongly consistent, ACID-transactional persistence with zero cold-start
 * external database round-trips.
 *
 * Build the bundle first:
 *   npm run build:cloudflare
 *
 * Deploy:
 *   cf deploy
 *
 * Set secrets (never commit secret values):
 *   npx wrangler secret put PCM_ADMIN_PASSWORD --name zyrog2i-pcm
 *   (or add PCM_ADMIN_PASSWORD in Cloudflare Dashboard -> Workers -> zyrog2i-pcm -> Settings -> Variables and Secrets)
 */
export default defineConfig({
  accountId: '61aa5f975e84909d5db1aa18fbb48bc6',
  worker: {
    name: 'zyrog2i-pcm',
    entrypoint: './dist-cf/worker.js',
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
        worker: 'zyrog2i-pcm',
        exportName: 'PcmDurableObject',
      }),
      PCM_PUBLIC_URL: bindings.text('https://zyrog2i-pcm.task-maxer-pcm.workers.dev'),
      PCM_TOOL_PROFILE: bindings.text('standard'),
      PCM_NAMESPACE: bindings.text('default'),
      PCM_ADMIN_EMAIL: bindings.text('ishan.husain.07@gmail.com'),
      PCM_ADMIN_WORKSPACE: bindings.text('default'),
      PCM_ENABLE_SSE_STREAM: bindings.text('false'),
      PCM_LOG_LEVEL: bindings.text('info'),
    },
  },
});
