import * as assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { test } from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { SYNTHETIC_FIXTURES } from '../fixtures/synthetic-fixtures.js';

function parseToolResult(result: unknown): { ok: boolean; tool?: string; data?: any; error?: any } {
  const r = result as { content: Array<{ type: string; text: string }> };
  assert.ok(r && Array.isArray(r.content) && r.content.length > 0);
  assert.equal(r.content[0].type, 'text');
  return JSON.parse(r.content[0].text);
}

test('MCP stdio client handshakes, exposes 32 tools, persists across restart, and keeps stdout JSON-RPC only', async () => {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'pcm-mcp-stdio-'));
  const serverEntry = path.resolve(process.cwd(), 'dist/index.js');
  const envVars: Record<string, string> = {
    ...(process.env as Record<string, string>),
    PCM_TRANSPORT: 'stdio',
    PCM_DATA_DIR: path.join(tempRoot, 'data'),
    PCM_NAMESPACE: 'prod_zodi0_ns',
    PCM_ARTIFACT_ROOT: path.join(tempRoot, 'artifacts'),
    PCM_EXPORT_DIR: path.join(tempRoot, 'exports'),
    PCM_LOG_LEVEL: 'info',
  };

  let c1: Client | null = null;
  let c2: Client | null = null;
  try {
    const t1 = new StdioClientTransport({ command: process.execPath, args: [serverEntry, '--transport', 'stdio'], env: envVars });
    c1 = new Client({ name: 'stdio-test-1', version: '3.0.0' }, { capabilities: {} });
    await c1.connect(t1);

    const tools = await c1.listTools();
    assert.equal(tools.tools.length, 32);
    assert.ok(!tools.tools.some((t) => t.name === 'pcm_knowledge_navigation_get_update'));

    const health = parseToolResult(await c1.callTool({ name: 'pcm_health', arguments: {} }));
    assert.equal(health.ok, true);
    assert.equal(health.data.namespace, 'prod_zodi0_ns');
    assert.equal(health.data.schema.current_version, 4);

    const proj = parseToolResult(await c1.callTool({ name: 'pcm_project_create', arguments: SYNTHETIC_FIXTURES.projectAlpha }));
    assert.equal(proj.ok, true);
    const projectId = proj.data.entity.id;

    const task = parseToolResult(
      await c1.callTool({ name: 'pcm_task_create', arguments: { ...SYNTHETIC_FIXTURES.taskPrimary, project_id: projectId } })
    );
    assert.equal(task.ok, true);
    const taskId = task.data.entity.id;
    await c1.close();
    c1 = null;

    // Restart process against same PCM_DATA_DIR
    const t2 = new StdioClientTransport({ command: process.execPath, args: [serverEntry, '--transport', 'stdio'], env: envVars });
    c2 = new Client({ name: 'stdio-test-2', version: '3.0.0' }, { capabilities: {} });
    await c2.connect(t2);

    const resumedProj = parseToolResult(await c2.callTool({ name: 'pcm_project_get', arguments: { id: projectId } }));
    assert.equal(resumedProj.ok, true);
    assert.deepEqual(resumedProj.data.task_ids, [taskId]);
    await c2.close();
    c2 = null;
  } finally {
    if (c1) await c1.close().catch(() => {});
    if (c2) await c2.close().catch(() => {});
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
});
