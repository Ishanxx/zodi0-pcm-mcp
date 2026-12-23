#!/usr/bin/env node
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { TransportMode } from './config.js';
import { createPcmHttpServer } from './http/app.js';
import { createPcmMcpServer } from './mcp/server.js';

function parseTransportArg(argv: string[]): TransportMode {
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--transport' && argv[i + 1]) {
      const val = argv[i + 1].toLowerCase().trim();
      if (val === 'http' || val === 'stdio') return val;
      throw new Error(`Invalid --transport value "${argv[i + 1]}": expected "stdio" or "http"`);
    }
    if (arg.startsWith('--transport=')) {
      const val = arg.slice('--transport='.length).toLowerCase().trim();
      if (val === 'http' || val === 'stdio') return val;
      throw new Error(`Invalid --transport value "${val}": expected "stdio" or "http"`);
    }
    if (arg === '--http') return 'http';
    if (arg === '--stdio') return 'stdio';
  }
  const envTransport = (process.env.PCM_TRANSPORT ?? '').toLowerCase().trim();
  if (envTransport === 'http') return 'http';
  if (envTransport === 'stdio') return 'stdio';
  return process.env.PORT ? 'http' : 'stdio';
}

function redirectConsoleToStderr(): void {
  const writeStderr = (level: string) => (...args: unknown[]): void => {
    process.stderr.write(
      JSON.stringify({
        ts: new Date().toISOString(),
        level,
        msg: args.map((a) => (typeof a === 'string' ? a : JSON.stringify(a))).join(' '),
      }) + '\n'
    );
  };
  console.log = writeStderr('info');
  console.info = writeStderr('info');
  console.warn = writeStderr('warn');
}

async function main(): Promise<void> {
  const mode = parseTransportArg(process.argv.slice(2));
  if (mode === 'stdio') {
    redirectConsoleToStderr();
  }

  let shuttingDown = false;
  const registerShutdown = (closeFn: () => Promise<void>, logFn: (msg: string) => void): void => {
    const shutdown = async (signal: string): Promise<void> => {
      if (shuttingDown) return;
      shuttingDown = true;
      logFn(`Received ${signal}; checkpointing SQLite WAL and shutting down cleanly`);
      try {
        await closeFn();
        process.exit(0);
      } catch (err) {
        process.stderr.write(
          JSON.stringify({
            ts: new Date().toISOString(),
            level: 'error',
            msg: 'Error during graceful shutdown',
            error: err instanceof Error ? err.message : String(err),
          }) + '\n'
        );
        process.exit(1);
      }
    };
    process.on('SIGINT', () => void shutdown('SIGINT'));
    process.on('SIGTERM', () => void shutdown('SIGTERM'));
    process.on('unhandledRejection', (reason) => {
      process.stderr.write(
        JSON.stringify({
          ts: new Date().toISOString(),
          level: 'error',
          msg: 'Unhandled promise rejection',
          error: reason instanceof Error ? reason.message : String(reason),
        }) + '\n'
      );
    });
    process.on('uncaughtException', (err) => {
      process.stderr.write(
        JSON.stringify({
          ts: new Date().toISOString(),
          level: 'error',
          msg: 'Uncaught exception; shutting down',
          error: err.message,
        }) + '\n'
      );
      void shutdown('uncaughtException');
    });
  };

  if (mode === 'http') {
    const runtime = createPcmHttpServer();
    registerShutdown(runtime.close, (msg) => runtime.logger.info(msg));
    await runtime.listen();
  } else {
    const runtime = createPcmMcpServer();
    registerShutdown(runtime.close, (msg) => runtime.logger.info(msg));
    await runtime.startStdio();
  }
}

const isEntrypoint =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isEntrypoint) {
  main().catch((err) => {
    process.stderr.write(
      JSON.stringify({
        ts: new Date().toISOString(),
        level: 'error',
        msg: 'Fatal startup error in PCM MCP server',
        error: err instanceof Error ? err.message : String(err),
      }) + '\n'
    );
    process.exit(1);
  });
}

export { createPcmMcpServer, createPcmHttpServer };
