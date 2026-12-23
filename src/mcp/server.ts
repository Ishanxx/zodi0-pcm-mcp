import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import {
  type PcmConfig,
  StderrLogger,
  type ToolProfile,
  ensureConfiguredDirectories,
  loadConfig,
} from '../config.js';
import { PcmService } from '../services/pcm-service.js';
import { SqliteDatabase } from '../storage/database.js';
import { executeToolCall, getToolsForProfile } from './tools.js';

export interface PcmMcpServerOptions {
  profile?: ToolProfile;
  extraTools?: readonly string[];
  disabledTools?: readonly string[];
  grantedScopes?: readonly string[];
}

export function createMcpProtocolServer(
  service: PcmService,
  options?: PcmMcpServerOptions
): Server {
  const profile = options?.profile ?? service.config.toolProfile;
  const extraTools = options?.extraTools ?? service.config.extraTools;
  const disabledTools = options?.disabledTools ?? service.config.disabledTools;

  const server = new Server(
    {
      name: 'zyrog2i-pcm-deployment-mcp',
      version: '3.0.0',
    },
    {
      capabilities: {
        tools: {},
      },
    }
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => {
    const tools = getToolsForProfile(profile, { extraTools, disabledTools });
    return {
      tools: tools.map((t) => ({
        name: t.name,
        description: t.description,
        inputSchema: t.inputSchema,
        annotations: {
          readOnlyHint: t.readOnlyHint,
        },
      })),
    };
  });

  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const toolName = request.params.name;
    const rawArgs = request.params.arguments ?? {};
    return executeToolCall(service, toolName, rawArgs, {
      profile,
      extraTools,
      disabledTools,
      grantedScopes: options?.grantedScopes,
    });
  });

  return server;
}

export interface PcmStdioRuntime {
  config: PcmConfig;
  logger: StderrLogger;
  db: SqliteDatabase;
  service: PcmService;
  server: Server;
  startStdio: () => Promise<void>;
  close: () => Promise<void>;
}

export function createPcmMcpServer(configOverrides?: Partial<PcmConfig>): PcmStdioRuntime {
  const config = loadConfig({ ...configOverrides, transport: 'stdio' });
  const logger = new StderrLogger(config.logLevel, config.namespace);

  ensureConfiguredDirectories(config);
  const db = new SqliteDatabase(config.dbPath);
  const migrationResult = db.runMigrations();
  logger.info('SQLite database initialized and migrations verified', {
    namespace: config.namespace,
    currentSchemaVersion: migrationResult.currentVersion,
    appliedMigrations: migrationResult.appliedVersions,
  });

  const service = new PcmService(db, config, logger, {
    namespace: config.namespace,
    exposeHostPaths: true,
  });
  const server = createMcpProtocolServer(service, { profile: config.toolProfile });

  let transport: StdioServerTransport | null = null;

  return {
    config,
    logger,
    db,
    service,
    server,
    startStdio: async () => {
      transport = new StdioServerTransport();
      await server.connect(transport);
      logger.info('PCM MCP stdio server started and awaiting JSON-RPC 2.0 messages', {
        toolProfile: config.toolProfile,
      });
    },
    close: async () => {
      try {
        if (transport) {
          await server.close();
          transport = null;
        }
      } finally {
        db.close();
        logger.info('PCM MCP server and SQLite WAL checkpointed and closed cleanly');
      }
    },
  };
}
