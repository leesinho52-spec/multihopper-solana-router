#!/usr/bin/env node
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { pathToFileURL } from "node:url";
import { z } from "zod";
import { SolGuardPlugin } from "./solana_agent_kit_plugin.mjs";

export function createSolGuardMcpServer(agentContext = {}) {
  const server = new McpServer({
    name: "solguard-devnet-mcp",
    version: "1.0.0",
  });

  for (const action of SolGuardPlugin.actions) {
    const shape = action.schema instanceof z.ZodObject ? action.schema.shape : {};
    server.registerTool(
      action.name,
      {
        description: action.description,
        inputSchema: shape,
      },
      async (params) => {
        try {
          const out = await action.handler(agentContext, params);
          return {
            content: [{ type: "text", text: JSON.stringify(out, null, 2) }],
          };
        } catch (err) {
          return {
            isError: true,
            content: [{ type: "text", text: err instanceof Error ? err.message : String(err) }],
          };
        }
      },
    );
  }

  return server;
}

export async function startSolGuardMcpServer(agentContext = {}) {
  const server = createSolGuardMcpServer(agentContext);
  const transport = new StdioServerTransport();
  await server.connect(transport);
  return server;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  startSolGuardMcpServer().catch((err) => {
    console.error("[solguard-mcp] fatal:", err);
    process.exit(1);
  });
}
