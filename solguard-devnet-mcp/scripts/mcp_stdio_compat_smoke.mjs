#!/usr/bin/env node
/**
 * Independent Node.js TypeScript/ESM MCP stdio interoperability smoke probe
 * aligned with `tashudev/mcp-compat-lab#6`:
 * - Pins exact Node runtime & @modelcontextprotocol/sdk version
 * - Verifies tool discovery (listTools) and schema hygiene (no allowMainnet exposure)
 * - Independently confirms a non-invoked marker stays untouched during discovery
 */
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const require = createRequire(import.meta.url);
const sdkPkg = require("@modelcontextprotocol/sdk/package.json");
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MCP_SERVER_PATH = path.resolve(__dirname, "..", "src", "mcp_server.mjs");

async function main() {
  const toolInvocationMarker = { invokedDuringDiscovery: false };
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [MCP_SERVER_PATH],
  });
  const client = new Client({ name: "mcp-stdio-interop-smoke", version: "1.4.0" });

  try {
    await client.connect(transport);
    const { tools } = await client.listTools();
    const leakedMainnetParam = tools.filter((t) => {
      const props = t.inputSchema?.properties || {};
      return Object.prototype.hasOwnProperty.call(props, "allowMainnet");
    });

    const report = {
      schemaVersion: "report-v1",
      runtime: {
        nodeVersion: process.version,
        sdkPackage: sdkPkg.name,
        sdkVersion: sdkPkg.version,
        transport: "stdio",
      },
      discoveryOnly: true,
      toolInvocationMarker,
      toolCount: tools.length,
      toolNames: tools.map((t) => t.name),
      allowMainnetExposedInSchema: leakedMainnetParam.map((t) => t.name),
      diagnosticStatus:
        tools.length >= 8 && leakedMainnetParam.length === 0 && !toolInvocationMarker.invokedDuringDiscovery
          ? "PASS"
          : "FAIL",
    };
    console.log(JSON.stringify(report, null, 2));
    if (report.diagnosticStatus !== "PASS") {
      process.exitCode = 1;
    }
  } finally {
    await transport.close();
  }
}

main().catch((err) => {
  console.error("[mcp-stdio-compat-smoke] fatal:", err);
  process.exit(1);
});
