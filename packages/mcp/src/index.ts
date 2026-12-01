#!/usr/bin/env node
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createCovenantMcpServer } from "./server.js";

export { createCovenantMcpServer, assertNoSecretInputs } from "./server.js";

async function main() {
  const server = createCovenantMcpServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

const isEntry = process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, "/"));
if (isEntry) {
  main().catch((err) => {
    console.error("covenant-pq-mcp failed:", err);
    process.exit(1);
  });
}
