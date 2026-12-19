#!/usr/bin/env node
// supa-scan MCP server — exposes the scanner to MCP clients (coding agents,
// IDEs) over stdio JSON-RPC. Protocol handling is the official SDK; all scan
// logic lives in ./tool.ts which reuses the exact CLI/engine pipeline, so an
// agent gets byte-identical semantics to `supa-scan` on the command line.
//
// IMPORTANT: stdout is the protocol channel — nothing may write to it except
// the transport. All diagnostics go to stderr.
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import { handleScanTool, ToolInputError, type ScanToolArgs } from "./tool";
import { TOOL_NAME, TOOL_VERSION } from "../cli/output";

const server = new Server(
  { name: TOOL_NAME, version: TOOL_VERSION },
  { capabilities: { tools: {} } },
);

const TOOL_DEF = {
  name: "supa_scan",
  description:
    "Static security scan for Supabase projects. Provide `path` to scan a project " +
    "directory (migrations, source, env files — full rule set, honors " +
    ".supa-scan.json config, baselines and inline ignores) or `sql` to scan raw " +
    "SQL text (text rules plus schema rules where applicable). Returns findings " +
    "with severity, file/line, evidence and remediation, plus a verdict: " +
    "clean | findings | incomplete. An incomplete scan means input could not be " +
    "fully analyzed — never treat it as clean.",
  inputSchema: {
    type: "object",
    properties: {
      path: {
        type: "string",
        description: "Project root directory to scan (e.g. the repo containing supabase/migrations).",
      },
      sql: {
        type: "string",
        description: "Raw SQL text to scan. For schema-state rules prefer `path` with real migrations.",
      },
      failOn: {
        type: "string",
        enum: ["critical", "high", "medium", "low", "info"],
        description: "Minimum severity that makes the verdict 'findings' (default: info).",
      },
    },
    additionalProperties: false,
  },
  outputSchema: {
    type: "object",
    properties: {
      verdict: {
        type: "string",
        enum: ["clean", "findings", "incomplete"],
        description: "Gate verdict: clean (no findings), findings (at/above failOn), incomplete (scan could not fully analyze input — never treat as clean).",
      },
      summary: { type: "string", description: "One-line human-readable summary." },
      report: {
        type: "object",
        description: "The full JSON scan report — same shape as `supa-scan --format json`.",
      },
    },
    required: ["verdict", "summary", "report"],
    additionalProperties: false,
  },
} as const;

server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [TOOL_DEF],
}));

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;
  if (name !== "supa_scan") {
    return {
      isError: true,
      content: [{ type: "text", text: `unknown tool: ${name}` }],
    };
  }
  try {
    const result = await handleScanTool((args ?? {}) as ScanToolArgs);
    return {
      content: [
        { type: "text", text: result.summary },
        { type: "text", text: JSON.stringify(result.report) },
      ],
      structuredContent: {
        verdict: result.verdict,
        summary: result.summary,
        report: result.report,
      },
    };
  } catch (error) {
    const message =
      error instanceof ToolInputError ? error.message : `scan failed: ${String(error)}`;
    process.stderr.write(`supa-scan-mcp: ${message}\n`);
    return {
      isError: true,
      content: [{ type: "text", text: message }],
    };
  }
});

async function main(): Promise<void> {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  process.stderr.write(`supa-scan-mcp ${TOOL_VERSION} ready on stdio\n`);
}

main().catch((error) => {
  process.stderr.write(`supa-scan-mcp failed to start: ${String(error)}\n`);
  process.exit(1);
});
