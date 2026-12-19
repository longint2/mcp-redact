#!/usr/bin/env node

import fs from "node:fs/promises";
import path from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { RedactionEngine } from "./engine.js";

const engine = new RedactionEngine();

const server = new McpServer({
  name: "mcp-redact",
  version: "0.1.0",
});

server.tool(
  "redact_text",
  "Redact secrets (API keys, private keys, DB URLs, JWTs) and PII (emails, phones, IDs, SSNs, credit cards, IPs) from text using stable reversible placeholders like [EMAIL_1] or [OPENAI_KEY_1].",
  {
    text: z.string().describe("Raw text containing potential secrets or PII."),
    vault_id: z
      .string()
      .default("default")
      .describe("Optional session vault ID so placeholders stay consistent across calls."),
    categories: z
      .array(z.string())
      .optional()
      .describe('Optional filter: ["all"], ["secret"], ["pii"], or specific rule IDs like ["EMAIL", "CN_PHONE"].'),
  },
  async ({ text, vault_id, categories }) => {
    const result = engine.redact(text, { vaultId: vault_id, categories });
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(result, null, 2),
        },
      ],
    };
  }
);

server.tool(
  "redact_file",
  "Read a local file and return its redacted content so raw secrets and PII never enter the model context. Optionally write the redacted content to an output path.",
  {
    file_path: z.string().describe("Absolute or relative path to the local file to redact."),
    output_path: z
      .string()
      .optional()
      .describe("Optional path to write the redacted file."),
    vault_id: z
      .string()
      .default("default")
      .describe("Vault ID for storing reversible mappings."),
    categories: z
      .array(z.string())
      .optional()
      .describe('Optional filter: ["all"], ["secret"], ["pii"], or specific rule IDs.'),
  },
  async ({ file_path, output_path, vault_id, categories }) => {
    const resolvedInput = path.resolve(file_path);
    const raw = await fs.readFile(resolvedInput, "utf8");
    const result = engine.redact(raw, { vaultId: vault_id, categories });

    let writtenTo = null;
    if (output_path) {
      const resolvedOutput = path.resolve(output_path);
      await fs.writeFile(resolvedOutput, result.redactedText, "utf8");
      writtenTo = resolvedOutput;
    }

    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(
            {
              filePath: resolvedInput,
              writtenTo,
              vaultId: result.vaultId,
              totalRedactions: result.totalRedactions,
              summary: result.summary,
              redactedText: result.redactedText,
            },
            null,
            2
          ),
        },
      ],
    };
  }
);

server.tool(
  "restore_text",
  "Restore redacted placeholders (e.g. [EMAIL_1], [API_KEY_1]) back to their original values using the local in-memory vault. Optionally write the restored result directly to a file so secrets stay out of chat.",
  {
    text: z.string().describe("Text containing redacted placeholders."),
    vault_id: z
      .string()
      .default("default")
      .describe("Vault ID used during redaction."),
    output_path: z
      .string()
      .optional()
      .describe("If provided, writes restored text directly to this file and omits raw secrets from the tool response."),
  },
  async ({ text, vault_id, output_path }) => {
    const result = engine.restore(text, vault_id);

    if (output_path) {
      const resolvedOutput = path.resolve(output_path);
      await fs.writeFile(resolvedOutput, result.restoredText, "utf8");
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                writtenTo: resolvedOutput,
                vaultId: result.vaultId,
                restoredCount: result.restoredCount,
                note: "Restored text was written directly to disk without exposing raw secrets in chat.",
              },
              null,
              2
            ),
          },
        ],
      };
    }

    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(result, null, 2),
        },
      ],
    };
  }
);

server.tool(
  "scan_secrets",
  "Audit text or a local file for leaked secrets and PII without returning raw sensitive values. Returns line numbers, types, severities, and masked previews.",
  {
    text: z.string().optional().describe("Raw text to scan."),
    file_path: z.string().optional().describe("Local file path to scan."),
    categories: z
      .array(z.string())
      .optional()
      .describe('Optional filter: ["all"], ["secret"], ["pii"], or specific rule IDs.'),
  },
  async ({ text, file_path, categories }) => {
    if (!text && !file_path) {
      return {
        isError: true,
        content: [{ type: "text", text: "Provide either `text` or `file_path`." }],
      };
    }
    const content = file_path
      ? await fs.readFile(path.resolve(file_path), "utf8")
      : text;
    const report = engine.scan(content, { categories });
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(
            {
              source: file_path ? path.resolve(file_path) : "inline-text",
              ...report,
            },
            null,
            2
          ),
        },
      ],
    };
  }
);

server.tool(
  "clear_vault",
  "Wipe all stored redaction mappings for a vault ID from local memory.",
  {
    vault_id: z.string().default("default").describe("Vault ID to clear."),
  },
  async ({ vault_id }) => {
    const result = engine.clearVault(vault_id);
    return {
      content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
    };
  }
);

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((err) => {
  console.error("mcp-redact fatal error:", err);
  process.exit(1);
});
