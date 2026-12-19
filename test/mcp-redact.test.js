import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { RedactionEngine } from "../src/engine.js";

test("RedactionEngine redacts secrets & CN/US PII consistently and restores losslessly", () => {
  const engine = new RedactionEngine();
  const sample = [
    "OPENAI_API_KEY=sk-proj-abc1234567890XYZ987654321",
    "DATABASE_URL=postgres://admin:SuperSecret99@db.prod.internal:5432/app",
    "Contact: alice@example.com, backup alice@example.com",
    "Phone: 13812345678, ID: 11010119900101123X",
    "Server IP: 10.24.18.9 (local 127.0.0.1 should stay)",
  ].join("\n");

  const { redactedText, totalRedactions, summary } = engine.redact(sample, {
    vaultId: "unit",
  });

  assert.ok(totalRedactions >= 6);
  assert.equal(summary.EMAIL, 2);
  assert.ok(!redactedText.includes("sk-proj-abc1234567890XYZ987654321"));
  assert.ok(!redactedText.includes("SuperSecret99"));
  assert.ok(!redactedText.includes("alice@example.com"));
  assert.ok(!redactedText.includes("13812345678"));
  assert.ok(!redactedText.includes("11010119900101123X"));
  assert.ok(redactedText.includes("[EMAIL_1], backup [EMAIL_1]"));
  assert.ok(redactedText.includes("127.0.0.1"));

  const { restoredText, restoredCount } = engine.restore(redactedText, "unit");
  assert.equal(restoredText, sample);
  assert.equal(restoredCount, totalRedactions);
});

test("RedactionEngine scan masks raw secrets in findings", () => {
  const engine = new RedactionEngine();
  const raw = "token = ghp_1234567890abcdefghijklmnopqrstuvwx\nemail = bob@corp.io";
  const report = engine.scan(raw);

  assert.equal(report.totalFindings, 2);
  assert.equal(report.findings[0].type, "GITHUB_TOKEN");
  assert.equal(report.findings[0].line, 1);
  assert.ok(!report.findings[0].preview.includes("1234567890"));
});

test("MCP Server end-to-end over stdio: listTools, redact_file, restore_text to disk, scan_secrets", async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "mcp-redact-test-"));
  const inputFile = path.join(tmpDir, "config.env");
  const restoredFile = path.join(tmpDir, "config.restored.env");

  const fakeStripeKey = ["sk", "live", "51AbCdEfGhIjKlMnOpQrStUvWxYz"].join("_");
  const originalContent = [
    `STRIPE_KEY=${fakeStripeKey}`,
    "OWNER_EMAIL=founder@startup.dev",
    "OWNER_PHONE=13900001234",
  ].join("\n");
  await fs.writeFile(inputFile, originalContent, "utf8");

  const transport = new StdioClientTransport({
    command: "node",
    args: [path.resolve("src/index.js")],
  });
  const client = new Client({ name: "test-client", version: "1.0.0" });

  try {
    await client.connect(transport);

    const { tools } = await client.listTools();
    const toolNames = tools.map((t) => t.name).sort();
    assert.deepEqual(toolNames, [
      "clear_vault",
      "redact_file",
      "redact_text",
      "restore_text",
      "scan_secrets",
    ]);

    const redactRes = await client.callTool({
      name: "redact_file",
      arguments: { file_path: inputFile, vault_id: "e2e" },
    });
    const redactPayload = JSON.parse(redactRes.content[0].text);
    assert.equal(redactPayload.totalRedactions, 3);
    assert.ok(!redactPayload.redactedText.includes("sk_live_"));
    assert.ok(!redactPayload.redactedText.includes("founder@startup.dev"));

    // Simulate AI editing redacted config and writing restored version straight to disk
    const aiEdited = redactPayload.redactedText + "\nNODE_ENV=production";
    const restoreRes = await client.callTool({
      name: "restore_text",
      arguments: {
        text: aiEdited,
        vault_id: "e2e",
        output_path: restoredFile,
      },
    });
    const restorePayload = JSON.parse(restoreRes.content[0].text);
    assert.equal(restorePayload.restoredCount, 3);
    assert.ok(!restoreRes.content[0].text.includes("sk_live_"));

    const diskContent = await fs.readFile(restoredFile, "utf8");
    assert.equal(diskContent, originalContent + "\nNODE_ENV=production");

    const scanRes = await client.callTool({
      name: "scan_secrets",
      arguments: { file_path: inputFile },
    });
    const scanPayload = JSON.parse(scanRes.content[0].text);
    assert.equal(scanPayload.totalFindings, 3);
  } finally {
    await client.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});
