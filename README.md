# mcp-redact

[![CI](https://github.com/longint2/mcp-redact/actions/workflows/ci.yml/badge.svg)](https://github.com/longint2/mcp-redact/actions/workflows/ci.yml)
![Node](https://img.shields.io/badge/node-%3E%3D18-339933?logo=node.js&logoColor=white)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![MCP Compatible](https://img.shields.io/badge/MCP-Compatible-7c3aed)

**Local, zero-upload MCP server for reversible PII & secret redaction.**

Keep API keys, private keys, database credentials, emails, phone numbers, and ID cards out of LLM prompts — while still letting AI agents read, debug, and edit your files with consistent placeholders (`[EMAIL_1]`, `[OPENAI_KEY_1]`) and restore them directly to disk.

![mcp-redact local vault redaction and restore workflow](docs/preview.svg)

---

## Why `mcp-redact`?

- **100% Local & Zero-Upload**: Runs strictly over `stdio` in local memory. No cloud API, no telemetry.
- **Reversible Vault**: The same secret always maps to the same placeholder (`[DB_URL_1]`) within a session, so AI understands context relationships and can write restored files straight back to disk without raw secrets ever entering chat.
- **Global + China PII Ready**: Covers OpenAI/Anthropic/AWS/GitHub/Stripe/Slack/Google keys, PEM private keys, JWTs, DB URLs, emails, US SSN/phone, Chinese mobile/ID card, Luhn-validated credit cards, and non-local IPv4.
- **Zero-Config Install**: Run directly via `npx -y github:longint2/mcp-redact` with no build step.

---

## Quick Start

Add to your **Claude Desktop**, **Cursor**, **Windsurf**, or **Antigravity** MCP config:

```json
{
  "mcpServers": {
    "mcp-redact": {
      "command": "npx",
      "args": ["-y", "github:longint2/mcp-redact"]
    }
  }
}
```

Or add directly in **Claude Code**:

```bash
claude mcp add mcp-redact -- npx -y github:longint2/mcp-redact
```

Or run locally from source:

```bash
git clone https://github.com/longint2/mcp-redact.git
cd mcp-redact
npm install
npm test
```

---

## Available Tools

| Tool | Description |
| :--- | :--- |
| `redact_text` | Redact secrets & PII in text into stable placeholders (`[EMAIL_1]`, `[AWS_ACCESS_KEY_1]`). |
| `redact_file` | Read a local file and return only the redacted content (optionally save redacted output). |
| `restore_text` | Restore placeholders back to real values — pass `output_path` to write directly to disk without exposing secrets in chat. |
| `scan_secrets` | Audit text or a file for leaked secrets/PII with line numbers, severities, and masked previews. |
| `clear_vault` | Wipe stored mappings for a vault ID from local memory. |

---

## Typical Workflow

1. Ask your AI agent: *"Use `redact_file` to read `.env.prod` and help me refactor the config."*
2. The agent only sees `[DB_URL_1]` and `[STRIPE_KEY_1]`.
3. Once edited, ask: *"Use `restore_text` with `output_path: .env.prod.new` to write the final config."*
4. Secrets are restored locally on disk — never leaked to the model.

---

## License

[MIT](LICENSE)
