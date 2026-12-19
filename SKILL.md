---
name: mcp-redact
description: Use the mcp-redact MCP server to redact secrets and PII before analyzing logs, .env files, SQL dumps, or contracts, and restore placeholders directly to disk without exposing raw credentials to the model.
---

# Safe Secret & PII Handling with `mcp-redact`

Whenever the user asks to inspect, debug, refactor, or summarize files that may contain credentials or personal data (`.env`, config files, production logs, CSV exports, contracts):

1. **Read safely**: Call `redact_file` instead of reading raw sensitive files directly, using a descriptive `vault_id` (e.g. `session-env`).
2. **Audit before sharing**: Call `scan_secrets` before generating reports, PR descriptions, or bug tickets to verify no credentials remain.
3. **Restore without leaking**: After editing redacted content, call `restore_text` with `output_path` set so real values are written straight to disk and never echoed into chat.
4. **Clean up**: Call `clear_vault` once the task is complete.
