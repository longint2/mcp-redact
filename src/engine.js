/**
 * Local reversible PII & secret redaction engine.
 * Zero network calls — all vaults live strictly in local process memory.
 */

function luhnCheck(numStr) {
  const digits = numStr.replace(/\D/g, "");
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = Number(digits[i]);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

const IGNORED_IPS = new Set(["127.0.0.1", "0.0.0.0", "255.255.255.255"]);

/**
 * Ordered from most specific / highest-risk secrets to general PII.
 */
export const RULES = [
  {
    id: "PRIVATE_KEY",
    category: "secret",
    severity: "critical",
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  },
  {
    id: "DB_URL",
    category: "secret",
    severity: "critical",
    regex: /\b(?:postgres|postgresql|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp):\/\/[^:\s"']+:[^@\s"']+@[^\s"'`]+/gi,
  },
  {
    id: "ANTHROPIC_KEY",
    category: "secret",
    severity: "critical",
    regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    id: "OPENAI_KEY",
    category: "secret",
    severity: "critical",
    regex: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    id: "AWS_ACCESS_KEY",
    category: "secret",
    severity: "critical",
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  },
  {
    id: "GITHUB_TOKEN",
    category: "secret",
    severity: "critical",
    regex: /\b(?:ghp_[A-Za-z0-9]{30,}|gho_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b/g,
  },
  {
    id: "STRIPE_KEY",
    category: "secret",
    severity: "critical",
    regex: /\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
  },
  {
    id: "SLACK_TOKEN",
    category: "secret",
    severity: "critical",
    regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  },
  {
    id: "GOOGLE_API_KEY",
    category: "secret",
    severity: "high",
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
  },
  {
    id: "JWT",
    category: "secret",
    severity: "high",
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  },
  {
    id: "GENERIC_SECRET",
    category: "secret",
    severity: "high",
    // Capture prefix + secret value so we keep the key name readable for the AI.
    regex: /(\b(?:api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|password|passwd|private[_-]?key)\s*[:=]\s*["']?)([A-Za-z0-9_\-./+=]{12,})(["']?)/gi,
    groupIndex: 2,
  },
  {
    id: "EMAIL",
    category: "pii",
    severity: "medium",
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  },
  {
    id: "CN_ID_CARD",
    category: "pii",
    severity: "high",
    regex: /(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)/g,
  },
  {
    id: "US_SSN",
    category: "pii",
    severity: "high",
    regex: /(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)/g,
  },
  {
    id: "CN_PHONE",
    category: "pii",
    severity: "medium",
    regex: /(?<!\d)1[3-9]\d{9}(?!\d)/g,
  },
  {
    id: "US_PHONE",
    category: "pii",
    severity: "medium",
    regex: /(?<!\d)(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)/g,
  },
  {
    id: "CREDIT_CARD",
    category: "pii",
    severity: "high",
    regex: /(?<!\d)(?:\d[ -]*?){13,19}(?!\d)/g,
    validate: (match) => {
      const cleaned = match.trim();
      if (!/^\d[\d -]+\d$/.test(cleaned)) return false;
      return luhnCheck(cleaned);
    },
  },
  {
    id: "IPV4",
    category: "pii",
    severity: "low",
    regex: /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g,
    validate: (match) => !IGNORED_IPS.has(match),
  },
];

export class RedactionEngine {
  constructor() {
    /** @type {Map<string, { valueToToken: Map<string, string>, tokenToValue: Map<string, string>, counters: Map<string, number> }>} */
    this.vaults = new Map();
  }

  _getVault(vaultId = "default") {
    if (!this.vaults.has(vaultId)) {
      this.vaults.set(vaultId, {
        valueToToken: new Map(),
        tokenToValue: new Map(),
        counters: new Map(),
      });
    }
    return this.vaults.get(vaultId);
  }

  _getOrCreateToken(vault, ruleId, rawValue) {
    if (vault.valueToToken.has(rawValue)) {
      return vault.valueToToken.get(rawValue);
    }
    const next = (vault.counters.get(ruleId) || 0) + 1;
    vault.counters.set(ruleId, next);
    const token = `[${ruleId}_${next}]`;
    vault.valueToToken.set(rawValue, token);
    vault.tokenToValue.set(token, rawValue);
    return token;
  }

  _filterRules(categories) {
    if (!categories || categories.length === 0 || categories.includes("all")) {
      return RULES;
    }
    const allowed = new Set(categories);
    return RULES.filter((r) => allowed.has(r.category) || allowed.has(r.id));
  }

  /**
   * Redact sensitive values in text and store reversible mapping in memory vault.
   */
  redact(text, options = {}) {
    const { vaultId = "default", categories = ["all"] } = options;
    const vault = this._getVault(vaultId);
    const activeRules = this._filterRules(categories);

    let output = text;
    const summary = {};
    let totalRedactions = 0;

    for (const rule of activeRules) {
      output = output.replace(rule.regex, (...args) => {
        const fullMatch = args[0];

        if (rule.groupIndex) {
          const prefix = args[1];
          const secretVal = args[2];
          const suffix = args[3] || "";
          // Skip if already redacted
          if (/^\[[A-Z0-9_]+_\d+\]$/.test(secretVal)) return fullMatch;
          if (rule.validate && !rule.validate(secretVal)) return fullMatch;

          const token = this._getOrCreateToken(vault, rule.id, secretVal);
          summary[rule.id] = (summary[rule.id] || 0) + 1;
          totalRedactions += 1;
          return `${prefix}${token}${suffix}`;
        }

        if (/^\[[A-Z0-9_]+_\d+\]$/.test(fullMatch)) return fullMatch;
        if (rule.validate && !rule.validate(fullMatch)) return fullMatch;

        const token = this._getOrCreateToken(vault, rule.id, fullMatch);
        summary[rule.id] = (summary[rule.id] || 0) + 1;
        totalRedactions += 1;
        return token;
      });
    }

    return {
      redactedText: output,
      vaultId,
      totalRedactions,
      summary,
      vaultSize: vault.tokenToValue.size,
    };
  }

  /**
   * Restore placeholders in text back to original values from the vault.
   */
  restore(text, vaultId = "default") {
    const vault = this.vaults.get(vaultId);
    if (!vault || vault.tokenToValue.size === 0) {
      return {
        restoredText: text,
        vaultId,
        restoredCount: 0,
      };
    }

    let restoredCount = 0;
    const restoredText = text.replace(/\[[A-Z0-9_]+_\d+\]/g, (token) => {
      if (vault.tokenToValue.has(token)) {
        restoredCount += 1;
        return vault.tokenToValue.get(token);
      }
      return token;
    });

    return {
      restoredText,
      vaultId,
      restoredCount,
    };
  }

  /**
   * Scan text for secrets/PII without modifying it or exposing raw values.
   */
  scan(text, options = {}) {
    const { categories = ["all"] } = options;
    const activeRules = this._filterRules(categories);
    const lines = text.split(/\r?\n/);
    const findings = [];

    lines.forEach((line, idx) => {
      for (const rule of activeRules) {
        const re = new RegExp(rule.regex.source, rule.regex.flags);
        let match;
        while ((match = re.exec(line)) !== null) {
          const val = rule.groupIndex ? match[rule.groupIndex] : match[0];
          if (rule.validate && !rule.validate(val)) continue;

          // Mask preview so raw secrets are never echoed back to the LLM
          const preview =
            val.length <= 6
              ? "***"
              : `${val.slice(0, 3)}***${val.slice(-2)}`;

          findings.push({
            line: idx + 1,
            type: rule.id,
            category: rule.category,
            severity: rule.severity,
            preview,
          });
        }
      }
    });

    return {
      totalFindings: findings.length,
      findings,
    };
  }

  clearVault(vaultId = "default") {
    const existed = this.vaults.delete(vaultId);
    return { vaultId, cleared: existed };
  }
}
