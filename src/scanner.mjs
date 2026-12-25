/**
 * Secret Leak Scanner for workspace files, Git staged diffs, and Git commit history.
 *
 * Features:
 *  - 34 high-precision provider regex rules (AWS, GitHub, Stripe, OpenAI, Anthropic,
 *    xAI, Slack, Twilio, SendGrid, Google, PEM Private Keys, DB URLs, JWTs, etc.)
 *  - Shannon entropy scoring + placeholder false-positive filtering
 *  - Inline allowlist comments (# env-doctor-ignore / // env-doctor-ignore)
 *  - Automatic secret redaction in every output format
 *  - Valid SARIF 2.1.0 generator for GitHub Code Scanning
 */

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";

export const DEFAULT_IGNORE_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  "coverage",
  ".next",
  ".nuxt",
  ".cache",
  "vendor",
  "target",
  "__pycache__",
  ".venv",
]);

export const DEFAULT_IGNORE_FILES = new Set([
  ".env.vault",
  "package-lock.json",
  "yarn.lock",
  "pnpm-lock.yaml",
  "Cargo.lock",
  "go.sum",
]);

const BINARY_EXTS = new Set([
  ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svgz",
  ".pdf", ".zip", ".gz", ".tar", ".tgz", ".7z", ".rar",
  ".woff", ".woff2", ".ttf", ".eot", ".otf",
  ".mp3", ".mp4", ".mov", ".avi", ".wav", ".ogg",
  ".exe", ".dll", ".so", ".dylib", ".wasm", ".bin", ".sqlite", ".db",
]);

const PLACEHOLDER_RE =
  /(example|placeholder|changeme|change_me|your[_-]?|dummy|fake|sample|redacted|secret_here|<secret|xxxx{3,}|0000{4,}|12345678)/i;

const IGNORE_MARKER_RE = /env-doctor-ignore/i;

/**
 * 34 high-precision provider & generic secret detection rules.
 */
export const SECRET_RULES = [
  {
    id: "aws-access-key-id",
    name: "AWS Access Key ID",
    severity: "error",
    regex: /\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b/g,
    minEntropy: 3.0,
  },
  {
    id: "aws-secret-access-key",
    name: "AWS Secret Access Key",
    severity: "error",
    regex: /(?:aws_secret_access_key|aws_secret_key)\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?/gi,
    group: 1,
    minEntropy: 3.8,
  },
  {
    id: "github-pat",
    name: "GitHub Personal Access Token",
    severity: "error",
    regex: /\b(ghp_[A-Za-z0-9]{36})\b/g,
    minEntropy: 3.5,
  },
  {
    id: "github-fine-grained-pat",
    name: "GitHub Fine-Grained PAT",
    severity: "error",
    regex: /\b(github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})\b/g,
    minEntropy: 3.5,
  },
  {
    id: "github-oauth-token",
    name: "GitHub OAuth Access Token",
    severity: "error",
    regex: /\b(gho_[A-Za-z0-9]{36})\b/g,
    minEntropy: 3.5,
  },
  {
    id: "github-app-token",
    name: "GitHub App / Server Token",
    severity: "error",
    regex: /\b((?:ghu|ghs|ghr)_[A-Za-z0-9]{36})\b/g,
    minEntropy: 3.5,
  },
  {
    id: "stripe-live-secret-key",
    name: "Stripe Live Secret Key",
    severity: "error",
    regex: /\b(sk_live_[0-9a-zA-Z]{24,99})\b/g,
    minEntropy: 3.5,
  },
  {
    id: "stripe-test-secret-key",
    name: "Stripe Test Secret Key",
    severity: "warning",
    regex: /\b(sk_test_[0-9a-zA-Z]{24,99})\b/g,
    minEntropy: 3.2,
  },
  {
    id: "stripe-restricted-key",
    name: "Stripe Restricted API Key",
    severity: "error",
    regex: /\b(rk_(?:live|test)_[0-9a-zA-Z]{24,99})\b/g,
    minEntropy: 3.5,
  },
  {
    id: "stripe-webhook-secret",
    name: "Stripe Webhook Signing Secret",
    severity: "error",
    regex: /\b(whsec_[0-9a-zA-Z]{24,})\b/g,
    minEntropy: 3.5,
  },
  {
    id: "openai-api-key",
    name: "OpenAI API Key",
    severity: "error",
    regex: /\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,})\b/g,
    minEntropy: 3.6,
  },
  {
    id: "anthropic-api-key",
    name: "Anthropic API Key",
    severity: "error",
    regex: /\b(sk-ant-api03-[A-Za-z0-9_-]{40,})\b/g,
    minEntropy: 3.6,
  },
  {
    id: "xai-api-key",
    name: "xAI API Key",
    severity: "error",
    regex: /\b(xai-[A-Za-z0-9_-]{32,})\b/g,
    minEntropy: 3.6,
  },
  {
    id: "google-api-key",
    name: "Google Cloud / Firebase API Key",
    severity: "error",
    regex: /\b(AIza[0-9A-Za-z_-]{35})\b/g,
    minEntropy: 3.5,
  },
  {
    id: "google-oauth-secret",
    name: "Google OAuth Client Secret",
    severity: "error",
    regex: /\b(GOCSPX-[A-Za-z0-9_-]{28})\b/g,
    minEntropy: 3.5,
  },
  {
    id: "slack-token",
    name: "Slack Bot / User / App Token",
    severity: "error",
    regex: /\b(xox[baprs]-[0-9A-Za-z-]{10,}|xapp-[0-9]-[A-Z0-9-]+)\b/g,
    minEntropy: 3.0,
  },
  {
    id: "slack-webhook",
    name: "Slack Incoming Webhook URL",
    severity: "error",
    regex: /(https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8,}\/B[A-Z0-9]{8,}\/[A-Za-z0-9]{20,})/g,
    minEntropy: 3.0,
  },
  {
    id: "discord-webhook",
    name: "Discord Webhook URL",
    severity: "warning",
    regex: /(https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/[0-9]{17,20}\/[A-Za-z0-9_-]{60,})/g,
    minEntropy: 3.0,
  },
  {
    id: "twilio-api-key",
    name: "Twilio API Key / Account SID",
    severity: "error",
    regex: /(?:twilio[_a-z]*\s*[:=]\s*["']?)((?:AC|SK)[0-9a-f]{32})\b/gi,
    group: 1,
    minEntropy: 3.0,
  },
  {
    id: "sendgrid-api-key",
    name: "SendGrid API Key",
    severity: "error",
    regex: /\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b/g,
    minEntropy: 3.6,
  },
  {
    id: "mailgun-api-key",
    name: "Mailgun API Key",
    severity: "error",
    regex: /\b(key-[0-9a-zA-Z]{32})\b/g,
    minEntropy: 3.5,
  },
  {
    id: "npm-access-token",
    name: "npm Access Token",
    severity: "error",
    regex: /\b(npm_[A-Za-z0-9]{36})\b/g,
    minEntropy: 3.5,
  },
  {
    id: "pypi-api-token",
    name: "PyPI API Token",
    severity: "error",
    regex: /\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})\b/g,
    minEntropy: 3.6,
  },
  {
    id: "huggingface-token",
    name: "Hugging Face Access Token",
    severity: "error",
    regex: /\b(hf_[A-Za-z0-9]{34,})\b/g,
    minEntropy: 3.5,
  },
  {
    id: "supabase-access-token",
    name: "Supabase Personal Access Token",
    severity: "error",
    regex: /\b(sbp_[0-9a-f]{40})\b/g,
    minEntropy: 3.2,
  },
  {
    id: "linear-api-key",
    name: "Linear API Key",
    severity: "error",
    regex: /\b(lin_api_[A-Za-z0-9]{40})\b/g,
    minEntropy: 3.5,
  },
  {
    id: "shopify-access-token",
    name: "Shopify Access Token",
    severity: "error",
    regex: /\b((?:shpat|shpca|shppa)_[a-fA-F0-9]{32})\b/g,
    minEntropy: 3.0,
  },
  {
    id: "digitalocean-token",
    name: "DigitalOcean Personal Access Token",
    severity: "error",
    regex: /\b(dop_v1_[a-f0-9]{64})\b/g,
    minEntropy: 3.2,
  },
  {
    id: "telegram-bot-token",
    name: "Telegram Bot API Token",
    severity: "error",
    regex: /\b([0-9]{8,10}:AA[A-Za-z0-9_-]{33})\b/g,
    minEntropy: 3.4,
  },
  {
    id: "pem-private-key",
    name: "PEM Private Key Block",
    severity: "error",
    regex: /(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)/g,
    minEntropy: 0,
  },
  {
    id: "database-url-with-password",
    name: "Database URL with Embedded Credentials",
    severity: "error",
    regex: /((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?):\/\/[^:\s"'/@]+:([^@\s"'/]{6,})@[^\s"'/]+)/gi,
    group: 1,
    minEntropy: 2.8,
  },
  {
    id: "jwt-token",
    name: "JSON Web Token (JWT)",
    severity: "warning",
    regex: /\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{16,})\b/g,
    minEntropy: 3.5,
  },
  {
    id: "cloudflare-api-token",
    name: "Cloudflare API Token",
    severity: "error",
    regex: /(?:cloudflare[_a-z]*token|cf_api_token)\s*[:=]\s*["']?([A-Za-z0-9_-]{40})["']?/gi,
    group: 1,
    minEntropy: 3.6,
  },
  {
    id: "generic-high-entropy-secret",
    name: "Generic High-Entropy Secret Assignment",
    severity: "warning",
    regex: /(?:^|[\s,;])(?:export\s+)?([A-Za-z0-9_]*(?:SECRET|TOKEN|API_KEY|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_KEY|AUTH_KEY)[A-Za-z0-9_]*)\s*[:=]\s*["']?([A-Za-z0-9/+=_.-]{20,})["']?/gi,
    group: 2,
    minEntropy: 4.1,
  },
];

/**
 * Compute Shannon entropy (bits per character) of a string.
 */
export function shannonEntropy(str) {
  if (!str || str.length === 0) return 0;
  const freq = new Map();
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = str.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/**
 * Redact a secret value so raw credentials are never leaked into logs or SARIF.
 */
export function redactSecret(secret) {
  const s = String(secret ?? "");
  if (s.length <= 8) return "****";
  if (s.startsWith("-----BEGIN")) return "-----BEGIN [REDACTED PRIVATE KEY]-----";
  return `${s.slice(0, 4)}...${s.slice(-4)}`;
}

function isLikelyPlaceholder(value) {
  return PLACEHOLDER_RE.test(value);
}

/**
 * Scan raw text lines and return findings.
 */
export function scanText(text, sourceLabel = "<memory>", options = {}) {
  const { rules = SECRET_RULES, commit = null } = options;
  const lines = String(text ?? "").replace(/\r\n?/g, "\n").split("\n");
  const findings = [];
  const dedup = new Set();

  for (let i = 0; i < lines.length; i++) {
    const lineText = lines[i];
    if (!lineText || IGNORE_MARKER_RE.test(lineText)) continue;
    const prevLine = i > 0 ? lines[i - 1] : "";
    if (IGNORE_MARKER_RE.test(prevLine)) continue;

    for (const rule of rules) {
      rule.regex.lastIndex = 0;
      let match;
      while ((match = rule.regex.exec(lineText)) !== null) {
        const groupIdx = rule.group ?? 1;
        const secretValue = match[groupIdx] ?? match[0];
        if (!secretValue) continue;
        if (isLikelyPlaceholder(secretValue)) continue;

        const entropy = shannonEntropy(secretValue);
        if (rule.minEntropy > 0 && entropy < rule.minEntropy) continue;

        const column = match.index + 1;
        const fingerprint = crypto
          .createHash("sha256")
          .update(`${sourceLabel}:${i + 1}:${rule.id}:${secretValue}`)
          .digest("hex")
          .slice(0, 16);

        // Avoid double-reporting the exact same token under generic rule when a provider rule matched
        const posKey = `${sourceLabel}:${i + 1}:${secretValue}`;
        if (rule.id === "generic-high-entropy-secret" && dedup.has(posKey)) {
          continue;
        }
        dedup.add(posKey);

        findings.push({
          ruleId: rule.id,
          ruleName: rule.name,
          severity: rule.severity,
          file: sourceLabel,
          line: i + 1,
          column,
          commit,
          entropy: Number(entropy.toFixed(2)),
          redacted: redactSecret(secretValue),
          fingerprint,
        });
      }
    }
  }

  return findings;
}

function isBinaryBuffer(buf) {
  const sampleLen = Math.min(buf.length, 4096);
  for (let i = 0; i < sampleLen; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

function walkFiles(rootDir, ignoreDirs, ignoreFiles) {
  const results = [];
  function visit(dir) {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (ignoreDirs.has(entry.name)) continue;
        visit(fullPath);
      } else if (entry.isFile()) {
        if (ignoreFiles.has(entry.name)) continue;
        const ext = path.extname(entry.name).toLowerCase();
        if (BINARY_EXTS.has(ext)) continue;
        results.push(fullPath);
      }
    }
  }
  visit(rootDir);
  return results.sort();
}

/**
 * Recursively scan a workspace directory for leaked secrets.
 */
export function scanDirectory(rootDir, options = {}) {
  const {
    maxFileBytes = 1024 * 1024,
    ignoreDirs = DEFAULT_IGNORE_DIRS,
    ignoreFiles = DEFAULT_IGNORE_FILES,
  } = options;

  const absRoot = path.resolve(rootDir);
  const files = walkFiles(absRoot, ignoreDirs, ignoreFiles);
  const findings = [];
  let scannedFiles = 0;

  for (const filePath of files) {
    let stat;
    try {
      stat = fs.statSync(filePath);
    } catch {
      continue;
    }
    if (stat.size > maxFileBytes || stat.size === 0) continue;

    const buf = fs.readFileSync(filePath);
    if (isBinaryBuffer(buf)) continue;

    scannedFiles++;
    const relPath = path.relative(absRoot, filePath).split(path.sep).join("/");
    const text = buf.toString("utf8");
    const fileFindings = scanText(text, relPath);
    findings.push(...fileFindings);
  }

  return {
    mode: "workspace",
    target: absRoot,
    scannedFiles,
    findings,
    hasLeaks: findings.length > 0,
  };
}

/**
 * Parse unified git diff output and scan only added lines (+...) with accurate file & line numbers.
 */
function scanUnifiedDiff(diffText, commitSha = null) {
  const lines = diffText.replace(/\r\n?/g, "\n").split("\n");
  const findings = [];
  let currentFile = null;
  let currentLine = 0;

  for (const line of lines) {
    if (line.startsWith("+++ b/")) {
      currentFile = line.slice(6).trim();
      continue;
    }
    if (line.startsWith("@@ ")) {
      const m = /\+(\d+)/.exec(line);
      if (m) currentLine = Number.parseInt(m[1], 10);
      continue;
    }
    if (!currentFile || DEFAULT_IGNORE_FILES.has(path.basename(currentFile))) {
      continue;
    }
    if (line.startsWith("+") && !line.startsWith("+++")) {
      const addedContent = line.slice(1);
      const lineFindings = scanText(addedContent, currentFile, { commit: commitSha });
      for (const f of lineFindings) {
        f.line = currentLine;
        findings.push(f);
      }
      currentLine++;
    } else if (!line.startsWith("-") && !line.startsWith("\\")) {
      currentLine++;
    }
  }

  return findings;
}

/**
 * Scan staged Git changes (git diff --cached).
 */
export function scanGitStaged(repoDir = process.cwd()) {
  const diff = execFileSync(
    "git",
    ["diff", "--cached", "-U0", "--no-color"],
    { cwd: repoDir, encoding: "utf8", maxBuffer: 32 * 1024 * 1024 },
  );
  const findings = scanUnifiedDiff(diff, "STAGED");
  return {
    mode: "git-staged",
    target: path.resolve(repoDir),
    scannedFiles: new Set(findings.map((f) => f.file)).size,
    findings,
    hasLeaks: findings.length > 0,
  };
}

/**
 * Scan Git commit history (git log -p).
 */
export function scanGitHistory(repoDir = process.cwd(), options = {}) {
  const { maxCommits = 100 } = options;
  const log = execFileSync(
    "git",
    ["log", "-p", "-U0", "--no-color", `-n${maxCommits}`, "--format=COMMIT:%H"],
    { cwd: repoDir, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 },
  );

  const chunks = log.split(/^COMMIT:/m).filter(Boolean);
  const findings = [];

  for (const chunk of chunks) {
    const nl = chunk.indexOf("\n");
    const sha = (nl === -1 ? chunk : chunk.slice(0, nl)).trim();
    const diffBody = nl === -1 ? "" : chunk.slice(nl + 1);
    const commitFindings = scanUnifiedDiff(diffBody, sha);
    findings.push(...commitFindings);
  }

  return {
    mode: "git-history",
    target: path.resolve(repoDir),
    scannedCommits: chunks.length,
    findings,
    hasLeaks: findings.length > 0,
  };
}

/**
 * Convert scan findings into a valid SARIF 2.1.0 report for GitHub Code Scanning.
 */
export function toSarif(scanResult, toolVersion = "1.1.0") {
  const usedRuleIds = new Set(scanResult.findings.map((f) => f.ruleId));
  const rules = SECRET_RULES.filter((r) => usedRuleIds.has(r.id)).map((r) => ({
    id: r.id,
    name: r.name,
    shortDescription: { text: r.name },
    defaultConfiguration: { level: r.severity === "error" ? "error" : "warning" },
    properties: {
      tags: ["security", "secrets", "credentials"],
      "security-severity": r.severity === "error" ? "9.0" : "5.5",
    },
  }));

  const results = scanResult.findings.map((f) => ({
    ruleId: f.ruleId,
    level: f.severity === "error" ? "error" : "warning",
    message: {
      text: `Potential ${f.ruleName} leaked (${f.redacted}, entropy=${f.entropy})${
        f.commit ? ` in commit ${f.commit.slice(0, 12)}` : ""
      }`,
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: f.file },
          region: {
            startLine: Math.max(1, f.line),
            startColumn: Math.max(1, f.column),
          },
        },
      },
    ],
    partialFingerprints: {
      primaryLocationLineHash: f.fingerprint,
    },
  }));

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "env-vault-doctor",
            version: toolVersion,
            informationUri: "https://github.com/AI-GrandFather/env-vault-doctor",
            rules,
          },
        },
        results,
      },
    ],
  };
}
