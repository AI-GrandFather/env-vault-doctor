# env-vault-doctor

[![CI](https://github.com/AI-GrandFather/env-vault-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/AI-GrandFather/env-vault-doctor/actions/workflows/ci.yml)
[![Node](https://img.shields.io/badge/node-%3E%3D20.0.0-brightgreen)](https://nodejs.org/)
[![Dependencies](https://img.shields.io/badge/dependencies-0-blue)](./package.json)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](./LICENSE)

Zero-dependency `.env` secret leak scanner, declarative `.env.schema` type validator, multi-environment drift detector, and local **AES-256-GCM** encrypted Git secrets vault.

Built on Node.js 20+ standard library (`node:crypto`, `node:fs`, `node:child_process`) with **0 npm dependencies** and **0 paid SaaS accounts**.

---

![Terminal demo of env-vault-doctor](docs/demo.svg)

Run it without cloning or installing (Node.js 20 or newer):

```bash
npx github:AI-GrandFather/env-vault-doctor check .env.example --schema .env.schema
```

[What changed in the latest version](CHANGELOG.md)

## Why This Exists

Teams usually cobble together four separate tools (or pay per-seat SaaS fees for Doppler/Infisical) just to keep `.env` files sane:

1. **Catch leaked secrets** before they hit GitHub (or audit old commits and emit SARIF for GitHub Code Scanning).
2. **Validate config types** at boot or in CI so a bad `PORT`, malformed `DATABASE_URL`, or missing `NODE_ENV` fails fast.
3. **Spot drift** between `.env.example`, `.env.local`, `.env.staging`, and `.env.production`.
4. **Commit encrypted secrets safely in Git** using authenticated AES-256-GCM encryption and inject them into child processes in memory without writing plaintext to disk.

`env-vault-doctor` does all four in one auditable, zero-dependency package.

---

## Requirements

- Node.js **20.0.0+** (ESM)
- Git (only for `scan --staged` and `scan --git-history`)

---

## Quick Start

```bash
git clone https://github.com/AI-GrandFather/env-vault-doctor.git
cd env-vault-doctor
npm test
```

Run directly via `node bin/env-doctor.mjs` or link globally with `npm link` to use `env-doctor`.

---

## CLI Reference

### 1. Validate `.env` Against `.env.schema`

```bash
env-doctor check .env.local --schema examples/.env.schema
env-doctor check .env.local --schema examples/.env.schema --strict --json
```

Supported schema types (12):

| Type | Validation Rules |
| --- | --- |
| `string` | Optional `min=<len>`, `max=<len>` |
| `number` | Finite number, optional `min=`, `max=` |
| `integer` | Safe integer, optional `min=`, `max=` |
| `port` | TCP/UDP port `1..65535`, optional `min=`, `max=` |
| `boolean` | `true/false/1/0/yes/no/on/off` |
| `url` | Valid WHATWG `URL` with protocol & host |
| `email` | Valid email syntax |
| `json` | Valid `JSON.parse()` payload |
| `jwt` | 3-part base64url JWT with valid JSON header & payload |
| `uuid` | RFC 4122 UUID |
| `enum(a,b,c)` | Exact membership check |
| `regex(pattern)` | Regular expression match |

Modifiers: `required`, `optional`, `secret` (redacted in errors & `.env.example`), `default=<value>`, `min=<n>`, `max=<n>`, plus `# description`.

### 2. Generate Safe `.env.example`

```bash
env-doctor example examples/.env.schema --out .env.example
```

Any field marked `secret` is always emitted as a safe placeholder like `<SECRET_URL>` or `<SECRET_JWT>`.

### 3. Detect Multi-Environment Drift

Compare local `.env` files, `.env.example`, and even encrypted `.env.vault` environments side-by-side:

```bash
env-doctor drift .env.example .env.staging .env.production --schema .env.schema
env-doctor drift .env.local --vault .env.vault --schema .env.schema --format markdown --fail-on-drift
```

Example output:

```text
KEY          | .env.example | .env.staging | .env.production
-------------+--------------+--------------+----------------
ADMIN_EMAIL  | OK           | OK           | OK
DATABASE_URL | OK           | OK           | MISSING!
PORT         | OK           | INVALID!     | OK
LEGACY_FLAG  | MISSING      | EXTRA        | MISSING
```

### 4. Local AES-256-GCM Encrypted Git Secrets Vault

Store multiple environments (`development`, `staging`, `production`) inside a single deterministic JSON `.env.vault` file safe to commit to Git:

```bash
# 1. Initialize vault and generate a 256-bit master key (keep ENV_VAULT_KEY out of Git!)
env-doctor vault init --vault .env.vault
export ENV_VAULT_KEY=<64-hex-key>

# 2. Encrypt environments (raw hex key OR --passphrase with scrypt KDF)
env-doctor vault encrypt .env.staging --env staging --vault .env.vault
env-doctor vault encrypt .env.production --env production --vault .env.vault

# 3. Inspect vault metadata without decrypting
env-doctor vault list --vault .env.vault

# 4. Run any app with decrypted secrets injected in-memory (zero plaintext written to disk)
env-doctor vault run --env production --vault .env.vault -- node server.js

# 5. Rotate master key across all environments (generates fresh IVs/salts)
env-doctor vault rotate --vault .env.vault --old-key "$OLD_KEY" --new-key "$NEW_KEY"
```

#### Vault Cryptographic Model

- **Cipher:** AES-256-GCM (`node:crypto`) with a fresh 12-byte random IV and 16-byte authentication tag per environment.
- **KDF (Passphrase mode):** `scryptSync` with a fresh 16-byte random salt (`N=16384, r=8, p=1, keylen=32`).
- **AAD Binding:** Additional Authenticated Data is set to `env-vault-doctor:v1:<envName>`. Copying ciphertext from `staging` into `production` fails GCM tag verification immediately.
- **Atomic writes & key zeroing:** Key buffers are zero-filled after each operation, and `.env.vault` is written atomically via temp file + rename.

### 5. Secret Leak Scanner + SARIF 2.1.0

Scan your workspace, staged Git changes (great for `pre-commit` hooks), or full Git commit history:

```bash
# Workspace scan
env-doctor scan . --fail-on-leak

# Pre-commit hook: scan only staged diff
env-doctor scan . --staged --fail-on-leak

# Audit commit history & emit SARIF 2.1.0 for GitHub Code Scanning
env-doctor scan . --git-history --max-commits 200 --sarif leaks.sarif --fail-on-leak
```

- **34 detection rules:** AWS Access/Secret keys, GitHub PAT / Fine-Grained / OAuth / App tokens, Stripe Live/Test/Restricted/Webhook keys, OpenAI, Anthropic, xAI, Google Cloud / OAuth, Slack tokens & webhooks, Discord webhooks, Twilio, SendGrid, Mailgun, npm, PyPI, Hugging Face, Supabase, Linear, Shopify, DigitalOcean, Telegram, Cloudflare, PEM private keys, Database URLs with embedded passwords, JWTs, and generic high-entropy assignments.
- **False-positive control:** Shannon entropy threshold per rule, placeholder word filtering, and inline `# env-doctor-ignore` / `// env-doctor-ignore` allowlists.
- **Redacted output:** Raw secrets are never printed to stdout, stderr, JSON, or SARIF.

---

## Programmatic API

```js
import {
  parseEnv,
  parseSchema,
  validateEnv,
  analyzeDrift,
  encryptEnvToVault,
  decryptEnvFromVault,
  scanDirectory,
  toSarif,
} from "@atharmushtaq9/env-vault-doctor";
```

---

## Project Structure

```text
bin/env-doctor.mjs      CLI entrypoint
src/parser.mjs          .env parser, serializer, interpolation & cycle detector
src/schema.mjs          .env.schema DSL/JSON parser, 12-type validator, .env.example generator
src/drift.mjs           Multi-environment drift matrix & table/markdown formatters
src/vault.mjs           AES-256-GCM + scryptSync encrypted Git vault & in-memory runner
src/scanner.mjs         34-rule secret scanner (files, git staged, git history) & SARIF 2.1.0
src/index.mjs           Public ESM exports
test/run.mjs            Zero-dependency verification test suite
examples/               Sample .env.schema and generated .env.example
```

---

## License

MIT © 2026 [Mian Muhammad Athar](https://atharbuilds.com)
