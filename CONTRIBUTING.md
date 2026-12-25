# Contributing to env-vault-doctor

Thanks for your interest in contributing.

## Design Constraints

1. **Zero external runtime dependencies.** Everything runs on Node.js 20+ built-in `node:*` modules (`node:crypto`, `node:fs`, `node:path`, `node:child_process`, `node:assert`).
2. **Real cryptography only.** Never weaken AES-256-GCM parameters, IV randomness, scrypt cost, or AAD environment binding.
3. **Never print raw secrets.** Scanner output, validation errors on `secret` fields, and SARIF reports must always redact credential values.
4. **Tests for every change.** Run `npm test` and ensure 100% pass plus `node bin/env-doctor.mjs scan . --fail-on-leak` stays clean.

## Local Workflow

```bash
git clone https://github.com/AI-GrandFather/env-vault-doctor.git
cd env-vault-doctor
npm test
```

## Pull Requests

- Keep diffs focused on one bug or feature.
- Add regression tests in `test/run.mjs`.
- Avoid putting raw literal secrets in test fixtures; construct synthetic test tokens dynamically so self-scanning stays clean.
