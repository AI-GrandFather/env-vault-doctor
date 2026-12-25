/**
 * Comprehensive zero-dependency test suite for env-vault-doctor.
 * Covers:
 *  1. .env parser (comments, quotes, multiline, export, inline comments, interpolation, cycles, duplicates, serializer)
 *  2. .env.schema validator (all 12 types, constraints, secret redaction, JSON schema, .env.example generator)
 *  3. Multi-environment drift analyzer (matrix, missing/empty/extra/invalid, table & markdown output)
 *  4. AES-256-GCM vault (raw key + scrypt passphrase, rotate, 1-byte ciphertext/tag/AAD tamper rejection, cross-env transplant rejection, vault run in-memory injection)
 *  5. Secret leak scanner (34 rules, Shannon entropy, inline ignore, redaction, workspace, real temp Git repo staged + commit history, SARIF 2.1.0 validation)
 *  6. CLI end-to-end exit codes and commands
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  parseEnv,
  serializeEnv,
  parseSchema,
  validateEnv,
  generateEnvExample,
  analyzeDrift,
  formatDriftTable,
  formatDriftMarkdown,
  generateMasterKey,
  initVault,
  encryptEnvToVault,
  decryptEnvFromVault,
  rotateVaultKey,
  listVaultEnvironments,
  runWithVault,
  readVaultFile,
  writeVaultFile,
  SECRET_RULES,
  shannonEntropy,
  redactSecret,
  scanText,
  scanDirectory,
  scanGitStaged,
  scanGitHistory,
  toSarif,
} from "../src/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const CLI_PATH = path.join(REPO_ROOT, "bin", "env-doctor.mjs");

let passed = 0;
let failed = 0;

function test(name, fn) {
  try {
    fn();
    passed++;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failed++;
    console.error(`  FAIL  ${name}`);
    console.error(`        ${err.stack || err.message}`);
  }
}

function makeTempDir(prefix = "env-doctor-test-") {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function runCli(args, options = {}) {
  return spawnSync(process.execPath, [CLI_PATH, ...args], {
    encoding: "utf8",
    cwd: options.cwd ?? REPO_ROOT,
    env: options.env ?? process.env,
  });
}

// Synthetic test tokens built dynamically so repo self-scan stays 100% clean
const SYNTH_AWS_KEY = ["AKIA", "9XK2MP7QR4VW8ZL3"].join("");
const SYNTH_GH_PAT = ["ghp", "9xK2mP7qR4vW8zL3nB6cT1yF5hJ0dS2aE4uI"].join("_");
const SYNTH_STRIPE_LIVE = ["sk", "live", "51NxK9mP2qR7vW4zL8nB3cT6yF1hJ0dS"].join("_");
const SYNTH_OPENAI = ["sk", "proj", "9xK2mP7qR4vW8zL3nB6cT1yF5hJ0dS2aE4uI99"].join("-");
const SYNTH_XAI = ["xai", "9xK2mP7qR4vW8zL3nB6cT1yF5hJ0dS2aE4uI"].join("-");
const SYNTH_SLACK = ["xoxb", "491827364512", "837465920147", "K9mP2qR7vW4zL8nB3cT6yF1h"].join("-");
const SYNTH_PEM = ["-----BEGIN ", "RSA ", "PRIVATE ", "KEY-----"].join("");
const SYNTH_DB_URL = ["postgres://", "admin", ":", "Sup3rS3cr3tP@ss99", "@db.internal:5432/prod"].join("");
const SYNTH_JWT = [
  Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url"),
  Buffer.from(JSON.stringify({ sub: "usr_42", role: "admin" })).toString("base64url"),
  "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
].join(".");

console.log("\nRunning env-vault-doctor test suite...\n");

// ============================================================================
// 1. PARSER TESTS
// ============================================================================

test("parser: comments, export prefix, inline comments, and quote styles", () => {
  const input = [
    "# Full line comment",
    "BASIC=hello",
    "export EXPORTED_VAR=world # trailing comment",
    "SINGLE='literal \\n ${BASIC} # not comment'",
    'DOUBLE="line1\\nline2\\t\\$literal ${BASIC}" # comment after quote',
    "MULTI_SINGLE='first line",
    "second line'",
    'MULTI_DOUBLE="alpha',
    'beta"',
    "EMPTY_VAL=",
  ].join("\n");

  const res = parseEnv(input);
  assert.equal(res.errors.length, 0);
  assert.equal(res.values.BASIC, "hello");
  assert.equal(res.values.EXPORTED_VAR, "world");
  assert.equal(res.values.SINGLE, "literal \\n ${BASIC} # not comment");
  assert.equal(res.values.DOUBLE, "line1\nline2\t$literal hello");
  assert.equal(res.values.MULTI_SINGLE, "first line\nsecond line");
  assert.equal(res.values.MULTI_DOUBLE, "alpha\nbeta");
  assert.equal(res.values.EMPTY_VAL, "");
});

test("parser: variable interpolation, defaults, externalEnv, and cycle detection", () => {
  const input = [
    "HOST=api.atharbuilds.com",
    "PORT=8443",
    "BASE_URL=https://${HOST}:${PORT}",
    "FALLBACK=${MISSING_VAR:-default_val}",
    "EXTERNAL_REF=${EXT_FLAG}",
    "CYCLE_A=${CYCLE_B}",
    "CYCLE_B=${CYCLE_A}",
  ].join("\n");

  const res = parseEnv(input, { externalEnv: { EXT_FLAG: "enabled" } });
  assert.equal(res.values.BASE_URL, "https://api.atharbuilds.com:8443");
  assert.equal(res.values.FALLBACK, "default_val");
  assert.equal(res.values.EXTERNAL_REF, "enabled");
  assert.ok(res.cycles.length >= 1, "expected cycle to be detected");
  assert.ok(res.cycles[0].chain.includes("CYCLE_A") && res.cycles[0].chain.includes("CYCLE_B"));

  assert.throws(
    () => parseEnv("A=${B}\nB=${A}", { throwOnCycle: true }),
    /Circular variable interpolation/,
  );
});

test("parser: duplicate key detection and round-trip serialization", () => {
  const res = parseEnv("FOO=one\nBAR=two\nFOO=three\n");
  assert.equal(res.values.FOO, "three");
  assert.equal(res.duplicates.length, 1);
  assert.equal(res.duplicates[0].key, "FOO");
  assert.equal(res.duplicates[0].firstLine, 1);
  assert.equal(res.duplicates[0].duplicateLine, 3);

  const original = {
    PLAIN: "simple",
    WITH_SPACES: "hello world # hash",
    MULTILINE: "line1\nline2",
    WITH_DOLLAR: "price=$100",
  };
  const serialized = serializeEnv(original, { header: "Generated test env" });
  const reparsed = parseEnv(serialized);
  assert.deepEqual(reparsed.values, original);
});

// ============================================================================
// 2. SCHEMA VALIDATOR TESTS (ALL 12 TYPES)
// ============================================================================

test("schema: validates all 12 types, constraints, defaults, and redacts secrets in errors", () => {
  const schemaSrc = [
    "S_STR = string required min=3 max=10",
    "S_NUM = number required min=0.5 max=99.5",
    "S_INT = integer required min=1 max=100",
    "S_BOOL = boolean default=true",
    "S_URL = url required",
    "S_EMAIL = email required",
    "S_PORT = port required min=1024 max=65535",
    "S_JSON = json required",
    "S_JWT = jwt required secret",
    "S_UUID = uuid required",
    "S_ENUM = enum(dev,stage,prod) required",
    "S_REGEX = regex(^svc_[a-z0-9]{4,}$) required secret",
  ].join("\n");

  const schema = parseSchema(schemaSrc);
  assert.equal(schema.errors.length, 0);
  assert.equal(schema.order.length, 12);

  const validEnv = {
    S_STR: "hello",
    S_NUM: "42.25",
    S_INT: "7",
    S_URL: "https://atharbuilds.com/api",
    S_EMAIL: "athar@atharbuilds.com",
    S_PORT: "8080",
    S_JSON: '{"ok":true}',
    S_JWT: SYNTH_JWT,
    S_UUID: "550e8400-e29b-41d4-a716-446655440000",
    S_ENUM: "prod",
    S_REGEX: "svc_ab12",
  };

  const okRes = validateEnv(validEnv, schema);
  assert.equal(okRes.valid, true, JSON.stringify(okRes.errors));
  assert.equal(okRes.resolved.S_BOOL, true);
  assert.equal(okRes.resolved.S_PORT, 8080);
  assert.deepEqual(okRes.resolved.S_JSON, { ok: true });

  // Invalid values across types + verify secret value is redacted in error text
  const secretLeakVal = "bad_super_secret_token_999";
  const badRes = validateEnv(
    {
      S_STR: "hi",
      S_NUM: "200",
      S_INT: "3.14",
      S_BOOL: "maybe",
      S_URL: "not-a-url",
      S_EMAIL: "broken@",
      S_PORT: "80",
      S_JSON: "{bad",
      S_JWT: secretLeakVal,
      S_UUID: "1234",
      S_ENUM: "qa",
      S_REGEX: "nope",
      EXTRA_KEY: "1",
    },
    schema,
    { allowUnknown: false },
  );

  assert.equal(badRes.valid, false);
  assert.equal(badRes.errors.length, 13);
  const jwtErr = badRes.errors.find((e) => e.key === "S_JWT");
  assert.ok(jwtErr && !jwtErr.message.includes(secretLeakVal), "secret value must be redacted in errors");
  assert.ok(jwtErr.message.includes("<REDACTED>"));
});

test("schema: JSON schema format and .env.example generator redact secrets", () => {
  const jsonSchema = parseSchema(
    JSON.stringify({
      APP_URL: { type: "url", required: true, default: "https://atharbuilds.com" },
      DB_SECRET: { type: "string", required: true, secret: true, description: "Primary secret" },
    }),
  );
  assert.equal(jsonSchema.errors.length, 0);
  const example = generateEnvExample(jsonSchema);
  assert.ok(example.includes("APP_URL=https://atharbuilds.com"));
  assert.ok(example.includes("DB_SECRET=<SECRET_STRING>"));
});

// ============================================================================
// 3. DRIFT DETECTOR TESTS
// ============================================================================

test("drift: detects missing required, empty, extra undocumented, and invalid types", () => {
  const schema = parseSchema([
    "PORT = port required",
    "DATABASE_URL = url required secret",
    "DEBUG = boolean default=false",
  ].join("\n"));

  const report = analyzeDrift(
    [
      { name: ".env.local", values: { PORT: "3000", DATABASE_URL: "https://db.local", DEBUG: "true" } },
      { name: ".env.staging", values: { PORT: "notaport", DATABASE_URL: "", EXTRA_FLAG: "1" } },
      { name: ".env.prod", values: { PORT: "8080" } },
    ],
    schema,
  );

  assert.equal(report.hasDrift, true);
  assert.equal(report.matrix.PORT[".env.local"], "OK");
  assert.equal(report.matrix.PORT[".env.staging"], "INVALID");
  assert.equal(report.matrix.DATABASE_URL[".env.staging"], "EMPTY");
  assert.equal(report.matrix.DATABASE_URL[".env.prod"], "MISSING_REQUIRED");
  assert.equal(report.matrix.EXTRA_FLAG[".env.staging"], "EXTRA");

  const table = formatDriftTable(report);
  const md = formatDriftMarkdown(report);
  assert.ok(table.includes("MISSING!"));
  assert.ok(table.includes("INVALID!"));
  assert.ok(md.includes("| `DATABASE_URL` |"));
});

// ============================================================================
// 4. AES-256-GCM VAULT TESTS
// ============================================================================

test("vault: raw 32-byte key encrypt, decrypt, list, and rotate across multiple envs", () => {
  const tmp = makeTempDir();
  const vaultPath = path.join(tmp, ".env.vault");

  const init = initVault(vaultPath);
  assert.equal(init.masterKey.length, 64);

  const devEnv = "APP_ENV=development\nAPI_SECRET=dev_secret_123\n";
  const prodEnv = "APP_ENV=production\nAPI_SECRET=prod_secret_987\nPORT=8080\n";

  encryptEnvToVault({ vaultPath, envName: "development", envContent: devEnv, key: init.masterKey });
  encryptEnvToVault({ vaultPath, envName: "production", envContent: prodEnv, key: init.masterKey });

  const list = listVaultEnvironments(vaultPath);
  assert.equal(list.length, 2);
  assert.deepEqual(list.map((e) => e.name), ["development", "production"]);

  // Confirm vault file on disk contains NO plaintext secret
  const diskText = fs.readFileSync(vaultPath, "utf8");
  assert.ok(!diskText.includes("prod_secret_987"));
  assert.ok(!diskText.includes("dev_secret_123"));

  const decProd = decryptEnvFromVault({ vaultPath, envName: "production", key: init.masterKey });
  assert.equal(decProd.values.API_SECRET, "prod_secret_987");
  assert.equal(decProd.values.PORT, "8080");

  // Rotate key
  const newKey = generateMasterKey();
  const rot = rotateVaultKey({ vaultPath, oldKey: init.masterKey, newKey });
  assert.deepEqual(rot.rotatedEnvironments.sort(), ["development", "production"]);

  // Old key must now fail
  assert.throws(
    () => decryptEnvFromVault({ vaultPath, envName: "production", key: init.masterKey }),
    /Vault decryption failed/,
  );

  // New key succeeds
  const decAfter = decryptEnvFromVault({ vaultPath, envName: "production", key: newKey });
  assert.equal(decAfter.values.API_SECRET, "prod_secret_987");

  fs.rmSync(tmp, { recursive: true, force: true });
});

test("vault: scrypt passphrase derivation works and rejects wrong passphrase", () => {
  const tmp = makeTempDir();
  const vaultPath = path.join(tmp, ".env.vault");
  const pass = "correct-horse-battery-staple-2026";

  encryptEnvToVault({
    vaultPath,
    envName: "staging",
    envContent: "STAGE_TOKEN=tok_abc123\n",
    passphrase: pass,
  });

  const dec = decryptEnvFromVault({ vaultPath, envName: "staging", passphrase: pass });
  assert.equal(dec.values.STAGE_TOKEN, "tok_abc123");

  assert.throws(
    () => decryptEnvFromVault({ vaultPath, envName: "staging", passphrase: "wrong-passphrase-123" }),
    /Vault decryption failed/,
  );

  fs.rmSync(tmp, { recursive: true, force: true });
});

test("vault: 1-byte ciphertext tamper, auth-tag tamper, and cross-env AAD transplant MUST fail", () => {
  const tmp = makeTempDir();
  const vaultPath = path.join(tmp, ".env.vault");
  const key = generateMasterKey();

  encryptEnvToVault({
    vaultPath,
    envName: "staging",
    envContent: "SECRET=stage_only_value\n",
    key,
  });

  // 1) Mutate 1 byte of ciphertext
  const v1 = readVaultFile(vaultPath);
  const ctBuf = Buffer.from(v1.environments.staging.ciphertext, "base64");
  ctBuf[0] ^= 0x01;
  v1.environments.staging.ciphertext = ctBuf.toString("base64");
  const tamperedCtPath = path.join(tmp, "tampered-ct.vault");
  writeVaultFile(tamperedCtPath, v1);

  assert.throws(
    () => decryptEnvFromVault({ vaultPath: tamperedCtPath, envName: "staging", key }),
    /Vault decryption failed/,
  );

  // 2) Mutate 1 byte of GCM auth tag
  const v2 = readVaultFile(vaultPath);
  const tagBuf = Buffer.from(v2.environments.staging.tag, "hex");
  tagBuf[tagBuf.length - 1] ^= 0x80;
  v2.environments.staging.tag = tagBuf.toString("hex");
  const tamperedTagPath = path.join(tmp, "tampered-tag.vault");
  writeVaultFile(tamperedTagPath, v2);

  assert.throws(
    () => decryptEnvFromVault({ vaultPath: tamperedTagPath, envName: "staging", key }),
    /Vault decryption failed/,
  );

  // 3) Cross-environment transplant (copy staging entry under production & even rewrite aad field)
  const v3 = readVaultFile(vaultPath);
  v3.environments.production = {
    ...v3.environments.staging,
    aad: "env-vault-doctor:v1:production",
  };
  const transplantPath = path.join(tmp, "transplant.vault");
  writeVaultFile(transplantPath, v3);

  assert.throws(
    () => decryptEnvFromVault({ vaultPath: transplantPath, envName: "production", key }),
    /Vault decryption failed/,
  );

  fs.rmSync(tmp, { recursive: true, force: true });
});

test("vault: runWithVault injects decrypted secrets in-memory without writing plaintext to disk", () => {
  const tmp = makeTempDir();
  const vaultPath = path.join(tmp, ".env.vault");
  const key = generateMasterKey();

  encryptEnvToVault({
    vaultPath,
    envName: "prod",
    envContent: "INJECTED_KEY=in_memory_only_42\n",
    key,
  });

  const beforeFiles = fs.readdirSync(tmp).sort();
  const res = runWithVault({
    vaultPath,
    envName: "prod",
    key,
    command: process.execPath,
    args: ["-e", "process.stdout.write(process.env.INJECTED_KEY || '')"],
    stdio: "pipe",
    cwd: tmp,
  });
  const afterFiles = fs.readdirSync(tmp).sort();

  assert.equal(res.status, 0);
  assert.equal(res.stdout, "in_memory_only_42");
  assert.deepEqual(afterFiles, beforeFiles, "no plaintext file should be written to disk");

  fs.rmSync(tmp, { recursive: true, force: true });
});

// ============================================================================
// 5. SECRET LEAK SCANNER + GIT + SARIF 2.1.0 TESTS
// ============================================================================

test("scanner: rule count >= 30, detects major providers, respects ignore comments, and redacts output", () => {
  assert.ok(SECRET_RULES.length >= 30, `expected >= 30 rules, got ${SECRET_RULES.length}`);
  assert.ok(shannonEntropy("aaaaaaaaaa") === 0);
  assert.ok(shannonEntropy(SYNTH_STRIPE_LIVE) > 3.5);
  assert.equal(redactSecret(SYNTH_STRIPE_LIVE), "sk_l...J0dS");

  const sample = [
    `AWS_ACCESS_KEY_ID=${SYNTH_AWS_KEY}`,
    `GH_TOKEN=${SYNTH_GH_PAT}`,
    `STRIPE=${SYNTH_STRIPE_LIVE}`,
    `OPENAI=${SYNTH_OPENAI}`,
    `XAI=${SYNTH_XAI}`,
    `SLACK=${SYNTH_SLACK}`,
    SYNTH_PEM,
    `DATABASE_URL=${SYNTH_DB_URL}`,
    `JWT=${SYNTH_JWT}`,
    `IGNORED=${SYNTH_GH_PAT} # env-doctor-ignore`,
    "SAFE_PLACEHOLDER=sk_live_example_placeholder_key_000000",
  ].join("\n");

  const findings = scanText(sample, "config.env");
  const ruleIds = new Set(findings.map((f) => f.ruleId));

  assert.ok(ruleIds.has("aws-access-key-id"));
  assert.ok(ruleIds.has("github-pat"));
  assert.ok(ruleIds.has("stripe-live-secret-key"));
  assert.ok(ruleIds.has("openai-api-key"));
  assert.ok(ruleIds.has("xai-api-key"));
  assert.ok(ruleIds.has("slack-token"));
  assert.ok(ruleIds.has("pem-private-key"));
  assert.ok(ruleIds.has("database-url-with-password"));
  assert.ok(ruleIds.has("jwt-token"));

  // Ignored line (line 10) and placeholder (line 11) must NOT be reported
  assert.ok(!findings.some((f) => f.line === 10), "env-doctor-ignore line should be skipped");
  assert.ok(!findings.some((f) => f.line === 11), "placeholder value should be skipped");

  // Raw secrets must never appear in redacted field
  for (const f of findings) {
    assert.ok(!f.redacted.includes(SYNTH_GH_PAT));
    assert.ok(!f.redacted.includes(SYNTH_STRIPE_LIVE));
  }
});

test("scanner: workspace, real temp Git repo (staged & commit history), and SARIF 2.1.0 schema", () => {
  const tmp = makeTempDir("env-doctor-git-");
  const git = (args) =>
    execFileSync("git", args, {
      cwd: tmp,
      encoding: "utf8",
      env: {
        ...process.env,
        GIT_AUTHOR_NAME: "Test User",
        GIT_AUTHOR_EMAIL: "test@atharbuilds.com",
        GIT_COMMITTER_NAME: "Test User",
        GIT_COMMITTER_EMAIL: "test@atharbuilds.com",
      },
    });

  git(["init", "-q"]);

  // Commit 1: leak a secret, then remove it in Commit 2 (history scanner must still find it!)
  fs.writeFileSync(path.join(tmp, "app.env"), `STRIPE_KEY=${SYNTH_STRIPE_LIVE}\n`, "utf8");
  git(["add", "app.env"]);
  git(["commit", "-q", "-m", "initial commit with leaked key"]);

  fs.writeFileSync(path.join(tmp, "app.env"), "STRIPE_KEY=<SECRET_REGEX>\n", "utf8");
  git(["add", "app.env"]);
  git(["commit", "-q", "-m", "remove leaked key from head"]);

  // Workspace scan should now be clean
  const wsClean = scanDirectory(tmp);
  assert.equal(wsClean.hasLeaks, false);

  // History scan MUST still catch the leaked key in commit 1
  const histRes = scanGitHistory(tmp);
  assert.equal(histRes.hasLeaks, true);
  assert.ok(histRes.findings.some((f) => f.ruleId === "stripe-live-secret-key"));

  // Stage a new file with a GitHub PAT and run staged scan
  fs.writeFileSync(path.join(tmp, "staged.txt"), `TOKEN=${SYNTH_GH_PAT}\n`, "utf8");
  git(["add", "staged.txt"]);
  const stagedRes = scanGitStaged(tmp);
  assert.equal(stagedRes.hasLeaks, true);
  assert.ok(stagedRes.findings.some((f) => f.ruleId === "github-pat" && f.file === "staged.txt"));

  // Validate SARIF 2.1.0 output structure
  const sarif = toSarif(histRes, "1.0.0");
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.$schema, "https://json.schemastore.org/sarif-2.1.0.json");
  assert.equal(sarif.runs.length, 1);
  assert.equal(sarif.runs[0].tool.driver.name, "env-vault-doctor");
  assert.ok(sarif.runs[0].tool.driver.rules.length >= 1);
  assert.ok(sarif.runs[0].results.length >= 1);
  assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, "app.env");
  assert.ok(!JSON.stringify(sarif).includes(SYNTH_STRIPE_LIVE), "SARIF must never contain raw secret");

  fs.rmSync(tmp, { recursive: true, force: true });
});

// ============================================================================
// 6. CLI END-TO-END & EXIT CODE TESTS
// ============================================================================

test("CLI: check, example, drift, scan (--fail-on-leak + --sarif), and vault lifecycle", () => {
  const tmp = makeTempDir("env-doctor-cli-");
  const schemaPath = path.join(tmp, ".env.schema");
  const envOkPath = path.join(tmp, ".env.ok");
  const envBadPath = path.join(tmp, ".env.bad");
  const exampleOut = path.join(tmp, ".env.example");
  const vaultPath = path.join(tmp, ".env.vault");
  const sarifOut = path.join(tmp, "report.sarif");

  fs.writeFileSync(
    schemaPath,
    "PORT = port required\nAPP_URL = url required\nAPI_SECRET = string required secret\n",
    "utf8",
  );
  fs.writeFileSync(
    envOkPath,
    "PORT=3000\nAPP_URL=https://atharbuilds.com\nAPI_SECRET=super_secret_val\n",
    "utf8",
  );
  fs.writeFileSync(envBadPath, "PORT=99999\n", "utf8");

  // check pass -> exit 0
  const rCheckOk = runCli(["check", envOkPath, "--schema", schemaPath]);
  assert.equal(rCheckOk.status, 0, rCheckOk.stderr);

  // check fail -> exit 1
  const rCheckBad = runCli(["check", envBadPath, "--schema", schemaPath]);
  assert.equal(rCheckBad.status, 1);

  // example generator -> exit 0 & redacts secret
  const rEx = runCli(["example", schemaPath, "--out", exampleOut]);
  assert.equal(rEx.status, 0, rEx.stderr);
  assert.ok(fs.readFileSync(exampleOut, "utf8").includes("API_SECRET=<SECRET_STRING>"));

  // drift --fail-on-drift -> exit 1
  const rDrift = runCli(["drift", envOkPath, envBadPath, "--schema", schemaPath, "--fail-on-drift"]);
  assert.equal(rDrift.status, 1);

  // vault init -> encrypt -> run -> exit 0
  const rInit = runCli(["vault", "init", "--vault", vaultPath, "--json"]);
  assert.equal(rInit.status, 0, rInit.stderr);
  const { masterKey } = JSON.parse(rInit.stdout);

  const rEnc = runCli(["vault", "encrypt", envOkPath, "--env", "prod", "--vault", vaultPath, "--key", masterKey]);
  assert.equal(rEnc.status, 0, rEnc.stderr);

  const rRun = runCli([
    "vault", "run", "--env", "prod", "--vault", vaultPath, "--key", masterKey,
    "--", process.execPath, "-e", "process.stdout.write(process.env.APP_URL)",
  ]);
  assert.equal(rRun.status, 0, rRun.stderr);
  assert.equal(rRun.stdout, "https://atharbuilds.com");

  // scan with leak + --sarif + --fail-on-leak -> exit 1
  fs.writeFileSync(path.join(tmp, "leak.js"), `const k = "${SYNTH_XAI}";\n`, "utf8");
  const rScan = runCli(["scan", tmp, "--sarif", sarifOut, "--fail-on-leak"]);
  assert.equal(rScan.status, 1);
  assert.ok(fs.existsSync(sarifOut));
  const sarifJson = JSON.parse(fs.readFileSync(sarifOut, "utf8"));
  assert.equal(sarifJson.version, "2.1.0");

  // self-scan of repository itself must pass cleanly (exit 0)
  const rSelf = runCli(["scan", REPO_ROOT, "--fail-on-leak"]);
  assert.equal(rSelf.status, 0, `Self-scan found unexpected leak:\n${rSelf.stderr}`);

  fs.rmSync(tmp, { recursive: true, force: true });
});

console.log(`\nResults: ${passed} passed, ${failed} failed (total ${passed + failed})\n`);
if (failed > 0) {
  process.exit(1);
}
