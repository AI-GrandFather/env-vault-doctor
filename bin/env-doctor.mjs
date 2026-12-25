#!/usr/bin/env node
/**
 * env-doctor CLI — Zero-dependency .env secret scanner, schema validator,
 * multi-environment drift detector, and AES-256-GCM Git secrets vault.
 */

import fs from "node:fs";
import path from "node:path";
import { parseEnv } from "../src/parser.mjs";
import { parseSchema, validateEnv, generateEnvExample } from "../src/schema.mjs";
import { analyzeDrift, formatDriftTable, formatDriftMarkdown } from "../src/drift.mjs";
import {
  initVault,
  encryptEnvToVault,
  decryptEnvFromVault,
  rotateVaultKey,
  listVaultEnvironments,
  runWithVault,
  readVaultFile,
} from "../src/vault.mjs";
import {
  scanDirectory,
  scanGitStaged,
  scanGitHistory,
  toSarif,
} from "../src/scanner.mjs";

const VERSION = "1.0.0";

const HELP_TEXT = `env-vault-doctor v${VERSION}
Zero-dependency .env secret leak scanner, schema validator, drift detector & AES-256-GCM Git vault.

Usage:
  env-doctor check <envFile> --schema <.env.schema> [--strict] [--json]
  env-doctor drift <file1> <file2> [...] [--schema <.env.schema>] [--vault <.env.vault>]
                   [--key <hex> | --passphrase <pass>] [--format table|markdown|json] [--fail-on-drift]
  env-doctor example <schemaFile> [--out .env.example]
  env-doctor scan [dir] [--staged] [--git-history] [--max-commits <n>]
                  [--sarif <path>] [--json] [--fail-on-leak]
  env-doctor vault init [--vault .env.vault] [--force]
  env-doctor vault encrypt <envFile> --env <name> [--vault .env.vault] [--key <hex> | --passphrase <pass>]
  env-doctor vault decrypt --env <name> [--vault .env.vault] [--out <file>] [--key <hex> | --passphrase <pass>]
  env-doctor vault rotate [--vault .env.vault] [--old-key <hex> | --old-passphrase <pass>]
                          [--new-key <hex> | --new-passphrase <pass>]
  env-doctor vault list [--vault .env.vault] [--json]
  env-doctor vault run --env <name> [--vault .env.vault] [--key <hex> | --passphrase <pass>] -- <cmd> [args...]

Environment Variables:
  ENV_VAULT_KEY    64-char hex master key (32 bytes) used when --key/--passphrase is omitted.
`;

function parseArgs(argv) {
  const doubleDashIdx = argv.indexOf("--");
  const mainArgs = doubleDashIdx === -1 ? argv : argv.slice(0, doubleDashIdx);
  const passthrough = doubleDashIdx === -1 ? [] : argv.slice(doubleDashIdx + 1);

  const positional = [];
  const flags = Object.create(null);

  for (let i = 0; i < mainArgs.length; i++) {
    const arg = mainArgs[i];
    if (arg === "-h" || arg === "--help") {
      flags.help = true;
    } else if (arg === "-v" || arg === "--version") {
      flags.version = true;
    } else if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      if (eq !== -1) {
        flags[arg.slice(2, eq)] = arg.slice(eq + 1);
      } else {
        const name = arg.slice(2);
        const next = mainArgs[i + 1];
        if (
          next !== undefined &&
          !next.startsWith("-") &&
          !BOOLEAN_FLAGS.has(name)
        ) {
          flags[name] = next;
          i++;
        } else {
          flags[name] = true;
        }
      }
    } else {
      positional.push(arg);
    }
  }

  return { positional, flags, passthrough };
}

const BOOLEAN_FLAGS = new Set([
  "strict",
  "json",
  "staged",
  "git-history",
  "fail-on-leak",
  "fail-on-drift",
  "force",
  "help",
  "version",
]);

function readFileOrFail(filePath, label) {
  if (!filePath || !fs.existsSync(filePath)) {
    throw new Error(`${label} not found: ${filePath ?? "(missing path)"}`);
  }
  return fs.readFileSync(filePath, "utf8");
}

function cmdCheck(positional, flags) {
  const envPath = positional[1];
  const schemaPath = flags.schema;
  if (!envPath || !schemaPath) {
    throw new Error("Usage: env-doctor check <envFile> --schema <.env.schema> [--strict] [--json]");
  }

  const parsedEnv = parseEnv(readFileOrFail(envPath, "Env file"));
  const schema = parseSchema(readFileOrFail(schemaPath, "Schema file"));

  if (schema.errors.length > 0) {
    throw new Error(`Schema parse errors:\n${schema.errors.map((e) => `  line ${e.line}: ${e.message}`).join("\n")}`);
  }

  const result = validateEnv(parsedEnv.values, schema, {
    allowUnknown: !flags.strict,
  });

  const hasParseIssues =
    parsedEnv.errors.length > 0 ||
    parsedEnv.cycles.length > 0 ||
    (flags.strict && parsedEnv.duplicates.length > 0);

  const ok = result.valid && !hasParseIssues;

  if (flags.json) {
    console.log(
      JSON.stringify(
        {
          ok,
          file: envPath,
          schema: schemaPath,
          parseErrors: parsedEnv.errors,
          duplicates: parsedEnv.duplicates,
          cycles: parsedEnv.cycles,
          ...result,
        },
        null,
        2,
      ),
    );
    return ok ? 0 : 1;
  }

  for (const err of parsedEnv.errors) {
    console.error(`[PARSE ERR] line ${err.line}: ${err.message}`);
  }
  for (const cyc of parsedEnv.cycles) {
    console.error(`[CYCLE ERR] circular interpolation: ${cyc.chain.join(" -> ")}`);
  }
  for (const dup of parsedEnv.duplicates) {
    console.warn(`[DUP WARN]  key "${dup.key}" redefined on line ${dup.duplicateLine} (first on line ${dup.firstLine})`);
  }
  for (const err of result.errors) {
    console.error(`[ERR]  ${err.message}`);
  }
  for (const warn of result.warnings) {
    console.warn(`[WARN] ${warn.message}`);
  }

  if (ok) {
    console.log(`OK: ${envPath} passed schema validation (${result.summary.totalSchemaKeys} schema keys checked).`);
    return 0;
  }
  console.error(`FAILED: ${result.errors.length + parsedEnv.errors.length + parsedEnv.cycles.length} error(s).`);
  return 1;
}

function cmdDrift(positional, flags) {
  const filePaths = positional.slice(1);
  const environments = [];

  for (const fp of filePaths) {
    const content = readFileOrFail(fp, "Env file");
    const parsed = parseEnv(content);
    environments.push({ name: path.basename(fp), values: parsed.values });
  }

  if (flags.vault) {
    const vaultData = readVaultFile(flags.vault);
    for (const envName of Object.keys(vaultData.environments)) {
      const dec = decryptEnvFromVault({
        vaultPath: flags.vault,
        envName,
        key: flags.key,
        passphrase: flags.passphrase,
      });
      environments.push({ name: `vault:${envName}`, values: dec.values });
    }
  }

  if (environments.length < 2 && !flags.schema) {
    throw new Error("Provide at least 2 env files (or --vault with multiple envs, or --schema) to compare.");
  }

  let schema = null;
  if (flags.schema) {
    schema = parseSchema(readFileOrFail(flags.schema, "Schema file"));
    if (schema.errors.length > 0) {
      throw new Error(`Schema parse errors: ${schema.errors.map((e) => e.message).join("; ")}`);
    }
  }

  const report = analyzeDrift(environments, schema);
  const fmt = flags.json ? "json" : (flags.format ?? "table");

  if (fmt === "json") {
    console.log(JSON.stringify(report, null, 2));
  } else if (fmt === "markdown" || fmt === "md") {
    console.log(formatDriftMarkdown(report));
  } else {
    console.log(formatDriftTable(report));
  }

  if (flags["fail-on-drift"] && report.hasDrift) {
    return 1;
  }
  return 0;
}

function cmdExample(positional, flags) {
  const schemaPath = positional[1];
  if (!schemaPath) {
    throw new Error("Usage: env-doctor example <schemaFile> [--out .env.example]");
  }
  const schema = parseSchema(readFileOrFail(schemaPath, "Schema file"));
  if (schema.errors.length > 0) {
    throw new Error(`Schema parse errors: ${schema.errors.map((e) => e.message).join("; ")}`);
  }
  const output = generateEnvExample(schema);
  if (flags.out) {
    fs.writeFileSync(flags.out, output, "utf8");
    console.log(`Generated ${flags.out} (${schema.order.length} variables, secrets redacted).`);
  } else {
    process.stdout.write(output);
  }
  return 0;
}

function cmdScan(positional, flags) {
  const targetDir = positional[1] ?? process.cwd();
  let scanResult;

  if (flags.staged) {
    scanResult = scanGitStaged(targetDir);
  } else if (flags["git-history"]) {
    const maxCommits = flags["max-commits"] ? Number.parseInt(flags["max-commits"], 10) : 100;
    scanResult = scanGitHistory(targetDir, { maxCommits });
  } else {
    scanResult = scanDirectory(targetDir);
  }

  if (flags.sarif) {
    const sarif = toSarif(scanResult, VERSION);
    fs.writeFileSync(flags.sarif, JSON.stringify(sarif, null, 2) + "\n", "utf8");
    if (!flags.json) {
      console.log(`SARIF 2.1.0 report written to ${flags.sarif}`);
    }
  }

  if (flags.json) {
    console.log(JSON.stringify(scanResult, null, 2));
  } else if (scanResult.findings.length === 0) {
    console.log(`CLEAN: No secrets detected (${scanResult.mode}).`);
  } else {
    console.error(`LEAKS DETECTED: ${scanResult.findings.length} potential secret(s) found (${scanResult.mode}):`);
    for (const f of scanResult.findings) {
      const commitTag = f.commit ? ` [${f.commit.slice(0, 10)}]` : "";
      console.error(
        `  [${f.severity.toUpperCase()}] ${f.file}:${f.line}:${f.column}${commitTag} — ${f.ruleId} (${f.redacted}, entropy=${f.entropy})`,
      );
    }
  }

  if (flags["fail-on-leak"] && scanResult.hasLeaks) {
    return 1;
  }
  return 0;
}

function cmdVault(positional, flags, passthrough) {
  const sub = positional[1];
  const vaultPath = flags.vault ?? ".env.vault";

  switch (sub) {
    case "init": {
      const res = initVault(vaultPath, { force: Boolean(flags.force) });
      if (flags.json) {
        console.log(JSON.stringify({ vaultPath: res.vaultPath, masterKey: res.masterKey }, null, 2));
      } else {
        console.log(`Initialized vault: ${res.vaultPath}`);
        console.log(`Generated 256-bit master key (store securely, NEVER commit):`);
        console.log(`  export ENV_VAULT_KEY=${res.masterKey}`);
      }
      return 0;
    }

    case "encrypt": {
      const envFile = positional[2];
      const envName = flags.env;
      if (!envFile || !envName) {
        throw new Error("Usage: env-doctor vault encrypt <envFile> --env <name> [--vault .env.vault] [--key <hex> | --passphrase <pass>]");
      }
      const envContent = readFileOrFail(envFile, "Env file");
      const res = encryptEnvToVault({
        vaultPath,
        envName,
        envContent,
        key: flags.key,
        passphrase: flags.passphrase,
      });
      console.log(
        `Encrypted "${res.envName}" (${res.entry.keyCount} keys, AES-256-GCM, ${res.entry.keyMode}) -> ${vaultPath}`,
      );
      return 0;
    }

    case "decrypt": {
      const envName = flags.env;
      if (!envName) {
        throw new Error("Usage: env-doctor vault decrypt --env <name> [--vault .env.vault] [--out <file>] [--key <hex> | --passphrase <pass>]");
      }
      const res = decryptEnvFromVault({
        vaultPath,
        envName,
        key: flags.key,
        passphrase: flags.passphrase,
      });
      if (flags.out) {
        fs.writeFileSync(flags.out, res.plaintext, "utf8");
        console.log(`Decrypted "${envName}" -> ${flags.out}`);
      } else {
        process.stdout.write(res.plaintext);
      }
      return 0;
    }

    case "rotate": {
      const res = rotateVaultKey({
        vaultPath,
        oldKey: flags["old-key"] ?? flags.key,
        oldPassphrase: flags["old-passphrase"] ?? flags.passphrase,
        newKey: flags["new-key"],
        newPassphrase: flags["new-passphrase"],
      });
      if (flags.json) {
        console.log(JSON.stringify({ rotatedEnvironments: res.rotatedEnvironments, newKey: res.newKey }, null, 2));
      } else {
        console.log(`Rotated ${res.rotatedEnvironments.length} environment(s): ${res.rotatedEnvironments.join(", ")}`);
        if (res.newKey) {
          console.log(`New master key:\n  export ENV_VAULT_KEY=${res.newKey}`);
        }
      }
      return 0;
    }

    case "list": {
      const envs = listVaultEnvironments(vaultPath);
      if (flags.json) {
        console.log(JSON.stringify(envs, null, 2));
      } else if (envs.length === 0) {
        console.log(`Vault ${vaultPath} has no encrypted environments.`);
      } else {
        for (const e of envs) {
          console.log(`  ${e.name.padEnd(16)} ${e.cipher}  mode=${e.keyMode}  keys=${e.keyCount}  updated=${e.updatedAt}`);
        }
      }
      return 0;
    }

    case "run": {
      const envName = flags.env;
      const command = passthrough[0];
      const args = passthrough.slice(1);
      if (!envName || !command) {
        throw new Error("Usage: env-doctor vault run --env <name> [--vault .env.vault] -- <command> [args...]");
      }
      const res = runWithVault({
        vaultPath,
        envName,
        key: flags.key,
        passphrase: flags.passphrase,
        command,
        args,
      });
      return res.status;
    }

    default:
      throw new Error(`Unknown vault subcommand "${sub ?? ""}". Expected: init | encrypt | decrypt | rotate | list | run`);
  }
}

function main() {
  const { positional, flags, passthrough } = parseArgs(process.argv.slice(2));

  if (flags.version) {
    console.log(VERSION);
    process.exit(0);
  }
  if (flags.help || positional.length === 0) {
    console.log(HELP_TEXT);
    process.exit(0);
  }

  const cmd = positional[0];
  try {
    let code = 0;
    switch (cmd) {
      case "check":
        code = cmdCheck(positional, flags);
        break;
      case "drift":
        code = cmdDrift(positional, flags);
        break;
      case "example":
        code = cmdExample(positional, flags);
        break;
      case "scan":
        code = cmdScan(positional, flags);
        break;
      case "vault":
        code = cmdVault(positional, flags, passthrough);
        break;
      default:
        console.error(`Unknown command "${cmd}". Run 'env-doctor --help' for usage.`);
        process.exit(2);
    }
    process.exit(code);
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(2);
  }
}

main();
