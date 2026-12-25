/**
 * Local AES-256-GCM Encrypted Git Secrets Vault.
 *
 * Security design:
 *  - Authenticated encryption: AES-256-GCM (12-byte random IV, 16-byte auth tag).
 *  - Key modes:
 *      1. Raw 32-byte hex master key (64 hex chars, e.g. ENV_VAULT_KEY)
 *      2. Passphrase derived with scryptSync (16-byte random salt, N=16384, r=8, p=1)
 *  - AAD (Additional Authenticated Data) is bound to "env-vault-doctor:v1:<envName>".
 *    Transplanting ciphertext from staging -> production fails GCM authentication.
 *  - Deterministic JSON serialization makes .env.vault safe and clean to commit to Git.
 *  - `runWithVault` injects decrypted env vars into a child process in-memory
 *    without ever writing plaintext secrets to disk.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { parseEnv } from "./parser.mjs";

export const VAULT_FORMAT = "env-vault-doctor";
export const VAULT_VERSION = 1;
export const SCRYPT_PARAMS = Object.freeze({
  N: 16384,
  r: 8,
  p: 1,
  keylen: 32,
  maxmem: 64 * 1024 * 1024,
});

const ENV_NAME_RE = /^[a-zA-Z0-9._-]+$/;
const HEX_KEY_RE = /^[0-9a-fA-F]{64}$/;

/**
 * Generate a cryptographically random 32-byte hex master key (256 bits).
 */
export function generateMasterKey() {
  return crypto.randomBytes(32).toString("hex");
}

function buildAad(envName, version = VAULT_VERSION) {
  return `${VAULT_FORMAT}:v${version}:${envName}`;
}

function assertEnvName(envName) {
  if (!envName || !ENV_NAME_RE.test(envName)) {
    throw new Error(`Invalid environment name "${envName}". Use letters, numbers, '.', '_', '-'.`);
  }
}

/**
 * Derive or validate a 32-byte AES-256 key.
 * @returns {{ keyBytes: Buffer, keyMode: "raw" | "scrypt", saltHex: string | null }}
 */
function resolveKeyMaterial({ key, passphrase }, existingSaltHex = null) {
  const effectiveKey = key ?? (passphrase ? undefined : process.env.ENV_VAULT_KEY);

  if (effectiveKey) {
    if (!HEX_KEY_RE.test(effectiveKey)) {
      throw new Error(
        "Invalid master key: expected 64 hex characters (32 bytes). Generate one with 'env-doctor vault init'.",
      );
    }
    return {
      keyBytes: Buffer.from(effectiveKey, "hex"),
      keyMode: "raw",
      saltHex: null,
    };
  }

  if (passphrase) {
    if (typeof passphrase !== "string" || passphrase.length < 8) {
      throw new Error("Passphrase must be at least 8 characters long.");
    }
    const salt = existingSaltHex ? Buffer.from(existingSaltHex, "hex") : crypto.randomBytes(16);
    const keyBytes = crypto.scryptSync(passphrase, salt, SCRYPT_PARAMS.keylen, {
      N: SCRYPT_PARAMS.N,
      r: SCRYPT_PARAMS.r,
      p: SCRYPT_PARAMS.p,
      maxmem: SCRYPT_PARAMS.maxmem,
    });
    return {
      keyBytes,
      keyMode: "scrypt",
      saltHex: salt.toString("hex"),
    };
  }

  throw new Error(
    "Missing encryption credentials. Provide --key <64-hex>, --passphrase <secret>, or set ENV_VAULT_KEY.",
  );
}

/**
 * Encrypt plaintext string with AES-256-GCM bound to AAD(envName).
 */
export function encryptPayload(plaintext, envName, credentials) {
  assertEnvName(envName);
  const { keyBytes, keyMode, saltHex } = resolveKeyMaterial(credentials);
  const iv = crypto.randomBytes(12);
  const aadStr = buildAad(envName, VAULT_VERSION);

  const cipher = crypto.createCipheriv("aes-256-gcm", keyBytes, iv);
  cipher.setAAD(Buffer.from(aadStr, "utf8"));

  const encrypted = Buffer.concat([
    cipher.update(Buffer.from(String(plaintext), "utf8")),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();

  // Zero out key buffer after use
  keyBytes.fill(0);

  const parsed = parseEnv(plaintext, { interpolate: false });

  return {
    cipher: "aes-256-gcm",
    keyMode,
    salt: saltHex,
    iv: iv.toString("hex"),
    tag: tag.toString("hex"),
    aad: aadStr,
    ciphertext: encrypted.toString("base64"),
    keyCount: Object.keys(parsed.values).length,
    updatedAt: new Date().toISOString(),
  };
}

/**
 * Decrypt an encrypted vault entry, strictly enforcing GCM auth tag and AAD env binding.
 */
export function decryptPayload(entry, envName, credentials, vaultVersion = VAULT_VERSION) {
  assertEnvName(envName);
  if (!entry || entry.cipher !== "aes-256-gcm") {
    throw new Error(`Unsupported or corrupted vault entry for "${envName}"`);
  }

  const expectedAad = buildAad(envName, vaultVersion);
  if (entry.aad && entry.aad !== expectedAad) {
    throw new Error(
      `AAD mismatch for "${envName}": entry claims "${entry.aad}", expected "${expectedAad}". Possible cross-environment transplant.`,
    );
  }

  if (entry.keyMode === "scrypt" && !credentials.passphrase) {
    throw new Error(`Environment "${envName}" was encrypted with a passphrase (scrypt). Provide --passphrase.`);
  }
  if (entry.keyMode === "raw" && !credentials.key && !process.env.ENV_VAULT_KEY) {
    throw new Error(`Environment "${envName}" was encrypted with a raw 32-byte hex key. Provide --key or ENV_VAULT_KEY.`);
  }

  const { keyBytes } = resolveKeyMaterial(credentials, entry.salt);

  try {
    const iv = Buffer.from(entry.iv, "hex");
    const tag = Buffer.from(entry.tag, "hex");
    const ciphertext = Buffer.from(entry.ciphertext, "base64");

    if (iv.length !== 12 || tag.length !== 16) {
      throw new Error("Invalid IV or GCM authentication tag length.");
    }

    const decipher = crypto.createDecipheriv("aes-256-gcm", keyBytes, iv);
    decipher.setAAD(Buffer.from(expectedAad, "utf8"));
    decipher.setAuthTag(tag);

    const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return decrypted.toString("utf8");
  } catch (err) {
    throw new Error(
      `Vault decryption failed for "${envName}" (wrong key, tampered ciphertext, or mismatched AAD): ${err.message}`,
    );
  } finally {
    keyBytes.fill(0);
  }
}

/**
 * Create a canonical, deterministically ordered vault document.
 */
function canonicalizeVault(vault) {
  const sortedEnvs = Object.create(null);
  for (const name of Object.keys(vault.environments ?? {}).sort()) {
    const e = vault.environments[name];
    sortedEnvs[name] = {
      cipher: e.cipher,
      keyMode: e.keyMode,
      salt: e.salt,
      iv: e.iv,
      tag: e.tag,
      aad: e.aad,
      ciphertext: e.ciphertext,
      keyCount: e.keyCount,
      updatedAt: e.updatedAt,
    };
  }

  return {
    format: VAULT_FORMAT,
    version: vault.version ?? VAULT_VERSION,
    kdf: {
      algorithm: "scrypt",
      N: SCRYPT_PARAMS.N,
      r: SCRYPT_PARAMS.r,
      p: SCRYPT_PARAMS.p,
      keylen: SCRYPT_PARAMS.keylen,
    },
    environments: { ...sortedEnvs },
  };
}

export function readVaultFile(vaultPath) {
  if (!fs.existsSync(vaultPath)) {
    throw new Error(`Vault file not found: ${vaultPath}`);
  }
  const raw = fs.readFileSync(vaultPath, "utf8");
  const data = JSON.parse(raw);
  if (data.format !== VAULT_FORMAT || typeof data.environments !== "object") {
    throw new Error(`Invalid vault file format in ${vaultPath}`);
  }
  return data;
}

export function writeVaultFile(vaultPath, vaultData) {
  const canonical = canonicalizeVault(vaultData);
  const dir = path.dirname(path.resolve(vaultPath));
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = `${vaultPath}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`;
  fs.writeFileSync(tmpPath, JSON.stringify(canonical, null, 2) + "\n", "utf8");
  fs.renameSync(tmpPath, vaultPath);
  return canonical;
}

/**
 * Initialize a new .env.vault file and generate a fresh 256-bit master key.
 */
export function initVault(vaultPath, options = {}) {
  const { force = false } = options;
  if (fs.existsSync(vaultPath) && !force) {
    throw new Error(`Vault already exists at ${vaultPath}. Use --force to overwrite.`);
  }
  const emptyVault = canonicalizeVault({
    format: VAULT_FORMAT,
    version: VAULT_VERSION,
    environments: {},
  });
  writeVaultFile(vaultPath, emptyVault);
  return {
    vaultPath,
    masterKey: generateMasterKey(),
    vault: emptyVault,
  };
}

/**
 * Encrypt a .env plaintext string into a named environment inside .env.vault.
 */
export function encryptEnvToVault({ vaultPath, envName, envContent, key, passphrase }) {
  const vault = fs.existsSync(vaultPath)
    ? readVaultFile(vaultPath)
    : canonicalizeVault({ format: VAULT_FORMAT, version: VAULT_VERSION, environments: {} });

  const entry = encryptPayload(envContent, envName, { key, passphrase });
  vault.environments[envName] = entry;
  const saved = writeVaultFile(vaultPath, vault);
  return { envName, entry, vault: saved };
}

/**
 * Decrypt a named environment from .env.vault.
 */
export function decryptEnvFromVault({ vaultPath, envName, key, passphrase }) {
  const vault = readVaultFile(vaultPath);
  const entry = vault.environments[envName];
  if (!entry) {
    const avail = Object.keys(vault.environments).join(", ") || "(none)";
    throw new Error(`Environment "${envName}" not found in ${vaultPath}. Available: ${avail}`);
  }
  const plaintext = decryptPayload(entry, envName, { key, passphrase }, vault.version);
  const parsed = parseEnv(plaintext);
  return { envName, plaintext, values: parsed.values, parsed };
}

/**
 * Re-encrypt all environments in .env.vault with a new master key or passphrase.
 * Fresh random IVs (and salts for passphrase mode) are generated for every environment.
 */
export function rotateVaultKey({
  vaultPath,
  oldKey,
  oldPassphrase,
  newKey,
  newPassphrase,
}) {
  const vault = readVaultFile(vaultPath);
  const envNames = Object.keys(vault.environments);
  if (envNames.length === 0) {
    throw new Error(`Vault at ${vaultPath} has no environments to rotate.`);
  }

  const decrypted = [];
  for (const envName of envNames) {
    const plaintext = decryptPayload(
      vault.environments[envName],
      envName,
      { key: oldKey, passphrase: oldPassphrase },
      vault.version,
    );
    decrypted.push({ envName, plaintext });
  }

  const rotatedKey = newKey || (!newPassphrase ? generateMasterKey() : undefined);
  const nextEnvs = Object.create(null);

  for (const { envName, plaintext } of decrypted) {
    nextEnvs[envName] = encryptPayload(plaintext, envName, {
      key: rotatedKey,
      passphrase: newPassphrase,
    });
  }

  vault.environments = { ...nextEnvs };
  const saved = writeVaultFile(vaultPath, vault);

  return {
    rotatedEnvironments: envNames,
    newKey: rotatedKey ?? null,
    vault: saved,
  };
}

/**
 * List metadata of environments stored in .env.vault without decrypting secrets.
 */
export function listVaultEnvironments(vaultPath) {
  const vault = readVaultFile(vaultPath);
  return Object.entries(vault.environments).map(([name, entry]) => ({
    name,
    cipher: entry.cipher,
    keyMode: entry.keyMode,
    keyCount: entry.keyCount,
    updatedAt: entry.updatedAt,
  }));
}

/**
 * Decrypt an environment in-memory and spawn a child command with those env vars injected.
 * Plaintext secrets are NEVER written to disk.
 */
export function runWithVault({
  vaultPath,
  envName,
  key,
  passphrase,
  command,
  args = [],
  inheritEnv = true,
  stdio = "inherit",
  cwd = process.cwd(),
}) {
  if (!command) {
    throw new Error("Missing command to execute after '--'.");
  }
  const { values } = decryptEnvFromVault({ vaultPath, envName, key, passphrase });
  const childEnv = inheritEnv ? { ...process.env, ...values } : { ...values };

  const result = spawnSync(command, args, {
    env: childEnv,
    stdio,
    cwd,
    encoding: stdio === "pipe" ? "utf8" : undefined,
  });

  if (result.error) {
    throw result.error;
  }

  return {
    status: result.status ?? 1,
    signal: result.signal ?? null,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
    injectedKeys: Object.keys(values),
  };
}
