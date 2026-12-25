/**
 * Declarative .env.schema parser, type validator (12 types + constraints),
 * and safe .env.example generator.
 */

const VALID_TYPES = new Set([
  "string",
  "number",
  "integer",
  "boolean",
  "url",
  "email",
  "port",
  "json",
  "jwt",
  "uuid",
  "enum",
  "regex",
]);

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const JWT_RE = /^[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}$/;
const TRUE_SET = new Set(["true", "1", "yes", "on"]);
const FALSE_SET = new Set(["false", "0", "no", "off"]);

function tokenizeRule(ruleStr) {
  const tokens = [];
  let description = "";
  let i = 0;
  const len = ruleStr.length;

  while (i < len) {
    while (i < len && /\s/.test(ruleStr[i])) i++;
    if (i >= len) break;

    if (ruleStr[i] === "#") {
      description = ruleStr.slice(i + 1).trim();
      break;
    }

    let token = "";
    let parenDepth = 0;
    let inQuote = null;

    while (i < len) {
      const ch = ruleStr[i];
      if (inQuote) {
        if (ch === "\\" && i + 1 < len) {
          token += ch + ruleStr[i + 1];
          i += 2;
          continue;
        }
        if (ch === inQuote) {
          inQuote = null;
        }
        token += ch;
        i++;
        continue;
      }
      if (ch === '"' || ch === "'") {
        inQuote = ch;
        token += ch;
        i++;
        continue;
      }
      if (ch === "(") {
        parenDepth++;
        token += ch;
        i++;
        continue;
      }
      if (ch === ")") {
        parenDepth = Math.max(0, parenDepth - 1);
        token += ch;
        i++;
        continue;
      }
      if (parenDepth === 0 && /\s/.test(ch)) {
        break;
      }
      if (parenDepth === 0 && ch === "#") {
        break;
      }
      token += ch;
      i++;
    }

    if (token) tokens.push(token);
  }

  return { tokens, description };
}

function unquoteToken(val) {
  if (
    (val.startsWith('"') && val.endsWith('"')) ||
    (val.startsWith("'") && val.endsWith("'"))
  ) {
    return val.slice(1, -1);
  }
  return val;
}

/**
 * Parse a .env.schema file (declarative DSL or JSON).
 */
export function parseSchema(source) {
  const trimmed = String(source ?? "").trim();
  if (trimmed.startsWith("{")) {
    return parseJsonSchema(trimmed);
  }

  const lines = String(source ?? "").replace(/\r\n?/g, "\n").split("\n");
  const fields = Object.create(null);
  const order = [];
  const errors = [];

  for (let idx = 0; idx < lines.length; idx++) {
    const lineNum = idx + 1;
    const raw = lines[idx].trim();
    if (!raw || raw.startsWith("#")) continue;

    const eqIdx = raw.indexOf("=");
    if (eqIdx === -1) {
      errors.push({ line: lineNum, message: `Missing '=' in schema rule: "${raw}"` });
      continue;
    }

    const key = raw.slice(0, eqIdx).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) {
      errors.push({ line: lineNum, message: `Invalid schema variable name: "${key}"` });
      continue;
    }

    const rhs = raw.slice(eqIdx + 1).trim();
    const { tokens, description } = tokenizeRule(rhs);

    if (tokens.length === 0) {
      errors.push({ line: lineNum, message: `Missing type declaration for "${key}"` });
      continue;
    }

    const spec = {
      key,
      type: "string",
      enumValues: null,
      regexPattern: null,
      required: false,
      secret: false,
      default: undefined,
      min: undefined,
      max: undefined,
      description,
      line: lineNum,
    };

    const typeTok = tokens[0];
    if (typeTok.startsWith("enum(") && typeTok.endsWith(")")) {
      spec.type = "enum";
      spec.enumValues = typeTok
        .slice(5, -1)
        .split(",")
        .map((s) => unquoteToken(s.trim()))
        .filter(Boolean);
      if (spec.enumValues.length === 0) {
        errors.push({ line: lineNum, message: `Empty enum() list for "${key}"` });
      }
    } else if (typeTok.startsWith("regex(") && typeTok.endsWith(")")) {
      spec.type = "regex";
      const pat = unquoteToken(typeTok.slice(6, -1));
      try {
        new RegExp(pat);
        spec.regexPattern = pat;
      } catch (err) {
        errors.push({ line: lineNum, message: `Invalid regex for "${key}": ${err.message}` });
      }
    } else if (VALID_TYPES.has(typeTok)) {
      spec.type = typeTok;
    } else {
      errors.push({ line: lineNum, message: `Unknown type "${typeTok}" for "${key}"` });
      continue;
    }

    for (let t = 1; t < tokens.length; t++) {
      const tok = tokens[t];
      if (tok === "required") {
        spec.required = true;
      } else if (tok === "optional") {
        spec.required = false;
      } else if (tok === "secret") {
        spec.secret = true;
      } else if (tok.startsWith("default=")) {
        spec.default = unquoteToken(tok.slice("default=".length));
      } else if (tok.startsWith("min=")) {
        const n = Number(tok.slice("min=".length));
        if (Number.isNaN(n)) {
          errors.push({ line: lineNum, message: `Invalid min value for "${key}": ${tok}` });
        } else {
          spec.min = n;
        }
      } else if (tok.startsWith("max=")) {
        const n = Number(tok.slice("max=".length));
        if (Number.isNaN(n)) {
          errors.push({ line: lineNum, message: `Invalid max value for "${key}": ${tok}` });
        } else {
          spec.max = n;
        }
      } else {
        errors.push({ line: lineNum, message: `Unknown modifier "${tok}" for "${key}"` });
      }
    }

    if (!fields[key]) order.push(key);
    fields[key] = spec;
  }

  return { fields: { ...fields }, order, errors };
}

function parseJsonSchema(jsonText) {
  const parsed = JSON.parse(jsonText);
  const fields = Object.create(null);
  const order = [];
  const errors = [];

  for (const [key, def] of Object.entries(parsed)) {
    const type = def.type ?? "string";
    if (!VALID_TYPES.has(type)) {
      errors.push({ line: 0, message: `Unknown type "${type}" for "${key}"` });
      continue;
    }
    fields[key] = {
      key,
      type,
      enumValues: Array.isArray(def.enum) ? def.enum.map(String) : null,
      regexPattern: def.pattern ?? null,
      required: Boolean(def.required),
      secret: Boolean(def.secret),
      default: def.default !== undefined ? String(def.default) : undefined,
      min: def.min !== undefined ? Number(def.min) : undefined,
      max: def.max !== undefined ? Number(def.max) : undefined,
      description: def.description ?? "",
      line: 0,
    };
    order.push(key);
  }

  return { fields: { ...fields }, order, errors };
}

/**
 * Validate a single value against a field spec.
 */
export function validateValue(rawValue, spec) {
  const val = String(rawValue);
  const displayVal = spec.secret ? "<REDACTED>" : `"${val}"`;

  switch (spec.type) {
    case "string": {
      if (spec.min !== undefined && val.length < spec.min) {
        return { valid: false, error: `length ${val.length} is below min=${spec.min}` };
      }
      if (spec.max !== undefined && val.length > spec.max) {
        return { valid: false, error: `length ${val.length} exceeds max=${spec.max}` };
      }
      return { valid: true, coerced: val };
    }

    case "number": {
      if (val.trim() === "" || Number.isNaN(Number(val))) {
        return { valid: false, error: `expected number, got ${displayVal}` };
      }
      const num = Number(val);
      if (spec.min !== undefined && num < spec.min) {
        return { valid: false, error: `${num} is below min=${spec.min}` };
      }
      if (spec.max !== undefined && num > spec.max) {
        return { valid: false, error: `${num} exceeds max=${spec.max}` };
      }
      return { valid: true, coerced: num };
    }

    case "integer": {
      if (!/^-?\d+$/.test(val.trim())) {
        return { valid: false, error: `expected integer, got ${displayVal}` };
      }
      const num = Number.parseInt(val.trim(), 10);
      if (!Number.isSafeInteger(num)) {
        return { valid: false, error: `integer out of safe range` };
      }
      if (spec.min !== undefined && num < spec.min) {
        return { valid: false, error: `${num} is below min=${spec.min}` };
      }
      if (spec.max !== undefined && num > spec.max) {
        return { valid: false, error: `${num} exceeds max=${spec.max}` };
      }
      return { valid: true, coerced: num };
    }

    case "port": {
      if (!/^\d+$/.test(val.trim())) {
        return { valid: false, error: `expected TCP/UDP port (1-65535), got ${displayVal}` };
      }
      const port = Number.parseInt(val.trim(), 10);
      const minPort = spec.min !== undefined ? spec.min : 1;
      const maxPort = spec.max !== undefined ? spec.max : 65535;
      if (port < 1 || port > 65535 || port < minPort || port > maxPort) {
        return { valid: false, error: `port ${port} outside allowed range [${minPort}, ${maxPort}]` };
      }
      return { valid: true, coerced: port };
    }

    case "boolean": {
      const lower = val.trim().toLowerCase();
      if (TRUE_SET.has(lower)) return { valid: true, coerced: true };
      if (FALSE_SET.has(lower)) return { valid: true, coerced: false };
      return {
        valid: false,
        error: `expected boolean (true/false/1/0/yes/no/on/off), got ${displayVal}`,
      };
    }

    case "url": {
      try {
        const u = new URL(val);
        if (!u.protocol || !u.hostname) {
          return { valid: false, error: `invalid URL ${displayVal}` };
        }
        return { valid: true, coerced: u.toString() };
      } catch {
        return { valid: false, error: `expected valid URL, got ${displayVal}` };
      }
    }

    case "email": {
      if (!EMAIL_RE.test(val.trim())) {
        return { valid: false, error: `expected valid email address, got ${displayVal}` };
      }
      return { valid: true, coerced: val.trim() };
    }

    case "json": {
      try {
        const parsed = JSON.parse(val);
        return { valid: true, coerced: parsed };
      } catch (err) {
        return { valid: false, error: `invalid JSON (${err.message})` };
      }
    }

    case "jwt": {
      if (!JWT_RE.test(val.trim())) {
        return { valid: false, error: `expected 3-part JWT (header.payload.signature), got ${displayVal}` };
      }
      const [h, p] = val.trim().split(".");
      try {
        JSON.parse(Buffer.from(h, "base64url").toString("utf8"));
        JSON.parse(Buffer.from(p, "base64url").toString("utf8"));
        return { valid: true, coerced: val.trim() };
      } catch {
        return { valid: false, error: `JWT header or payload is not valid base64url JSON` };
      }
    }

    case "uuid": {
      if (!UUID_RE.test(val.trim())) {
        return { valid: false, error: `expected RFC 4122 UUID, got ${displayVal}` };
      }
      return { valid: true, coerced: val.trim().toLowerCase() };
    }

    case "enum": {
      if (!spec.enumValues || !spec.enumValues.includes(val)) {
        return {
          valid: false,
          error: `expected one of [${(spec.enumValues ?? []).join(", ")}], got ${displayVal}`,
        };
      }
      return { valid: true, coerced: val };
    }

    case "regex": {
      const re = new RegExp(spec.regexPattern);
      if (!re.test(val)) {
        return {
          valid: false,
          error: `value ${displayVal} does not match /${spec.regexPattern}/`,
        };
      }
      return { valid: true, coerced: val };
    }

    default:
      return { valid: false, error: `unsupported type "${spec.type}"` };
  }
}

/**
 * Validate an env object against a parsed schema.
 */
export function validateEnv(envValues, schema, options = {}) {
  const { allowUnknown = true, applyDefaults = true } = options;
  const errors = [];
  const warnings = [];
  const resolved = Object.create(null);

  for (const key of schema.order) {
    const spec = schema.fields[key];
    const hasKey = Object.prototype.hasOwnProperty.call(envValues, key);
    const rawVal = hasKey ? envValues[key] : undefined;
    const isEmpty = rawVal === undefined || rawVal === "";

    if (isEmpty) {
      if (applyDefaults && spec.default !== undefined) {
        const check = validateValue(spec.default, spec);
        if (!check.valid) {
          errors.push({ key, code: "INVALID_DEFAULT", message: `Default for ${key}: ${check.error}` });
        } else {
          resolved[key] = check.coerced;
        }
      } else if (spec.required) {
        errors.push({
          key,
          code: "MISSING_REQUIRED",
          message: `Missing required ${spec.type} variable "${key}"`,
        });
      }
      continue;
    }

    const check = validateValue(rawVal, spec);
    if (!check.valid) {
      errors.push({
        key,
        code: "TYPE_MISMATCH",
        message: `Invalid ${spec.type} for "${key}": ${check.error}`,
      });
    } else {
      resolved[key] = check.coerced;
    }
  }

  for (const key of Object.keys(envValues)) {
    if (!schema.fields[key]) {
      const item = {
        key,
        code: "UNDOCUMENTED_KEY",
        message: `Key "${key}" is not declared in .env.schema`,
      };
      if (allowUnknown) {
        warnings.push(item);
      } else {
        errors.push(item);
      }
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
    resolved: { ...resolved },
    summary: {
      totalSchemaKeys: schema.order.length,
      providedKeys: Object.keys(envValues).length,
      errorCount: errors.length,
      warningCount: warnings.length,
    },
  };
}

/**
 * Generate a safe .env.example file from a parsed schema.
 * Secret fields are always redacted to safe placeholders.
 */
export function generateEnvExample(schema, options = {}) {
  const {
    header = "Auto-generated by env-vault-doctor from .env.schema — safe to commit",
  } = options;

  const lines = [`# ${header}`, ""];

  for (const key of schema.order) {
    const spec = schema.fields[key];
    const meta = [spec.type];
    if (spec.type === "enum" && spec.enumValues) {
      meta[0] = `enum(${spec.enumValues.join("|")})`;
    } else if (spec.type === "regex" && spec.regexPattern) {
      meta[0] = `regex(${spec.regexPattern})`;
    }
    if (spec.required) meta.push("required");
    if (spec.secret) meta.push("secret");
    if (spec.min !== undefined) meta.push(`min=${spec.min}`);
    if (spec.max !== undefined) meta.push(`max=${spec.max}`);

    const descPart = spec.description ? ` — ${spec.description}` : "";
    lines.push(`# [${meta.join(", ")}]${descPart}`);

    let placeholder;
    if (spec.secret) {
      placeholder = `<SECRET_${spec.type.toUpperCase()}>`;
    } else if (spec.default !== undefined) {
      placeholder = spec.default;
    } else {
      placeholder = placeholderForType(spec);
    }

    lines.push(`${key}=${placeholder}`);
    lines.push("");
  }

  return lines.join("\n");
}

function placeholderForType(spec) {
  switch (spec.type) {
    case "url":
      return "https://example.com";
    case "email":
      return "admin@example.com";
    case "port":
      return "3000";
    case "integer":
      return String(spec.min ?? 1);
    case "number":
      return String(spec.min ?? 1.0);
    case "boolean":
      return "false";
    case "json":
      return "{}";
    case "uuid":
      return "00000000-0000-4000-8000-000000000000";
    case "jwt":
      return "<JWT_TOKEN>";
    case "enum":
      return spec.enumValues?.[0] ?? "";
    case "regex":
      return "<MATCHING_VALUE>";
    default:
      return `<YOUR_${spec.key}>`;
  }
}
