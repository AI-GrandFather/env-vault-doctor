/**
 * Spec-compliant .env parser & serializer.
 * Supports comments, single/double/backtick multiline quotes, export KEY=VAL,
 * inline comments, ${VAR} / ${VAR:-default} interpolation with cycle detection,
 * and duplicate-key tracking.
 */

const KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

/**
 * Unescape double-quoted .env value sequences.
 * Preserves \$ so interpolation can distinguish escaped dollars.
 */
function unescapeDoubleQuoted(raw) {
  let out = "";
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch === "\\" && i + 1 < raw.length) {
      const next = raw[i + 1];
      if (next === "n") {
        out += "\n";
        i++;
      } else if (next === "r") {
        out += "\r";
        i++;
      } else if (next === "t") {
        out += "\t";
        i++;
      } else if (next === "\"") {
        out += "\"";
        i++;
      } else if (next === "\\") {
        out += "\\";
        i++;
      } else if (next === "$") {
        out += "\u0000DOLLAR\u0000";
        i++;
      } else {
        out += "\\" + next;
        i++;
      }
    } else {
      out += ch;
    }
  }
  return out;
}

/**
 * Strip inline comment from an unquoted value.
 * In .env conventions, a '#' preceded by whitespace starts an inline comment.
 */
function stripInlineComment(raw) {
  for (let i = 0; i < raw.length; i++) {
    if (raw[i] === "#" && (i === 0 || /\s/.test(raw[i - 1]))) {
      return raw.slice(0, i).trimEnd();
    }
  }
  return raw.trimEnd();
}

/**
 * Resolve variable interpolation (${VAR}, ${VAR:-default}, ${VAR-default}, $VAR)
 * with explicit cycle detection.
 */
function interpolateAll(entries, externalEnv = {}) {
  const rawMap = new Map();
  const quoteMap = new Map();
  for (const entry of entries) {
    rawMap.set(entry.key, entry.rawValue);
    quoteMap.set(entry.key, entry.quote);
  }

  const resolved = new Map();
  const visiting = [];
  const cycles = [];
  const undefinedRefs = [];

  function resolveKey(key) {
    if (resolved.has(key)) return resolved.get(key);
    const quote = quoteMap.get(key);
    const raw = rawMap.get(key);
    if (raw === undefined) {
      return externalEnv[key];
    }
    // Single-quoted and backtick-quoted values are literal (no interpolation)
    if (quote === "'" || quote === "`") {
      resolved.set(key, raw);
      return raw;
    }

    const cycleIdx = visiting.indexOf(key);
    if (cycleIdx !== -1) {
      const chain = [...visiting.slice(cycleIdx), key];
      cycles.push({ key, chain });
      return "";
    }

    visiting.push(key);
    const value = interpolateString(raw, key);
    visiting.pop();

    resolved.set(key, value);
    return value;
  }

  function interpolateString(input, ownerKey) {
    let out = "";
    let i = 0;
    while (i < input.length) {
      if (input.startsWith("\u0000DOLLAR\u0000", i)) {
        out += "$";
        i += "\u0000DOLLAR\u0000".length;
        continue;
      }
      if (input[i] === "\\" && input[i + 1] === "$") {
        out += "$";
        i += 2;
        continue;
      }

      if (input[i] === "$" && input[i + 1] === "{") {
        let depth = 1;
        let j = i + 2;
        while (j < input.length && depth > 0) {
          if (input[j] === "$" && input[j + 1] === "{") {
            depth++;
            j += 2;
            continue;
          }
          if (input[j] === "}") {
            depth--;
            if (depth === 0) break;
          }
          j++;
        }

        if (depth === 0) {
          const expr = input.slice(i + 2, j);
          const { refName, operator, fallback } = parseBraceExpr(expr);
          if (refName && KEY_RE.test(refName)) {
            let refVal;
            if (rawMap.has(refName)) {
              refVal = resolveKey(refName);
            } else if (Object.prototype.hasOwnProperty.call(externalEnv, refName)) {
              refVal = externalEnv[refName];
            } else {
              refVal = undefined;
              if (!operator) {
                undefinedRefs.push({ key: ownerKey, ref: refName });
              }
            }

            if (operator === ":-") {
              out += refVal === undefined || refVal === "" ? interpolateString(fallback, ownerKey) : refVal;
            } else if (operator === "-") {
              out += refVal === undefined ? interpolateString(fallback, ownerKey) : refVal;
            } else {
              out += refVal ?? "";
            }
            i = j + 1;
            continue;
          }
        }
      }

      if (input[i] === "$" && i + 1 < input.length && /[A-Za-z_]/.test(input[i + 1])) {
        let j = i + 2;
        while (j < input.length && /[A-Za-z0-9_]/.test(input[j])) j++;
        const refName = input.slice(i + 1, j);
        let refVal;
        if (rawMap.has(refName)) {
          refVal = resolveKey(refName);
        } else if (Object.prototype.hasOwnProperty.call(externalEnv, refName)) {
          refVal = externalEnv[refName];
        } else {
          refVal = undefined;
          undefinedRefs.push({ key: ownerKey, ref: refName });
        }
        out += refVal ?? "";
        i = j;
        continue;
      }

      out += input[i];
      i++;
    }
    return out;
  }

  for (const key of rawMap.keys()) {
    resolveKey(key);
  }

  return { resolved, cycles, undefinedRefs };
}

function parseBraceExpr(expr) {
  const colonDash = expr.indexOf(":-");
  const dash = expr.indexOf("-");
  if (colonDash !== -1 && (dash === -1 || colonDash <= dash)) {
    return {
      refName: expr.slice(0, colonDash).trim(),
      operator: ":-",
      fallback: expr.slice(colonDash + 2),
    };
  }
  if (dash !== -1) {
    return {
      refName: expr.slice(0, dash).trim(),
      operator: "-",
      fallback: expr.slice(dash + 1),
    };
  }
  return { refName: expr.trim(), operator: null, fallback: "" };
}

/**
 * Parse .env text into structured values, entries, duplicates, cycles, and errors.
 *
 * @param {string} source - Raw .env file contents
 * @param {object} [options]
 * @param {boolean} [options.interpolate=true] - Resolve ${VAR} references
 * @param {Record<string,string>} [options.externalEnv={}] - Fallback env for interpolation
 * @param {boolean} [options.throwOnCycle=false] - Throw Error when circular interpolation is detected
 */
export function parseEnv(source, options = {}) {
  const {
    interpolate = true,
    externalEnv = {},
    throwOnCycle = false,
  } = options;

  const text = String(source ?? "").replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
  const entries = [];
  const errors = [];
  const seenLines = new Map();
  const duplicates = [];

  let i = 0;
  let line = 1;
  const len = text.length;

  while (i < len) {
    while (i < len && (text[i] === " " || text[i] === "\t")) i++;
    if (i >= len) break;

    if (text[i] === "\n") {
      i++;
      line++;
      continue;
    }

    if (text[i] === "#") {
      while (i < len && text[i] !== "\n") i++;
      if (i < len && text[i] === "\n") {
        i++;
        line++;
      }
      continue;
    }

    const startLine = line;

    let exported = false;
    if (
      text.startsWith("export", i) &&
      i + 6 < len &&
      (text[i + 6] === " " || text[i + 6] === "\t")
    ) {
      exported = true;
      i += 6;
      while (i < len && (text[i] === " " || text[i] === "\t")) i++;
    }

    const keyStart = i;
    while (i < len && text[i] !== "=" && text[i] !== "\n") i++;

    if (i >= len || text[i] !== "=") {
      const badLine = text.slice(keyStart, i).trim();
      errors.push({ line: startLine, message: `Missing '=' in assignment: "${badLine}"` });
      if (i < len && text[i] === "\n") {
        i++;
        line++;
      }
      continue;
    }

    const key = text.slice(keyStart, i).trim();
    i++; // consume '='

    if (!KEY_RE.test(key)) {
      errors.push({ line: startLine, message: `Invalid environment variable name: "${key}"` });
    }

    while (i < len && (text[i] === " " || text[i] === "\t")) i++;

    let rawValue = "";
    let quote = null;

    if (i < len && (text[i] === '"' || text[i] === "'" || text[i] === "`")) {
      quote = text[i];
      i++;
      const valStart = i;
      let closed = false;

      while (i < len) {
        const ch = text[i];
        if (ch === "\n") {
          line++;
        }
        if (quote === '"' && ch === "\\" && i + 1 < len) {
          if (text[i + 1] === "\n") line++;
          i += 2;
          continue;
        }
        if (ch === quote) {
          rawValue = text.slice(valStart, i);
          i++;
          closed = true;
          break;
        }
        i++;
      }

      if (!closed) {
        rawValue = text.slice(valStart, i);
        errors.push({ line: startLine, message: `Unterminated ${quote} quoted value for key "${key}"` });
      } else {
        const trailStart = i;
        while (i < len && text[i] !== "\n") i++;
        const trailing = text.slice(trailStart, i).trim();
        if (trailing.length > 0 && !trailing.startsWith("#")) {
          errors.push({
            line: startLine,
            message: `Unexpected trailing characters after closing quote for "${key}": ${trailing}`,
          });
        }
      }

      if (quote === '"') {
        rawValue = unescapeDoubleQuoted(rawValue);
      }
    } else {
      const valStart = i;
      while (i < len && text[i] !== "\n") i++;
      rawValue = stripInlineComment(text.slice(valStart, i)).trim();
    }

    if (i < len && text[i] === "\n") {
      i++;
      line++;
    }

    if (KEY_RE.test(key)) {
      if (seenLines.has(key)) {
        duplicates.push({
          key,
          firstLine: seenLines.get(key),
          duplicateLine: startLine,
        });
      } else {
        seenLines.set(key, startLine);
      }
      entries.push({ key, rawValue, value: rawValue, quote, exported, line: startLine });
    }
  }

  let cycles = [];
  let undefinedRefs = [];
  const values = Object.create(null);

  if (interpolate) {
    const result = interpolateAll(entries, externalEnv);
    cycles = result.cycles;
    undefinedRefs = result.undefinedRefs;
    for (const entry of entries) {
      entry.value = result.resolved.get(entry.key) ?? "";
      values[entry.key] = entry.value;
    }
    if (throwOnCycle && cycles.length > 0) {
      const first = cycles[0];
      throw new Error(`Circular variable interpolation detected: ${first.chain.join(" -> ")}`);
    }
  } else {
    for (const entry of entries) {
      const clean = entry.rawValue.replace(/\u0000DOLLAR\u0000/g, "$");
      entry.value = clean;
      values[entry.key] = clean;
    }
  }

  return {
    values: { ...values },
    entries,
    duplicates,
    cycles,
    undefinedRefs,
    errors,
  };
}

/**
 * Serialize a key-value map into clean, spec-compliant .env format.
 *
 * @param {Record<string,string>} values
 * @param {object} [options]
 * @param {boolean} [options.sort=true]
 * @param {string} [options.header]
 * @param {boolean} [options.exportPrefix=false]
 */
export function serializeEnv(values, options = {}) {
  const { sort = true, header = "", exportPrefix = false } = options;
  const keys = Object.keys(values);
  if (sort) keys.sort();

  const lines = [];
  if (header) {
    for (const hLine of header.split("\n")) {
      lines.push(hLine.startsWith("#") ? hLine : `# ${hLine}`);
    }
    lines.push("");
  }

  for (const key of keys) {
    const val = String(values[key] ?? "");
    const prefix = exportPrefix ? "export " : "";
    lines.push(`${prefix}${key}=${formatEnvValue(val)}`);
  }

  return lines.join("\n") + "\n";
}

function formatEnvValue(val) {
  if (val === "") return "";
  const needsQuotes =
    /[\s#"'\\$`]/.test(val) ||
    val.includes("\n") ||
    val.includes("\r") ||
    val.includes("\t");

  if (!needsQuotes) return val;

  const escaped = val
    .replace(/\\/g, "\\\\")
    .replace(/"/g, '\\"')
    .replace(/\n/g, "\\n")
    .replace(/\r/g, "\\r")
    .replace(/\t/g, "\\t")
    .replace(/\$/g, "\\$");

  return `"${escaped}"`;
}
