/**
 * Multi-environment drift analyzer.
 * Compares .env files and/or decrypted .env.vault environments against each other
 * and an optional .env.schema to produce a drift matrix and actionable issues.
 */

import { validateValue } from "./schema.mjs";

/**
 * Analyze drift across multiple named environments.
 *
 * @param {Array<{ name: string, values: Record<string,string> }>} environments
 * @param {{ fields: Record<string, object>, order: string[] } | null} [schema=null]
 */
export function analyzeDrift(environments, schema = null) {
  const envNames = environments.map((e) => e.name);
  const keySet = new Set();

  if (schema) {
    for (const k of schema.order) keySet.add(k);
  }
  for (const env of environments) {
    for (const k of Object.keys(env.values)) keySet.add(k);
  }

  const keys = Array.from(keySet).sort();
  const matrix = Object.create(null);
  const issues = [];

  for (const key of keys) {
    const spec = schema?.fields?.[key] ?? null;
    matrix[key] = Object.create(null);

    for (const env of environments) {
      const hasKey = Object.prototype.hasOwnProperty.call(env.values, key);
      const rawVal = hasKey ? env.values[key] : undefined;

      if (!hasKey) {
        if (spec?.required && spec.default === undefined) {
          matrix[key][env.name] = "MISSING_REQUIRED";
          issues.push({
            severity: "error",
            code: "MISSING_REQUIRED",
            env: env.name,
            key,
            message: `[${env.name}] missing required key "${key}"`,
          });
        } else {
          matrix[key][env.name] = "MISSING";
          issues.push({
            severity: "warning",
            code: "MISSING",
            env: env.name,
            key,
            message: `[${env.name}] missing key "${key}" present in other environments`,
          });
        }
        continue;
      }

      if (rawVal === "") {
        matrix[key][env.name] = "EMPTY";
        issues.push({
          severity: spec?.required && spec.default === undefined ? "error" : "warning",
          code: "EMPTY",
          env: env.name,
          key,
          message: `[${env.name}] key "${key}" is defined but empty`,
        });
        continue;
      }

      if (schema && !spec) {
        matrix[key][env.name] = "EXTRA";
        issues.push({
          severity: "warning",
          code: "EXTRA_UNDOCUMENTED",
          env: env.name,
          key,
          message: `[${env.name}] undocumented key "${key}" not in schema`,
        });
        continue;
      }

      if (spec) {
        const check = validateValue(rawVal, spec);
        if (!check.valid) {
          matrix[key][env.name] = "INVALID";
          issues.push({
            severity: "error",
            code: "TYPE_MISMATCH",
            env: env.name,
            key,
            message: `[${env.name}] "${key}" failed ${spec.type} check: ${check.error}`,
          });
          continue;
        }
      }

      matrix[key][env.name] = "OK";
    }
  }

  const errorCount = issues.filter((i) => i.severity === "error").length;
  const warningCount = issues.filter((i) => i.severity === "warning").length;

  return {
    environments: envNames,
    keys,
    matrix: Object.fromEntries(keys.map((k) => [k, { ...matrix[k] }])),
    issues,
    hasDrift: issues.length > 0,
    summary: {
      environmentCount: envNames.length,
      totalKeys: keys.length,
      errorCount,
      warningCount,
    },
  };
}

const STATUS_SYMBOL = {
  OK: "OK",
  MISSING: "MISSING",
  MISSING_REQUIRED: "MISSING!",
  EMPTY: "EMPTY",
  EXTRA: "EXTRA",
  INVALID: "INVALID!",
};

export function formatDriftTable(report) {
  const cols = ["KEY", ...report.environments];
  const rows = report.keys.map((key) => [
    key,
    ...report.environments.map((env) => STATUS_SYMBOL[report.matrix[key][env]] ?? "?"),
  ]);

  const widths = cols.map((col, idx) =>
    Math.max(col.length, ...rows.map((r) => r[idx].length)),
  );

  const sep = widths.map((w) => "-".repeat(w)).join("-+-");
  const formatRow = (r) => r.map((cell, idx) => cell.padEnd(widths[idx])).join(" | ");

  const out = [formatRow(cols), sep, ...rows.map(formatRow)];

  if (report.issues.length > 0) {
    out.push("");
    out.push(`Drift issues (${report.summary.errorCount} errors, ${report.summary.warningCount} warnings):`);
    for (const issue of report.issues) {
      const tag = issue.severity === "error" ? "ERR " : "WARN";
      out.push(`  [${tag}] ${issue.message}`);
    }
  } else {
    out.push("");
    out.push("No drift detected across environments.");
  }

  return out.join("\n");
}

export function formatDriftMarkdown(report) {
  const header = `| Key | ${report.environments.join(" | ")} |`;
  const divider = `| --- | ${report.environments.map(() => "---").join(" | ")} |`;
  const rows = report.keys.map(
    (key) =>
      "| `" + key + "` | " + report.environments.map((env) => STATUS_SYMBOL[report.matrix[key][env]] ?? "?").join(" | ") + " |",
  );
  return [header, divider, ...rows].join("\n");
}
