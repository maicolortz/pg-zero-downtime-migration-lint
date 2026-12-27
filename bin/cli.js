#!/usr/bin/env node
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const engine = require("../src/index.js");

const SEV_RANK = { CRITICAL: 3, HIGH: 2, MEDIUM: 1, SAFE: 0 };

function printHelp() {
  console.log([
    "pg-zero-downtime-migration-lint — Offline PostgreSQL DDL Lock-Risk Linter",
    "",
    "Usage:",
    "  pg-zero-downtime-migration-lint --demo [--safe-sql] [--json]",
    "  pg-zero-downtime-migration-lint <migration.sql> [--safe-sql] [--fail-on critical|high|medium] [--json]",
    "",
    "Options:",
    "  --demo                Lint bundled outage-prone PostgreSQL DDL migration sample",
    "  --safe-sql            Emit zero-downtime rewritten PostgreSQL DDL to stdout",
    "  --fail-on <severity>  Exit code 2 if any finding meets/exceeds critical, high, or medium",
    "  --json                Emit machine-readable JSON to stdout",
    "  -h, --help            Show this help message",
    "",
    "Browser UI ($0.00 USD) & Offline DBA Pack ($29.00 USD - $79.00 USD):",
    "  https://tools.universomaoai.com/tools/pg-migration-linter/"
  ].join("\n"));
}

function parseArgs(argv) {
  const opts = { demo: false, json: false, safeSql: false, failOn: null, help: false, file: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--demo") opts.demo = true;
    else if (a === "--json") opts.json = true;
    else if (a === "--safe-sql") opts.safeSql = true;
    else if (a === "-h" || a === "--help") opts.help = true;
    else if (a === "--fail-on" && argv[i + 1]) opts.failOn = String(argv[++i]).toUpperCase();
    else if (!a.startsWith("-") && !opts.file) opts.file = a;
    else throw new Error("Unknown argument: " + a);
  }
  return opts;
}

function formatTable(label, report) {
  const c = report.counts;
  const lines = [
    "pg-zero-downtime-migration-lint — DDL Lock-Risk Report (" + label + ")",
    "======================================================================================",
    "Statements: " + report.statementCount +
      " | Score: " + report.score + "/100 (Grade " + report.grade + ")" +
      " | Worst Lock: " + report.worstLock,
    "Blocks Reads: " + report.blocksReads +
      " | Blocks Writes: " + report.blocksWrites +
      " | Table Rewrite: " + report.hasRewrite +
      " | lock_timeout: " + report.hasLockTimeout,
    "Findings: CRITICAL=" + c.CRITICAL + " HIGH=" + c.HIGH + " MEDIUM=" + c.MEDIUM,
    "",
    "Rule   | Severity | Lock Mode           | Line | Summary",
    "-------+----------+---------------------+------+---------------------------------------"
  ];
  for (const f of report.findings) {
    lines.push(
      String(f.ruleId).padEnd(6) + " | " +
      String(f.severity).padEnd(8) + " | " +
      String(f.lockMode || "-").padEnd(19) + " | " +
      String(f.line || "-").padStart(4) + " | " +
      String(f.title).slice(0, 42)
    );
  }
  lines.push(
    "",
    "Browser UI ($0.00 USD) & Offline DBA Pack ($29.00 USD - $79.00 USD):",
    "  https://tools.universomaoai.com/tools/pg-migration-linter/"
  );
  return lines.join("\n");
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help || (!opts.demo && !opts.file)) {
    printHelp();
    process.exit(opts.help ? 0 : 1);
  }

  let label = "demo-outage-migration.sql";
  let sqlText = "";
  if (opts.demo) {
    sqlText = engine.OUTAGE_SAMPLE;
  } else {
    const abs = path.resolve(opts.file);
    label = path.basename(abs);
    sqlText = fs.readFileSync(abs, "utf8");
  }

  const report = engine.analyze(sqlText);

  if (opts.safeSql) {
    process.stdout.write(report.safeSql);
  } else if (opts.json) {
    console.log(JSON.stringify({ mode: opts.demo ? "demo" : "file", file: label, report }, null, 2));
  } else {
    console.log(formatTable(label, report));
  }

  if (opts.failOn && SEV_RANK[opts.failOn]) {
    const threshold = SEV_RANK[opts.failOn];
    const breached = report.findings.some((f) => (SEV_RANK[f.severity] || 0) >= threshold);
    if (breached) process.exit(2);
  }
}

try {
  main();
} catch (err) {
  console.error("Error:", err && err.message ? err.message : String(err));
  process.exit(1);
}
