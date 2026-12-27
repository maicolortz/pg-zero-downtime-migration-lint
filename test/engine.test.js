"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync, spawnSync } = require("node:child_process");

const engine = require("../src/index.js");
const CLI_PATH = path.resolve(__dirname, "..", "bin", "cli.js");

test("analyze detects all 9 lock-risk findings in OUTAGE_SAMPLE and generates safe SQL rewrite", () => {
  const report = engine.analyze(engine.OUTAGE_SAMPLE);
  assert.equal(report.findings.length, 9);
  assert.equal(report.counts.CRITICAL, 4);
  assert.equal(report.counts.HIGH, 5);
  assert.equal(report.worstLock, "ACCESS EXCLUSIVE");
  assert.equal(report.blocksReads, true);
  assert.equal(report.blocksWrites, true);
  assert.equal(report.hasRewrite, true);
  assert.equal(report.hasLockTimeout, false);
  assert.match(report.safeSql, /SET lock_timeout/i);
  assert.match(report.safeSql, /CONCURRENTLY/i);
});

test("analyze passes SAFE_SAMPLE with zero CRITICAL or HIGH findings", () => {
  const report = engine.analyze(engine.SAFE_SAMPLE);
  assert.equal(report.counts.CRITICAL, 0);
  assert.equal(report.counts.HIGH, 0);
  assert.equal(report.hasLockTimeout, true);
});

test("CLI --demo, --demo --json, --safe-sql, file input, and --fail-on gate work end-to-end", () => {
  const out = execFileSync(process.execPath, [CLI_PATH, "--demo"], { encoding: "utf8" });
  assert.match(out, /ACCESS EXCLUSIVE/);
  assert.match(out, /CRITICAL=4/);

  const demoJson = JSON.parse(
    execFileSync(process.execPath, [CLI_PATH, "--demo", "--json"], { encoding: "utf8" })
  );
  assert.equal(demoJson.report.findings.length, 9);

  const safeSql = execFileSync(process.execPath, [CLI_PATH, "--demo", "--safe-sql"], { encoding: "utf8" });
  assert.match(safeSql, /CONCURRENTLY/i);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pg-lint-test-"));
  const badSql = path.join(tmpDir, "001_outage.sql");
  const goodSql = path.join(tmpDir, "002_safe.sql");
  try {
    fs.writeFileSync(badSql, engine.OUTAGE_SAMPLE, "utf8");
    fs.writeFileSync(goodSql, engine.SAFE_SAMPLE, "utf8");

    const blocked = spawnSync(process.execPath, [CLI_PATH, badSql, "--fail-on", "critical", "--json"], {
      encoding: "utf8"
    });
    assert.equal(blocked.status, 2, "--fail-on critical should exit with code 2 on blocking DDL");

    const cleanJson = JSON.parse(
      execFileSync(process.execPath, [CLI_PATH, goodSql, "--fail-on", "high", "--json"], { encoding: "utf8" })
    );
    assert.equal(cleanJson.report.counts.CRITICAL, 0);
    assert.equal(cleanJson.report.counts.HIGH, 0);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
