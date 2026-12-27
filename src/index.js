/* L2D-04: Local PostgreSQL Migration DDL Lock-Risk Linter
 * Pure-JS SQL DDL analyzer. Zero network calls (connect-src 'none').
 * Detects exact Postgres lock modes, reads/writes blocking matrix,
 * generates zero-downtime safe rewrite SQL, JSON report & printable DBA sign-off.
 */
(function (root) {
  "use strict";

  var TOOL_VERSION = "1.0.0";

  var RULES = [
    {
      id: "PG-001",
      severity: "HIGH",
      title: "CREATE / DROP INDEX without CONCURRENTLY",
      penalty: 16,
      rationale: "Standard CREATE INDEX acquires SHARE (blocks writes); DROP INDEX acquires ACCESS EXCLUSIVE (blocks reads and writes). Use CONCURRENTLY outside a transaction block."
    },
    {
      id: "PG-002",
      severity: "CRITICAL",
      title: "ADD COLUMN ... NOT NULL without safe default",
      penalty: 22,
      rationale: "Adding a NOT NULL column without a default or with a volatile default (e.g., now(), gen_random_uuid(), random()) forces an error or full table rewrite under ACCESS EXCLUSIVE."
    },
    {
      id: "PG-003",
      severity: "CRITICAL",
      title: "ALTER COLUMN ... TYPE table rewrite",
      penalty: 24,
      rationale: "Changing column data types rewrites the entire table heap and rebuilds dependent indexes while holding ACCESS EXCLUSIVE."
    },
    {
      id: "PG-004",
      severity: "HIGH",
      title: "ADD CONSTRAINT (FK / CHECK) without NOT VALID",
      penalty: 16,
      rationale: "Validating constraints inline scans the entire table under ACCESS EXCLUSIVE (CHECK) or SHARE ROW EXCLUSIVE (FOREIGN KEY)."
    },
    {
      id: "PG-005",
      severity: "HIGH",
      title: "Missing SET lock_timeout / SET statement_timeout",
      penalty: 14,
      rationale: "Unbounded lock waits cause queue pileups: every subsequent SELECT/UPDATE waits behind a queued ACCESS EXCLUSIVE DDL request."
    },
    {
      id: "PG-006",
      severity: "CRITICAL",
      title: "VACUUM FULL / CLUSTER / TRUNCATE production hazard",
      penalty: 26,
      rationale: "These statements hold ACCESS EXCLUSIVE for the full operation, stalling traffic (and TRUNCATE irreversibly removes all rows)."
    },
    {
      id: "PG-007",
      severity: "HIGH",
      title: "SET NOT NULL without prior CHECK (... IS NOT NULL) NOT VALID",
      penalty: 16,
      rationale: "On Postgres 12+, skipping the pre-validated CHECK constraint forces a full table scan under ACCESS EXCLUSIVE."
    }
  ];

  var RULE_MAP = {};
  RULES.forEach(function (r) { RULE_MAP[r.id] = r; });

  var VOLATILE_DEFAULT_RE = /\b(now\s*\(|clock_timestamp\s*\(|statement_timestamp\s*\(|timeofday\s*\(|random\s*\(|gen_random_uuid\s*\(|uuid_generate_v[14]\s*\(|nextval\s*\(|md5\s*\()/i;

  var OUTAGE_SAMPLE = [
    "-- Production migration causing lock-queue outage risk",
    "CREATE INDEX idx_orders_customer_created ON orders (customer_id, created_at);",
    "",
    "DROP INDEX idx_orders_legacy_lookup;",
    "",
    "ALTER TABLE orders ADD COLUMN tenant_uuid uuid NOT NULL DEFAULT gen_random_uuid();",
    "",
    "ALTER TABLE orders ALTER COLUMN amount_cents TYPE bigint;",
    "",
    "ALTER TABLE orders ADD CONSTRAINT fk_orders_account FOREIGN KEY (account_id) REFERENCES accounts(id);",
    "",
    "ALTER TABLE orders ADD CONSTRAINT chk_orders_positive CHECK (amount_cents >= 0);",
    "",
    "ALTER TABLE orders ALTER COLUMN billing_email SET NOT NULL;",
    "",
    "VACUUM FULL orders;"
  ].join("\n");

  var SAFE_SAMPLE = [
    "-- Zero-downtime PostgreSQL 12+ migration pattern",
    "-- Run index statements outside explicit BEGIN/COMMIT transactions.",
    "SET lock_timeout = '2s';",
    "SET statement_timeout = '30s';",
    "",
    "CREATE INDEX CONCURRENTLY idx_orders_customer_created ON orders (customer_id, created_at);",
    "",
    "DROP INDEX CONCURRENTLY IF EXISTS idx_orders_legacy_lookup;",
    "",
    "ALTER TABLE orders ADD COLUMN tenant_uuid uuid;",
    "",
    "ALTER TABLE orders ADD CONSTRAINT fk_orders_account FOREIGN KEY (account_id) REFERENCES accounts(id) NOT VALID;",
    "ALTER TABLE orders VALIDATE CONSTRAINT fk_orders_account;",
    "",
    "ALTER TABLE orders ADD CONSTRAINT chk_orders_positive CHECK (amount_cents >= 0) NOT VALID;",
    "ALTER TABLE orders VALIDATE CONSTRAINT chk_orders_positive;",
    "",
    "ALTER TABLE orders ADD CONSTRAINT chk_orders_billing_email_nn CHECK (billing_email IS NOT NULL) NOT VALID;",
    "ALTER TABLE orders VALIDATE CONSTRAINT chk_orders_billing_email_nn;",
    "ALTER TABLE orders ALTER COLUMN billing_email SET NOT NULL;",
    "ALTER TABLE orders DROP CONSTRAINT chk_orders_billing_email_nn;"
  ].join("\n");

  var LOCK_RANK = {
    "NONE": 0,
    "ROW SHARE": 1,
    "SHARE UPDATE EXCLUSIVE": 2,
    "SHARE": 3,
    "SHARE ROW EXCLUSIVE": 4,
    "ACCESS EXCLUSIVE": 5
  };

  function splitStatements(sql) {
    var src = String(sql || "").replace(/\r\n?/g, "\n");
    var stmts = [];
    var buf = "";
    var cleanBuf = "";
    var line = 1;
    var stmtStartLine = 0;
    var i = 0;
    var inSingle = false;
    var inDouble = false;
    var inLineComment = false;
    var inBlockComment = false;
    var dollarTag = null;

    function flush() {
      var trimmedClean = cleanBuf.trim();
      var trimmedRaw = buf.trim();
      if (trimmedClean.length > 0) {
        stmts.push({
          index: stmts.length + 1,
          line: stmtStartLine || 1,
          raw: trimmedRaw,
          clean: trimmedClean.replace(/\s+/g, " ")
        });
      }
      buf = "";
      cleanBuf = "";
      stmtStartLine = 0;
    }

    while (i < src.length) {
      var ch = src[i];
      var next = src[i + 1] || "";

      if (inLineComment) {
        buf += ch;
        if (ch === "\n") {
          inLineComment = false;
          cleanBuf += "\n";
          line++;
        }
        i++;
        continue;
      }

      if (inBlockComment) {
        buf += ch;
        if (ch === "*" && next === "/") {
          buf += next;
          inBlockComment = false;
          cleanBuf += " ";
          i += 2;
          continue;
        }
        if (ch === "\n") {
          cleanBuf += "\n";
          line++;
        }
        i++;
        continue;
      }

      if (dollarTag) {
        if (src.slice(i, i + dollarTag.length) === dollarTag) {
          buf += dollarTag;
          cleanBuf += dollarTag;
          i += dollarTag.length;
          dollarTag = null;
          continue;
        }
        buf += ch;
        cleanBuf += ch;
        if (ch === "\n") line++;
        i++;
        continue;
      }

      if (inSingle) {
        buf += ch;
        cleanBuf += ch;
        if (ch === "'" && next === "'") {
          buf += next;
          cleanBuf += next;
          i += 2;
          continue;
        }
        if (ch === "'") inSingle = false;
        if (ch === "\n") line++;
        i++;
        continue;
      }

      if (inDouble) {
        buf += ch;
        cleanBuf += ch;
        if (ch === '"') inDouble = false;
        if (ch === "\n") line++;
        i++;
        continue;
      }

      if (ch === "-" && next === "-") {
        inLineComment = true;
        buf += "--";
        i += 2;
        continue;
      }

      if (ch === "/" && next === "*") {
        inBlockComment = true;
        buf += "/*";
        i += 2;
        continue;
      }

      if (ch === "'") {
        if (!stmtStartLine && cleanBuf.trim() === "") stmtStartLine = line;
        inSingle = true;
        buf += ch;
        cleanBuf += ch;
        i++;
        continue;
      }

      if (ch === '"') {
        if (!stmtStartLine && cleanBuf.trim() === "") stmtStartLine = line;
        inDouble = true;
        buf += ch;
        cleanBuf += ch;
        i++;
        continue;
      }

      if (ch === "$") {
        var dm = src.slice(i).match(/^(\$[A-Za-z0-9_]*\$)/);
        if (dm) {
          if (!stmtStartLine && cleanBuf.trim() === "") stmtStartLine = line;
          dollarTag = dm[1];
          buf += dollarTag;
          cleanBuf += dollarTag;
          i += dollarTag.length;
          continue;
        }
      }

      if (ch === ";") {
        flush();
        i++;
        continue;
      }

      if (!stmtStartLine && !/\s/.test(ch)) {
        stmtStartLine = line;
      }
      buf += ch;
      cleanBuf += ch;
      if (ch === "\n") line++;
      i++;
    }

    flush();
    return stmts;
  }

  function normIdent(name) {
    return String(name || "").trim().replace(/"/g, "").toLowerCase();
  }

  function analyze(sqlText) {
    var src = String(sqlText || "");
    var stmts = splitStatements(src);
    var findings = [];
    var matrix = [];
    var validatedNotNull = {};
    var hasLockTimeout = false;
    var hasStatementTimeout = false;
    var firstDdlSeen = false;
    var safeBlocks = [];
    var usesConcurrently = false;
    var inExplicitTx = false;
    var txContainsConcurrently = false;

    if (!src.trim() || stmts.length === 0) {
      return {
        statementCount: 0,
        score: 0,
        grade: "EMPTY",
        worstLock: "NONE",
        blocksReads: false,
        blocksWrites: false,
        hasRewrite: false,
        counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, SAFE: 0 },
        hasLockTimeout: false,
        hasStatementTimeout: false,
        findings: [],
        matrix: [],
        safeSql: ""
      };
    }

    stmts.forEach(function (st) {
      var s = st.clean;
      var u = s.toUpperCase();

      if (/^BEGIN\b|^START\s+TRANSACTION\b/.test(u)) {
        inExplicitTx = true;
        safeBlocks.push(s + ";");
        return;
      }
      if (/^COMMIT\b|^END\b|^ROLLBACK\b/.test(u)) {
        inExplicitTx = false;
        safeBlocks.push(s + ";");
        return;
      }

      if (/^SET\s+(LOCAL\s+)?LOCK_TIMEOUT\b/i.test(s) && !firstDdlSeen) {
        hasLockTimeout = true;
        matrix.push({
          idx: st.index, line: st.line, ruleId: "SAFE", severity: "SAFE",
          lockMode: "NONE", blocksReads: false, blocksWrites: false, tableRewrite: false,
          summary: "lock_timeout configured before DDL", sql: s
        });
        safeBlocks.push(s + ";");
        return;
      }

      if (/^SET\s+(LOCAL\s+)?STATEMENT_TIMEOUT\b/i.test(s) && !firstDdlSeen) {
        hasStatementTimeout = true;
        matrix.push({
          idx: st.index, line: st.line, ruleId: "SAFE", severity: "SAFE",
          lockMode: "NONE", blocksReads: false, blocksWrites: false, tableRewrite: false,
          summary: "statement_timeout configured before DDL", sql: s
        });
        safeBlocks.push(s + ";");
        return;
      }

      var isDdl = /^(CREATE|DROP|ALTER|VACUUM|CLUSTER|TRUNCATE|REINDEX)\b/i.test(s);
      if (isDdl) firstDdlSeen = true;

      // Track PG12+ CHECK (col IS NOT NULL) NOT VALID + VALIDATE CONSTRAINT
      var checkNnMatch = s.match(/^ALTER\s+TABLE\s+(?:ONLY\s+)?([^\s]+)\s+ADD\s+CONSTRAINT\s+([^\s]+)\s+CHECK\s*\(\s*([^\s)]+)\s+IS\s+NOT\s+NULL\s*\)\s+NOT\s+VALID\b/i);
      if (checkNnMatch) {
        var tblKey = normIdent(checkNnMatch[1]);
        var conKey = normIdent(checkNnMatch[2]);
        var colKey = normIdent(checkNnMatch[3]);
        validatedNotNull[tblKey + "::" + colKey] = { constraint: conKey, validated: false };
        matrix.push({
          idx: st.index, line: st.line, ruleId: "SAFE", severity: "SAFE",
          lockMode: "SHARE UPDATE EXCLUSIVE", blocksReads: false, blocksWrites: false, tableRewrite: false,
          summary: "Safe PG 12+ NOT VALID CHECK for " + colKey, sql: s
        });
        safeBlocks.push(s + ";");
        return;
      }

      var validateMatch = s.match(/^ALTER\s+TABLE\s+(?:ONLY\s+)?([^\s]+)\s+VALIDATE\s+CONSTRAINT\s+([^\s;]+)/i);
      if (validateMatch) {
        var vTbl = normIdent(validateMatch[1]);
        var vCon = normIdent(validateMatch[2]);
        Object.keys(validatedNotNull).forEach(function (k) {
          if (k.indexOf(vTbl + "::") === 0 && validatedNotNull[k].constraint === vCon) {
            validatedNotNull[k].validated = true;
          }
        });
        matrix.push({
          idx: st.index, line: st.line, ruleId: "SAFE", severity: "SAFE",
          lockMode: "SHARE UPDATE EXCLUSIVE", blocksReads: false, blocksWrites: false, tableRewrite: false,
          summary: "VALIDATE CONSTRAINT runs without blocking reads or writes", sql: s
        });
        safeBlocks.push(s + ";");
        return;
      }

      // PG-001: CREATE INDEX
      var createIdxMatch = s.match(/^CREATE\s+(UNIQUE\s+)?INDEX\s+(CONCURRENTLY\s+)?/i);
      if (createIdxMatch) {
        if (createIdxMatch[2]) {
          usesConcurrently = true;
          if (inExplicitTx) txContainsConcurrently = true;
          matrix.push({
            idx: st.index, line: st.line, ruleId: "SAFE", severity: "SAFE",
            lockMode: "SHARE UPDATE EXCLUSIVE", blocksReads: false, blocksWrites: false, tableRewrite: false,
            summary: "CREATE INDEX CONCURRENTLY avoids write lock", sql: s
          });
          safeBlocks.push(s + ";");
        } else {
          var rewrittenCreate = s.replace(/^CREATE\s+(UNIQUE\s+)?INDEX\s+/i, function (_m, uniq) {
            return "CREATE " + (uniq || "") + "INDEX CONCURRENTLY ";
          });
          usesConcurrently = true;
          findings.push({
            ruleId: "PG-001", severity: "HIGH", line: st.line, stmtIndex: st.index,
            lockMode: "SHARE", blocksReads: false, blocksWrites: true, tableRewrite: false,
            penalty: RULE_MAP["PG-001"].penalty,
            title: "CREATE INDEX without CONCURRENTLY blocks writes",
            snippet: s,
            remediation: "Use CREATE INDEX CONCURRENTLY outside an explicit transaction block (BEGIN/COMMIT)."
          });
          matrix.push({
            idx: st.index, line: st.line, ruleId: "PG-001", severity: "HIGH",
            lockMode: "SHARE", blocksReads: false, blocksWrites: true, tableRewrite: false,
            summary: "Blocks INSERT/UPDATE/DELETE during index build", sql: s
          });
          safeBlocks.push("-- FIXED PG-001: run outside BEGIN/COMMIT transaction\n" + rewrittenCreate + ";");
        }
        return;
      }

      // PG-001: DROP INDEX
      var dropIdxMatch = s.match(/^DROP\s+INDEX\s+(CONCURRENTLY\s+)?/i);
      if (dropIdxMatch) {
        if (dropIdxMatch[1]) {
          usesConcurrently = true;
          if (inExplicitTx) txContainsConcurrently = true;
          matrix.push({
            idx: st.index, line: st.line, ruleId: "SAFE", severity: "SAFE",
            lockMode: "SHARE UPDATE EXCLUSIVE", blocksReads: false, blocksWrites: false, tableRewrite: false,
            summary: "DROP INDEX CONCURRENTLY avoids exclusive lock", sql: s
          });
          safeBlocks.push(s + ";");
        } else {
          var rewrittenDrop = s.replace(/^DROP\s+INDEX\s+/i, "DROP INDEX CONCURRENTLY ");
          usesConcurrently = true;
          findings.push({
            ruleId: "PG-001", severity: "CRITICAL", line: st.line, stmtIndex: st.index,
            lockMode: "ACCESS EXCLUSIVE", blocksReads: true, blocksWrites: true, tableRewrite: false,
            penalty: 20,
            title: "DROP INDEX without CONCURRENTLY acquires ACCESS EXCLUSIVE",
            snippet: s,
            remediation: "Use DROP INDEX CONCURRENTLY IF EXISTS outside an explicit transaction block."
          });
          matrix.push({
            idx: st.index, line: st.line, ruleId: "PG-001", severity: "CRITICAL",
            lockMode: "ACCESS EXCLUSIVE", blocksReads: true, blocksWrites: true, tableRewrite: false,
            summary: "Blocks all reads and writes on parent table", sql: s
          });
          safeBlocks.push("-- FIXED PG-001: run outside BEGIN/COMMIT transaction\n" + rewrittenDrop + ";");
        }
        return;
      }

      // PG-006: VACUUM FULL / CLUSTER / TRUNCATE
      if (/^VACUUM\s+(\([^)]*FULL[^)]*\)|FULL)\b/i.test(s)) {
        findings.push({
          ruleId: "PG-006", severity: "CRITICAL", line: st.line, stmtIndex: st.index,
          lockMode: "ACCESS EXCLUSIVE", blocksReads: true, blocksWrites: true, tableRewrite: true,
          penalty: RULE_MAP["PG-006"].penalty,
          title: "VACUUM FULL rewrites entire table under ACCESS EXCLUSIVE",
          snippet: s,
          remediation: "Avoid VACUUM FULL in production migrations; use pg_repack or autovacuum tuning."
        });
        matrix.push({
          idx: st.index, line: st.line, ruleId: "PG-006", severity: "CRITICAL",
          lockMode: "ACCESS EXCLUSIVE", blocksReads: true, blocksWrites: true, tableRewrite: true,
          summary: "Full table rewrite blocking all traffic", sql: s
        });
        safeBlocks.push("-- REMOVED PG-006: VACUUM FULL blocks all reads/writes. Use pg_repack online instead.\n-- " + s + ";");
        return;
      }

      if (/^CLUSTER\b/i.test(s)) {
        findings.push({
          ruleId: "PG-006", severity: "CRITICAL", line: st.line, stmtIndex: st.index,
          lockMode: "ACCESS EXCLUSIVE", blocksReads: true, blocksWrites: true, tableRewrite: true,
          penalty: RULE_MAP["PG-006"].penalty,
          title: "CLUSTER rewrites table under ACCESS EXCLUSIVE",
          snippet: s,
          remediation: "Use pg_repack --order-by instead of blocking CLUSTER on live tables."
        });
        matrix.push({
          idx: st.index, line: st.line, ruleId: "PG-006", severity: "CRITICAL",
          lockMode: "ACCESS EXCLUSIVE", blocksReads: true, blocksWrites: true, tableRewrite: true,
          summary: "Full table reorder & rewrite blocking all traffic", sql: s
        });
        safeBlocks.push("-- REMOVED PG-006: CLUSTER blocks all reads/writes. Use pg_repack online.\n-- " + s + ";");
        return;
      }

      if (/^TRUNCATE\b/i.test(s)) {
        findings.push({
          ruleId: "PG-006", severity: "CRITICAL", line: st.line, stmtIndex: st.index,
          lockMode: "ACCESS EXCLUSIVE", blocksReads: true, blocksWrites: true, tableRewrite: false,
          penalty: RULE_MAP["PG-006"].penalty,
          title: "TRUNCATE acquires ACCESS EXCLUSIVE and drops all rows",
          snippet: s,
          remediation: "Avoid TRUNCATE on live tables; use batched DELETE or detach/drop expired partitions."
        });
        matrix.push({
          idx: st.index, line: st.line, ruleId: "PG-006", severity: "CRITICAL",
          lockMode: "ACCESS EXCLUSIVE", blocksReads: true, blocksWrites: true, tableRewrite: false,
          summary: "Irreversible wipe + full table lock", sql: s
        });
        safeBlocks.push("-- REVIEW PG-006: Replace TRUNCATE with batched DELETE or partition drop.\n-- " + s + ";");
        return;
      }

      // PG-002: ALTER TABLE ... ADD [COLUMN] ... NOT NULL
      var addColMatch = s.match(/^ALTER\s+TABLE\s+(?:ONLY\s+)?([^\s]+)\s+ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?([^\s]+)\s+(.+)$/i);
      if (addColMatch && !/^CONSTRAINT\b/i.test(addColMatch[2]) && /\bNOT\s+NULL\b/i.test(addColMatch[3])) {
        var acTable = addColMatch[1];
        var acCol = addColMatch[2];
        var acDef = addColMatch[3];
        var acType = acDef.replace(/\bNOT\s+NULL\b/ig, "").replace(/\bDEFAULT\b.+$/i, "").trim();
        var hasDefault = /\bDEFAULT\b/i.test(acDef);
        var defaultExpr = hasDefault ? acDef.replace(/^.*?\bDEFAULT\b/i, "").trim() : "";
        var isVolatile = hasDefault && VOLATILE_DEFAULT_RE.test(defaultExpr);
        var conName = "chk_" + normIdent(acTable).replace(/[^a-z0-9_]/g, "_") + "_" + normIdent(acCol) + "_nn";

        if (!hasDefault || isVolatile) {
          var reason = isVolatile
            ? "ADD COLUMN ... NOT NULL with volatile DEFAULT triggers full table rewrite"
            : "ADD COLUMN ... NOT NULL without DEFAULT fails or locks non-empty tables";
          findings.push({
            ruleId: "PG-002", severity: "CRITICAL", line: st.line, stmtIndex: st.index,
            lockMode: "ACCESS EXCLUSIVE", blocksReads: true, blocksWrites: true, tableRewrite: isVolatile,
            penalty: RULE_MAP["PG-002"].penalty,
            title: reason,
            snippet: s,
            remediation: "Expand as nullable first, backfill in batches, add CHECK (... IS NOT NULL) NOT VALID, validate, then SET NOT NULL."
          });
          matrix.push({
            idx: st.index, line: st.line, ruleId: "PG-002", severity: "CRITICAL",
            lockMode: "ACCESS EXCLUSIVE", blocksReads: true, blocksWrites: true, tableRewrite: isVolatile,
            summary: isVolatile ? "Volatile default rewrites every row" : "Missing default breaks/locks populated tables", sql: s
          });
          safeBlocks.push(
            "-- FIXED PG-002 (Expand -> Backfill -> Validate -> Enforce)\n" +
            "ALTER TABLE " + acTable + " ADD COLUMN " + acCol + " " + (acType || "<type>") + ";\n" +
            "-- TODO: backfill " + acTable + "." + acCol + " in batches (e.g. 5,000 rows per commit)\n" +
            "ALTER TABLE " + acTable + " ADD CONSTRAINT " + conName + " CHECK (" + acCol + " IS NOT NULL) NOT VALID;\n" +
            "ALTER TABLE " + acTable + " VALIDATE CONSTRAINT " + conName + ";\n" +
            "ALTER TABLE " + acTable + " ALTER COLUMN " + acCol + " SET NOT NULL;\n" +
            "ALTER TABLE " + acTable + " DROP CONSTRAINT " + conName + ";"
          );
          return;
        }
        // PG 11+ non-volatile constant default still warrants brief metadata lock note
        matrix.push({
          idx: st.index, line: st.line, ruleId: "SAFE", severity: "SAFE",
          lockMode: "ACCESS EXCLUSIVE", blocksReads: true, blocksWrites: true, tableRewrite: false,
          summary: "PG 11+ constant default avoids rewrite (brief metadata lock; pair with lock_timeout)", sql: s
        });
        safeBlocks.push(s + ";");
        return;
      }

      // PG-003: ALTER COLUMN ... TYPE
      var alterTypeMatch = s.match(/^ALTER\s+TABLE\s+(?:ONLY\s+)?([^\s]+)\s+ALTER\s+(?:COLUMN\s+)?([^\s]+)\s+(?:SET\s+DATA\s+)?TYPE\s+(.+)$/i);
      if (alterTypeMatch) {
        var tName = alterTypeMatch[1];
        var cName = alterTypeMatch[2];
        var newType = alterTypeMatch[3].replace(/\s+USING\s+.+$/i, "").trim();
        var tmpCol = cName + "_new";
        findings.push({
          ruleId: "PG-003", severity: "CRITICAL", line: st.line, stmtIndex: st.index,
          lockMode: "ACCESS EXCLUSIVE", blocksReads: true, blocksWrites: true, tableRewrite: true,
          penalty: RULE_MAP["PG-003"].penalty,
          title: "ALTER COLUMN TYPE rewrites entire table under ACCESS EXCLUSIVE",
          snippet: s,
          remediation: "Use expand-and-contract: add `" + tmpCol + " " + newType + "`, dual-write, backfill in batches, swap columns under lock_timeout, then drop legacy column."
        });
        matrix.push({
          idx: st.index, line: st.line, ruleId: "PG-003", severity: "CRITICAL",
          lockMode: "ACCESS EXCLUSIVE", blocksReads: true, blocksWrites: true, tableRewrite: true,
          summary: "Full heap & index rewrite blocking reads and writes", sql: s
        });
        safeBlocks.push(
          "-- FIXED PG-003 (Expand-and-Contract)\n" +
          "ALTER TABLE " + tName + " ADD COLUMN " + tmpCol + " " + newType + ";\n" +
          "-- TODO: dual-write " + cName + " -> " + tmpCol + " and backfill in batches\n" +
          "-- TODO: verify parity, then swap in a separate lock-timed deploy:\n" +
          "--   ALTER TABLE " + tName + " RENAME COLUMN " + cName + " TO " + cName + "_old;\n" +
          "--   ALTER TABLE " + tName + " RENAME COLUMN " + tmpCol + " TO " + cName + ";"
        );
        return;
      }

      // PG-004: ADD CONSTRAINT ... FOREIGN KEY or CHECK without NOT VALID
      var addConMatch = s.match(/^ALTER\s+TABLE\s+(?:ONLY\s+)?([^\s]+)\s+ADD\s+(?:CONSTRAINT\s+([^\s]+)\s+)?(FOREIGN\s+KEY|CHECK)\b(.*)$/i);
      if (addConMatch) {
        var conTbl = addConMatch[1];
        var conId = addConMatch[2] || ("c_" + normIdent(conTbl) + "_" + st.index);
        var conType = addConMatch[3].toUpperCase().replace(/\s+/g, " ");
        var hasNotValid = /\bNOT\s+VALID\s*$/i.test(s);
        if (hasNotValid) {
          matrix.push({
            idx: st.index, line: st.line, ruleId: "SAFE", severity: "SAFE",
            lockMode: conType === "FOREIGN KEY" ? "SHARE ROW EXCLUSIVE" : "ACCESS EXCLUSIVE",
            blocksReads: conType !== "FOREIGN KEY", blocksWrites: true, tableRewrite: false,
            summary: conType + " NOT VALID skips full table scan (brief metadata lock)", sql: s
          });
          safeBlocks.push(s + ";");
        } else {
          var isFk = conType === "FOREIGN KEY";
          var lockMode = isFk ? "SHARE ROW EXCLUSIVE" : "ACCESS EXCLUSIVE";
          findings.push({
            ruleId: "PG-004", severity: "HIGH", line: st.line, stmtIndex: st.index,
            lockMode: lockMode, blocksReads: !isFk, blocksWrites: true, tableRewrite: false,
            penalty: RULE_MAP["PG-004"].penalty,
            title: "ADD CONSTRAINT " + conType + " without NOT VALID scans table under " + lockMode,
            snippet: s,
            remediation: "Split into `ADD CONSTRAINT ... NOT VALID;` followed by `ALTER TABLE " + conTbl + " VALIDATE CONSTRAINT " + conId + ";`."
          });
          matrix.push({
            idx: st.index, line: st.line, ruleId: "PG-004", severity: "HIGH",
            lockMode: lockMode, blocksReads: !isFk, blocksWrites: true, tableRewrite: false,
            summary: "Full table validation scan during DDL lock", sql: s
          });
          safeBlocks.push(
            "-- FIXED PG-004 (two-step NOT VALID + VALIDATE CONSTRAINT)\n" +
            s + " NOT VALID;\n" +
            "ALTER TABLE " + conTbl + " VALIDATE CONSTRAINT " + conId + ";"
          );
        }
        return;
      }

      // PG-007: SET NOT NULL without prior CHECK (col IS NOT NULL) NOT VALID + VALIDATE
      var setNnMatch = s.match(/^ALTER\s+TABLE\s+(?:ONLY\s+)?([^\s]+)\s+ALTER\s+(?:COLUMN\s+)?([^\s]+)\s+SET\s+NOT\s+NULL\b/i);
      if (setNnMatch) {
        var nnTbl = setNnMatch[1];
        var nnCol = setNnMatch[2];
        var key = normIdent(nnTbl) + "::" + normIdent(nnCol);
        var preCheck = validatedNotNull[key];
        if (preCheck && preCheck.validated) {
          matrix.push({
            idx: st.index, line: st.line, ruleId: "SAFE", severity: "SAFE",
            lockMode: "ACCESS EXCLUSIVE", blocksReads: true, blocksWrites: true, tableRewrite: false,
            summary: "SET NOT NULL skips scan using pre-validated CHECK constraint (PG 12+)", sql: s
          });
          safeBlocks.push(s + ";");
        } else {
          var nnCon = "chk_" + normIdent(nnTbl).replace(/[^a-z0-9_]/g, "_") + "_" + normIdent(nnCol) + "_nn";
          findings.push({
            ruleId: "PG-007", severity: "HIGH", line: st.line, stmtIndex: st.index,
            lockMode: "ACCESS EXCLUSIVE", blocksReads: true, blocksWrites: true, tableRewrite: false,
            penalty: RULE_MAP["PG-007"].penalty,
            title: "SET NOT NULL without prior validated CHECK (col IS NOT NULL) constraint",
            snippet: s,
            remediation: "On PG 12+, add `CHECK (" + nnCol + " IS NOT NULL) NOT VALID`, validate it online, run `SET NOT NULL`, then drop the helper CHECK."
          });
          matrix.push({
            idx: st.index, line: st.line, ruleId: "PG-007", severity: "HIGH",
            lockMode: "ACCESS EXCLUSIVE", blocksReads: true, blocksWrites: true, tableRewrite: false,
            summary: "Full table scan under ACCESS EXCLUSIVE", sql: s
          });
          safeBlocks.push(
            "-- FIXED PG-007 (PG 12+ metadata-only SET NOT NULL)\n" +
            "ALTER TABLE " + nnTbl + " ADD CONSTRAINT " + nnCon + " CHECK (" + nnCol + " IS NOT NULL) NOT VALID;\n" +
            "ALTER TABLE " + nnTbl + " VALIDATE CONSTRAINT " + nnCon + ";\n" +
            "ALTER TABLE " + nnTbl + " ALTER COLUMN " + nnCol + " SET NOT NULL;\n" +
            "ALTER TABLE " + nnTbl + " DROP CONSTRAINT " + nnCon + ";"
          );
        }
        return;
      }

      // Default passthrough
      matrix.push({
        idx: st.index, line: st.line, ruleId: "INFO", severity: "SAFE",
        lockMode: isDdl ? "SHARE UPDATE EXCLUSIVE" : "NONE",
        blocksReads: false, blocksWrites: false, tableRewrite: false,
        summary: "No high-risk lock pattern matched", sql: s
      });
      safeBlocks.push(s + ";");
    });

    // PG-005: Missing lock_timeout / statement_timeout
    if (firstDdlSeen && (!hasLockTimeout || !hasStatementTimeout)) {
      var missing = [];
      if (!hasLockTimeout) missing.push("SET lock_timeout = '2s';");
      if (!hasStatementTimeout) missing.push("SET statement_timeout = '30s';");
      findings.unshift({
        ruleId: "PG-005", severity: "HIGH", line: 1, stmtIndex: 0,
        lockMode: "NONE", blocksReads: false, blocksWrites: false, tableRewrite: false,
        penalty: RULE_MAP["PG-005"].penalty,
        title: "Missing " + missing.join(" and ") + " before DDL",
        snippet: missing.join(" "),
        remediation: "Prepend `SET lock_timeout = '2s';` and `SET statement_timeout = '30s';` so blocked DDL fails fast instead of piling up live queries."
      });
    }

    if (txContainsConcurrently) {
      findings.push({
        ruleId: "PG-001", severity: "HIGH", line: 1, stmtIndex: 0,
        lockMode: "NONE", blocksReads: false, blocksWrites: false, tableRewrite: false,
        penalty: 12,
        title: "CONCURRENTLY used inside explicit transaction block",
        snippet: "BEGIN; ... CONCURRENTLY ... COMMIT;",
        remediation: "PostgreSQL rejects CREATE/DROP INDEX CONCURRENTLY inside a transaction block. Run it in autocommit mode."
      });
    }

    // Build final Safe Rewrite SQL
    var header = [
      "-- Generated by L2D-04 Local PostgreSQL Migration DDL Lock-Risk Linter",
      "-- Review statements carefully in staging before running against production."
    ];
    if (usesConcurrently) {
      header.push("-- NOTE: CREATE/DROP INDEX CONCURRENTLY cannot execute inside an explicit BEGIN/COMMIT block.");
    }
    var prependTimeouts = [];
    if (!hasLockTimeout) prependTimeouts.push("SET lock_timeout = '2s';");
    if (!hasStatementTimeout) prependTimeouts.push("SET statement_timeout = '30s';");

    var safeSql = header.join("\n") + "\n" +
      (prependTimeouts.length ? prependTimeouts.join("\n") + "\n\n" : "\n") +
      safeBlocks.join("\n\n") + "\n";

    var worstLock = "NONE";
    var blocksReads = false;
    var blocksWrites = false;
    var hasRewrite = false;
    matrix.forEach(function (m) {
      if ((LOCK_RANK[m.lockMode] || 0) > (LOCK_RANK[worstLock] || 0)) worstLock = m.lockMode;
      if (m.blocksReads) blocksReads = true;
      if (m.blocksWrites) blocksWrites = true;
      if (m.tableRewrite) hasRewrite = true;
    });

    var counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, SAFE: 0 };
    findings.forEach(function (f) {
      if (counts[f.severity] !== undefined) counts[f.severity]++;
    });
    matrix.forEach(function (m) {
      if (m.severity === "SAFE") counts.SAFE++;
    });

    var penaltySum = 0;
    findings.forEach(function (f) { penaltySum += f.penalty; });
    var score = Math.max(0, Math.min(100, 100 - penaltySum));

    var grade = "SAFE PATTERN";
    if (counts.CRITICAL > 0) grade = "OUTAGE RISK";
    else if (counts.HIGH > 0) grade = "HIGH LOCK RISK";
    else if (counts.MEDIUM > 0) grade = "CAUTION";

    return {
      statementCount: stmts.length,
      score: score,
      grade: grade,
      worstLock: worstLock,
      blocksReads: blocksReads,
      blocksWrites: blocksWrites,
      hasRewrite: hasRewrite,
      counts: counts,
      hasLockTimeout: hasLockTimeout,
      hasStatementTimeout: hasStatementTimeout,
      findings: findings,
      matrix: matrix,
      safeSql: safeSql
    };
  }

  function computeHashHex(text, cb) {
    if (typeof crypto !== "undefined" && crypto.subtle && typeof TextEncoder !== "undefined") {
      try {
        crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)).then(function (buf) {
          var bytes = new Uint8Array(buf);
          var hex = "";
          for (var i = 0; i < bytes.length; i++) hex += bytes[i].toString(16).padStart(2, "0");
          cb(hex);
        }, function () { cb(fallbackDigest(text)); });
        return;
      } catch (_e) { /* ignore */ }
    }
    cb(fallbackDigest(text));
  }

  function fallbackDigest(str) {
    var h1 = 0xdeadbeef ^ str.length;
    var h2 = 0x41c6ce57 ^ str.length;
    for (var i = 0; i < str.length; i++) {
      var ch = str.charCodeAt(i);
      h1 = Math.imul(h1 ^ ch, 2654435761);
      h2 = Math.imul(h2 ^ ch, 1597334677);
    }
    return (h2 >>> 0).toString(16).padStart(8, "0") + (h1 >>> 0).toString(16).padStart(8, "0") + "-local-fnv";
  }

  var api = {
    TOOL_VERSION: TOOL_VERSION,
    RULES: RULES,
    OUTAGE_SAMPLE: OUTAGE_SAMPLE,
    SAFE_SAMPLE: SAFE_SAMPLE,
    analyze: analyze
  };

  root.PGLinter = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;

})(typeof globalThis !== "undefined" ? globalThis : this);
