# pg-zero-downtime-migration-lint

![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Node.js >=18](https://img.shields.io/badge/node-%3E%3D18-brightgreen.svg)
![Dependencies: 0](https://img.shields.io/badge/dependencies-0-informational.svg)
![Network: Offline](https://img.shields.io/badge/network-offline%20local-black.svg)

Zero-dependency Node.js CLI and pure-JavaScript PostgreSQL DDL lock-risk linter. Parses migration `.sql` scripts offline to identify statements that acquire `ACCESS EXCLUSIVE`, `SHARE`, or `SHARE ROW EXCLUSIVE` table locks, trigger full table rewrites, or omit `SET lock_timeout` / `SET statement_timeout`, and generates zero-downtime PostgreSQL rewrites using `CONCURRENTLY` and `NOT VALID` validation steps.

- **Interactive Browser Linter (`$0.00 USD`):** [Local PostgreSQL Migration DDL Lock-Risk Linter](https://tools.universomaoai.com/tools/pg-migration-linter/)

## Quickstart

```bash
git clone https://github.com/maicolortz/pg-zero-downtime-migration-lint.git
cd pg-zero-downtime-migration-lint
node --test

# Lint bundled outage-prone PostgreSQL migration demo
node bin/cli.js --demo

# Emit zero-downtime rewritten PostgreSQL DDL
node bin/cli.js --demo --safe-sql

# Lint a migration file in CI (exits code 2 on CRITICAL or HIGH lock risks)
node bin/cli.js ./migrations/20261227_orders.sql --fail-on high --json
```

## Worked Output (`node bin/cli.js --demo` — `8` Statements, Worst Lock `ACCESS EXCLUSIVE`)

| Rule ID | Severity | PostgreSQL Lock Mode | Line | Lock-Risk Finding |
| :--- | :--- | :--- | ---: | :--- |
| `PG-005` | `HIGH` | `NONE` | `1` | Missing `SET lock_timeout = '2s';` and `SET statement_timeout` |
| `PG-001` | `HIGH` | `SHARE` | `2` | `CREATE INDEX` without `CONCURRENTLY` blocks writes |
| `PG-001` | `CRITICAL` | `ACCESS EXCLUSIVE` | `4` | `DROP INDEX` without `CONCURRENTLY` blocks reads & writes |
| `PG-002` | `CRITICAL` | `ACCESS EXCLUSIVE` | `6` | `ADD COLUMN ... NOT NULL` with volatile `DEFAULT` rewrites table |
| `PG-003` | `CRITICAL` | `ACCESS EXCLUSIVE` | `8` | `ALTER COLUMN TYPE` rewrites entire table under lock |
| `PG-004` | `HIGH` | `SHARE ROW EXCLUSIVE` | `10` | `ADD CONSTRAINT FOREIGN KEY` without `NOT VALID` |
| `PG-004` | `HIGH` | `ACCESS EXCLUSIVE` | `12` | `ADD CONSTRAINT CHECK` without `NOT VALID` scans table |
| `PG-007` | `HIGH` | `ACCESS EXCLUSIVE` | `14` | `SET NOT NULL` without prior validated `CHECK` constraint |
| `PG-006` | `CRITICAL` | `ACCESS EXCLUSIVE` | `16` | `VACUUM FULL` rewrites entire table under exclusive lock |

- Summary: `9` findings (`CRITICAL=4`, `HIGH=5`, `blocksReads=true`, `blocksWrites=true`, `hasRewrite=true`) on outage sample; `0` CRITICAL/HIGH on zero-downtime safe sample.

## Programmatic Node.js API

```javascript
const pgLint = require("./src/index.js");

const report = pgLint.analyze(pgLint.OUTAGE_SAMPLE);
console.log({ worstLock: report.worstLock, counts: report.counts });
```

## Browser Tool & Offline Pack (Explicit USD)

| Edition | Pricing (One-Time USD) | Included Capabilities |
| :--- | :--- | :--- |
| **MIT Open-Source CLI (`this repo`)** | `$0.00 USD` | Lock-mode DDL analyzer (`PG-001`–`PG-007`), safe SQL rewriter, JSON output, `--fail-on` CI gate |
| **Local Browser Linter** | `$0.00 USD` | Visual lock-compatibility matrix and side-by-side safe SQL diff (`connect-src 'none'`) |
| **Offline DBA / CI Pack** | `$29.00 USD` – `$79.00 USD` | Flyway/Prisma/Liquibase/Alembic CI gate wrappers, lock-timeout runbooks, and team policy templates |

- Launch the browser linter or inspect Offline Packs: [https://tools.universomaoai.com/tools/pg-migration-linter/](https://tools.universomaoai.com/tools/pg-migration-linter/)

## License

MIT License. See [LICENSE](./LICENSE).
