# Feature matrix

Decisions are provisional until source comparison and validation finish. "Existing equivalent" describes the security-branch checkout at `4db123f`.

| ID | Source @ commit | Original files | Existing equivalent | Decision | Security implications | License | Dependencies | Status | Tests | Residual limitations |
|---|---|---|---|---|---|---|---|---|---|---|
| PRO-01 | ARTEX-Pro @ `2b4fe8f` | `server/delivery_report.go` | `report/`, finding APIs; no confirmed versioned client delivery flow | ADAPT | Task/finding authorization, evidence redaction, report output validation | AGPL-3.0; file headers pending | DB migration, LLM, frontend | Investigation | None yet | Must inspect full flow and main overlap |
| PRO-02 | ARTEX-Pro local checkout @ `db0f626` | `web/src/lib/cvss-v4.ts` | Severity handling present; no deterministic CVSS v4 scorer confirmed | REIMPLEMENT | Candidate returned 9.2 Critical for a FIRST example scored 8.2 High; require broad official-reference validation and keep Base-only scope explicit | BSD-2-Clause file header and FIRST license verified; retain notices for any future implementation | No scorer selected | Direct port rejected; see CVSS-V4-REVIEW.md | Four published examples checked; no complete reference-set validation |
| PRO-03 | ARTEX-Pro @ `2b4fe8f` | Evidence quote paths pending | `evidence/` and traffic binding present | ADAPT | Bind quotes to immutable source, prevent fabricated evidence | AGPL-3.0 | Evidence store | Investigation | None yet | Semantic overlap pending |
| PRO-05 | ARTEX-Pro @ `2b4fe8f` | NOA archive paths pending | `db/task_archives*.go`, `server/task_archive*.go` | ADAPT | Archive privacy and access scoping | AGPL-3.0 | PostgreSQL | Investigation | Existing archive tests only | Main reconciliation pending |
| MO-01 | MoLeft @ `74e5e2c` | `server/browser_pool.go` | `db/browser_mcp.go`, manager browser MCP tests; no pool confirmed | ADAPT | Session limits, ownership, cleanup | AGPL-3.0 | Browser MCP | Investigation | Existing browser tests only | Resource bounds pending |
| MO-04 | MoLeft @ `74e5e2c` | SSE implementation paths pending | `mcphttp/client_sse_test.go`; main adds SSE cap | ALREADY PRESENT | Preserve request/response limits | AGPL-3.0 | MCP HTTP | Recheck after main merge | Existing SSE tests | Confirm edge cases |
| MCP-F | Foundry MCP @ `3627242` | README, server paths pending | No confirmed Foundry profile | PACKAGE AS EXTERNAL COMPONENT | Signing, transaction, RPC and secret controls | MIT | Foundry CLI, RPC | Disabled | None yet | Laboratory only |
| MCP-S | Slither MCP @ `1775573` | `slither_mcp/metrics.py`, `METRICS.md` | No confirmed Slither profile | PACKAGE AS EXTERNAL COMPONENT | Sentry telemetry on by default; deny egress | AGPL-3.0 | Slither, crytic-compile | Blocked by P0 | None yet | Dependency and network audit |
| MCP-SS | SolidityScan MCP @ `0f83c3a` | README, server paths pending | No confirmed provider | DEFER | Explicit external source transfer | MIT server; service terms separate | SolidityScan API | Disabled | None yet | Terms/data processing review |
| MCP-P | Playwright MCP @ `2337aff` | README, package paths pending | Dockerfile pins MCP 0.0.83, CLI 0.1.22, Playwright 1.64.1 | ALREADY PRESENT | Preserve browser isolation and output guards | Apache-2.0 | Node/Chromium | Reconciliation only | Existing browser tests | Runtime capabilities need check |
| MCP-A | ARTEX MCP bridge @ `beb8aa0` | README, tool paths pending | ARTEX has management API | REIMPLEMENT | Read-only scoped access; no task control | MIT | API token | Disabled | None yet | Scope/auth design pending |

No third-party source has been imported. The matrix will expand as remaining Pro/MoLeft features are inspected.
