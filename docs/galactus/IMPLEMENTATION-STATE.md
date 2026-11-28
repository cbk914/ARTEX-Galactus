# Implementation state

Updated: 2026-11-28. Branch: `codex/galactus-integration` at security baseline `4db123ff36aa0325b05fd333c98f74d892db5f93`.

| Work item | Priority | State | Dependencies | Evidence / test result | Next action |
|---|---|---|---|---|---|
| G-001 baseline/provenance | P0 | In progress | None | Fork renamed; exact reference pins and licenses recorded; merge-tree found three conflicts | Complete inventory and make local commit |
| Fork main reconciliation | P0 | Pending | G-001 | Main and security branch each 122 commits ahead of merge base; trial merge aborted after discovering incompatible migration 15 identities | Design an upgrade path for both migration-15 lineages, then resolve three content conflicts and run tests |
| G-026 telemetry/privacy | P0 | Blocked from enablement | License and source audit | Slither MCP `METRICS.md` confirms opt-out Sentry events; no integration installed | Audit dependencies, remove telemetry in packaged source, prove network denial |
| G-002 license/SBOM | P0 | In progress | Pins | Root license checks; existing source-only CycloneDX SBOM found at `docs/security/sbom/source-2026-11-27.cdx.json` | File/dependency audit and SBOM |
| ARTEX-001 / ARTEX-005 | P0 | Open in security backlog | Existing remediation branch | `docs/security/REGRESSION-MATRIX.md` | Complete without weakening isolation |
| Reporting, browser, MCP ports | Later | Not started | G-001, G-002, G-026, reconciliation | Pro and MoLeft targeted source files inspected | Select and implement focused feature |

Baseline test: offline disposable Go container `go test ./...` failed. The agent package's root identity tests could not `chown` because the test container lacked CHOWN capability. The server package also failed in root executor, task-directory and isolation self-tests. Repeating agent/server with CHOWN restored the agent tests, while server root tests still failed under restricted capabilities; the JSON run listed 27 failing server test/subtest entries. The exact capability or kernel prerequisite remains to be isolated. Other packages observed passing include archive store, DB, egress, evidence, MCP HTTP, network policy, report, sandbox broker and traffic. This is a constrained-container baseline, not a clean suite.

Operational state: `artex-artex-1` and `artex-postgres-1` were running; named data/keys/skills/pgdata volumes were not changed. Database schema migration 14 was read-only checked. Source migrations reach 17. No operational change, deployment, remote push or PR was made.

Residual: runtime version, frontend baseline, full license/telemetry dependency audit, migration-lineage reconciliation and tests remain. Never infer completion from these notes.
