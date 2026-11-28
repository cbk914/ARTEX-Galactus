# Implementation state

Updated: 2026-11-28. Branch: `codex/galactus-integration` at merge commit `423db1c4c95f9e939c413d9797f34bf9a211184d` (security baseline `4db123f`).

| Work item | Priority | State | Dependencies | Evidence / test result | Next action |
|---|---|---|---|---|---|
| G-001 baseline/provenance | P0 | In progress | None | Fork renamed; exact reference pins and licenses recorded; merge-tree found three conflicts | Complete feature inventory and validate merge |
| Fork main reconciliation | P0 | Merged locally; validation incomplete | G-001 | Main and security branch each 122 commits ahead of merge base. Security migrations remain 15–17; chat bridges moved to 18. Go compiles; disposable PostgreSQL `go test ./db` passed before the new lineage regression; the focused alternate-lineage regression now passes. Frontend syntax check passed, full build blocked by offline npm cache. | Review merged functionality and security; design conversion for main-lineage databases |
| G-026 telemetry/privacy | P0 | Blocked from enablement | License and source audit | Slither MCP `METRICS.md` confirms opt-out Sentry events; no integration installed | Audit dependencies, remove telemetry in packaged source, prove network denial |
| G-002 license/SBOM | P0 | In progress | Pins | Root license checks; existing source-only CycloneDX SBOM found at `docs/security/sbom/source-2026-11-27.cdx.json`; merged go.mod reclassifies brotli as direct without changing its version, so SBOM metadata needs refresh | File/dependency audit and SBOM |
| ARTEX-001 / ARTEX-005 | P0 | Open in security backlog | Existing remediation branch | `docs/security/REGRESSION-MATRIX.md` | Complete without weakening isolation |
| Reporting, browser, MCP ports | Later | Not started | G-001, G-002, G-026, reconciliation | Pro and MoLeft targeted source files inspected | Select and implement focused feature |

Baseline test: offline disposable Go container `go test ./...` failed. The agent package's root identity tests could not `chown` because the test container lacked CHOWN capability. The server package also failed in root executor, task-directory and isolation self-tests. Repeating agent/server with CHOWN restored the agent tests, while server root tests still failed under restricted capabilities; the JSON run listed 27 failing server test/subtest entries. The remaining six server failures were caused by the Go test binary being inaccessible to the isolated executor UID; all six passed when run from a world-executable binary path. Other packages observed passing include archive store, DB, egress, evidence, MCP HTTP, network policy, report, sandbox broker and traffic. This is a constrained-container baseline, not a clean suite.

Merge validation: disposable offline image compiled all Go packages. Without PostgreSQL, all packages except six server isolation self-tests passed; those six passed from an executable binary path. With disposable PostgreSQL, `go test ./db` passed (60.6 s). The new synthetic main-migration-15 refusal test passed separately. A TypeScript syntax check of the resolved transcript passed. Full frontend build did not run: offline `npm ci` failed and a temporary node_modules junction was denied by the network volume; no link remained.

Operational state: `artex-artex-1` and `artex-postgres-1` were running; named data/keys/skills/pgdata volumes were not changed. Database schema migration 14 was read-only checked. Source migrations reach 18 after the local merge. No operational change, deployment, remote push or PR was made.

Residual: runtime version, frontend baseline, full license/telemetry dependency audit, main-lineage conversion, full frontend build and further tests remain. Never infer completion from these notes.
