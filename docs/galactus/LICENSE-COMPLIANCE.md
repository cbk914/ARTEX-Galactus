# License compliance state

Status: repository-level review only; no third-party source imported.

ARTEX-Galactus remains AGPL-3.0. Root LICENSE files at the exact commits in UPSTREAM-PROVENANCE.md were checked: ARTEX upstream/fork, ARTEX-Pro, MoLeft and Slither MCP are AGPL-3.0; Foundry MCP, ARTEX MCP bridge and SolidityScan MCP are MIT; Playwright MCP is Apache-2.0. This does not settle individual file coverage or transitive distribution obligations.

ARTEX-Pro's `NOTICE.md` references a `web/LICENSE` with MIT text, but the affected files are not established. Its `THIRD_PARTY_NOTICES.md` includes additional component notices. Do not copy or relicense those files until scope and attribution are reviewed.

An existing source-only CycloneDX 1.7 SBOM at `docs/security/sbom/source-2026-11-27.cdx.json` records 472 components according to `docs/security/DEPENDENCY-AUDIT.md`; it does not cover container images or OS packages, and the local merge moves brotli v1.2.7 from indirect to direct in `go.mod` without changing its version; the component inventory remains a useful baseline, but refresh the SBOM metadata before release. Do not duplicate this existing artifact.  Before shipping an optional component: identify every copied file and modification, preserve copyright and MIT/Apache notices, inspect dependency/image/font/icon/wordlist licenses, assess commercial-service terms separately, generate a machine-readable SBOM, and verify reproducible build inputs. These gates are open.

At the local ARTEX-Pro checkout `db0f6261e1b0d78e8c0876c3b84c8adcc1c3aa2b`, `web/src/lib/cvss-v4.ts` carries a BSD-2-Clause SPDX header and credits FIRST.ORG, Red Hat and contributors. Its lookup-table comment points to the FIRST calculator. Repository-level AGPL classification does not settle this file's license or the table's provenance. Do not copy it until its exact source, notices and distribution obligations are reviewed.
