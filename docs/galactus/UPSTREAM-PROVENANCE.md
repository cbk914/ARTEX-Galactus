# Upstream provenance

Snapshot reviewed on 2026-11-28. Exact repository pins:

| Repository | Commit | Repository-level license | Role |
|---|---|---|---|
| cbk914/ARTEX-Galactus | `10fb8d389d4bc977874f81527dc80bc491ad89e1` (main) | AGPL-3.0 | Authoritative fork main |
| BaaRai/ARTEX | `537a79941f1e4dbf35ebc1622ead2305861d269b` | AGPL-3.0 | Original upstream |
| wpsec/ARTEX-Pro | `2b4fe8f7865d6fc7f50c1965023c5ee534000ab8` | AGPL-3.0 | Selective reporting reference |
| MoLeft/ARTEX | `74e5e2c04542837695ade75491593d55bb8c49c8` | AGPL-3.0 | Browser/session reference |
| PraneshASP/foundry-mcp-server | `3627242fa6c4dfff65322224bf6cdd29f42a92aa` | MIT | Optional local-lab reference |
| brasalabs6/artex-mcp | `beb8aa09fb710a780fb474fc45a7701dee1fbb9a` | MIT | Read-only bridge reference |
| Credshields/solidityscan-mcp-server | `0f83c3a4145f00ba042615184f596620a4740987` | MIT | External-provider reference |
| trailofbits/slither-mcp | `17755731bf7aba6e5ed4d72e116d9d394430b1e2` | AGPL-3.0 | Local static-analysis reference |
| microsoft/playwright-mcp | `2337aff0213d28db41d3e3daf48cee19b3d0bd82` | Apache-2.0 | Existing integration reference |

These classifications were checked against root LICENSE files at the pins (Credshields uses LICENSE.md). They do not establish per-file or transitive dependency obligations. ARTEX-Pro's web/LICENSE is MIT but its scope is undetermined. Its NOTICE.md and THIRD_PARTY_NOTICES.md need component-level review before code import.

The local integration branch starts from `4db123ff36aa0325b05fd333c98f74d892db5f93`. No files from these reference repositories have been copied into it.

## Additional local reference checkout

The existing `X:\Github\ARTEX-Pro` checkout is clean at `db0f6261e1b0d78e8c0876c3b84c8adcc1c3aa2b` (2026-11-26). The earlier comparison pin `2b4fe8f7865d6fc7f50c1965023c5ee534000ab8` is not present in that checkout, so their ancestry and feature delta were not verified here. This is a second exact local snapshot, not proof of the current GitHub head. Its `server/delivery_report.go`, `db/finding_delivery_reports.go` and `web/src/lib/cvss-v4.ts` exist; the ARTEX-Galactus integration tree has no equivalent delivery-report route or deterministic CVSS v4 scorer confirmed by the targeted path and symbol search. No source was imported.
