# CVSS v4.0 Base scorer review

Status: candidate rejected for direct port, 2026-11-28. No scorer has been added to ARTEX-Galactus.

The local ARTEX-Pro checkout at `db0f6261e1b0d78e8c0876c3b84c8adcc1c3aa2b` contains `web/src/lib/cvss-v4.ts`. Its file header identifies FIRST.ORG, Red Hat and contributors and declares BSD-2-Clause. The FIRST reference calculator [license](https://github.com/FIRSTdotorg/cvss-v4-calculator/blob/main/LICENSE) permits redistribution with its copyright, conditions and disclaimer retained. The exact reference license text is retained in `licenses/FIRST-CVSS-BSD-2-Clause.txt`; ARTEX-Pro's separate `web/LICENSE` does not establish the licensing of this file. The candidate was copied temporarily for local validation, then removed when it failed a published score. No third-party scorer source remains in the integration tree.

| FIRST [published Base example](https://www.first.org/cvss/v4.0/examples) | Expected | ARTEX-Pro candidate |
|---|---:|---:|
| `CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` | 8.2 (High) | 9.2 (Critical) |
| `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:H/VA:N/SC:H/SI:H/SA:H` | 9.3 | 9.3 |
| `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:L` | 8.7 | 8.7 |
| `CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` | 8.5 | 8.5 |

The discrepancy is a direct observation from Node 24.21.0 running the candidate's exported `scoreCVSS4Base` function with TypeScript stripping. The other three matching examples do not establish correctness. FIRST's [calculator validation guidance](https://www.first.org/cvss/v4.0/faq) points to its broad reference set, including negative vectors. Before PRO-02 can be integrated, compare a corrected local implementation with that reference set, reject invalid vectors, preserve score and vector together, and run the check offline in CI. Keep Base scoring separate from Threat and Environmental scoring. A human-edited severity must not be silently overwritten by a derived score.
