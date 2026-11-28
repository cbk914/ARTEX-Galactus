# Third-party telemetry audit

Status: preliminary source audit, 2026-11-28. No optional MCP service has been enabled or packaged.

| Component | Exact source | Mechanism and destination | Data / default | Mitigation | Verification / limitation |
|---|---|---|---|---|---|
| Slither MCP | trailofbits/slither-mcp `17755731bf7aba6e5ed4d72e116d9d394430b1e2`, `slither_mcp/metrics.py`, `METRICS.md` | `sentry_sdk.init` with a hard-coded Sentry DSN; `capture_message` on tool calls | Tool name and success/failure; enabled by default per upstream documentation | **Not integrated.** A future package must remove the Sentry code/dependency or permanently disable it and deny outbound traffic independently | Source confirmed; no network probe or package-level audit yet |
| ARTEX frontend build | local `Dockerfile` at `4db123f` | Next.js build telemetry | `NEXT_TELEMETRY_DISABLED=1` is set during build | Existing build setting retained | No packet-level build verification yet; runtime and transitive dependency audit open |
| ARTEX local context accounting | local `llmrec/`, `docs/context-telemetry.md` | Database-local LLM usage/context records | Local observability, not identified as external telemetry | Preserve | Database destination confirmed in source; full data-flow review open |
| Other reference components | Exact pins in UPSTREAM-PROVENANCE.md | Not established | Unknown | Keep disabled/not packaged | Source and dependency audit pending |

A keyword search of the local `go.mod`, `web/package.json` and `Dockerfile` found no Sentry/PostHog/Mixpanel/Amplitude dependency declaration; this is not a complete source or transitive dependency audit. No claim of zero telemetry is made.
