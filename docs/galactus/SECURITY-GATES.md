# Security gates

Current state: **optional integrations disabled / not packaged**.

1. Maintain ARTEX-001 and ARTEX-005 remediation and all current isolation controls during reconciliation.
2. Review exact source and dependency licenses before copying code. Keep copyright and required notices.
3. Verify no unsolicited telemetry in code, startup scripts, dependencies and containers. Slither MCP at pin `17755731` uses Sentry telemetry enabled by default; its `slither_mcp/metrics.py` defines a Sentry DSN and sends tool-call events. It must be removed or permanently disabled in any packaged derivative, and network egress must independently block the destination.
4. Default-deny outbound networking for local MCP services. Allow explicit operator-approved destinations only for required functions; do not expose local service ports.
5. Keep Foundry transaction/signing/deployment functions disabled outside an authorized, disposable lab. Never pass private keys through MCP tool arguments or logs.
6. Keep SolidityScan disabled unless the operator authorizes source transfer to the provider. Its MIT server license does not authorize service access or source upload.
7. Restrict any ARTEX MCP bridge to read-only, scoped operations; no task creation or control from the reference implementation by default.
8. Run source and network-level regression checks in disposable environments before enabling any integration.
9. Review database migration, backup, and rollback paths before operational upgrade. Runtime schema 14 is behind source 17.

Gate evidence and outcomes belong in IMPLEMENTATION-STATE.md. No gate is marked passed by a design note alone.
