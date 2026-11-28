# Network allowlist design

Status: no new MCP network policy has been deployed. Existing ARTEX networking remains unchanged.

The planned local MCP default is **deny outbound**. A local analysis service gets no internet route or public listener. Required loopback or internal access needs a per-service rule; external RPC, SaaS or model endpoints need a separate, explicit operator decision and a documented destination.

| Service | Default egress | Possible exception | Approval state |
|---|---|---|---|
| Slither MCP | Deny | None for local static analysis | Not integrated |
| Foundry MCP | Deny | Explicit lab RPC endpoint only | Not integrated |
| SolidityScan MCP | Deny | Provider endpoint after source-transfer approval | Not integrated |
| ARTEX MCP bridge | Deny except scoped local API | Exact ARTEX API endpoint | Not integrated |
| Playwright MCP | Governed by existing ARTEX browser isolation | Target scope only | Existing implementation; review pending |

Environment flags alone do not satisfy this policy. Validation must observe DNS and outbound packets during install, startup, calls, shutdown and restart in a disposable environment. No such full validation has passed yet.
