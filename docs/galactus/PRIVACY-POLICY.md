# Privacy policy for the planned distribution

Status: design policy; implementation and verification are incomplete.

- Keep campaign data, findings, traffic, credentials, local logs and model accounting on operator-controlled storage unless an operator explicitly authorizes a documented data flow.
- Optional MCP services are disabled until their source, dependencies, telemetry behavior and network policy pass review.
- Local Slither analysis must not send tool usage or diagnostics to the upstream Sentry project.
- SolidityScan and other external providers may receive source only after an explicit operator decision, with scope and retention terms reviewed.
- Preserve local security events, audit trails, LLM recording, browser resource monitoring and evidence provenance.
- Do not claim confidential deployment suitability until source inspection, dependency review and network-level verification pass.
