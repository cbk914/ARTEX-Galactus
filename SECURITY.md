# Security Policy

## Supported Versions

ARTEX is an autonomous penetration-testing tool. Security fixes are provided only for the latest official release line. The `main` branch is not considered a stable release and may change at any time.

Only the latest release line receives security fixes. Older releases do not receive fixes; please upgrade to the latest release.

Notes:
- Please upgrade to the latest release before reporting a vulnerability.
- Forks, custom builds from arbitrary commits, and modified versions are not covered by official support.

## Reporting a Vulnerability

**Do not open a public issue for a security vulnerability.**

Sign in to GitHub and use the [private vulnerability report form](https://github.com/cbk914/ARTEX-Galactus/security/advisories/new) of this fork. A vulnerability that also affects upstream ARTEX can be reported to upstream through [its form](https://github.com/BaaRai/ARTEX/security/advisories/new) <!-- fork-links: upstream -->. You can also reach the form from the repository's **Security and quality** tab under **Advisories** → **Report a vulnerability**. These forms are the only reporting channels.

Please include:
- A description of the vulnerability and its expected impact.
- The ARTEX version and/or commit hash.
- Runtime environment (OS, Docker/local, PostgreSQL, LLM provider, etc.).
- Minimal reproduction steps (PoC).
- Logs, screenshots, or sample traffic with **sensitive data removed**.
- Suggested remediation, if available.

**Do not send** real third-party data, credentials, tokens, customer data, or unredacted sensitive content.

## Scope and Authorized Testing

ARTEX is an offensive-security tool. Test only against:
- Your own ARTEX deployment in a lab or local environment;
- Systems you own;
- Targets explicitly authorized in writing (bug bounty, pentest contract, etc.).

Testing, scanning, or exploiting third-party systems without explicit authorization is strictly prohibited. Reports that violate this principle may be closed without action.

## Trusted Inputs and Scope Enforcement

ARTEX treats the `scope_distance` field in `ingest_bbot` output (`output.json`) as the scanner's own classification. An asset event marked `0` is passed to `insert_assets`; that classification is not operator authorization to execute against the target.

The asset-insertion boundary is `insert_assets`, which runs every candidate through `EvaluateAssetGate`: block rules always apply, and a task allow-list is enforced when one is configured. A rejected candidate is returned as an `insertion forbidden` error for that asset and is not inserted. Asset insertion is separate from execution authorization; rejection here does not establish that every executor route is blocked from contacting the target. `in_scope_not_asset` in the `ingest_bbot` result is a different count: scanner-classified in-scope events that are not asset types (findings and the like).

When a task has no allow-list, any scanner-classified in-scope asset that is not blocked can enter the graph and create an automatic coverage row. The target gate is opt-in and its allow decision does not use these insertion rules. There is no independent default-deny campaign network boundary. Operators should treat scanner and agent scope as discovery and coverage data only. [ADR 0004](docs/security/adr/0004-discovery-and-execution-authorization.md) records the required operator grant model and migration; ARTEX-009 remains open.

## Outbound Model Listing (`POST /api/llm/models`)

`POST /api/llm/models` fetches model lists from the provider endpoint and optional HTTP proxy supplied in the request. By default, ARTEX allows only `http` and `https` URLs whose hosts resolve exclusively to public IP addresses (blocking loopback, RFC1918 private networks, IPv6 unique-local `fc00::/7`, link-local/cloud metadata such as `169.254.169.254`, unspecified, and multicast addresses, carrier-grade NAT `100.64.0.0/10`, the benchmarking range `198.18.0.0/15`, `192.0.0.0/24` and the reserved block `240.0.0.0/4`; a NAT64 `64:ff9b::/96` or 6to4 `2002::/16` address is judged by the IPv4 address it embeds), and enforces the same checks on redirects and at dial time. A non-200 answer from the endpoint is reported by its status only; its body is not returned. The built-in local Ollama default (`http://127.0.0.1:11434/v1`) is permitted only when the request leaves `base_url` empty for the `ollama` provider.

Operators running self-hosted LLM gateways or Ollama on a LAN or Docker bridge can allow specific endpoints with `ARTEX_LLM_PRIVATE_ENDPOINTS`, a comma-separated list of exact `host:port` entries (for example, `127.0.0.1:11434,host.docker.internal:11434,192.168.1.10:11434`). A URL whose `host:port` matches an entry may resolve to a loopback or private address, or to an address in `100.64.0.0/10` or `198.18.0.0/15` (an overlay network, a fake-IP resolver), while scheme restrictions, link-local/cloud-metadata blocks, the other reserved ranges above, and redirect validation still apply; everything else stays refused. Leaving `ARTEX_LLM_PRIVATE_ENDPOINTS` unset or empty keeps the strict public-only policy.

The LLM proxy set in `ARTEX_LLM_PROXY` captures every LLM request, including the ones aimed at a private model server: a SOCKS5 proxy cannot route to a private address, so such a request fails or travels onto the proxy circuit. `ARTEX_LLM_NO_PROXY` lists the destinations that are reached directly instead, bypassing the proxy: `host`, `host:port`, `.domain` (the domain and its subdomains), a CIDR block, an IP literal, or `*` for every destination, comma-separated. It is read from the environment at startup only, it is not inherited by the child processes ARTEX spawns, and leaving it unset keeps every LLM request on the proxy. Use exact `host:port` entries for local models; `*` and domain suffixes can bypass the proxy for much more traffic.

## Agent Process Isolation

The server uses a privileged control plane and drops Bash, interactive shell, custom-tool and stdio MCP child processes to an executor UID/GID when execution privilege is enabled. File tools use `os.Root` confinement to their run directory. Key files and configuration are kept outside the executor's writable paths. These controls reduce exposure to the control plane, but **they do not isolate campaigns**: all campaigns currently share one executor UID/GID, one `<data>/exec-home` and cache, and a group that can read run directories and spill files from other campaigns. A disposable synthetic Linux probe confirmed cross-campaign file read/write, shared HOME state and process signaling. No campaign-specific process or network sandbox is implemented. A separate loopback-only mock probe confirmed an unapproved custom-tool executor connection. The target gate is not a substitute for a network boundary around arbitrary child processes. On the local branch, `/api/ready` returns 503 for an explicitly degraded control-plane isolation self-test; a 200 response still does not certify separation between campaigns. See [ADR 0002](docs/security/adr/0002-campaign-execution-boundary.md) for the proposed broker and [ADR 0003](docs/security/adr/0003-campaign-network-authorization.md) for network policy gates.

On the local ARTEX-Galactus remediation branch, workspace list, read, download, write, mkdir, upload and delete operations open through `os.Root`, with deterministic parent-swap regressions. This limits escapes outside the data root. Workspace writes and uploads now publish completed content by descriptor-relative rename; cancellation leaves the prior file intact, and replacing a hardlink does not modify its outside target. Workspace read and download reject regular files whose opened handle reports multiple links; Windows also refuses these reads on remote volumes because a tested SMB server reported one link for a file with two names. The workspace API permits only the `tasks`, `sessions`, `drafts` and `workspace` roots; private platform directories are not exposed by this API. Temporary replacement names can still live in agent-writable directories, Windows file-specific ACL preservation is unverified, and mount boundaries, Unix network filesystems, list metadata and restricted filesystem identity need further review. Archive packaging and other privileged file paths remain under review.

New `ask_operator` screenshots on this local branch are staged under a server-owned `operator-evidence` directory outside the executor tree, with bounded copying, content-format checks, task/intent metadata and SHA-256 verification on authenticated delivery. This does not retroactively authenticate historical evidence under `tasks/<id>/uploads`. The new store requires a private data root; native Windows staging fails closed until ACL verification is implemented. The current Docker Desktop deployment uses a Linux volume with `/app/data` owned by root and mode 0755, as observed without changing it.

## ARTEX-Galactus local remediation branch

The local `codex/security-remediation` branch also includes strict JWT claim validation (ARTEX-012), a consistent password-hash/version snapshot for login (ARTEX-011), and exclusive confined chat-upload creation (partial ARTEX-003). Chat uploads remain in agent-writable run directories and can be changed after acknowledgement. The password-change endpoint now rejects foreign-origin requests authenticated by browser cookie. Browser login and setup use server-owned HttpOnly cookies, the UI migrates legacy tokens, and JWT query parameters no longer authenticate streams. Logout records a token digest in PostgreSQL so the same JWT is rejected if copied as a bearer. ARTEX-006 remains partially open pending browser and deployment acceptance. Campaign-specific execution, HOME/cache and network authorization remain architectural work. These changes have **not** been deployed or published.

The branch stages separate operator-approved campaign network decisions, an independent policy evaluator and a campaign-bound TCP CONNECT transport. No ARTEX executor uses that transport yet; API responses identify network decisions as unenforced. A task-attributed agent tool could also hard-delete assets from the shared global library. The local branch now denies that legacy tool, including old bindings, and offers exact-host deletion through an authenticated operator API that requires the host to be confirmed in the request. Agent changes to company scope, runtime goals, constraints, skills, custom tools and MCP settings require a built-in approval rule; if it is absent or disabled, the guarded call is denied. Initial goal decomposition still processes operator-submitted task text directly, and other model-accessible mutations need review. None of these local changes is deployed.

The [remediation matrix](docs/security/REGRESSION-MATRIX.md) records test evidence and open work. [ADR 0001](docs/security/adr/0001-protected-artifact-storage.md) proposes the broader protected artifact exchange needed for chat uploads and campaign isolation; the `ask_operator` store is a narrower local mitigation.

### Management-network destinations

Task egress in `ARTEX_SANDBOX=required` refuses `100.64.0.0/10` and
`fd7a:115c:a1e0::/48`, including IPv4-mapped and standard NAT64/6to4 forms.
Even an exact task CIDR or `0.0.0.0/0` / `::/0` cannot open these ranges.
This applies to the worker proxy and panel tools using `sandbox.EgressPolicy`;
it does not add network containment to sandbox-off execution or to an external
browser/MCP service. Keep those services behind their own network policy.

Notification HTTP/SMTP and the Telegram chat bridge refuse the same ranges
at connection time. For a self-hosted integration, set
`ARTEX_NOTIFY_PRIVATE_ENDPOINTS` to comma-separated exact `host:port` entries,
for example `relay.example:443,[fd7a:115c:a1e0::42]:8443`. Restart the panel with
the updated environment after adding or removing entries. With Compose,
recreate the panel container: `docker compose restart` retains its old environment.
Exception hostnames must be ASCII (use Punycode for internationalized domains)
and are case-insensitive; a trailing dot must match because it changes DNS
search behavior. Ports are required, including default ports.
IPv6 literals may include an interface zone, for example
`[fd7a:115c:a1e0::42%eth0]:443` (use literal `%`, not URL-encoded `%25`).
The zone is case-sensitive and must match exactly; a zoned entry does not
grant access to the zone-free address or another interface.
Invalid entries grant nothing. This setting only opens the management ranges,
not loopback/link-local/metadata destinations. `ARTEX_NOTIFY_ALLOW_LOCAL` does
not open management ranges. DNS resolution to the configured resolver and
dashboard links included in messages continue to work.

LLM integrations retain their separate `ARTEX_LLM_PRIVATE_ENDPOINTS` policy.
Neither service allowlist grants task tools access. Previously scoped
management-network targets will be refused after the upgrade is applied.

For an upgrade, stop affected task execution and terminate its old worker and
proxy containers/Pods, confirming they have terminated; preserve workspace
volumes. Upgrade every panel replica, the runner, proxy images and Kubernetes
chart together, confirming that no old panel process remains.
A runner restart alone is insufficient: Kubernetes can adopt live proxies
with their previous image and environment, and Docker recovery cleanup can fail.
Before resuming affected task commands, recreate and verify their sandboxes:
the proxy must use the updated image and `ARTEX_NEVER_CIDRS` must contain the
management ranges and embedded forms listed above. On Kubernetes, also verify
the per-task NetworkPolicy excludes those ranges; Helm admission checks object
writes and does not update existing Pods. Readiness alone does not verify these
denials: test them against controlled fixtures. Also verify a panel tool refuses
a controlled management destination even when task scope includes it, and
verify panel notification refusal without a matching endpoint exception.
Keep tasks stopped if replacement or verification fails.

CGNAT is shared with other networks; these ranges do not identify every tailnet
route. Subnet routers can expose other prefixes. Custom protected CIDRs and
task-specific exceptions are outside this initial policy; unrelated RFC1918
scope and notification behavior are unchanged.

### Executor isolation

The server runs as root, but the processes an agent starts (Bash, the interactive shell, custom tools and stdio MCP servers) run as the unprivileged uid and gid set by `-exec-uid` and `-exec-gid` (default 10001). Only the run directories and their own home (`<data>/exec-home`) are writable by them. No agent working directory is an ancestor of another: the main agent and the planner work in `tasks/<id>/main`, a worker in `tasks/<id>/i<N>`, a chat in `sessions/<id>`. Their parents (`tasks/`, `sessions/` and `tasks/<id>`) are root:root 0755, so the executor cannot create, rename or remove an entry there, and only the leaves are shared with the executor group (setgid, 0775); with the drop active the server creates each level without following a symlink. Entries that a task already had directly under `tasks/<id>/` before this layout (uploads, files the main agent wrote there) are not moved and are shared with the executor group again, at start-up and on archive restore, so for tasks in progress too, while `tasks/<id>` itself stays root:root 0755: the main agent's new run directory `main/` is empty on its first turn, and the earlier artifacts stay under `tasks/<id>/` and are reached through Bash only. `keys/` (`jwt.key`, `secret.key`), the config file and the MITM CA key are root-only, and the server's environment block no longer carries `ARTEX_PG_DSN`, `ARTEX_SECRET_KEY`, the LLM API keys or the LLM proxy and base URLs (Linux). The agent's file tools (Read, Write, Edit, MultiEdit, LS, Glob, Grep) run inside the server but reach only the run's working directory: paths are opened through `os.Root`, so absolute paths elsewhere, `..` and symlinks leading out are refused, and a working directory reached through any symlink is refused. The executor cannot replace a run directory or one of its parents, so the race that remains is the swap between an `EvalSymlinks` check and the open of a file inside a run directory, which the executor can do only inside a leaf (every executor process has the same identity, so this is any leaf, never a leaf itself or its parents). `ingest_bbot` reads its file through the same confinement. Custom-tool scripts are protected only when the executor privilege drop is active: they are then written to `<data>/exec-scripts`, a root-owned directory the executor can read and cannot change; with the drop disabled they still go to `.tools/` under the run directory. Command-output spills (the full output of a tool call over the size cap, written by Norma inside the server) follow the same rule: with the drop active they go to a root-owned directory per task or chat session outside the run directory, `<data>/spill/tasks/<id>` or `<data>/spill/sessions/<id>` (root with the executor group, 0750, below root:root 0755 parents), which is deleted and archived with the task, or deleted with the conversation. The executor cannot create, rename or remove an entry there. Norma writes a spill file 0600 and the server makes it root with the executor group, 0640, when the tool call returns: the agent reads it with Bash, not with the file tools, which do not reach outside the run directory. With the drop disabled spills still go to `cmd-output/` under the run directory. Residual, not closed here: the other root reads and writes by path remain open, and a symlink the executor places can redirect them, so root may read or write outside the workspace. They are `ingest_scan_output` (a root read by path), chat uploads under the `tasks/<id>/main/uploads/` or `sessions/<id>/uploads/` directories, task archive packaging (`lstat` then open by path), and the background-task output that Norma writes inside the server under `os.TempDir()/norma` (`<tmp>/norma/<session>/tasks/`), a path ARTEX does not choose: with the drop active the server creates that directory root:root 0755 at start-up, before any agent process runs, and refuses to start when it is a symlink or not a directory, or when a pre-existing `<tmp>/norma` is one the executor can write (this can refuse a start that worked before; the operator remedy is to remove that directory or set `TMPDIR` to a directory the executor cannot write; ARTEX never modifies or deletes the directory), but a directory already there under another owner is used as found, with a warning in the log. `TMPDIR` must be a root-controlled path: the start-up check follows `TMPDIR` and inspects `<tmp>/norma` and its immediate parent only, so a symlink or an ancestor below a directory the executor can write is not detected, and POSIX ACLs are not inspected. The `ask_operator` image staging is narrower than those. It creates `tasks/<id>/uploads` with `Mkdir` and checks it with `Lstat` (a symlink or anything that is not a directory is refused), gives the copy a random name `ask-operator-<unixnano>-<8 hex>.<ext>` created with `O_EXCL` and mode 0640, so it never overwrites a file, and opens the source only when the `Lstat` of the path and the `Stat` of the opened file agree (`os.SameFile`). What remains there: a directory component inside the run directory can be swapped for a symlink between the check and the open, so root can still read a file outside the run directory and stage a copy of it; an `uploads/` directory that existed before start-up or an archive restore is shared with the executor group and stays group-writable, so a staged copy can be replaced after it is written and the operator may see another image; with `fs.protected_hardlinks=0` a hard link to a file the executor cannot read is copied; and a FIFO swapped in after the `Lstat` blocks the call. The Docker image has no setuid programs and `docker-compose.yml` sets `no-new-privileges`. These are a containment layer, not a sandbox: an executor can still read world-readable files under the data directory, reach the loopback API and the database if the network allows it, and use any credential it was given through the platform. Persistence tools (custom tools, MCP servers, skills) need operator approval by default.

## What to Expect

This is an open-source project maintained on a best-effort basis. We aim to acknowledge a report within about a week and keep you updated, but we cannot guarantee specific response or fix timeframes.

## If a Report Is Accepted

- We will open a private **GitHub Security Advisory** for coordination.
- We will identify the release containing the fix when it is published.
- We may request a **CVE** if the vulnerability qualifies.
- We will credit you or your organization in the advisory if you wish.
- Default disclosure timing: **90 days** after a fix is available, or earlier by mutual agreement. If the vulnerability is being exploited in the wild, we may disclose earlier.

## If a Report Is Declined

We will explain the reason, for example:
- It is not a security vulnerability but intended behavior.
- It is outside ARTEX’s scope (e.g., an issue in an LLM provider, PostgreSQL, Docker, or a browser).
- There is insufficient information to reproduce it.
- The report only states that “the tool can be misused” without identifying a specific technical flaw in ARTEX.

Where appropriate, we may convert the report into a public hardening issue or feature request.

## Out of Scope

The following are generally **not** considered ARTEX security vulnerabilities:
- Attacks or scans against systems you do not own or are not authorized to test.
- Self-XSS, spam, or brute-force without real impact.
- Large-scale DoS/DDoS or resource-exhaustion attacks.
- Social engineering targeting maintainers or users.
- Issues that exist only in third-party dependencies and do not affect ARTEX.
- Reports that “ARTEX can be used to attack systems” when the user has valid authorization — this is the nature of a penetration-testing tool, not a vulnerability.
- Missing headers or hardening configuration without a concrete security impact.

## Safe Harbor

We welcome ethical security research. If you follow this policy and test only within authorized scope, we will not pursue legal action against you for good-faith research. This does not exempt you from applicable laws in your jurisdiction.

## Disclosure Policy

- Do not publicly disclose vulnerability details before a fix is available or before the coordinated disclosure period ends.
- Do not publish a public PoC without maintainer consent.
- If you do not receive a response within a reasonable time, please ping the contact channel above before disclosing.

Thank you for helping make ARTEX safer.

## Key rotation & fail-closed startup

- **Fail-closed startup**: ARTEX tightens the key directory to `0700` on startup
  (counteracting host bind mounts that mask the image's `0700`), verifies in
  `IsolationSelfTest` that `keys/`, `jwt.key`, `secret.key`, and `config.json`
  are unreadable by the executor UID, and refuses to start if isolation checks
  fail unless `ARTEX_ALLOW_UNISOLATED=1` is explicitly set.
- **Secret rotation**: Use `scripts/rotate-secrets.sh` (see `docs/OPS.md`) to
  atomically rotate `jwt.key` and `secret.key`, re-encrypt all database secrets
  at rest in one transaction, and invalidate all active JWT sessions.
