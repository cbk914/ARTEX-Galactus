# Network mode: Tor or direct

ARTEX can send every connection it makes to the outside world through Tor, so
targets and third-party services see a Tor exit address instead of the address
of the host that runs ARTEX. One switch controls it for the panel, the runner
and every task sandbox.

| Variable | Values | Meaning |
|---|---|---|
| `ARTEX_NETWORK_MODE` | `tor`, `direct` | `docker-compose.yml` defaults to `tor`. Without the variable, Tor is on when `ARTEX_TOR_SOCKS_ADDR` is set. Any other value is an error, and the process refuses to start. |
| `ARTEX_TOR_SOCKS_ADDR` | `host:port` | The Tor SOCKS proxy; the compose `tor` service is `tor:9050`. `tor` mode without it is an error. |
| `ARTEX_TOR_BYPASS` | comma list | Hosts (`name` or `.suffix`) and CIDRs that stay direct in Tor mode. Internal addresses and Docker service names are always direct. |

To switch, set the variable in `.env` and recreate the panel and the runner
(`docker compose up -d artex artex-runner`). Task sandboxes that already exist
keep the mode they were created with until the task is deleted or restarted.
`GET /api/health` with a session reports `"network":{"mode":"tor"}`, and each
process logs a `[netroute]` line at startup.

## How it works

- **Task sandboxes** (`ARTEX_SANDBOX=required`): the worker container has no
  route out. Its only exit is the task's egress proxy, which resolves names
  with Tor's `RESOLVE` extension, checks the address against the approved
  scope and the never-allowed ranges, and connects through Tor to that address.
  Bash, the script tools, the `nmap` wrapper, stdio MCP servers and the
  Playwright browser all run in the worker. Verified with a packet capture in
  the egress proxy's network namespace. The proxy connects only to Tor. Its
  only DNS lookup is the Docker-internal name `tor`. Docker's resolver answers
  `SERVFAIL` to the worker for external names. Direct TCP and UDP from the
  worker are unreachable.
- **The panel** (`netroute` package): every connection the panel opens goes
  through `netroute.DialContext`. In Tor mode a public destination is reached
  through Tor. The name is resolved by Tor. The caller's SSRF guard then checks
  the resolved address, so the guards keep working. Tor then connects to that
  address. An internal destination (loopback, private, link-local, CGNAT, a
  name without a dot, `.local`/`.internal`/`.localhost`, `ARTEX_TOR_BYPASS`) is
  dialled directly.
  - `http.DefaultTransport` and every transport cloned from it use it.
  - So do the target gate (`intercept`), the egress policies the panel builds
    for its tools, and the SSRF-guarded clients (LLM model listing, triage,
    webhooks, MCP HTTP/SSE, SMTP).
  - The recording proxy's upstream is the global proxy from Settings or, when
    none is set, Tor.
  - The shared browser gets Tor as its proxy, with WebRTC limited to proxied
    UDP, QUIC off and DNS prefetch off.
- **The process resolver**: in Tor mode `net.DefaultResolver` is replaced by an
  in-process resolver. It answers A questions through Tor and forwards only
  internal names to the configured DNS server. It answers AAAA with an empty
  set and refuses every other type. A library that bypasses `DialContext`
  therefore still cannot leak a lookup.
- **Fail closed**: Tor mode never falls back to a direct connection. If Tor is
  down, connections fail. A public name that resolves to an internal address
  is refused, and so is a datagram to a public address.
- **Regression guard**: `netroute/arch_test.go` fails when code outside
  `netroute` opens a connection or resolves a name directly, unless the line is
  allowlisted with a reason (Unix sockets, the Docker and Kubernetes APIs, the
  runner). Upstream merges that add a new client are caught there.

## What cannot go through Tor

Tor carries TCP streams and A-record lookups, nothing else. In Tor mode the
following are refused or disabled. They are not sent directly.

| What | Behaviour in Tor mode |
|---|---|
| UDP of any kind: DNS queries to a resolver, QUIC/HTTP3, WebRTC/STUN, SNMP, NTP, `nmap -sU` | Refused. The recording proxy's SOCKS5 UDP ASSOCIATE answers with an error. The worker has no route. |
| ICMP: ping, traceroute | No route from the worker; the panel does not send ICMP. |
| Raw sockets: SYN scans, OS fingerprinting, `masscan` | No route from the worker. The `nmap` on the worker PATH is a TCP connect scan through the proxy. |
| DNS record types other than A (MX, TXT, NS, SRV, CNAME chains, AXFR, PTR) | Refused. DNS enrichment (`enrich`, dnsx) is turned off, and subdomain tools that query resolvers return nothing. |
| IPv6 by name | Tor's RESOLVE returns one address, normally IPv4, and AAAA is answered empty. An IPv6-only host is reachable only by a literal IPv6 address through an exit that supports it. |
| Private and internal targets (RFC 1918, link-local, `localhost`, internal names) | Tor exits cannot reach them. The panel connects to them directly by design. In a sandbox, a public name that resolves to one is refused. An internal assessment is not anonymized: it happens on your network. |

## Limitations

- **Services that block Tor.**
  - Cloudflare challenges, CAPTCHAs on search engines, and WAFs that block
    exit nodes. A WAF block shows up as false negatives in a scan.
  - LLM APIs that refuse or challenge Tor. Add the LLM host to
    `ARTEX_TOR_BYPASS`: the provider then sees your address, but the targets
    still do not.
  - SMTP servers: most exits block port 25. Use a submission relay, or bypass
    it.
  - Chat webhooks that rate-limit Tor.
- **Speed and stability.** Every connection is slower, exits change about
  every ten minutes, and sessions bound to an IP address break when they do.
  Rate limits apply per exit, and some exits are banned.
- **One Tor client for every task.** Circuits are shared, so several tasks can
  leave through the same exit at the same time. A target that sees all of them
  can correlate the tasks with each other, though not with your address.
- **A global proxy set in Settings wins over Tor.** ARTEX sends target traffic
  to that proxy. If the proxy is internal (Burp on `localhost`), it connects
  to the targets itself, directly, unless it is chained to Tor. If it is
  external, the targets see its address. ARTEX logs a warning for both cases.
- **Processes the panel starts outside the sandbox** only get proxy variables
  (`ALL_PROXY=socks5h://…`, `HTTP(S)_PROXY`). That covers Bash and script tools
  with `ARTEX_SANDBOX=off`, and stdio MCP servers and the Playwright browser
  when they run on the panel. A tool that ignores those variables connects
  directly, and the Playwright browser on the panel does not get the WebRTC
  flags. Use `ARTEX_SANDBOX=required` with Tor: there, the worker has no
  direct route at all.
- **The panel container is not locked down at network level.** Its guarantee
  comes from the code (`netroute` and the architecture test), not from Docker
  networking. The sandbox has both. A third-party library that opens its own
  socket to an address it was given would still connect directly. DNS is
  caught either way.
- **The campaign gateway** (broker mode) follows the switch only when its
  container receives `ARTEX_NETWORK_MODE` and `ARTEX_TOR_SOCKS_ADDR`.
- **Tor hides the address, not the content.** The following still identify
  you through what you send:
  - User-Agent strings, credentials or tokens you supply;
  - out-of-band callback domains that point at your own infrastructure;
  - identifying text in payloads;
  - timing.
- **Host-level traffic is outside ARTEX.** That includes image pulls and
  builds, `npm`/`go` downloads during `docker compose build`, `git pull`, and
  `update.sh`.
