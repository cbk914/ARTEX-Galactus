# External data flows

Status: inventory in progress. The table records possible functions, not permission to transmit.

| Flow | Destination | Purpose | Possible transmitted data | Activation / authorization | State |
|---|---|---|---|---|---|
| Configured LLM provider | Operator-configured API endpoint | Model inference | Prompts, tool results, task context | Existing provider configuration and user authorization | Existing; detailed audit pending |
| Configured web search | Operator-configured provider/proxy | Search | Queries and related context | Existing web-search settings | Existing; detailed audit pending |
| Slither MCP Sentry | Upstream Sentry DSN in pinned `metrics.py` | Tool metrics | Tool names and result status | Upstream opt-out default | **Prohibited for distribution; service not integrated** |
| SolidityScan service | Operator-configured service endpoint | External scan | Source/project information | Explicit operator authorization required | Disabled / not integrated |
| Foundry RPC | Operator-configured local laboratory or RPC | Chain query/transaction | Contract and transaction data | Disposable lab and explicit transaction authorization | Disabled / not integrated |
| ARTEX MCP bridge | Local ARTEX API | Read-only operator information | Scoped API responses | Scoped token, local endpoint | Disabled / not integrated |
| Dependency/build/update sources | Registries and release hosts | Installation or updates | Package requests and host metadata | Controlled build process | Not fully audited |

Before enabling a flow, specify its exact destination, data fields, authorization record, retention expectation and network exception.
