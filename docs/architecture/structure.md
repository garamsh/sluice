# Structure

The shape sluice's code is partitioned into, what may reference what, where the one composition site is, and when a new port is earned.

## The shape

sluice is a hexagonal application ([ADR 0009](./adr/0009-sluice-is-a-hexagonal-application-whose-inside-holds-the-policy-and-key-insertion-decisions-in-types-of-its-own.md)). The inside is the policy and the key-insertion decisions: which workspace a connection is, which destination it may reach and at which address, which secret is put in where and in place of which placeholder, and how an LLM secret's usage is counted. It names no network connection, operating system, Kubernetes object or published contract. Adapters translate between the inside and each technology.

The inside is not divided into rings. The Go package layout of `docs/convention/stack-go.md` §1 is file placement and adds no direction rule between packages inside it.

Nothing here states how an adapter is built inside, or how sluice is deployed; the second is [egress.md](./egress.md)'s.

## Packages

- **The inside.** `internal/core`: the rules a table becomes, in types of its own, and the decisions over them; the address check; the LLM meter; the ledger of the records the host reads.
- **Driving adapters.** `internal/gateway`: the proxy, LLM and transparent listeners and the DNS listener, which turn a workspace's traffic into the inside's questions and carry the bytes, and the control API's handler. ext_authz, ext_proc and a network-level egress join here as adapters of their own.
- **Driven adapters.** `internal/keys` (the gateway's private keys, in a directory or the OS keychain), `internal/provider` (the tokens a GitHub App, an OAuth refresh or the caller's token broker issues), `internal/ca` (each workspace's CA and the directory that keeps it), `internal/roots` (a PEM file of roots, read again at each new connection), `internal/hostaddr` (the addresses of the host around a virtual machine, in a file), `internal/events` (the events sink), `internal/metrics` (the metrics, with OpenTelemetry), and the policy source, whose adapter is the control API's table translated into the inside's rules.
- **Shared code.** `internal/atomicfile` (a file written whole or not at all), used by the adapters that keep files, and `internal/statelock` (the lock that says which gateways use a state directory), used by the composition site; neither imports another package of sluice.
- **Published contracts, outside the hexagon.** `egressapi` (the control API and its client), `sealed` (the sealed format) and `tokenapi` (the token broker's API) are modules of their own that other repositories require ([ADR 0001](./adr/0001-sluice-owns-the-gateway-its-control-api-and-the-sealed-format-a-caller-owns-who-may-use-what-and-the-three-modules-are-released-under-one-tag.md) item 5, [ADR 0008](./adr/0008-a-broker-secret-puts-in-a-short-lived-token-the-callers-token-broker-issues-for-the-workspace-kept-in-memory-for-five-minutes-at-most-and-the-broker-api-is-a-fourth-module-under-the-one-tag.md) item 4). Adapters translate them; the inside imports none of them. No package of these modules imports the root module.
- **Test support.** `internal/provider/brokertest` serves a token broker for tests and is imported by tests alone.
- **The composition site.** `cmd/sluice/main.go` (§Shape rules every project carries).

## Boundaries and dependency direction

- **The port is the unit.** One port per conversation with the outside, named for that conversation and never for the technology serving it.
- **Dependencies point inward.** An adapter references the application; the application references no adapter. A technology's name inside the application — a framework type, a driver, a wire format, a table — is a defect, even where the language permits it.
- **Every crossing goes through a port.** A driving adapter reaches the application only through a port; the application reaches the outside only through a port an adapter implements. Something outside reached from the inside without a port is a defect even where the call compiles.
- **A port is declared in the application's terms.** Its operations and the types crossing it are the application's, and converting them to and from the technology's is the adapter's work. A type belonging to the technology in a port's signature puts the outside inside.
- **An adapter's only counterpart is its port.** One adapter calling another carries application work outside, where no port names it and no substitute stands in for it.
- **A new port is earned** by a conversation whose technology can be replaced without the application changing, and which the application can name without naming that technology. Cockburn's statement expects two or more adapters on a port — the real technology, and one for a test harness (*Hexagonal architecture*, 2005) — so a port with a single adapter that nothing substitutes is indirection.
- **Whether the inside is itself partitioned is contested.** Cockburn's statement leaves it undivided. Later readings built on it — Jeffrey Palermo's Onion Architecture (2008), and Robert C. Martin's *Clean Architecture* (2017), which names hexagonal among its sources — divide it into concentric rings with the subject matter innermost and every reference pointing inward. A project takes one, records which, and under the second a reference pointing outward from an inner ring is a defect.

Here the last bullet is taken as follows ([ADR 0009](./adr/0009-sluice-is-a-hexagonal-application-whose-inside-holds-the-policy-and-key-insertion-decisions-in-types-of-its-own.md) item 4): the inside is not divided into rings, so no reference inside it is a defect for its direction.

In sluice the second bullet reads: `internal/core` imports the standard library's value packages (`net/netip`, `net/url` for decoding a path, `time`, `strings` and the like) and nothing that opens a socket or a file, nor `egressapi`, `sealed`, `tokenapi`, or another package of sluice. The policy source's adapter, `internal/gateway/table.go`, translates a checked table into the inside's rules and the inside's records back into the control API's; `internal/provider` and `internal/ca` take the inside's bindings and destinations. The key-insertion decision, what is put in for a binding, is `core.Secrets`, which asks the token issuers and the token broker through the ports `core.Tokens` and `core.Broker`; `internal/provider` implements both, and `internal/core`'s tests substitute both. A broker's token bound to a proof key comes with a `core.Prover`, which `internal/provider` implements with that key and the gateway asks for each request's proof ([ADR 0014](./adr/0014-the-gateway-adds-a-dpop-proof-to-each-request-it-puts-a-token-in-that-the-broker-bound-to-the-proof-key-amending-adr-0008-item-6.md)). Which workspace has a CA and for which destinations is `core.CAs`, which makes, loads and removes the CAs through the port `core.Authorities` and hands the listeners each workspace's `core.Authority`; `internal/ca`'s `Store` implements the port, and `internal/core`'s tests substitute it. The ledger, `core.Ledger`, numbers the values put in, the secrets lacked and the LLM usage and limits, and hands each record to the port `core.Sink`; `internal/events` implements it and translates the records to `egressapi`'s, and `internal/core`'s tests substitute it. The listeners count each connection, each value put in and each LLM request, its tokens and its limits through the port `core.Metrics`; `internal/metrics` implements it with OpenTelemetry's instruments, and a gateway given none counts through `internal/gateway`'s `uncounted`, which stands in for it in the gateway's other tests. The address check's refusal is `core.AddressRefusal`, with its reason: the gateway's `Dialer` returns it, and `internal/provider` and the LLM listener read its reason to record why a provider could not be reached.

## Shape rules every project carries

- **The application has one composition site.** It is the one place that constructs concrete implementations, and it decides which implementation each declared abstraction receives.
- **Every other unit receives what it depends on and constructs none of it**, whatever the shape makes the unit — a domain, a layer, or an adapter.
- **The composition site stays thin.** It constructs and passes; it decides nothing else.

In sluice the composition site is `cmd/sluice/main.go`, its function `run`, as `docs/convention/stack-go.md` §1 "Project envelope" places it: no test outside `cmd/sluice/` reaches the wired binary, so the site stays in `main.go`. It constructs the CA store, the keys, the token issuers and the token broker, the events sink and the ledger, and the metrics from the meter `--metrics` serves, or from none. It also constructs the gateway's `Dialer`, the address check as a dialer, with which the token issuers' and the LLM listener's clients reach a provider. It passes all of them to `gateway.New`.

## Ports

| Port | Kind | Counterpart | Basis |
|---|---|---|---|
| Proxy | driving | a workspace's HTTP client, by `CONNECT` or an `http://` URL in absolute form, at the table's address or the workspace's socket; the adapter is `internal/gateway` | mvmd ADR 0081, mvmd ADR 0124 item 5 |
| Transparent | driving | a workspace's TCP 80 and 443, and the other ports of its destinations, which the host's firewall sends to the gateway; the adapter is `internal/gateway` | [ADR 0003](./adr/0003-the-gateway-takes-a-workspaces-ports-80-and-443-at-transparent-listeners-by-host-and-server-name-and-counts-what-it-records-as-opentelemetry-metrics.md), [ADR 0020](./adr/0020-a-workspace-on-the-internet-reaches-every-public-address-over-tcp-but-port-25-and-a-secret-goes-only-to-a-host-its-hosts-name-amending-adr-0003-and-adr-0007.md) |
| LLM | driving | a workspace's model API client; the adapter is `internal/gateway` | mvmd ADR 0111 |
| DNS | driving | a workspace's resolver, which the host's firewall sends to the gateway; the adapter is `internal/gateway` | [ADR 0007](./adr/0007-the-gateway-answers-a-workspaces-dns-only-for-the-names-its-hosts-permit-with-the-addresses-the-address-check-admits.md) |
| Control | driving | the caller over the control socket (health, a workspace's CA, the keys, the records); the adapter is `internal/gateway` | [ADR 0001](./adr/0001-sluice-owns-the-gateway-its-control-api-and-the-sealed-format-a-caller-owns-who-may-use-what-and-the-three-modules-are-released-under-one-tag.md) |
| Policy source | driven | where the rules come from: the control API's table, `egressapi.Table`, translated into the inside's rules; later the executor-neutral spec | ADR 0001; garamsh/garam#3174 |
| Keys | driven | the gateway's private keys, a secret's value is sealed to; `internal/keys`, in a directory or the OS keychain | [ADR 0005](./adr/0005-on-a-pc-the-gateway-keeps-its-key-in-the-os-keychain-through-go-keyring-and-in-its-key-directory-with-a-warning-where-there-is-no-keychain.md) |
| Tokens | driven | the issuers of a short-lived token put in for a secret: a GitHub App and an OAuth refresh (`core.Tokens`), and the caller's token broker (`core.Broker`); `internal/provider` | mvmd ADR 0083 item 4; [ADR 0008](./adr/0008-a-broker-secret-puts-in-a-short-lived-token-the-callers-token-broker-issues-for-the-workspace-kept-in-memory-for-five-minutes-at-most-and-the-broker-api-is-a-fourth-module-under-the-one-tag.md) |
| Authorities | driven | each workspace's CA and the directory that keeps it (`core.Authorities`); `internal/ca` | mvmd ADR 0081 item 13 |
| Roots | driven | the roots a destination's certificate is verified against; `internal/roots` | egress.md |
| Host addresses | driven | the addresses no destination may be at (`gateway.Config`'s `HostAddrs`); the machine's interfaces and routes, and `internal/hostaddr` for the host around | [ADR 0031](./adr/0031-the-addresses-of-a-host-around-the-gateways-machine-are-read-from-a-file-that-lasts-30-seconds-and-refused-as-the-machines-own-amending-adr-0019-and-adr-0022.md) |
| Events | driven | the CloudEvents sink of the LLM usage (`core.Sink`); `internal/events` | [ADR 0006](./adr/0006-the-gateway-sends-its-llm-usage-and-limits-as-cloudevents-in-batches-to-one-sink-its-caller-names-with-an-id-a-reader-drops-a-repeat-by.md) |
| Metrics | driven | the counts a collector reads beside the records (`core.Metrics`); `internal/metrics`, with OpenTelemetry | ADR 0003 item 5 |

## When a new port is earned

A conversation earns its own port when its technology can be replaced without the inside changing and the inside can name it without naming that technology (§Boundaries and dependency direction). A port with one real adapter is kept only with a test substitute standing in for it. A new way in — ext_authz, ext_proc, a network-level egress — is a driving adapter that asks the inside what the listeners ask, not a new port into it.

## Where the code does not meet the rules

None. garamsh/sluice#24 moved the inside and the key-insertion decision into this shape (#32, #33), garamsh/sluice#34 the CA flow, the ledger, the events sink and the construction of the adapters (#35, #37), garamsh/sluice#36 the metrics, and garamsh/sluice#38 the address check's refusal, so that no driving adapter imports a driven one. A gap found later is listed here with the issue that closes it.

## Rationale

- Why this shape, why not domain partitioning or layered, and why the inside has no rings: [ADR 0009](./adr/0009-sluice-is-a-hexagonal-application-whose-inside-holds-the-policy-and-key-insertion-decisions-in-types-of-its-own.md).
- Why `egressapi`, `sealed` and `tokenapi` are modules of their own: [ADR 0001](./adr/0001-sluice-owns-the-gateway-its-control-api-and-the-sealed-format-a-caller-owns-who-may-use-what-and-the-three-modules-are-released-under-one-tag.md) item 5 and [ADR 0008](./adr/0008-a-broker-secret-puts-in-a-short-lived-token-the-callers-token-broker-issues-for-the-workspace-kept-in-memory-for-five-minutes-at-most-and-the-broker-api-is-a-fourth-module-under-the-one-tag.md) item 4.

## Open questions

- **Whether `egressapi` keeps `Rules`.** Once the inside answers from its own model, `egressapi.Rules` and its decisions are the contract's statement of what a table means and are used by no part of sluice; dropping them changes a published module's API, which its callers (mvmd, garam) take at a tag. Until a decision settles it, this binds nothing.
