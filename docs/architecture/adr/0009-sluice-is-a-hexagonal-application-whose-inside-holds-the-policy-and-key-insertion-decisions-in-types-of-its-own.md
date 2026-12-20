# ADR 0009: sluice is a hexagonal application, whose inside holds the policy and key-insertion decisions in types of its own

> Status: accepted
> Date: 2026-12-20

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

sluice has no recorded shape. garamsh/sluice#8 brought in the conventions template (garamsh/convention-driven-project `main`, 5a7ed93) without its `docs/architecture/structures/` candidates, layered, domain and hexagonal, and `docs/architecture/README.md` §Rules, "Structural rules live in `structure.md`" and the rule after it, expect the shape, its rules and the composition site written down (garamsh/sluice#24). The candidates' text in [structure.md](../structure.md) is taken from garamsh/mvmd's `docs/architecture/structure.md` and mvmd ADR 0002, which carry the hexagonal file of the same template.

What sluice is: one policy — which workspace a connection is, which destination it may reach and at which address, which secret is put in where and in place of which placeholder, and how an LLM secret's usage and limits are counted — wrapped by technologies that change. The technologies on the way in are already two kinds of listener, the proxy, LLM and transparent listeners over HTTP and TLS and the DNS listener, and more are settled: Envoy's ext_authz and ext_proc in the next version (garamsh/sluice#5, mvmd ADR 0118), and an egress at the network level for executors other than mvmd (Kata, gVisor, a plain pod), since garam and the VM executor are separated (garamsh/garam#3174). The technologies on the way out are several too: the key store (an OS keychain on a PC, a cluster Secret, a file), the token issuers and the caller's token broker, the CAs, the CloudEvents sink of the usage, and the source of the policy, today a table over the control API and later the executor-neutral spec of garamsh/sandbox-capabilities.

The code, at origin/dev eaf0c58: one binary, `cmd/sluice`; `internal/gateway` (about 3,200 lines without its tests) holds the listeners, the control API's handler, putting a secret in, the records, the events, the metrics and the address check, and answers from `egressapi.Rules`, the published control API's type; `internal/provider`, `internal/ca`, `internal/keys`, `internal/roots` and `internal/atomicfile` around it; and the published modules `egressapi`, `sealed` and `tokenapi`.

- **Hexagonal** fits the subject: one inside that changes rarely, reached from listeners that are being added to, reaching stores and issuers that differ by where sluice runs. Moving the code is cheapest now, while it is small and has one kind of way in; after ext_authz or ext_proc lands beside the listeners, the policy would have to be pulled out of two front ends instead of one.
- **Domain partitioning** was the first draft of this ADR (garamsh/sluice#28 before it was revised). It fits the tree as it stands, but it leaves the policy inside the package that holds the HTTP, TLS and DNS code, so a second way in either goes into that package or starts the separation this ADR makes; judged by the final shape rather than by the cost today, it defers the move to when it costs more (the decision on garamsh/sluice#24, 2026-12-20).
- **Layered** was rejected: its layers (interface, service, persistence) cut across every package sluice has, and the persistence layer would hold almost nothing, since the gateway keeps its state in memory and persists only the CAs and the keys.

The hexagonal structure leaves a point to the project, whether the inside is divided into rings (`docs/architecture/README.md` §Rules, "A point the structural rules leave to the project is settled in an ADR"). The inside is small, a model of the rules and the decisions over it, and rings would add a layer that owns no state.

## Decision

1. sluice is a hexagonal application. The inside, `internal/core`, holds the policy decisions and the key-insertion decisions alone, in types of its own: it knows no network connection, operating system or Kubernetes, and it imports neither `egressapi` nor `tokenapi`, which stay outside it as the published contracts their callers hold.
2. The driving adapters are the listeners that turn a workspace's traffic into the inside's questions: the proxy, LLM and transparent listeners and the DNS listener, in `internal/gateway`, and later ext_authz, ext_proc and the network-level egress beside them. The control API's handler is a driving adapter of the caller.
3. The driven adapters are what the inside reaches: the keys (`internal/keys`), the token issuers and the token broker (`internal/provider`), the CAs (`internal/ca`), the trust roots (`internal/roots`), the events sink, the metrics, and the policy source, today the control API's table translated into the inside's types.
4. The inside is not divided into rings.
5. `cmd/sluice/main.go` is the one composition site.

The rules, the ports and the gaps the code still has are in [structure.md](../structure.md).

## Consequences

- The code moves into this shape in pull requests of garamsh/sluice#24 that change no behaviour and keep every existing test passing; until they are merged, structure.md §Where the code does not meet the rules lists what is still out of place.
- Every decision is stated once, in the inside's terms, and translated at each edge: a table from `egressapi` into the inside's rules, the inside's usage into `egressapi`'s records and the sink's events. A change to a contract touches its adapter and not the inside.
- `egressapi` keeps `Table.Check` and the `Rules` it returns as the contract's statement of what a table means, which a caller may use to check a table before it sets it. The inside does not answer from them; once it holds its own model, whether the contract keeps them is a question of the contract's API, settled with its callers at a later tag.
- A new way in, ext_authz, ext_proc or a network-level egress, is a new driving adapter that asks the inside the questions the listeners ask, and does not change the inside.
- A new store or issuer, such as a cluster Secret for the keys, is a new driven adapter behind the port its conversation already has.
- Tracing a request means reading the listener, the inside's decision and the driven adapter behind it.

## Signs the decision was wrong

- A technology's vocabulary appears in the inside's own signatures: an `http.Request`, a DNS message, a TLS state, a Kubernetes object, an `egressapi` or `tokenapi` type.
- Adding ext_authz, ext_proc or a network-level egress still changes the inside, or repeats a decision the listeners already make.
- Most ports have one adapter, and the tests substitute none of them.
- The same rule is implemented in two adapters, so a fix is made in each — for example the proxy listener and the LLM listener each deciding which secret is put in.
- Ports are added and dropped with every feature, because they were drawn per use case rather than per conversation.
- The inside grows past the policy and the key-insertion decisions, so code cannot be found by subject matter in it.
