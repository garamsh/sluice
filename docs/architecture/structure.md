# Structure

The shape sluice's code is partitioned into, what may reference what, where the one composition site is, and when a new boundary is earned.

[ADR 0009](./adr/0009-sluice-is-partitioned-by-domain-and-a-boundary-reaches-a-sibling-directly-through-its-exported-surface.md), which records the shape, is proposed and not yet accepted. Until it is, the rules below describe the tree as the ADR proposes to bind it.

## The shape

sluice is divided by subject matter: one package per boundary under `internal/`, named for what it is. What composes several boundaries, `cmd/sluice/main.go`, is not itself one of them.

The division is what *Fundamentals of Software Architecture* (Richards and Ford, 2020) calls domain partitioning, against the technical partitioning a layered system uses. *Domain-Driven Design* (Evans, 2003) names the same boundary Bounded Context.

Nothing here states what goes inside a boundary, or how sluice is deployed. The first is `docs/convention/stack-go.md` §1's file placement; the second is [egress.md](./egress.md)'s.

## Packages

- **Boundaries.** `internal/gateway` — the gateway: the table, the workspaces, the listeners (proxy, LLM, transparent, DNS), where a secret is put in, the records, the events and the metrics, and the control API's handler. `internal/provider` — the short-lived tokens a secret's provider issues: a GitHub App's installation token, an OAuth refresh, and the caller's token broker. `internal/ca` — each workspace's CA and the directory that keeps it. `internal/keys` — the gateway's private keys and where they are kept, the key directory or the OS keychain.
- **Shared code below the boundaries.** `internal/roots` (a PEM file of roots, read again at each new connection) and `internal/atomicfile` (a file written whole or not at all). Each imports no other package of sluice.
- **Published modules below everything.** `egressapi` (the control API and its client), `sealed` (the sealed format) and `tokenapi` (the token broker's API) are modules of their own that other repositories require ([ADR 0001](./adr/0001-sluice-owns-the-gateway-its-control-api-and-the-sealed-format-a-caller-owns-who-may-use-what-and-the-three-modules-are-released-under-one-tag.md) item 5, [ADR 0008](./adr/0008-a-broker-secret-puts-in-a-short-lived-token-the-callers-token-broker-issues-for-the-workspace-kept-in-memory-for-five-minutes-at-most-and-the-broker-api-is-a-fourth-module-under-the-one-tag.md) item 4). `egressapi` imports `sealed`; `sealed` and `tokenapi` import nothing of sluice. No package of these modules imports the root module.
- **Test support.** `internal/provider/brokertest` serves a token broker for tests and is imported by tests alone.
- **The composition site.** `cmd/sluice/main.go` (§Shape rules every project carries).

The imports between them, from `go list` at the commit this document was written on:

| Package | Imports of sluice |
|---|---|
| `cmd/sluice` | `internal/gateway`, `internal/provider`, `internal/ca`, `internal/keys`, `internal/roots` |
| `internal/gateway` | `internal/provider`, `internal/ca`, `internal/roots`, `egressapi`, `sealed` |
| `internal/provider` | `internal/roots`, `egressapi`, `tokenapi/tokenv1` |
| `internal/ca` | `internal/atomicfile`, `egressapi` |
| `internal/keys` | `internal/atomicfile`, `sealed` |
| `internal/roots`, `internal/atomicfile` | none |

## Boundaries and dependency direction

- **A boundary is the unit.** A boundary is a part of the system with its own identity: a domain, a feature, a bounded context. It owns one folder, named for its subject matter and never for a technical role, and that folder holds everything the boundary needs and nothing another boundary needs.
- **A boundary is reached only through what it declares public.** Everything else inside it is private, whether or not the language enforces it.
- **Reaching past the declared surface is a defect**, even where the language permits it and even where it works.
- **Inside a boundary, declarations come first** and implementations depend on them — never the reverse. A file declaring a contract does not import the file that satisfies it.
- **Across boundaries, imports run from the specific to the general**: a composing layer imports the boundaries it composes, a boundary imports shared code, and neither direction reverses.
- **Composition stacks.** What composes several boundaries can itself be composed by something above it, and that does not make it a boundary reaching upward. The rule fixes the direction, not the number of layers.
- **Shared code sits below every boundary, never beside one.** What is extracted is extracted below the boundaries that need it; it never becomes a sibling folder no boundary owns.
- **A cycle between two boundaries means the split is wrong**, and so does a file that belongs in two of them. Break it by inverting one direction — the side that needs the behaviour declares the contract and the other implements it — or by merging them, or by extracting what both need into a third.
- **How boundaries may relate is the project's to take**, from Shared Kernel, where two share code, to Separate Ways, where neither may reference the other. A project takes one, records which, and a reference the recorded choice does not permit is a defect.

Here the last bullet is taken as follows ([ADR 0009](./adr/0009-sluice-is-partitioned-by-domain-and-a-boundary-reaches-a-sibling-directly-through-its-exported-surface.md)): a boundary reaches a sibling directly, through the sibling's exported identifiers, and nothing is lifted below both to let one reach the other. The edges that exist are `internal/gateway` to `internal/ca` and to `internal/provider`. `internal/ca`, `internal/provider` and `internal/keys` reach no boundary, so an import from `internal/ca` or `internal/provider` into `internal/gateway` is the cycle the bullet above names.

## Shape rules every project carries

- **The application has one composition site.** It is the one place that constructs concrete implementations, and it decides which implementation each declared abstraction receives.
- **Every other unit receives what it depends on and constructs none of it**, whatever the shape makes the unit — a domain, a layer, or an adapter.
- **The composition site stays thin.** It constructs and passes; it decides nothing else.

In sluice the composition site is `cmd/sluice/main.go`, its function `run`, as `docs/convention/stack-go.md` §1 "Project envelope" places it: no test outside `cmd/sluice/` reaches the wired binary, so the site stays in `main.go`.

## When a new boundary is earned

A concept earns its own boundary when all three hold:

- It has its own lifecycle, identity and vocabulary.
- Something outside it needs to depend on it.
- It has a surface that can stay stable while its inside changes.

A concern shared by three or more boundaries is extracted. One shared by two stays with the boundary that owns it and is reached through its declared surface — unless a boundary may not reach a sibling at all, in which case it is extracted too. sluice lets a boundary reach a sibling (§Boundaries and dependency direction), so a concern shared by two is not extracted on that ground.

## Where the code does not meet the rules

Checked on the tree this document was written on. Each is to be filed as an issue once ADR 0009 is accepted; they are listed here and not filed while the shape is proposed, since which of them is a defect depends on the shape taken.

- **`gateway.New` constructs what it depends on.** With a nil field it constructs another boundary's implementation, `ca.NewStore(DefaultStateDir)`, and the host's resolver, dialer, address list and listeners (`DefaultResolve`, `DefaultDial`, `DefaultHostAddrs`, `ListenFreebind`, `ListenUnix`); `cmd/sluice/main.go` leaves those nil, so the shipped wiring of them happens in `internal/gateway`. `gateway.New` also constructs `provider.NewTokens` and its HTTP clients, and `newEvents` the sink's HTTP client. The token and LLM clients dial through the gateway's own address check (`dialChecked`), so moving their construction to the composition site needs that check exposed as something the site can pass in.

## Rationale

- Why this shape, and why not layered or hexagonal: [ADR 0009](./adr/0009-sluice-is-partitioned-by-domain-and-a-boundary-reaches-a-sibling-directly-through-its-exported-surface.md).
- Why `egressapi`, `sealed` and `tokenapi` are modules of their own: [ADR 0001](./adr/0001-sluice-owns-the-gateway-its-control-api-and-the-sealed-format-a-caller-owns-who-may-use-what-and-the-three-modules-are-released-under-one-tag.md) item 5 and [ADR 0008](./adr/0008-a-broker-secret-puts-in-a-short-lived-token-the-callers-token-broker-issues-for-the-workspace-kept-in-memory-for-five-minutes-at-most-and-the-broker-api-is-a-fourth-module-under-the-one-tag.md) item 4.

## Open questions

- **What owns a concern once it is extracted below the boundaries.** §When a new boundary is earned says when a concern leaves the boundary that held it, and nothing here says what owns it afterwards. `internal/roots` and `internal/atomicfile` are the two below the boundaries now. Until a decision settles it, this binds nothing.
