# ADR 0009: sluice is partitioned by domain, and a boundary reaches a sibling directly through its exported surface

> Status: proposed
> Date: 2026-12-20

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

sluice has no recorded shape. garamsh/sluice#8 brought in the conventions template (garamsh/convention-driven-project `main`, 5a7ed93) without its `docs/architecture/structures/` candidates, layered, domain and hexagonal, and `docs/architecture/README.md` §Rules, "Structural rules live in `structure.md`" and the rule after it, expect the shape, its rules and the composition site written down (garamsh/sluice#24). The candidates' text in [structure.md](../structure.md) is taken from two projects that carry it from the same template: garamsh/garam's `docs/architecture/structure.md` for domain partitioning, and garamsh/mvmd's for hexagonal.

The code, at origin/dev 45f1cb2: one binary, `cmd/sluice`, about 250 lines that read the flags and construct the key source, the CA store, the token broker, the metrics meter and the gateway; four packages under `internal/` named for what they are, `gateway` (about 3,200 lines without its tests: the table, the listeners, putting a secret in, records, events, metrics and the control API's handler), `provider` (the tokens a GitHub App, an OAuth refresh or the caller's token broker issues), `ca` (each workspace's CA and its directory) and `keys` (the gateway's private keys, in a directory or the OS keychain); two leaves, `roots` and `atomicfile`; and three published modules, `egressapi`, `sealed` and `tokenapi`. Imports run one way: `cmd/sluice` → `gateway` → `provider`, `ca` → the leaves and the modules, with `keys` reached only from `cmd/sluice`. No package imports one above it, and there is no cycle. The gateway takes the host's resolver, dialer, listeners and clock as function fields of its `Config`, which its tests replace, and `keys.Source` has two implementations, the directory and the keychain.

- **Layered** does not fit. Its layers (interface, service, persistence) cut across every package sluice has: `internal/gateway` would split into a handler layer for its listeners and control API, a service layer for the table and the substitution, and a persistence layer that holds almost nothing, since the gateway keeps its state in memory and persists only the CAs and the keys, which already have packages of their own. Each request would cross layers that only forward.
- **Domain partitioning** fits the tree as it is. The packages are already one folder per subject matter, each reached through its exported identifiers, with shared code below them and the composition outside them; `docs/convention/stack-go.md` §1's service layout, `internal/<domain>/`, is the same division. The rules it brings are met today except for construction inside `gateway.New` ([structure.md](../structure.md) §Where the code does not meet the rules), which changes no package's place.
- **Hexagonal** fits sluice's subject — a policy (which workspace may reach which destination, which secret goes in where) wrapped by technologies that change — and the function fields and `keys.Source` are the start of driven ports. The tree is far from it: `internal/gateway` holds the policy together with HTTP proxying, TLS interception, `miekg/dns`, CloudEvents and OpenTelemetry; its model is `egressapi`'s wire types; and it holds `*ca.Store` and `*provider.Broker` concrete. Meeting it would separate an inside from its driving adapters (the proxy, LLM, transparent and DNS listeners and the control API) and its driven ones (the token issuers, the key and CA stores, the events sink, the metrics, the resolver and the dialer), and give the inside its own types apart from `egressapi`'s, a rewrite of the largest package. mvmd ADR 0118 says the gateway is being narrowed toward ext_authz and ext_proc in a later version ([egress.md](../egress.md)), which would add a second way to reach the same policy; until that arrives, the second driving adapter that would earn the port is not there (`docs/convention/simplicity.md` §Rules, "A division is a response, not a plan").

Domain partitioning leaves one point to the project: how boundaries may relate, from Shared Kernel to Separate Ways. The tree has taken a side: `internal/gateway` imports `internal/ca` and `internal/provider` directly, and nothing was lifted below them to avoid it.

## Decision

sluice is partitioned by domain. The boundaries are `internal/gateway`, `internal/provider`, `internal/ca` and `internal/keys`; `internal/roots` and `internal/atomicfile` are shared code below them; `egressapi`, `sealed` and `tokenapi` are published modules below everything; and `cmd/sluice/main.go` is the one composition site. A boundary reaches a sibling directly, through the sibling's exported surface. The rules are in [structure.md](../structure.md).

## Consequences

- No package moves. The one gap, construction inside `gateway.New`, is filed as an issue once this is accepted, and fixing it moves construction into `cmd/sluice/main.go`.
- A new subject matter, such as a second kind of token issuer that is not a provider, earns a package of its own under `internal/` by structure.md's three conditions, and not a folder inside `internal/gateway`.
- `internal/gateway` stays one boundary however much it holds; the shape sets no limit on a boundary's inside.
- Reaching the gateway's policy from a second front end, such as ext_authz or ext_proc, is not prepared for: it either goes into `internal/gateway` beside the listeners or starts the separation hexagonal would have made.

## Signs the decision was wrong

- A change to one subject matter routinely touches several boundaries, because the folders were drawn by where the code was and not by what it is about.
- A boundary needs a type or behaviour from `internal/gateway`, and the edge would run upward or close a cycle.
- The ext_authz or ext_proc front end lands and has to reach the same policy the listeners reach, and the policy cannot be called without the HTTP, TLS or DNS code around it.
- `internal/gateway` keeps growing while the other boundaries stay as they are, so the division holds one large boundary and three small ones.
- Tests of the policy need a listener, a socket or a resolver, because nothing separates the decision from the technology carrying it.
