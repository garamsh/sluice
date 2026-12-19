# ADR 0007: the gateway answers a workspace's DNS only for the names its hosts permit, with the addresses the address check admits

> Status: accepted
> Date: 2026-12-18

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

[mvmd ADR 0118](https://github.com/garamsh/mvmd/blob/dev/docs/architecture/adr/0118-a-workspace-is-an-agent-sandbox-sandbox-on-an-mvmd-runtimeclass-on-a-desktop-and-on-a-cluster-and-our-sleep-depths-node-wake-and-template-restore-go-under-it-through-its-extension-points-from-the-first-version.md) item 7 decided that the gateway takes every way out of a workspace, DNS among them. [ADR 0003](0003-the-gateway-takes-a-workspaces-ports-80-and-443-at-transparent-listeners-by-host-and-server-name-and-counts-what-it-records-as-opentelemetry-metrics.md) gave it listeners for TCP 80 and 443 and left DNS for a module this repository could not yet take; garamsh/sluice#3's decision of 2026-12-17 took `github.com/miekg/dns` (BSD-3-Clause). Until now a program that resolved names itself needed the host's resolver, which answers any name and so lets a workspace send data out in its queries.

## Decision

1. **A DNS listener, off unless configured.** `--transparent-dns-port` names the port, UDP and TCP both, at the table's listen address where the host's firewall sends a workspace's port 53; 0, the default, opens none. It opens, moves and closes with the proxy listener and the transparent ones, so a table with no listen address opens none, and the caller picks a port above 1024 as for the others. Messages are read and written with `miekg/dns`; none is parsed by hand.
2. **A query's workspace is its source address, and only a name the workspace's hosts permit is answered.** A name matches as at the proxy: the exact name, or for `*.` one or more labels below it, lowercased, on whatever port the host names. Any other name, a query from a source no workspace has, or a class other than `IN` is answered `REFUSED` and never resolved, so a refused name leaves nothing behind the gateway.
3. **A permitted name is resolved by the host's resolver and answered with the addresses the address check admits.** The addresses `CheckAddress` refuses for a `CONNECT` (loopback, link-local, the host's own, the table's `forbidden` and the rest of [mvmd ADR 0081](https://github.com/garamsh/mvmd/blob/dev/docs/architecture/adr/0081-a-machines-outbound-requests-go-through-an-egress-gateway-at-its-hosts-machine-gateway-address-which-puts-in-secrets-held-outside-the-machine-for-the-hosts-each-is-allowed-for.md) item 3) are left out, and a name that resolves only to them is answered `REFUSED`. `A` and `AAAA` get addresses, at most 16, with a TTL of 30 seconds, so a table's change is felt soon; another type, or a family the name has no address in, is answered with no data; a name the resolver does not know is `NXDOMAIN`, and a resolver that fails is `SERVFAIL`. A UDP answer is truncated to the size the query allows.
4. **A query is counted and logged as the other listeners' connections are.** `sluice.connections` counts it with the listener `dns` and the outcome `answered`, `refused` or `failed`; a refusal is an `egress refused` line with `method=DNS`, another answer an `egress dns` line with its response code. No record is kept, since a query carries no secret.
5. **The module is released with its licence.** `miekg/dns` and `golang.org/x/net`, which it uses, are BSD-3-Clause; `packaging/NOTICE` names them and `packaging/licenses/` holds their licences and `miekg/dns`'s COPYRIGHT, as ADR 0003 item 6 asks.

## Consequences

- garamsh/mvmd#1146 sends a workspace's UDP and TCP 53 to the port and passes it to `--transparent-dns-port`.
- An address the gateway answers is only a hint: the transparent listeners still take a connection by the name it gives, and the firewall still drops what goes elsewhere.
- A program that needs another record type of a permitted name, such as `SRV` or `TXT`, gets no data.
- Every query is a log line, so a workspace that asks often fills the log at the rate it asks.

## Signs the decision was wrong

- Programs a workspace runs need record types other than `A` and `AAAA` for names they may reach, so answering no data breaks them.
- The 30-second TTL makes a workspace's resolver ask so often that the host's resolver or the log is the bottleneck.
- `REFUSED` makes a resolver library retry another server or fall back in a way that delays the workspace's programs, where `NXDOMAIN` would not.

## Options considered

- **Parse messages with `golang.org/x/net/dns/dnsmessage` and write the UDP and TCP servers by hand.** Less code taken in, but more written and tested here; #3 chose `miekg/dns`.
- **Forward a permitted query to the host's resolver as it came.** It would give every record type, but the answer's addresses would reach the workspace unchecked and the query's other fields would leave the host as the workspace wrote them.
- **Answer a refused name with `NXDOMAIN`.** It reads as "no such name" to a program, where the name may well exist; `REFUSED` says the gateway will not answer, which is what happened.
- **Leave DNS to the host's resolver.** Against mvmd ADR 0118 item 7, and a way out of the workspace through the queries themselves.
