# ADR 0020: a workspace on the internet reaches every public address over TCP but port 25, and a secret goes only to a host its hosts name, amending ADR 0003 and ADR 0007

> Status: accepted
> Date: 2026-12-26

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

[garam ADR 0442](https://github.com/garamsh/garam/pull/3626) lets a cluster's bot reach the internet, over TCP on every port but 25, and keeps [ADR 0019](./0019-the-gateway-refuses-every-address-that-is-not-public-and-a-workspaces-named-destination-or-a-model-api-alone-may-be-at-an-internal-one.md)'s rule for what is not public. The gateway knew a destination only by a name a workspace's `hosts` lists: [ADR 0003](./0003-the-gateway-takes-a-workspaces-ports-80-and-443-at-transparent-listeners-by-host-and-server-name-and-counts-what-it-records-as-opentelemetry-metrics.md) refuses a connection on port 80 or 443 that gives no name, and [ADR 0007](./0007-the-gateway-answers-a-workspaces-dns-only-for-the-names-its-hosts-permit-with-the-addresses-the-address-check-admits.md) answers no other name. A program that speaks another protocol, or connects to an address, gives no name at all.

A network namespace whose firewall redirects a connection to a listener keeps the address it was going to, and the listener reads it with `SO_ORIGINAL_DST`. `internal/gateway/original_linux_test.go` shows it with a real redirect.

## Decision

1. **`internet` is a field of a workspace, absent for false.** With it the workspace may ask for any DNS name or IP address, on any port but 25, beside what its `hosts` name. Each address passes ADR 0019's check as a public destination does, so `internet` opens no `internal` destination and nothing in `forbidden` or `workspacePrefixes`.
2. **DNS follows.** The DNS listener resolves any name for such a workspace, and answers the addresses the check admits.
3. **A transparent TCP listener takes the other ports.** `--transparent-tcp-port`, off by default, opens it at the table's address. It serves only a workspace with `internet`, reads where the connection was going, checks that address and carries the connection to it unread. A connection to the gateway's own address goes nowhere, since the check refuses the host's addresses. One whose original destination cannot be read is closed.
4. **Ports 80 and 443 keep the name when there is one.** A request on 80 whose `Host` is missing or an IP address, and a connection on 443 that gives no server name, go to the original destination for a workspace with `internet`, by the same check, and are refused for any other as before.
5. **Port 25 is closed to `internet` by every way:** `CONNECT`, an `http://` URL and the three transparent listeners. A `hosts` entry that names a host with `:25` keeps opening that one host to the proxy's clients.
6. **`internet` decides nothing about secrets.** The gateway opens TLS, and puts a secret or a connection's token in, only for a host that the workspace's `hosts` name as well as the secret's; for a token, the broker's answer too ([ADR 0008](./0008-a-broker-secret-puts-in-a-short-lived-token-the-callers-token-broker-issues-for-the-workspace-kept-in-memory-for-five-minutes-at-most-and-the-broker-api-is-a-fourth-module-under-the-one-tag.md)). To any other host a tunnel carries the placeholder as the workspace sent it, and a request the gateway reads is refused with 403.
7. **The hosts of one connection differ by workspace through secrets of different names.** Each workspace binds a `broker` secret of its own with its `hosts` and `pathPrefix`, and the same `connection`. A token is asked for and kept per workspace, as ADR 0008 has it.
8. **An `llm` secret's host need not be one of the workspace's hosts.** The LLM listener reaches it, and binding the secret lets the workspace itself reach it nowhere.

## Consequences

- The caller's firewall sends a workspace's TCP to the gateway by a redirect in the network namespace the gateway runs in, and not to the TCP listener for a workspace without `internet`, whose connections it only closes.
- Linux alone keeps an original destination this way, and the listener reads an IPv4 one. UDP, ICMP and IPv6 stay the caller's firewall's to drop.
- A destination in `internal` on a port other than 80 and 443 is reached through the proxy, by its name. The transparent TCP listener has only an address, which `internal` does not open.
- The gateway sees neither the name nor the content of what the TCP listener carries, so its log line holds the address.
- What a workspace on the internet sends to a public address is not limited by the gateway.

## Signs the decision was wrong

- A public service that workspaces need is on port 25.
- Callers set `internet` for workspaces that need one or two hosts, because naming them is harder.
- Programs that cannot use a proxy need an `internal` destination on another port.

## Options considered

- **`*` in `hosts`.** The interception, the broker's rule and `internal` all read `hosts`, so each would need to except it.
- **Take 80 and 443 to the original destination always, and not to the name.** A workspace could then send a permitted name to an address of its choice, and a secret's host is known by its name.
- **Transparent proxying (TPROXY) in place of a redirect.** It keeps the destination as the socket's own address, but needs a capability in the gateway and routing rules of the caller's; a redirect needs neither.
- **Refuse a table whose `llm` secret's host is not in `hosts`, as before.** A caller would open the model API to the workspace itself to use the listener.
