# ADR 0003: the gateway takes a workspace's ports 80 and 443 at transparent listeners, by Host and server name, and counts what it records as OpenTelemetry metrics

> Status: accepted
> Date: 2026-12-16

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

[mvmd ADR 0118](https://github.com/garamsh/mvmd/blob/dev/docs/architecture/adr/0118-a-workspace-is-an-agent-sandbox-sandbox-on-an-mvmd-runtimeclass-on-a-desktop-and-on-a-cluster-and-our-sleep-depths-node-wake-and-template-restore-go-under-it-through-its-extension-points-from-the-first-version.md) item 7 decided that the gateway takes every way out of a workspace: the proxy and `CONNECT`, ports 80 and 443 intercepted by Host and SNI, and DNS, with every other packet dropped. Item 6 decided that what it records goes out as OpenTelemetry metrics and CloudEvents, and item 16 that every program gives OpenTelemetry and Prometheus telemetry. Until now the gateway took only a workspace that used its proxy: a program that ignored the proxy variables left by the host's own route or not at all. The host's firewall rules that send a workspace's packets to the gateway are its caller's (garamsh/mvmd#1146, [ADR 0001](0001-sluice-owns-the-gateway-its-control-api-and-the-sealed-format-a-caller-owns-who-may-use-what-and-the-three-modules-are-released-under-one-tag.md) item 2); garamsh/sluice#3 gives the gateway the listeners those rules send to.

## Decision

1. **Two transparent listeners, each off unless configured.** `--transparent-http-port` and `--transparent-tls-port` name the ports at the table's listen address where the host's firewall sends a workspace's TCP 80 and 443; 0, the default, opens none. They open, move and close with the proxy listener, so a table with no listen address, a PC's, opens neither. A caller picks ports above 1024, so the unit keeps its empty capability set.
2. **A connection's workspace is its source address, and its destination the name the connection gives.** On port 80 that is the request's `Host`, on port 443 the server name of the TLS ClientHello, never the address the program connected to: the gateway resolves the name once and checks every address, as for a `CONNECT` ([mvmd ADR 0081](https://github.com/garamsh/mvmd/blob/dev/docs/architecture/adr/0081-a-machines-outbound-requests-go-through-an-egress-gateway-at-its-hosts-machine-gateway-address-which-puts-in-secrets-held-outside-the-machine-for-the-hosts-each-is-allowed-for.md) item 3). The ClientHello is read with `crypto/tls`'s `GetConfigForClient`, and every byte read goes on as it came.
3. **Port 80 is the proxy's `http://Host/path`.** A request in origin form goes where the proxy sends the same request in absolute form: to a host a bound secret goes to, over verified TLS with the secret put in; to another of the workspace's hosts, as plain HTTP. A request in absolute form, a `CONNECT`, a missing `Host` or one that names another port is refused with 400.
4. **Port 443 is the proxy's `CONNECT name:443`.** A name the workspace may not reach, or a ClientHello with none, closes the connection unanswered and is logged as a refusal, since no HTTP answer can be given before TLS. To a destination the workspace's CA was made for, the gateway takes the workspace's TLS with a leaf and puts the secrets in, as inside a `CONNECT`; to another, it carries the ClientHello and what follows unread, so a Claude subscription's traffic stays an unopened tunnel.
5. **OpenTelemetry metrics count what the records and log lines hold.** `sluice.connections` by workspace, listener (`proxy`, `http`, `tls`) and outcome; `sluice.secret.uses` by workspace, secret and host; `sluice.llm.requests`, `sluice.llm.tokens` by direction and `sluice.llm.limits` by workspace, secret, model and limit. No attribute holds a value, placeholder, header, path or query. `--metrics host:port` serves them for Prometheus at `GET /metrics` through the OpenTelemetry Prometheus exporter; empty, the default, serves none. The records and the control API stay as they are.
6. **A third-party module is released with its licence.** The binary now holds the OpenTelemetry SDK, the Prometheus client and their dependencies, all Apache-2.0, MIT or BSD-3-Clause. `packaging/NOTICE` names each, `packaging/licenses/<module>/` holds its licence and NOTICE, and every tarball, package and image carries both; `make release` refuses a binary that holds a module the two do not name.

## Consequences

- garamsh/mvmd#1146 sends a workspace's TCP 80 and 443 to the two ports and passes them to the gateway's flags.
- The DNS listener, which answers only the names a workspace may reach, and the CloudEvents of usage and limits need modules this change could not take (garamsh/sluice#3); until they land, a program that resolves names itself needs the host's resolver.
- A program that pins an address and sends no name, or another name than the one it connects to, reaches only the name it gave or nothing.
- The metrics carry a workspace's id and secrets' names to whoever scrapes `--metrics`, so a caller binds it where only its collector reaches.

## Signs the decision was wrong

- Programs a workspace runs speak TLS without a server name often enough that closing them refuses legitimate traffic.
- A collector needs OTLP push rather than a Prometheus scrape, so the exporter is the wrong one.
- The cardinality of the workspace and model attributes grows past what a collector keeps.

## Options considered

- **Read the original destination address (`SO_ORIGINAL_DST`) instead of the name.** It works only with a Linux redirect, names an address the program resolved where the gateway cannot check it, and gives no name to issue a leaf for.
- **Answer a refused TLS connection with an alert.** The workspace sees a closed connection either way; an alert would be the handshake's internal error, which says no more.
- **Write the license notices by hand without the modules' own files.** Apache-2.0 asks for the licence and any NOTICE to travel with the binary; copying the modules' files is what it asks.
