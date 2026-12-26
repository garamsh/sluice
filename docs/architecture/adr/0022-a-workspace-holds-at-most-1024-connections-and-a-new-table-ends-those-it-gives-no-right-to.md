# ADR 0022: a workspace holds at most 1024 connections, and a new table ends those it gives no right to

> Status: accepted
> Date: 2026-12-26

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

A workspace on the internet ([ADR 0020](./0020-a-workspace-on-the-internet-reaches-every-public-address-over-tcp-but-port-25-and-a-secret-goes-only-to-a-host-its-hosts-name-amending-adr-0003-and-adr-0007.md)) chooses both ends of a connection, so it can keep any number open for any time. Every workspace of a gateway, and the control API that takes a right away, share one process and its file descriptors. The gateway checked a workspace's right to a destination when a connection began and not after, and [the responsibility document](../egress.md) held both questions open.

## Decision

1. **A workspace holds at most `--max-connections` at once, 1024 by default,** counted from the accept to the close and at every listener together: the proxy's, the transparent ones, the LLM listener's and DNS over TCP. One more is closed unanswered, and logged and counted with the outcome `limited`. The default is above what ordinary work holds: a browser is the greediest common program, and Firefox opens at most [900](https://github.com/mozilla-firefox/firefox/blob/main/modules/libpref/init/all.js) by its default (`network.http.max-connections`), while a package manager opens tens and git one or two.
2. **A workspace has at most 128 DNS queries resolved at once.** One more is answered `SERVFAIL` with nothing resolved. It has no flag: a page or an install asks for tens of names at once, two queries each.
3. **The gateway keeps file descriptors for itself.** Every workspace together holds a third as many connections and queries as the process's file limit less 256, or less half of a limit below 512, since one holds three descriptors at most: its own, and two while it resolves a name. One workspace holds at most half of that, whatever the flag says, and the gateway logs at its start that the limit is low. What is left takes the control API, the listeners and the gateway's own files.
4. **A connection that carries no byte either way for `--idle-timeout`, 2 hours and 4 minutes by default, is ended.** That is the shortest time [RFC 5382](https://www.rfc-editor.org/rfc/rfc5382#section-5) lets an address translator keep a silent TCP connection, so a program that lives behind one lives here, and a model's stream or a WebSocket that sends a byte or a ping within it is never cut. A peer that is gone is found sooner: TCP keepalive on both sides asks after a minute of silence and gives up a minute later.
5. **A new table ends the connections it gives no right to, and touches no other.** A connection ends when the table no longer holds its workspace at the source address or socket it came in on, or no longer lets the workspace reach the destination at the address it was connected to; one at the LLM listener, when the workspace no longer binds the secret. It is checked against what it is, not against what changed in the table, so a table set again, or changed elsewhere, ends nothing. A connection that is being made while the table changes is checked once more before it carries.
6. **The gateway's own connections to a model API or a token provider** end when the table no longer admits their address. Those of the LLM listener that wait for a next request are closed at every table, and each client's after 90 seconds.
7. **A name a workspace on the internet may ask for, and its `hosts` do not hold, is answered the same whether it does not exist or resolves to internal addresses alone:** 502 with one reason at the proxy and the transparent HTTP listener, `NXDOMAIN` in DNS. The gateway's log keeps the two apart. A name its `hosts` hold is answered with why it leads nowhere, as before.

## Consequences

- Taking a right away takes effect at the table that takes it, for a transfer under way as well.
- A caller whose workspaces need more than 1024 connections raises the flag, and the process's file limit when the gateway logs that it is low.
- The gateway copies each byte itself, where the kernel could move a tunnel's bytes between two sockets: that needed four more descriptors for each tunnel, and hid from the gateway whether a tunnel carried anything.
- A secret whose value or path prefix changes ends no request it is already in.
- An address the host takes after a connection began does not end it: the address is not a table's.

## Signs the decision was wrong

- `limited` is counted for a workspace that does ordinary work.
- A caller sets tables that take a right away and give it back at once, and programs lose connections by it.
- A program that keeps a silent connection for longer than the idle timeout is one workspaces need.

## Options considered

- **A limit for each listener.** A workspace would hold as many as the limits together, and the caller would set five numbers for one purpose.
- **A bound in bytes or connections a second.** It limits use, which mvmd ADR 0081 leaves undecided; this one keeps a workspace from taking what the others and the control API need.
- **End every connection at every table.** A node agent sets tables often, and each would cut every workspace's streams.
- **Leave names to a resolver that knows public ones alone.** A workspace's `internal` destinations are resolved by the same resolver.
