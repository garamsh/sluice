# ADR 0022: a workspace holds at most 1024 connections, and a new table ends those it gives no right to

> Status: accepted
> Date: 2026-12-26

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

A workspace on the internet ([ADR 0020](./0020-a-workspace-on-the-internet-reaches-every-public-address-over-tcp-but-port-25-and-a-secret-goes-only-to-a-host-its-hosts-name-amending-adr-0003-and-adr-0007.md)) chooses both ends of a connection, so it can keep any number open for any time. Every workspace of a gateway, and the control API that takes a right away, share one process and its file descriptors. The gateway checked a workspace's right to a destination when a connection began and not after, and [the responsibility document](../egress.md) held both questions open.

## Decision

1. **A workspace holds at most `--max-connections` at once, 1024 by default,** counted from the accept to the close and at every listener together: the proxy's, the transparent ones, the LLM listener's and DNS over TCP. One more is closed unanswered and counted with the outcome `limited`. The default is above what ordinary work holds: a browser is the greediest common program, and Firefox opens at most [900](https://github.com/mozilla-firefox/firefox/blob/main/modules/libpref/init/all.js) by its default (`network.http.max-connections`), while a package manager opens tens and git one or two.
2. **A workspace has at most 128 DNS queries resolved at once.** One more is answered `SERVFAIL` with nothing resolved. It has no flag: a page or an install asks for tens of names at once, two queries each.
3. **The gateway keeps file descriptors for itself.** Every workspace together holds a third as many connections and queries as the process's file limit less 256, or less half of a limit below 512, since one holds three descriptors at most: its own, and two while it resolves a name. One workspace holds at most half of that, its connections and queries together, whatever the flag says, and the gateway logs at its start that the limit is low. What is left takes the control API, the listeners and the gateway's own files.
4. **A connection that carries no byte either way for `--idle-timeout`, 2 hours and 4 minutes by default, is ended.** That is the shortest time [RFC 5382](https://www.rfc-editor.org/rfc/rfc5382#section-5) lets an address translator keep a silent TCP connection, so a program that lives behind one lives here, and a model's stream or a WebSocket that sends a byte or a ping within it is never cut. A peer that is gone is found sooner: TCP keepalive on both sides asks after a minute of silence and gives up a minute later. Once one side of a tunnel has ended, 4 minutes with no byte end it, the shortest RFC 5382 allows such a connection; one that still carries something goes on, so a program that closes its sending side and receives for hours is not cut.
5. **A new table ends the connections it gives no right to, and touches no other.** A connection ends when the table no longer holds its workspace at the source address or socket it came in on, or no longer lets the workspace reach the destination at the address it was connected to, or when it was made to an address only `internal` admits and the table no longer gives that; one at the LLM listener, when the workspace no longer binds the secret. It is checked against what it is, not against what changed in the table, so a table set again, or changed elsewhere, ends nothing. A connection that is being made while the table changes is checked once more before it carries.
6. **A value is put in by the table of that moment.** Right before a secret or a token goes in a request, after the request's body is read where the gateway reads it, and again before a request is sent a second time, the gateway looks the binding up in the table it holds. One that is gone, or differs in any field, or whose workspace has another Sandbox or principal, refuses the request with 403.
7. **The gateway holds at most `--max-llm-bodies-mib` of request bodies for a workspace, 128 MiB by default,** which is four of the largest request the LLM listener takes, 32 MiB. It holds the body of each request there, one of up to 1 MiB it puts a secret in, with what the secret adds, and one of up to 1 MiB whose token is bound to a proof key, to send it again when the destination asks. A request to the LLM listener, or one whose body a secret is put in, above it is answered 429; any other proved one is sent on as it comes, and not again. A body that comes when the workspace holds none is taken whatever the flag says, so the largest request always goes when it is alone, and a workspace holds at most 32 MiB above the flag. The bytes count until the destination has been sent the body and begins its answer. A body the gateway holds that does not come within a minute is answered 408.
8. **A request's body at the LLM listener is read for what it asks in place, in turns.** The gateway reads four bodies of up to 1 MiB and four larger ones at once, and one of each of a workspace. One that is not UTF-8 is answered 400. It takes at most 100 entries in `models` and in `fallbacks` and 10,000 in a list of `tools`, and reads none past the first it refuses.
9. **A request ends when its workspace closes the connection,** and gives back its place. At the proxy and the transparent listeners that is at once when the body is not whole or the connection is reset, and otherwise once TCP keepalive finds no peer; a request sent whole whose workspace ended its sending side alone is answered. Only on Linux does the gateway tell the two apart: elsewhere a request sent whole waits for its answer or the idle timeout. At the LLM listener a request ends whichever the workspace closes, the connection or its sending side alone, when it sent nothing after the request.
10. **What is above a limit is one log line for each workspace and minute,** with how many there were for each reason, while the metrics count each.
11. **The gateway's own connections to a model API or a token provider** end when the table no longer admits their address. Those of the LLM listener that wait for a next request are closed at every table that differs from the one before, and each client's after 90 seconds.
12. **A name a workspace on the internet may ask for, and its `hosts` do not hold, is answered the same whether it does not exist or resolves to internal addresses alone:** 502 with one reason at the proxy and the transparent HTTP listener, `NXDOMAIN` in DNS. The gateway's log keeps the two apart. A name its `hosts` hold is answered with why it leads nowhere, as before.

## Consequences

- Taking a right away takes effect at the table that takes it: a transfer under way ends, and a value not yet put in a request is not put in. A request already sent with a value is answered as long as its destination stays the workspace's.
- The memory the gateway takes to read bodies is beside what item 7 counts. The size of a body bounds it for each, and the turns of item 8 for all of them, not the number of requests.
- A caller whose workspaces need more than 1024 connections raises the flag, and the process's file limit when the gateway logs that it is low.
- The gateway copies each byte itself, where the kernel could move a tunnel's bytes between two sockets: that needed four more descriptors for each tunnel, and hid from the gateway whether a tunnel carried anything.
- An address the host takes after a connection began does not end it: the address is not a table's.

## Signs the decision was wrong

- `limited` is counted for a workspace that does ordinary work.
- A caller sets tables that take a right away and give it back at once, and programs lose connections by it.
- A program that keeps a silent connection for longer than the idle timeout is one workspaces need.

## Options considered

- **A limit for each listener.** A workspace would hold as many as the limits together, and the caller would set five numbers for one purpose.
- **A bound in bytes or connections a second.** It limits use, which mvmd ADR 0081 leaves undecided; this one keeps a workspace from taking what the others and the control API need.
- **End every connection at every table.** A node agent sets tables often, and each would cut every workspace's streams.
- **Refuse a request when any table came since it began.** A table set again changes nothing, and each would fail requests.
- **End a request at the proxy once its workspace ends its sending side.** A client may do so and still wait for the answer.
- **Read a model's request without holding its body.** The gateway finds the model and the tools in it before it puts the key in, and they may be at its end.
- **Leave names to a resolver that knows public ones alone.** A workspace's `internal` destinations are resolved by the same resolver.
