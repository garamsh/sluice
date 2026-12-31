# ADR 0034: the gateway opens a stream to the token broker, on which the broker has it drop a workspace's tokens, amending ADR 0008 item 8

> Status: accepted
> Date: 2026-12-31

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

The gateway keeps a broker's token up to 5 minutes ([ADR 0008](0008-a-broker-secret-puts-in-a-short-lived-token-the-callers-token-broker-issues-for-the-workspace-kept-in-memory-for-five-minutes-at-most-and-the-broker-api-is-a-fourth-module-under-the-one-tag.md) item 8). A broker that ends a token earlier could not say so, and the next request was sent with a token that is refused; a very short `expires_at` costs a call for almost every request. garamsh/sluice#87 asks for the word to the gateway.

The gateway's control API is a socket on its own host that gives the whole table, and a broker on a cluster is on another host. The gateway already reaches the broker at a verified address with a credential of its own, and a cluster has one gateway on each node.

## Decision

1. **The gateway opens the stream.** `sluice.token.v1.TokenBroker/DiscardTokens` is a stream in both directions that each gateway opens to its broker and keeps open. The broker needs no address of any gateway and no credential for one, and the gateway listens nowhere new.
2. **A word names a workspace, and the answer follows the drop.** What is dropped, what a broker must allow and what each side does when the stream ends are the contract, in `token.proto`.
3. **A missed word is made up for by dropping everything.** The gateway drops every token it holds from the broker when the broker takes a stream, and, once it has taken one in the life of the process, when a stream ends or cannot be opened. Before that no word can have been missed that the drop at the first take does not cover, and a broker without the method that restarts costs no token. Words have no replay, and a broker keeps no record of what a gateway holds.
4. **The stream has a connection of its own, with keepalive.** A connection that stopped answering is ended within 40 seconds. The calls for a token have no keepalive, so a broker without the method gets no ping, and a broker that closes a connection over the pings ends no call.

This amends ADR 0008 item 8: a token is also dropped when the broker says so or a word may have been missed. The rest of ADR 0008 stands.

## Consequences

- A broker that serves the method must let a client ping every 20 seconds or less. grpc-go's default does not; with it the stream is closed after a few pings, grpc-go then doubles the gateway's ping interval for that connection, and the 40 seconds no longer holds.
- Each gateway holds a second connection to its broker.
- A broker with more than one replica must have the replica that holds a gateway's stream learn of the word.
- A broker whose stream ends often costs a call for a token after each end.

## Signs the decision was wrong

- Brokers cannot set the keepalive policy, behind a proxy among them, and the stream closes over the pings.
- A broker needs to drop something narrower than a workspace's tokens, such as one connection's across every workspace.
- Dropping every token at each end makes a restart of the broker bring more calls than it can take.

## Options considered

- **A method of the control API.** The broker would have to reach each gateway's host and could read the whole table there.
- **A very short `expires_at`.** A call for almost every request.
- **A broker that pushes to the gateway at an address the gateway registers.** A listener on every node and a way to authenticate the broker to it.
- **An application heartbeat in place of HTTP/2 pings.** It needs no server setting, and adds a message both sides must send and time.
