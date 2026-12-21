# ADR 0012: the token request names the workspace by the ID of the socket or source address it came in on, and a desktop bot has a socket pair of its own, amending ADR 0008 items 2 and 3

> Status: accepted
> Date: 2026-12-21

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

[ADR 0008](0008-a-broker-secret-puts-in-a-short-lived-token-the-callers-token-broker-issues-for-the-workspace-kept-in-memory-for-five-minutes-at-most-and-the-broker-api-is-a-fourth-module-under-the-one-tag.md) items 2 and 3 have a token request name the workspace by its Sandbox, which a workspace on a PC does not have, so on a PC the request names no workspace. One gateway has one `--token-broker` socket, so a broker on a PC cannot tell two desktop bots apart. The bot identity standard needs the channel between a bot and the program that holds its tokens to be the bot's own (garamsh/sluice#43). The workspace's ID is already part of the key a token is kept under (`core.BrokerKey`).

## Decision

1. **The request names the workspace's ID.** `sluice.token.v1.Workspace` carries `id`, the workspace's ID in the gateway's table, in every request, on a cluster and on a PC. A cluster's request still carries the Sandbox and the principal; a PC's carries neither.
2. **The ID is the workspace the request came in on.** The gateway takes it from the workspace whose source address or socket the request's connection belongs to, never from a header, a name or anything else the request says.
3. **A desktop bot has a socket pair of its own.** A desktop caller gives each bot one `socket` and one `llmSocket`, shared with no other bot, and the table refuses two workspaces that name the same socket, as it already does. The broker tells two bots apart by the ID, which the socket the gateway received the request on decides.
4. The rest of ADR 0008 items 2 and 3 stands: the gateway passes the ID, the Sandbox and the principal on and judges none of them.

## Consequences

- A broker on a PC tells two bots apart without a socket of its own per bot.
- A broker that ignores the field behaves as before: proto3 adds it without breaking an older broker.
- The ID is the caller's name for a workspace, so a broker that judges by it trusts the caller that set the table, as it trusts the Sandbox on a cluster.

## Signs the decision was wrong

- A desktop caller needs two bots to share a socket pair, such as one bot's tools started apart from it.
- A broker needs to tell bots apart by something the caller of the gateway does not set.

## Options considered

- **One `--token-broker` socket per bot.** The gateway would hold a broker connection per workspace, and the table would name the socket of each; the ID in one request does the same with the one socket the gateway has.
- **The ID alone, with sockets shared between bots.** The ID would then say which workspace the table gave a socket, not which bot sent the request.
