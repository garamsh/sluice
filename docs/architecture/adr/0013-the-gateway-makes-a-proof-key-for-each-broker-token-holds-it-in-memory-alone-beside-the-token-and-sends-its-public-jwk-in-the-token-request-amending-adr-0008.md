# ADR 0013: the gateway makes a proof key for each broker token, holds it in memory alone beside the token, and sends its public JWK in the token request, amending ADR 0008

> Status: accepted
> Date: 2026-12-21

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

The bot identity standard binds a bot's token to a key (`cnf`), so a token copied away from its key is of no use. A key inside the workspace is readable by the bot, and in a VM a snapshot copies it. The gateway already holds the broker's token outside the workspace, in memory alone ([ADR 0008](0008-a-broker-secret-puts-in-a-short-lived-token-the-callers-token-broker-issues-for-the-workspace-kept-in-memory-for-five-minutes-at-most-and-the-broker-api-is-a-fourth-module-under-the-one-tag.md) item 8). Decided (2026-12-21, garamsh/sluice#44): the gateway holds the key too, and the broker binds the token it issues to that key.

## Decision

1. **A key per token.** Each time the gateway asks the token broker for a token, for one workspace, Sandbox, principal and connection ([ADR 0012](0012-the-token-request-names-the-workspace-by-the-id-of-the-socket-or-source-address-it-came-in-on-and-a-desktop-bot-has-a-socket-pair-of-its-own-amending-adr-0008-items-2-and-3.md)), it makes a new ECDSA P-256 key, the proof key, for that token alone.
2. **The request carries its public half.** `IssueTokenRequest.proof_jwk` (field 4) is the proof key's public half as a JSON Web Key (RFC 7517): `{"crv":"P-256","kty":"EC","x":…,"y":…}`, those four members alone, in the form RFC 7638 hashes for its thumbprint. The broker may bind the token to it as `cnf.jkt`, that thumbprint (RFC 9449 section 6). A broker that ignores the field behaves as before.
3. **The key lives where the token lives, and goes when it goes.** The private half is held in the gateway's memory beside the token, and dropped with it: when the token is asked for again, and when a table no longer gives the workspace that Sandbox (its namespace, name and uid), principal or binding (ADR 0008 item 8). A Sandbox that changes its uid, as a VM restored from a snapshot does, or that goes, never reaches the key made before.
4. **Nothing else holds it.** The private half goes to no file, log line, event, record or answer of the control API, and never into the workspace: neither the key nor the token enters the VM or the bot's sandbox.
5. **No key outlives the run.** A gateway that restarts holds no key and no token: it makes new keys and asks the broker for its tokens again.

## Consequences

- A token the broker binds to the key is of no use to a holder of the token alone, once the destination checks a proof (garamsh/sluice#45 adds it).
- Each token costs one P-256 key generation, at most once every 5 minutes per workspace and connection.
- A broker that binds tokens must take each new key the gateway sends, since the key changes with each token and each restart.

## Signs the decision was wrong

- A destination or a broker needs the key to stay the same across tokens or restarts, such as one that registers a key once.
- The gateway's memory is found to be read by the workspace, which would put the key and the token in the bot's reach together.

## Options considered

- **A key in the workspace.** The bot could read it, and a VM's snapshot would copy it.
- **A key per workspace kept across tokens.** It would outlive the token it was made for, and a restored snapshot's workspace with the old Sandbox would meet it again; a key per token goes with the token at no further cost.
- **A key kept across restarts in the state directory.** A file outlives the run and the token, and the gateway asks for every token again after a restart in any case.
