# ADR 0016: on a cluster the gateway shows a dns:/// broker the cluster's X.509-SVID as its client certificate, read from files, and names the bot in the request, amending ADR 0008 item 5

> Status: accepted
> Date: 2026-12-21

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

Decided (2026-12-21, garamsh/sluice#47): the bot identity standard has three roles. The owner, a token's `sub`, is a person, an organization or a team; the device is the desktop daemon or the cluster; the bot, `act`, is the bot. A cluster is a device and never an owner: an organization registers it once, and it then proves with its SPIFFE workload identity that a bot runs on a cluster that organization registered, and fetches that bot's tokens.

On a cluster the gateway authenticates to the broker with a projected service account token sent as bearer metadata (`--token-broker-token-file`, [ADR 0008](0008-a-broker-secret-puts-in-a-short-lived-token-the-callers-token-broker-issues-for-the-workspace-kept-in-memory-for-five-minutes-at-most-and-the-broker-api-is-a-fourth-module-under-the-one-tag.md) item 5). That names a service account of one cluster, not a workload identity a broker outside that cluster's API server can verify.

## Decision

1. **The device's certificate.** `--token-broker-cert-file` and `--token-broker-key-file` name a client certificate in PEM and its key, which the gateway shows a `dns:///` broker in the TLS handshake: on a cluster the cluster's X.509-SVID, which a SPIFFE Workload API helper or a CSI driver writes to those files. The gateway takes no Workload API client and no new dependency.
2. **Both or neither, and only over TLS.** One flag without the other is refused, both are refused with a `unix:///` broker, which is reached without TLS, and either is refused without `--token-broker`. Unset, the gateway behaves as before.
3. **Read again at each new connection.** The pair is read at each handshake, as `--token-broker-ca-file` is, so a rotated SVID is shown on the next connection with no restart, and a connection already open is kept. A pair that cannot be read, or whose key does not match its certificate, fails the handshake: the call is refused as the broker being unreachable (`UNAVAILABLE`), the workspace's request with 502, and the request is never sent without the token (ADR 0008 item 7). The failure is logged once until it changes, naming the two files and never what they hold. The pair is not read at the start, since a helper may write it after the gateway starts.
4. **The certificate names the device, the request the bot.** The gateway goes on naming the bot in each request by its workspace's ID, Sandbox (namespace, name, uid) and principal ([ADR 0012](0012-the-token-request-names-the-workspace-by-the-id-of-the-socket-or-source-address-it-came-in-on-and-a-desktop-bot-has-a-socket-pair-of-its-own-amending-adr-0008-items-2-and-3.md)); nothing in the certificate names a bot. The broker judges both, the device from the connection and the bot from the request, from its own record of which organization registered the cluster and which bots run there.
5. **A JWT-SVID needs no change.** `--token-broker-token-file` already sends a file's token as `authorization: Bearer` metadata, read before each call, so a JWT-SVID a helper writes there works as it is. The rest of ADR 0008 item 5 stands.

## Consequences

- A broker outside the cluster verifies the gateway with the trust domain's bundle, with no access to the cluster's API server.
- Every bot on one cluster shares one device identity, so the broker tells them apart by the request alone, which the gateway fills from the workspace the connection came in on and never from what the workspace says.
- A cluster's device can be cut off by the broker alone, one of the three kill switches, without touching its bots' records.
- A pair that is missing or broken stops every broker secret on that gateway until it is fixed, as a broker that is down does.

## Signs the decision was wrong

- The helpers that write SVIDs to files are not available where the gateway runs, and the gateway needs a Workload API client of its own.
- A broker needs the device to name the bot, such as a certificate per bot.
- Rotation leaves the certificate and key out of step for long enough that handshakes fail between the two writes.

## Options considered

- **Map the service account token to a SPIFFE ID at the broker.** The mapping would be the broker's own, and the credential would still not be an SVID a broker outside the cluster verifies.
- **A SPIFFE Workload API client in the gateway.** It brings a dependency and a socket into the process that holds tokens, for what a helper writing files already gives.
- **Read the pair once at the start.** A rotated SVID would need the gateway's restart, which drops every token and proof key (ADR 0013).
