# ADR 0014: the gateway adds a DPoP proof to each request it puts a token in that the broker bound to the proof key, amending ADR 0008 item 6

> Status: accepted
> Date: 2026-12-21

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

A token bound to a key protects only where the request carries a proof made with that key. The gateway holds the key ([ADR 0013](0013-the-gateway-makes-a-proof-key-for-each-broker-token-holds-it-in-memory-alone-beside-the-token-and-sends-its-public-jwk-in-the-token-request-amending-adr-0008.md)), so the gateway signs the proof, and the workspace never holds the key or the token (garamsh/sluice#45). [ADR 0008](0008-a-broker-secret-puts-in-a-short-lived-token-the-callers-token-broker-issues-for-the-workspace-kept-in-memory-for-five-minutes-at-most-and-the-broker-api-is-a-fourth-module-under-the-one-tag.md) item 6 has the gateway put the token in one header and change nothing else.

## Decision

1. **The answer says whether the token is bound.** `IssueTokenResponse.token_type` (field 6) is OAuth's token type (RFC 9449 section 7.1): `DPoP` when the broker bound the token to the request's `proof_jwk`, `Bearer` or empty when it did not, compared without case. Any other value refuses the answer as out of form: 502, and the request is never sent without the token (ADR 0008 item 7). Empty is `Bearer`, so a broker that does not set it keeps working.
2. **A second header for a bound token.** For a `DPoP` token, each request the token is put in also carries `DPoP`, a proof JWT per RFC 9449 section 4: the header `typ` `dpop+jwt`, `alg` `ES256` and `jwk`, the proof key's public half; the claims `jti` (128 random bits, new for each request), `htm` (the request's method), `htu` (`https://`, the destination's host, its port unless 443, and the request's path as sent, with no query or fragment), `iat` (the gateway's clock) and `ath` (the base64url of the token's SHA-256), signed with the proof key. This amends ADR 0008 item 6, which put the token in one header alone.
3. **The workspace's own proof is replaced.** A `DPoP` header the workspace sent on such a request is replaced by the gateway's, not kept beside it. On every other request a `DPoP` header is carried as the workspace sent it.
4. **The scheme is the broker's.** The token goes in the header and with the scheme the answer names, as ADR 0008 item 6 has it; a broker that binds a token names `DPoP` there (RFC 9449 section 7.1), and the gateway does not change it.
5. **A proof only with the token.** The proof is made once nothing refuses the request, so a request refused before its token is put in carries none, and no proof is sent without its token.

## Consequences

- A token a broker binds is of use only with a proof the gateway's key signs, so a token that leaks from a destination's logs is of no use to whoever reads it.
- A destination that checks DPoP sees the gateway's key, which changes with each token and each restart (ADR 0013), and cannot keep a key per bot.
- A request that carries two bound tokens in one header each carries one proof, of the last: RFC 9449 proves one token a request.

## Signs the decision was wrong

- A destination asks for a DPoP nonce (RFC 9449 section 8) and refuses the proof without one, which needs the gateway to retry with the nonce.
- A destination normalizes the target URI otherwise than the path as sent and refuses the proof for its `htu`.
- Apps need two bound tokens in one request.

## Options considered

- **A bool in the answer that the token is bound.** OAuth already names the token's type; a broker that issues tokens through an OAuth server passes its `token_type` on.
- **Sign the proof in the workspace.** The key would then be in the workspace, against ADR 0013.
