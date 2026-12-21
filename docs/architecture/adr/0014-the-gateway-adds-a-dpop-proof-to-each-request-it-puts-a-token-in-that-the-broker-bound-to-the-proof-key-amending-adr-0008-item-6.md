# ADR 0014: the gateway adds a DPoP proof to each request it puts a token in that the broker bound to the proof key, amending ADR 0008 item 6

> Status: accepted
> Date: 2026-12-21

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

A token bound to a key protects only where the request carries a proof made with that key. The gateway holds the key ([ADR 0013](0013-the-gateway-makes-a-proof-key-for-each-broker-token-holds-it-in-memory-alone-beside-the-token-and-sends-its-public-jwk-in-the-token-request-amending-adr-0008.md)), so the gateway signs the proof, and the workspace never holds the key or the token (garamsh/sluice#45). [ADR 0008](0008-a-broker-secret-puts-in-a-short-lived-token-the-callers-token-broker-issues-for-the-workspace-kept-in-memory-for-five-minutes-at-most-and-the-broker-api-is-a-fourth-module-under-the-one-tag.md) item 6 has the gateway put the token in one header and change nothing else.

## Decision

1. **The answer says whether the token is bound.** `IssueTokenResponse.token_type` (field 6) is OAuth's token type (RFC 9449 section 7.1): `DPoP` when the broker bound the token to the request's `proof_jwk`, `Bearer` or empty when it did not, compared without case. Any other value refuses the answer as out of form: 502, and the request is never sent without the token (ADR 0008 item 7). Empty is `Bearer`, so a broker that does not set it keeps working.
2. **A second header for a bound token.** For a `DPoP` token, each request the token is put in also carries `DPoP`, a proof JWT per RFC 9449 section 4: the header `typ` `dpop+jwt`, `alg` `ES256` and `jwk`, the proof key's public half; the claims `jti` (128 random bits, new for each request), `htm` (the request's method), `htu` (`https://`, the destination's host, its port unless 443, and the request's path as sent, with no query or fragment), `iat` (the gateway's clock at the moment it signs, so after any wait for the request's body) and `ath` (the base64url of the token's SHA-256), signed with the proof key. This amends ADR 0008 item 6, which put the token in one header alone.
3. **The workspace's own proof is replaced.** A `DPoP` header the workspace sent on such a request is replaced by the gateway's, not kept beside it. On every other request a `DPoP` header is carried as the workspace sent it.
4. **The scheme is the broker's.** The token goes in the header and with the scheme the answer names, as ADR 0008 item 6 has it; a broker that binds a token names `DPoP` there (RFC 9449 section 7.1), and the gateway does not change it. The gateway does not check that a `DPoP` token's scheme is `DPoP`: a broker that names `Bearer` for it sends a bound token as Bearer beside a proof, and the broker's contract (`token_type` in `token.proto`) says so.
5. **A proof only with the token.** The proof is made once nothing refuses the request, so a request refused before its token is put in carries none, and no proof is sent without its token.
6. **A nonce is asked for once and kept in memory.** An answer to a request with a proof carries a `DPoP-Nonce` (RFC 9449 sections 8.1 and 9.1, at most 1024 bytes of visible ASCII with no quote or backslash; any other is ignored), which the gateway keeps, the latest for each origin (scheme, host and port), in memory alone, and puts in the `nonce` claim of the proof of each later request to that origin. An answer that asks for a nonce (a 401 whose `WWW-Authenticate` holds `use_dpop_nonce`, or a 400, each with a `DPoP-Nonce`; RFC 9449 sections 8 and 9) is not given to the workspace: the gateway sends the request once more, on a connection it opens as for the first (the address check and the TLS verification apply again), with a new proof (a new `jti`) that holds the nonce. The second answer is given as it is, whatever it is. A request whose body is more than the gateway reads for a secret in a body (`maxBody`) cannot be sent twice, and its answer is given as it is. The gateway keeps the nonces of at most 4096 origins, and forgets them all past that.
7. **One proof a request, so one bound token.** A request carries one `DPoP` header, and a destination refuses one with two (RFC 9449 section 4.3), so the gateway cannot give each of two bound tokens a proof of its own. A request whose placeholders put in two tokens bound to different proof keys is refused with 502, and none of it is sent. A token not bound (`Bearer`) beside a bound one is put in as it is.

## Consequences

- A token a broker binds is of use only with a proof the gateway's key signs, so a token that leaks from a destination's logs is of no use to whoever reads it.
- A destination that checks DPoP sees the gateway's key, which changes with each token and each restart (ADR 0013), and cannot keep a key per bot.
- A request that carries two bound tokens is refused, not sent with a proof that fits one of them: RFC 9449 proves one token a request (item 7).
- A request sent twice is sent whole twice, so a destination sees it twice when it asks for a nonce only after it acted; RFC 9449 section 8 has the destination refuse before it acts.
- The nonce is kept for the origin, not for a workspace or a key, so one workspace's request teaches the nonce another's uses; a nonce is the destination's to give, and holds nothing of a workspace.

## Signs the decision was wrong

- A destination asks for a new nonce more than once a request, or a nonce through a header other than `DPoP-Nonce`.
- A destination normalizes the target URI otherwise than the path as sent and refuses the proof for its `htu`.
- Apps need two bound tokens in one request.

## Options considered

- **A bool in the answer that the token is bound.** OAuth already names the token's type; a broker that issues tokens through an OAuth server passes its `token_type` on.
- **Sign the proof in the workspace.** The key would then be in the workspace, against ADR 0013.
