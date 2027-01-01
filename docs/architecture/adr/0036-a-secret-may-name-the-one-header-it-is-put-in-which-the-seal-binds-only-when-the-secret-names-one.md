# ADR 0036: a secret may name the one header it is put in, which the seal binds only when the secret names one

> Status: accepted
> Date: 2027-01-01

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

A secret states the hosts it is put in for and, since [ADR 0002](0002-a-secret-is-put-in-only-for-its-hosts-and-the-paths-under-its-path-prefix-which-the-seal-binds-only-when-the-secret-names-one.md), the paths. garamsh/sluice#69 asks that it may also state the one header it is put in, so that the sealer, who knows how the destination takes the credential, decides where the value goes. The token broker's answer already names a header and a scheme for its token ([ADR 0008](0008-a-broker-secret-puts-in-a-short-lived-token-the-callers-token-broker-issues-for-the-workspace-kept-in-memory-for-five-minutes-at-most-and-the-broker-api-is-a-fourth-module-under-the-one-tag.md)).

## Decision

1. **A secret may name a header, or say that it goes anywhere.** `egressapi.Secret` takes `header`, a `name` and an optional `scheme`, and `anywhere`, a boolean. It has the shape of the broker's `header` and `scheme`, so that a caller states where a credential goes in one way whether it seals the credential or a broker issues it. The name is an HTTP token of at most 128 bytes, and is none of `Host`, `Content-Length`, `Transfer-Encoding`, `Trailer`, `Connection`, `Keep-Alive`, `TE`, `Upgrade`, `Expect`, `DPoP`, `User-Agent` or one that begins `Proxy-`, which the gateway or the connection writes, changes or drops itself. The scheme is at most 64 visible ASCII characters.
2. **The placeholder of a secret with a header is the whole of that header or the request is refused.** The header is sent once, and its value is the scheme, one space and the placeholder, or the placeholder alone where there is no scheme; the scheme is compared letter for letter and the header's name without regard to case. A request that carries the placeholder anywhere else the gateway searches (another header, a longer value, the path, the query), or sends the header twice, is refused with 403 and nothing of it is forwarded. Such a secret turns on neither `body` nor `query`.
3. **No body is read for a secret with a header.** A body passes as it was sent, as for a secret that does not turn on `body`: streamed, of any size and `Content-Encoding`, with no value put in it, and a placeholder in it goes on as it is. A trailer after such a body is not searched either; one that was not declared before the body does not reach the destination, and a declared one refuses the request. Where the gateway reads the body for another secret that turns on `body`, the placeholder of a secret with a header found in it, or in a trailer after it, refuses the request as in item 2.
4. **The search is for the placeholder as it is.** A placeholder wrapped in another form, such as base64 in `Basic`, or percent-encoded, is not found, and goes on unchanged with no value put in.
5. **The seal binds the header, as a member present only when the secret names one.** The HPKE info gains `"header": {"name": ..., "scheme": ...}`, the name in lower case and `scheme` only when there is one, so a table cannot drop, add or change the header of a sealed value. A secret that names none has the info it had before, byte for byte, as with `pathPrefix` (ADR 0002 item 4). `anywhere` is bound by nothing: a secret that goes anywhere has the info of one that states neither.
6. **A new seal states which.** `egressapi.Secret.Seal` refuses a `fixed`, `githubApp` or `oauthRefresh` secret that names neither a header nor `anywhere`, and refuses whatever the gateway would refuse of it. The gateway takes a secret that states neither, and puts it in as one that goes anywhere. An `llm` secret's key goes in the header its `llm` names and a `broker` secret's token in the one the broker answers, so neither takes the two fields.

## Consequences

- A caller narrows a secret by naming a header and sealing it again with `egressapi.Secret.Seal`.
- A large or compressed body, such as a model request with images, reaches the destination as a stream, and the destination may receive a placeholder in it, which is no secret.
- The public modules change, so the next release carries new library tags (ADR 0001 item 5). A gateway of an earlier release refuses a table that states either field, so the gateway is upgraded before a caller seals with them.

## Signs the decision was wrong

- A destination takes a credential in the body as well as in a header, so a caller that sealed a header has to seal the value again with `anywhere` and `body`.
- A destination takes one credential in either of two headers, so callers seal one value twice.

## Options considered

- **A list of headers.** One header is what the broker's answer names and what the issue asks; a list can come later as its own member.
- **Put the value only in the header and forward other occurrences unchanged.** It puts the value nowhere else either, but the destination refuses the request for a reason the client cannot see, as with a placeholder outside its path prefix (ADR 0002).
- **Read the body to refuse a placeholder in it.** A body read is held whole, within 1 MiB and with no `Content-Encoding`, before anything goes upstream, which refuses a large or compressed model request and streams none. The placeholder is no secret and no value goes into the body either way, so the refusal is worth less than what it costs.
- **Bind `anywhere` too.** Bound only when true it would leave earlier seals as they were, but dropping it from a table changes nothing the gateway does, so the seal has nothing to hold.
