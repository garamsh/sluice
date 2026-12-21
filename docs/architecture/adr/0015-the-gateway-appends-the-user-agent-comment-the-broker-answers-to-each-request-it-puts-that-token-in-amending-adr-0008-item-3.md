# ADR 0015: the gateway appends the User-Agent comment the broker answers to each request it puts that token in, amending ADR 0008 item 3

> Status: accepted
> Date: 2026-12-21

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

The bot identity standard marks an outbound request made with an owner's authority with a User-Agent that names the bot and its owner. The gateway changes no User-Agent: it writes none the workspace did not send (`keep` in `internal/gateway/substitute.go` at garamsh/sluice 766701150563db43e7ff1cddc2910f65a652ded6). It knows neither the bot nor the owner, and names nothing of its callers; the broker knows both (garamsh/sluice#46).

## Decision

1. **The answer may carry a comment.** `IssueTokenResponse.user_agent_comment` (field 5) is text the broker chooses, empty for none: at most 256 bytes of visible ASCII with single spaces between them, and no parenthesis or backslash, so it is one comment (RFC 9110 section 5.6.5). An answer whose comment is not of that form is refused as out of form: 502, and the request is never sent without the token ([ADR 0008](0008-a-broker-secret-puts-in-a-short-lived-token-the-callers-token-broker-issues-for-the-workspace-kept-in-memory-for-five-minutes-at-most-and-the-broker-api-is-a-fourth-module-under-the-one-tag.md) item 7). This amends ADR 0008 item 3, whose answer carried no comment.
2. **It goes where the token goes.** Each request the token is put in has the comment appended, in parentheses and after a space, to the User-Agent the workspace sent; a request with no User-Agent gets the comment alone, `(<comment>)`.
3. **Nothing else is marked.** Every other request keeps the User-Agent the workspace sent, or none: one to the same host with no placeholder, one that carries another secret, and one whose token's answer has no comment. A tunnel the gateway does not open is not read and not marked.
4. **The text is the broker's.** The gateway judges only the comment's form, not what it names.

## Consequences

- A destination and its logs see which bot and owner a request with a broker's token was made for, in the words the broker chose.
- Whether the owner's identity goes to the destination is the broker's decision, per answer.
- A workspace cannot remove the comment from a request that carries the token, and can mark no request with it itself, since only the gateway appends it.

## Signs the decision was wrong

- A destination rejects a User-Agent with a comment, or one longer than the workspace's.
- Requests made with an owner's authority need marking where no broker token goes, such as in a tunnel.

## Options considered

- **A User-Agent the gateway writes from the table.** The gateway would then name its caller's bots and owners, which it does not know and ADR 0008 item 2 leaves to the broker.
- **Replace the User-Agent whole.** The destination would lose what the workspace's client said about itself.
