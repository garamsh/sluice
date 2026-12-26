# ADR 0025: a binding may pause an llm key, which the LLM listener answers 429 without sending anything on

> Status: accepted
> Date: 2026-12-27

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

A caller may need a workspace to stop using a model API's key for a while: a budget is spent, or the provider limits the key until a time it names. The only way was to take the binding out of the table, after which a request is answered 404 as for a secret the workspace never bound: the client learns neither why nor when to come back.

## Decision

1. **A binding of an `llm` secret may hold `paused: {reason, until}`.** A table that pauses another binding does not check. `reason` is 1 to 256 bytes of printable characters, so it holds no line break. `until`, a time, is optional: without it the pause lasts while the table holds it, and with it the pause holds nothing once that time has come.
2. **The LLM listener answers a paused key 429** once it has checked the placeholder, before it reads the body to judge it and before anything goes to the model API. The body is in the error shape of the secret's `llm.provider`, its type `rate_limit_error` and its message `the key is paused: <reason>`.
3. **The answer says not to retry:** `x-should-retry: false`, which the official Anthropic and OpenAI SDKs in Python and TypeScript read, and `Retry-After`, the seconds until `until`, at most 86400, when there is one.
4. **A pause ends no answer under way** and takes the key from no request already past the check. A table without it takes effect for the next request.

## Consequences

- Every request with the key is answered 429, a `GET` and a cancellation among them, so a `background` response made before the pause can be neither fetched nor cancelled while it lasts.
- A paused request is logged and is in no usage count, since its body is not read for a model.
- A client that does not read `x-should-retry` may send again, and is answered the same.
- The reason reaches the workspace, so a caller writes nothing there the workspace may not read.

## Signs the decision was wrong

- Callers need to pause a secret that is not an `llm` one.
- A client retries a paused key in a loop despite the headers.

## Options considered

- **Take the binding out.** The answer is 404, which names neither the reason nor a time.
- **A field of the secret.** One pause would hold every workspace that binds it, and what one may use is said by its binding.
- **403.** The SDKs raise it as a permission the caller lacks, not as one to come back for.
