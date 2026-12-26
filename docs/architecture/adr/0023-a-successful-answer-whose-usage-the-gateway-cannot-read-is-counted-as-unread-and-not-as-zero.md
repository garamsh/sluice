# ADR 0023: a successful answer whose usage the gateway cannot read is counted as unread, and not as zero

> Status: accepted
> Date: 2026-12-27

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

The LLM listener read `usage` and `message.usage` of an answer. OpenAI's Responses API ends a stream with `response.completed`, `response.incomplete` or `response.failed`, whose `response.usage` it did not read, so such a request counted no tokens. A count of zero from an answer the gateway could not read looks the same as an answer that used none, and there are other ways to the same: an answer or a line above the 4 MiB bound, a shape the gateway does not know, a stream cut before its end, and a Chat Completions stream that was not asked for `stream_options.include_usage`.

## Decision

1. **A request whose successful answer's usage is not read whole is counted as unread** beside its tokens, which hold what was read: `unreadRequests` in `LLMUsage`, so in the records and the events, the metric `sluice.llm.usage.unread` and `usageUnread` in the request's log line. The other fields keep their meanings, and `requests` holds the unread ones too.
2. **Whole** is an input and an output count, or an input that is the whole total, from a usage other than a stream's `message_start`, and for a stream its end: `message_stop`, `response.completed`, `response.incomplete`, `response.failed` or `[DONE]`.
3. **Only a request that runs a model is counted:** a `POST`, but to a path ending in `/count_tokens`, `/input_tokens` or `/cancel`. A retrieval, a list, a cancellation and a deletion are in no count of requests or tokens and are never unread, so a stored response's usage is not counted again each time it is fetched. A path the gateway does not know runs one. **A usage is due** from such a request answered 2xx, but to a path ending in `/moderations`; an error answer is never unread.
4. **A cached token is counted once.** Anthropic leaves cache reads and writes out of `input_tokens`, and the gateway adds them. OpenAI's `input_tokens` and `prompt_tokens` hold them, and the gateway reads none of the details that name them.

## Consequences

- A caller reads a count with unread requests as at least that many tokens.
- A model API's endpoint that takes a `POST`, answers 2xx with no usage and is not in item 3 is counted as unread until the list names it.
- A response made with `background` has no usage in the answer to the request that makes it, which is counted as unread. Its usage comes with a later retrieval, which is not counted, so its tokens are in no count.

## Signs the decision was wrong

- Unread requests from endpoints that use no tokens are common enough that a reader ignores the count.
- A model API counts cached tokens outside `input_tokens` or `prompt_tokens` without Anthropic's members.

## Options considered

- **Read the tokens from the request or estimate them.** An estimate in a count is read as a measurement.
- **A list of the paths a usage is due from.** A new endpoint would count zero and say nothing, which is the failure this decision is about.
- **Ask for `include_usage` on a workspace's behalf.** The gateway would rewrite the request and add a chunk the client did not ask for.
