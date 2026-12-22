# ADR 0017: an llm secret may name the base path its model API is below and the header its key goes in, which the seal binds only when stated

> Status: accepted
> Date: 2026-12-23

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

The LLM listener sends a workspace's `/v1/messages` to `/v1/messages` on the secret's host, with the key in the header the protocol's own provider reads ([mvmd ADR 0111](https://github.com/garamsh/mvmd/blob/dev/docs/architecture/adr/0111-an-llm-secrets-key-is-put-in-only-at-the-gateways-llm-listener-for-a-model-it-allows-within-its-limits-and-the-gateway-counts-each-machines-usage-amending-adr-0104.md)). A gateway of many models speaks a known protocol under a path of its own, and may take the key in another header: OpenRouter's API reference, read on 2026-12-23, has the Anthropic Messages protocol at `https://openrouter.ai/api/v1/messages` with `Authorization: Bearer`. Such a gateway also reads more than `model` from a body: `models` and `fallbacks` name models it runs when the first fails, and a stored `preset` can set the model. A workspace could name an allowed model in `model` and run another through them.

## Decision

1. **`llm.basePath` is the path on the host below which the model API is.** The listener sends `/<path>` to `<basePath>/<path>`. It has a path prefix's form ([ADR 0002](0002-a-secret-is-put-in-only-for-its-hosts-and-the-paths-under-its-path-prefix-which-the-seal-binds-only-when-the-secret-names-one.md) item 1) and does not end in `/`. A request whose path, made clean as ADR 0002 item 2 has it, is not under the base path, or could read as another, is refused with 403 before its body is read.
2. **A `pathPrefix` is judged on the path the host gets,** base path included, since it names paths of the host.
3. **`llm.keyHeader` is the header the key goes in:** `x-api-key`, as it is, or `authorization`, as a bearer token. The key goes in one header, never both. `llm.provider` stays the protocol spoken.
4. **Absent, each is as before.** The path is the workspace's, the header the provider's own, and the table's encoding and the seal's info are the same bytes: the info holds `basePath` and `keyHeader` only when the secret states them, so every value sealed before opens.
5. **A body that could run a model the secret does not allow is refused, for every `llm` secret.** Each entry of a top-level `models` or `fallbacks`, a string or an object with a `model`, must name an allowed model (403). One in another form, a top-level `preset`, and one of these keys held twice or in another case are refused (400), as `model` is.

## Consequences

- A gateway from before this change refuses a whole table that holds either setting, since it takes no field it does not know, and keeps the table before. Every gateway is updated before a secret states one.
- A gateway that speaks either protocol is reached by a secret's settings; no code or type names one.
- A secret whose `pathPrefix` was written for the model API's own paths, such as `/v1/`, must include the base path once it states one.
- Other fields can still have such a gateway run another model or send the prompt to a third party, such as a plugin, a server-side tool with a model of its own or a web search. This check does not read them.

## Signs the decision was wrong

- A model API takes its key in a third header, or needs a header beside the key.
- A gateway of many models adds a field that sets the model, so the list of keys refused follows its releases.

## Options considered

- **A provider for each such gateway.** The provider names the protocol, and a new one for each gateway would repeat a protocol's code for a path and a header.
- **The base path in `hosts`.** A host is matched against the workspace's hosts and dialled; a path there would change what every other provider's hosts mean.
- **Removing the fallback and preset fields and sending the rest.** The workspace would get an answer to a request it did not send; a refusal tells it why.
