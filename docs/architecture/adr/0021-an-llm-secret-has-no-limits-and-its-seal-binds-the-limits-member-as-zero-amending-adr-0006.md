# ADR 0021: an llm secret has no limits, and its seal binds the limits member as zero, amending ADR 0006

> Status: accepted
> Date: 2026-12-26

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

An `llm` secret could state the requests a minute and the tokens a day one workspace might take ([mvmd ADR 0111](https://github.com/garamsh/mvmd/blob/dev/docs/architecture/adr/0111-an-llm-secrets-key-is-put-in-only-at-the-gateways-llm-listener-for-a-model-it-allows-within-its-limits-and-the-gateway-counts-each-machines-usage-amending-adr-0104.md)). The gateway counted them in memory, for one gateway, from its start. [garam ADR 0442](https://github.com/garamsh/garam/pull/3626) takes them out of the kind a cluster's administrator writes: a count that starts again with a restart, and apart on each node, holds no budget. A model API's own console limits a key.

The seal binds the limits, in `llm.limits` of a sealed value's info. [ADR 0001](./0001-sluice-owns-the-gateway-its-control-api-and-the-sealed-format-a-caller-owns-who-may-use-what-and-the-three-modules-are-released-under-one-tag.md) item 7 has a change to what a seal binds take a new label, and a new label has every value sealed again.

## Decision

1. **`llm.limits` is gone from the table,** and a table that holds it is refused with 400, as one with any unknown field is.
2. **With it go** the 429 answer, the `LLMLimit` record, the event `sh.garam.sluice.llm.limit` of [ADR 0006](./0006-the-gateway-sends-its-llm-usage-and-limits-as-cloudevents-in-batches-to-one-sink-its-caller-names-with-an-id-a-reader-drops-a-repeat-by.md) and the metric `sluice.llm.limits`. The usage of each minute is counted, recorded, sent and metered as before.
3. **The info keeps the member `"limits":{"requestsPerMinute":0,"tokensPerDay":0}`** for every `llm` secret, and `sealed.LLM` has no field for it. The bytes are those a secret without limits had, so the label stays and such a value still opens. This is the form [ADR 0017](./0017-an-llm-secret-may-name-the-base-path-its-model-api-is-below-and-the-header-its-key-goes-in-which-the-seal-binds-only-when-stated.md) gave its members: what a secret does not state has the info it had.

## Consequences

- A value sealed for a secret that stated a limit does not open. The gateway logs `egress lacks a secret's value`, and the caller seals the value again.
- A reader of `GET /v1/records` or of the events takes no `llmLimit`.
- What a workspace spends is seen after the fact, in the usage, and stopped at the model API or by taking the secret off the workspace.

## Signs the decision was wrong

- Callers build a limit of their own in front of the LLM listener.
- A key is spent before anyone reads its usage, at a model API that limits none.

## Options considered

- **Leave the member out of the info, under a new label.** Every sealed value of every kind would be sealed again for a member that says nothing.
- **Take the field and ignore it.** A caller would believe in a limit nobody holds.
- **Keep the limits as an option.** They count one gateway since its start, which is not what a budget is.
