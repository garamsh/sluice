# ADR 0004: the sealed format's labels are sluice's own before its first release, and values sealed with mvmd's labels are sealed again

> Status: accepted
> Date: 2026-12-17

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

A sealed value opens only under the HPKE info it was sealed with, which begins with a label naming the kind of value and the format's version ([mvmd ADR 0104](https://github.com/garamsh/mvmd/blob/dev/docs/architecture/adr/0104-a-secret-reaches-the-egress-gateway-sealed-with-hpke-to-a-cluster-gateway-key-bound-to-every-field-but-its-value-and-only-mvm-egress-opens-it-amending-adr-0081-item-6.md) item 5). When the gateway moved here (garamsh/sluice#1), `sealed` kept mvmd's labels, `mvmd egress secret value v1` and `mvmd egress oauth client secret v1`, because that move was to change no behaviour, and [ADR 0001](0001-sluice-owns-the-gateway-its-control-api-and-the-sealed-format-a-caller-owns-who-may-use-what-and-the-three-modules-are-released-under-one-tag.md) item 7 left whether to rename them before `v0.1.0` as its own decision. ADR 0001 item 7 also makes the labels part of the format: after the first release a label's text cannot change without leaving every value sealed under it unopenable, so a public format's names are settled in its first version ([garamsh/discussions#10](https://github.com/garamsh/discussions/discussions/10) §1). garamsh/sluice#7 asks for that decision before `v0.1.0`.

## Decision

1. **The labels are sluice's.** `sealed.ValueLabel` is `sluice secret value v1` and `sealed.ClientSecretLabel` is `sluice oauth client secret v1`. They name the format of this repository, not the caller it came from, and keep the shape item 7 of ADR 0001 gives them: the kind of value and the format's version.
2. **No alias.** The gateway opens a value under the new label only; it does not try mvmd's labels as well. sluice has released only `v0.1.0-dev.N` tags, which its two callers, mvmd and garam, take, so the values sealed under the old labels are theirs and are few; a gateway that opened both would keep two labels for one meaning for good, which item 7 of ADR 0001 forbids.
3. **Every value sealed before is sealed again.** A value or client secret sealed under mvmd's labels does not open from the release that carries this change: the gateway lacks it, refuses with 503 the requests that need it and logs `egress lacks a secret's value` with the reason, as for any value that does not open. Its caller seals it again with the same fields and puts it again ([egress-gateway.md](../../operations/egress-gateway.md) §Seal again after the labels changed).
4. **The callers move together.** The change is released with new `egressapi/` and `sealed/` tags beside the root tag (ADR 0001 item 5). mvmd (`lib/machineapi`'s sealing, `mvmctl`) and garam move their pins to that tag together with the `sluice` they run, since a caller that seals under one label and a gateway that opens under the other share no value.
5. **This takes over ADR 0001 item 7's open question;** the rest of that item stands: from here on the sealed format changes only by a new label, never a new meaning of an old one.

## Consequences

- Every secret a caller has put is sealed again once, when the caller and its gateway move to the release that carries this. Until a secret is sealed again, the requests that need it are refused with 503 rather than sent without it.
- A caller must hold, or get again from its source, each value it seals: the gateway and the Machine API hold only sealed bytes, so nothing re-seals on a caller's behalf.
- A sealing implementation outside Go, written to mvmd ADR 0104's text, uses the new labels from that release.

## Signs the decision was wrong

- A caller has values it can no longer obtain in plaintext, and so cannot seal them again without rotating them at their source.
- Another caller appears that took a `v0.1.0-dev.N` tag and sealed values under mvmd's labels.

## Options considered

- **Keep mvmd's labels.** No value needs sealing again, but every seal of sluice names another project in its format for as long as the format lives.
- **New labels, with the old ones opened as aliases until `v0.1.0`.** It spares a re-seal now, but the aliases would have to be removed later, which is the same re-seal at a later and less certain time, and two labels for one meaning are what ADR 0001 item 7 forbids.
- **A label that names the version of the release (`sluice secret value v0.1`).** The label versions the format, not the release; a release that does not change the format keeps it.
