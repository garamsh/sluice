# ADR 0002: a secret is put in only for its hosts and the paths under its path prefix, which the seal binds only when the secret names one

> Status: accepted
> Date: 2026-12-16

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

Until now a secret was put in for the hosts it names, on any path ([mvmd ADR 0081](https://github.com/garamsh/mvmd/blob/dev/docs/architecture/adr/0081-a-machines-outbound-requests-go-through-an-egress-gateway-at-its-hosts-machine-gateway-address-which-puts-in-secrets-held-outside-the-machine-for-the-hosts-each-is-allowed-for.md) item 7, which [ADR 0001](0001-sluice-owns-the-gateway-its-control-api-and-the-sealed-format-a-caller-owns-who-may-use-what-and-the-three-modules-are-released-under-one-tag.md) item 4 takes by link). A host often serves more than one service: a path that echoes the request it was sent, in a body or an error, hands the workspace a value meant for another path of the same host. [mvmd ADR 0118](https://github.com/garamsh/mvmd/blob/dev/docs/architecture/adr/0118-a-workspace-is-an-agent-sandbox-sandbox-on-an-mvmd-runtimeclass-on-a-desktop-and-on-a-cluster-and-our-sleep-depths-node-wake-and-template-restore-go-under-it-through-its-extension-points-from-the-first-version.md) item 7 decided that a secret is bound to a host and a path prefix, not to a host alone; garamsh/sluice#2 does it here.

## Decision

1. **A secret may name a path prefix.** `egressapi.Secret` takes `pathPrefix`, and a binding of it is put in, and its body read, only for a request on one of its hosts whose path is under the prefix (`Bound.AllowsPath`). A secret that names none is put in on every path of its hosts, as before. A prefix is 1 to 1024 visible ASCII characters beginning with `/`, with no `%`, `?`, `#` or `\`, already in the clean form below; a table with another is refused whole.
2. **The path compared is made clean first, and a path that could read as another is under no prefix.** The request's path as it was sent, up to its query, has its percent-encoding decoded once and its `.` and `..` segments resolved, so `/a/../b` and `/a/%2e%2e/b` are `/b`. A path is held by no prefix when destinations differ on what it names: an encoded `/` or `\` (some split at it, some do not), a `\` or a `%` once decoded (some read `\` as `/`, some decode twice), an empty segment (some merge `//`), a dot segment with a parameter (`..;`, which some read as `..`), a `..` above the root, a control character, or a target that is not a path (`*`). Refusing those costs a request that uses one of them its secret; reading them as one server does would put the value in where another server reads another path. A prefix that ends in `/` holds the paths that begin with it; one that does not holds itself and the paths below it, so `/repos/a` holds `/repos/a/b` and not `/repos/ab`.
3. **A placeholder outside its secret's prefix refuses the request.** As for a host the secret is not allowed for (mvmd ADR 0081 item 7), the request is refused with 403 and the reason "the request carries a placeholder whose secret is not allowed for its path", nothing of it is forwarded, and the refusal is logged without the path, as every record is. A clear refusal tells the agent what it did, where a forwarded placeholder would come back as the destination's 401. A placeholder in the body of a request outside a body secret's prefix is not found, since the body is read only for a secret that applies, and goes on as it was sent.
4. **The seal binds the prefix, as a member present only when the secret names one.** The HPKE info ([mvmd ADR 0104](https://github.com/garamsh/mvmd/blob/dev/docs/architecture/adr/0104-a-secret-reaches-the-egress-gateway-sealed-with-hpke-to-a-cluster-gateway-key-bound-to-every-field-but-its-value-and-only-mvm-egress-opens-it-amending-adr-0081-item-6.md) item 5) gains `"pathPrefix"`, so a table cannot widen or drop the prefix of a value sealed with one. A secret that names none has the info it had before, byte for byte, so every value sealed before still opens and still means what it meant, and ADR 0001 item 7 holds without a new label: no info that existed changes its meaning, and two secrets that differ in their prefix never share an info.
5. **An `llm` secret names no prefix yet.** Its key is put in at the LLM listener, which builds its own upstream request and does not apply a prefix, so `egressapi` refuses an `llm` secret with one rather than ignore it (garamsh/sluice#11).
6. **The public modules change, so the next release carries new library tags.** `egressapi` and `sealed` gain fields, and the go.mod files require them at `v0.1.0-dev.2`, the tag this change is released with beside `egressapi/v0.1.0-dev.2` and `sealed/v0.1.0-dev.2` (ADR 0001 item 5).

## Consequences

- A caller narrows a secret by naming a prefix and sealing again; until it does, nothing changes for it. mvmd and garam expose the field in their own APIs when they move their pins to the release that carries it.
- A request whose path uses an encoded `/`, a `\`, `//` or `..;` gets no secret under a prefix, even where its destination would read it under the prefix.
- The LLM listener still puts a key in on any path of its one host until garamsh/sluice#11.

## Signs the decision was wrong

- A model API or service a caller needs routes on encoded slashes or empty segments, so a prefix refuses its own legitimate requests.
- A secret needs more than one prefix, so callers keep making one secret per path for the same value.

## Options considered

- **Forward a placeholder outside its prefix unchanged.** It leaks nothing, but the destination answers 401 for a reason the agent cannot see; refusing matches what a host the secret is not allowed for does.
- **Normalise as one server does (RFC 3986 dot-segment removal alone, or merged slashes as nginx does).** Each reads some path differently from the other, and the difference is exactly where a value would cross a prefix; refusing the ambiguous forms is safe whichever the destination is.
- **A new label for every seal, binding the prefix always.** It would make every value sealed before unopenable, or need two labels opened side by side, for no gain over a member that is absent when unset.
- **A list of prefixes.** One prefix is what mvmd ADR 0118 item 7 asks; a list can come later as its own member without changing this one.

## Notes

- 2026-12-17: Item 5 and the third consequence are closed by garamsh/sluice#11. The LLM listener now applies an `llm` secret's prefix to `/<path>`, the path it sends upstream, with `Bound.AllowsPath` as item 2 has it: a path outside it, or one that could read as another, is refused with 403 and logged, before the body is read or the request counted, and `egressapi` takes a `pathPrefix` on an `llm` secret. The seal already bound the prefix for every provider (item 4), so no info changes.
