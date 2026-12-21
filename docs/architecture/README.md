# Architecture

Current architecture of the system and the decisions behind it. This file is the index; workers read it before touching code, the PM keeps it honest.

## Structure

- **Responsibility documents** (one `.md` per domain or concern, e.g. `memory.md`, `gateway.md`) — the single source of truth for how the system is shaped *now*. To know the current state, read only these.
- **`adr/`** — the record of individual decisions: direction taken, context, rejected alternatives.

## Rules

1. **Responsibility document skeleton**: current decisions (consolidated) / rationale summary with links to the relevant ADRs / open questions. Do not copy ADR content — synthesize the present state.
2. **ADRs are append-only.** Once merged, the body is frozen. Exceptions: updating the status field (`accepted` → `superseded by ADR-XXXX`), fixing typos or broken links, and appending a dated entry under `## Errata` when the decision stands but a fact supporting it was wrong — the erratum names what falsified it, and the original text stays intact. A changed decision means a new ADR that supersedes the old one — never an edit. An ADR number is never reused or renumbered. An ADR whose subject was removed is not deleted: its status changes, under the status-field exception above, to `retired by PR #N: <reason>`, naming the pull request that removed the subject and why. A deleted or renumbered ADR breaks every citation of it, in this repository and in others.
3. **Decisions land in pairs.** A PR that adds or supersedes an ADR must update the affected responsibility documents in the same PR. A PR with only one of the two is rejected — the final state must always live in the responsibility documents.
4. Keep this index current: every responsibility document and every ADR is listed here. `structures/` is not — bootstrap deletes it, and an entry for a file that is about to go leaves the index wrong. An ADR covers a decision that changes a project rule — a settled choice that does not affect the rules does not earn one. A retired ADR stays listed, marked retired. A project that already deleted ADRs restores nothing: it lists each deleted number as removed, with the reason, so the number stays visibly taken.
5. **Every domain or concern has a responsibility document.** The PR that introduces one adds its document; the PR that removes one deletes it. A system with no code yet has no more than `structure.md` (rule 6), and that is the correct state.
6. **Structural rules live in `structure.md`.** The shape chosen at bootstrap imposes rules — what the unit is, what may reference what, when a new one is earned — and they belong in the responsibility document for that concern, where a reviewer cites one by line and a correction is an ordinary edit. Not the ADR: rule 2 freezes that body, so superseding the choice of shape would be the price of fixing a rule's wording.
7. **A point the structural rules leave to the project is settled in an ADR** — the one recording the shape where the question is met at bootstrap, a later one where it is met later. Which side is taken decides what counts as a defect, so it is a decision under rule 4, and the ADR still holds the record after bootstrap. Nothing obliges a project to settle a question it has not met: until then the point waits under `structure.md`'s open questions, where it binds nothing, and moves into that document's current decisions when the project takes a side.
8. **Structural rules yield only to what a framework imposes.** Where `structure.md` and a convention file decide the same case differently, `structure.md` governs, unless the stack-specific file that applies decides it as its framework imposes it — the alternative fails to build or run, so the project cannot restate it. A stack file's spelling of a structural rule is not that: the rule it spells is `structure.md`'s. The shape chosen at bootstrap is this project's own refinement of what a stack-neutral file states for every project. A project with no `structure.md` meets no such conflict, and this rule asks nothing of it.

## Index

Responsibility documents:

- [structure.md](./structure.md) — the shape the code is partitioned into, what may reference what, the one composition site, the ports, and when a new port is earned
- [egress.md](./egress.md) — what the gateway is and does: how it runs, how it knows a workspace, the destinations it carries a tunnel to, where it puts a secret in, its control API, records, events and metrics

The steps an operator runs to run the gateway and put secrets through it are in [../operations/egress-gateway.md](../operations/egress-gateway.md); they follow these documents and decide nothing in them.

Decisions:

- [ADR 0001](./adr/0001-sluice-owns-the-gateway-its-control-api-and-the-sealed-format-a-caller-owns-who-may-use-what-and-the-three-modules-are-released-under-one-tag.md) — sluice owns the gateway, its control API and the sealed format; a caller owns who may use what; and the three modules are released under one tag
- [ADR 0002](./adr/0002-a-secret-is-put-in-only-for-its-hosts-and-the-paths-under-its-path-prefix-which-the-seal-binds-only-when-the-secret-names-one.md) — a secret is put in only for its hosts and the paths under its path prefix, which the seal binds only when the secret names one
- [ADR 0003](./adr/0003-the-gateway-takes-a-workspaces-ports-80-and-443-at-transparent-listeners-by-host-and-server-name-and-counts-what-it-records-as-opentelemetry-metrics.md) — the gateway takes a workspace's ports 80 and 443 at transparent listeners, by Host and server name, and counts what it records as OpenTelemetry metrics
- [ADR 0004](./adr/0004-the-sealed-formats-labels-are-sluices-own-before-its-first-release-and-values-sealed-with-mvmds-labels-are-sealed-again.md) — the sealed format's labels are sluice's own before its first release, and values sealed with mvmd's labels are sealed again
- [ADR 0005](./adr/0005-on-a-pc-the-gateway-keeps-its-key-in-the-os-keychain-through-go-keyring-and-in-its-key-directory-with-a-warning-where-there-is-no-keychain.md) — on a PC the gateway keeps its key in the OS keychain through go-keyring, and in its key directory, with a warning, where there is no keychain
- [ADR 0006](./adr/0006-the-gateway-sends-its-llm-usage-and-limits-as-cloudevents-in-batches-to-one-sink-its-caller-names-with-an-id-a-reader-drops-a-repeat-by.md) — the gateway sends its LLM usage and limits as CloudEvents in batches to one sink its caller names, with an id a reader drops a repeat by
- [ADR 0007](./adr/0007-the-gateway-answers-a-workspaces-dns-only-for-the-names-its-hosts-permit-with-the-addresses-the-address-check-admits.md) — the gateway answers a workspace's DNS only for the names its hosts permit, with the addresses the address check admits
- [ADR 0008](./adr/0008-a-broker-secret-puts-in-a-short-lived-token-the-callers-token-broker-issues-for-the-workspace-kept-in-memory-for-five-minutes-at-most-and-the-broker-api-is-a-fourth-module-under-the-one-tag.md) — a broker secret puts in a short-lived token the caller's token broker issues for the workspace, kept in memory for five minutes at most, and the broker's API is a fourth module under the one tag
- [ADR 0009](./adr/0009-sluice-is-a-hexagonal-application-whose-inside-holds-the-policy-and-key-insertion-decisions-in-types-of-its-own.md) — sluice is a hexagonal application, whose inside holds the policy and key-insertion decisions in types of its own
- [ADR 0010](./adr/0010-a-releases-package-files-are-signed-with-the-projects-openpgp-key-as-mvmds-are-and-the-release-store-keeps-no-index-since-a-caller-takes-a-release-by-its-tag.md) — a release's package files are signed with the project's OpenPGP key, as mvmd's are, and the release store keeps no index, since a caller takes a release by its tag
- [ADR 0011](./adr/0011-the-gateway-holds-the-key-it-read-from-the-keychain-and-asks-the-keychain-no-more-amending-adr-0005-item-3.md) — the gateway holds the key it read from the keychain and asks the keychain no more, amending ADR 0005 item 3
- [ADR 0012](./adr/0012-the-token-request-names-the-workspace-by-the-id-of-the-socket-or-source-address-it-came-in-on-and-a-desktop-bot-has-a-socket-pair-of-its-own-amending-adr-0008-items-2-and-3.md) — the token request names the workspace by the ID of the socket or source address it came in on, and a desktop bot has a socket pair of its own, amending ADR 0008 items 2 and 3
- [ADR 0013](./adr/0013-the-gateway-makes-a-proof-key-for-each-broker-token-holds-it-in-memory-alone-beside-the-token-and-sends-its-public-jwk-in-the-token-request-amending-adr-0008.md) — the gateway makes a proof key for each broker token, holds it in memory alone beside the token, and sends its public JWK in the token request, amending ADR 0008
