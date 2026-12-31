# ADR 0033: a table may name the revision it replaces, so that one its sender gave up takes the place of none that came after it, amending ADR 0027

> Status: accepted
> Date: 2026-12-31

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

[ADR 0027](./0027-a-product-starts-the-gateway-as-a-process-of-its-own-is-the-one-writer-of-its-table-and-replaces-it-by-a-lock-on-its-state-directory.md) item 3 has one writer send the whole table, and item 5 of [its operations guide](../../operations/egress-gateway.md) has it give each call a time limit. A call that is given up may still be on its way, as over a stream into a virtual machine that stood still while the computer slept. What a table takes away has to stay away whatever arrives after it, and the writer has to be able to know that it does.

## Decision

1. **The health answers a revision.** `revision` is how many tables this process has taken: 0 before the first, and one more with each. A table that is refused changes nothing of it.
2. **A table may name the revision it replaces,** `replaces`, and then names the `instance` too, since a gateway started again counts anew. One that names a revision and no instance is refused with 400.
3. **At any other revision the gateway answers 412** and keeps the table it holds. The check and the change are one step, so of the tables made for one revision at most one is taken.
4. **A table without `replaces` is taken at any revision,** as before this decision.
5. **A writer reads the health, then sends.** Answered 412, it reads the health again and sends its newest table. After a call it gave up it does the same before it counts a right as taken away: the table it gave up was either taken before the health was read, and is replaced, or names a revision that is gone once the next is taken.

## Consequences

- A writer asks once more for each table it sends, over the same socket.
- A writer that sends a table, gives it up and sends nothing after it does not know which of the two tables is held, as before. It may read the health.
- An `egressapi` of this release sends `replaces` only where its caller sets it, and a gateway of an older release refuses a table that has it with 400, as it does every member it does not know. A product carries both at one tag (ADR 0027 item 1).

## Signs the decision was wrong

- Writers answer 412 by sending again without `replaces`.
- Two programs of one product write the table, and each keeps being answered 412.

## Options considered

- **A number the writer counts up, of which the gateway takes no lower one.** The writer would keep the number over its own restarts, or take it from a clock that can be set back.
- **`ETag` and `If-Match`.** They say the same in HTTP's words. The instance is already a member of the table and of the health, and a revision means nothing without it.
- **A gateway that drops a table whose sender hung up.** The gateway learns of the end no sooner than of the table where both waited for it, and one that is halfway through a table has no end to look for.
- **Asking which table is held after each change.** A table that was given up can still come after the answer.
