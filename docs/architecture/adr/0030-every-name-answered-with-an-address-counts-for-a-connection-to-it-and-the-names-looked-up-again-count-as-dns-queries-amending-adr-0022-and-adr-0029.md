# ADR 0030: every name answered with an address counts for a connection to it, and the names looked up again count as DNS queries, amending ADR 0022 and ADR 0029

> Status: accepted
> Date: 2026-12-27

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

[ADR 0029](./0029-a-program-that-knows-no-proxy-reaches-a-named-destination-on-any-tcp-port-by-the-name-the-gateway-answered-or-by-its-address-amending-adr-0019-and-adr-0020.md) items 4 and 5 take a connection to an address, made with no proxy, to a name of the workspace's `hosts` that was answered with it. A name that fits alone is followed to where it is now, and of several one that still leads to the address is taken, looked up again with up to 15 others. Two things were left open.

- A name fits when `hosts` has it with the connection's port. A name that `hosts` has with another port alone was not counted, so the one beside it was followed as if the address were its own.
- [ADR 0022](./0022-a-workspace-holds-at-most-1024-connections-and-a-new-table-ends-those-it-gives-no-right-to.md) item 2 gives a workspace 128 DNS queries at once. The names looked up again for its connections were in no count.

## Decision

1. **A name fits alone only when the workspace was answered the address for no other name,** as far as the gateway remembers: on whatever port `hosts` has the other, and when a later table has it no longer. ADR 0029 item 5 holds for the rest: a name that fits the port and still leads to the address is taken, the connection goes to that address and no other, and when none does it is closed, or goes to the address itself for a workspace with `internet`.
2. **The names looked up again to tell which is meant count with the workspace's DNS queries,** 128 at once for both, each name as one. They are counted all or none.
3. **A connection whose names are above that is closed,** for a workspace with `internet` too, with nothing looked up. It is counted and logged as `limited`, as a query above it is.
4. **The one lookup of a name to connect to it is not counted there,** for a `CONNECT` as for a name that fits alone. ADR 0022 item 3 counts its file descriptors with the connection's.

## Consequences

- A workspace's lookups take no place of another's.
- Eight connections at once to an address that 16 names or more were answered with are a workspace's most while their lookups last. A program that makes more connects again.
- A name that gives a few of its many addresses at a time is closed now and then where another name was answered with the same address, on any port.

## Signs the decision was wrong

- `limited` lines of workspaces whose programs connect to one address under many names.

## Options considered

- **Wait for a place.** The connection would hold its own place while it waits, and the program would see a slow server and not a refusal.
- **Look up as many of the names as there are places for.** Which name is found would depend on what else the workspace does at the moment.
