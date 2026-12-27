# ADR 0028: an internal destination and a model API are reached only at the addresses set for them, amending ADR 0019

> Status: accepted
> Date: 2026-12-27

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

[ADR 0019](./0019-the-gateway-refuses-every-address-that-is-not-public-and-a-workspaces-named-destination-or-a-model-api-alone-may-be-at-an-internal-one.md) items 5 and 6 let a workspace's `internal` destination, and an LLM secret's model API, be at any private address. A caller that knows where such a name belongs has no field to say so (garamsh/sluice#74). One whose services change their addresses, as a cluster's do, does not know it.

## Decision

1. **`internalAddresses` of a workspace sets the addresses of an `internal` destination:** a map from an entry, `<name>:<port>` as `internal` writes it, to a list of addresses and prefixes. An entry with no key is as before. An entry with a list is connected to at the addresses in it. One whose list is empty is connected to at none.
2. **`addresses` of an `llm` secret does the same for its model API.** No field sets none, and `[]` admits none. A secret of another provider with the field refuses the table, since its host is reached as the workspace's destination or at a public address.
3. **The lists narrow what ADR 0019 items 5 and 6 open, and nothing else:** a private address, one on a network of the host's, one in `forbidden`. They open nothing, so a listed loopback address stays refused. A public address is connected to as before, and so is one of the range `--fake-ip-range` admits ([ADR 0024](./0024-a-flag-admits-a-fake-ip-range-for-the-destinations-a-table-names-and-for-no-other-amending-adr-0019.md)).
4. **The address connected to is the one checked.** A name is resolved once for a connection, and the first admitted answer that connects is used. An IPv4 address inside an IPv6 one, mapped or in `64:ff9b::/96`, is compared as the IPv4 address, in an answer and in a list.
5. **A table that takes an address out ends the connections open to it** ([ADR 0022](./0022-a-workspace-holds-at-most-1024-connections-and-a-new-table-ends-those-it-gives-no-right-to.md)), one that waits for its next request among them. The connections to a model API are kept for each secret apart, so that a request goes only over one made to an address set for its own secret. A connection being made when its address is taken out may still open, and carries nothing.
6. **The refusal has a reason and a record of its own.** The reason is `the destination resolves only to internal addresses that are not set for it`, in the answer and the log. `GET /v1/records` answers a `refusedAddress` with the workspace, the name, the port, the address, and the secret for a model API. An address is recorded once a minute, and at most 16 of one destination in it, so that refusals do not push the other records out.
7. **DNS answers an address that is set on some port of the name,** since a query names no port. The connection made with it is checked for its own.
8. **A key that is no entry of `internal`, or a list with what is neither an address nor a prefix in its masked form, refuses the table.** A list holds at most 256.
9. **No seal binds `addresses`,** as none binds a workspace's `internal` or `forbidden`. They change while the secret's value stays, and a caller that keeps values sealed could not seal one again.

## Consequences

- A caller that sets no field has the same addresses admitted and refused. Its connections to a model API are kept for each secret too, at most 32 that wait for a request for each, so secrets of one host share none.
- A caller that sets lists follows the addresses of its services: one that moves is refused until the table names its new address, which the record gives.
- The gateway refuses a field it does not know, so a release before this one refuses a table with either field, and does not ignore the list.
- A NAT64 prefix in public space other than `64:ff9b::/96` counts as public addresses, as in ADR 0019, and a list does not narrow it. An installation that has one puts the prefix in `forbidden`, and lists the IPv6 addresses.

## Signs the decision was wrong

- Callers write lists as wide as a whole private range to have their services reached.
- A minute's `refusedAddress` records are the most of what a caller reads.

## Options considered

- **One list for the workspace.** Each name would be let to the addresses of the others.
- **The addresses in the entry of `internal` itself.** An entry would be two things, and an entry with none could not say whether any or none is meant.
- **The gateway keeps the first address it sees.** It would decide what the caller has to, and forget it when it starts again.
- **A flag for the whole gateway.** A cluster's caller sets lists for some destinations and not for others.
