# ADR 0026: a limited name's addresses are reached on its ports alone, and while they are not known only a table's named destinations are, amending ADR 0019

> Status: accepted
> Date: 2026-12-27

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

An installation may stand behind one public address that publishes a few ports. [ADR 0019](./0019-the-gateway-refuses-every-address-that-is-not-public-and-a-workspaces-named-destination-or-a-model-api-alone-may-be-at-an-internal-one.md) refuses what is not public, and that address is public, so a workspace on the internet ([ADR 0020](./0020-a-workspace-on-the-internet-reaches-every-public-address-over-tcp-but-port-25-and-a-secret-goes-only-to-a-host-its-hosts-name-amending-adr-0003-and-adr-0007.md)) may try its every port from inside, where more may answer than from outside. ADR 0019 has a caller list such an address in `forbidden`, which closes the published ports as well and goes stale when the address changes. A name that follows the address does not.

## Decision

1. **`--limited-name <name>=<port>[,<port>...]`, given once for each name, opens the addresses the name leads to on those ports alone.** Without the flag nothing changes. An address several names lead to is open on the ports of each.
2. **The gateway looks each name up at its start, 30 seconds after each lookup, and 5 seconds after while the name's addresses are not known,** IPv4 and IPv6, with the host's resolvers and below none of their search domains. An address the name no longer leads to stays its own for an hour after a lookup first misses it, for an answer that gives some of several addresses and for a change under way.
3. **The address connected to decides, where ADR 0019's check does,** so the rule holds for a `CONNECT`, an `http://` request and the transparent listeners, whatever name or address was asked for, and for a name of the workspace's `hosts`. An IPv4 address mapped into IPv6 or in `64:ff9b::/96` counts as the IPv4 address. A token provider's API is held to it too, as it is to public addresses.
4. **What ADR 0019 opens inside is left as it is:** a workspace's `internal` destination, and the LLM listener's own connection to a model API.
5. **While a name's addresses are not known, a public destination the workspace's `hosts` do not name is refused.** They are not known until a lookup finds them, nor once 10 minutes pass without one that does. A lookup finds them when both families are answered, if only with no address of it, as a hosts file with an IPv4 address alone does, and one address is public: a family that failed could hide an address, and an answer of private ones alone does not say which public address is the installation's. A destination the `hosts` name goes on, held to the addresses found last. The gateway goes on running, and the next lookup that finds the name ends this.
6. **An open connection ends when a lookup finds its address to be a limited name's and its port is not open there.** One that is being made meanwhile is checked once more before it carries. The state of item 5 ends no connection.
7. **A refusal is answered as ADR 0019's are,** with the same status and text, so a workspace on the internet learns no more of a name than that it leads nowhere. The log line says which rule refused it. A name found, failing or not known is a line when that changes, and the gauge `sluice.limited_name.known` is 1 or 0 for each name.
8. **DNS answers stay as they are.** A query names no port, and an answer opens nothing: the connection made with it is checked. The gateway carries no UDP of a workspace's: its one UDP socket is the DNS listener's, which answers `A` and `AAAA` itself.

## Consequences

- **A new address is open on every port until the gateway finds it.** That lasts until the name's record is changed, then for as long as the host's resolver keeps the old answer, at most the record's TTL when it keeps to it, and then up to 30 seconds and the lookup. Looking up more often gains nothing while the resolver answers from its cache. What shortens it is the operator's: a short TTL, and the record changed as the address does or up to an hour before, or with the new address added beside the old. A connection opened meanwhile ends once the address is found.
- **An address the name left more than an hour ago is an ordinary public address again,** on every port, also when it is still the installation's. So a record changed ahead of the address by more than an hour, or pointed elsewhere for a while, as to a maintenance page, opens the old address. `forbidden` closes it until the installation leaves it.
- **`forbidden` closes an address on every port, the listed ones too,** since ADR 0019's check comes first. An address a limited name leads to is left out of it. ADR 0019 has a caller list such an address there, and this flag takes that entry's place.
- Until a name is first found, no address is known to be its own, so a destination the `hosts` name reaches the installation's address on the port they name. It ends when the name is found.
- Names that lead to one address each list every port open there: after a change of address, one that fails its lookup while another is found leaves the ports it alone lists closed.
- Where IPv6 lookups alone fail, or IPv4 ones, other destinations go on resolving and a limited name does not, so the internet closes after 10 minutes, and at a start at once.
- An IPv4 address behind a NAT64 prefix other than `64:ff9b::/96` is not known as the IPv4 address. Such a prefix is listed in `forbidden`, as in ADR 0019.
- An address of the installation that no limited name leads to, such as another IPv6 address of the same machine, is not covered. It is listed in `forbidden`.
- A name that stops resolving, or resolves only inside where the gateway runs, takes the internet from every workspace but for its `hosts`.
- A name at an address shared with others, such as a content delivery network's, closes their other ports too.

## Signs the decision was wrong

- `sluice.limited_name.known` is 0 for resolvers' faults while the address has not changed.
- Addresses change so often that the time before a new one is found is a real share of the day.

## Options considered

- **An address in the flag, or in `forbidden`.** It goes stale at the first change, and nothing says so; `forbidden` closes the published ports as well.
- **Refuse by the name asked for.** Any other name, or the address itself, leads to the same place.
- **Look the name up at each connection.** Every connection would wait for the resolver, and its cache would give the same answer.
- **Ask a service outside for the installation's address.** The gateway would depend on a party the operator did not choose, and learns only the address it leaves from itself.
- **Go on as before when the name cannot be found.** Whoever stops the lookups, or a fault that does, would open the ports the operator closed.
- **A field of the table.** What stands at the installation's address is its operator's to say, not the caller's of each table.
