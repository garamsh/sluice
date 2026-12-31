# ADR 0032: the gateway reads its host's networks again every second everywhere, and counts an IPv6 network that a route alone names, amending ADR 0019 and ADR 0031

> Status: accepted
> Date: 2026-12-31

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

[ADR 0019](./0019-the-gateway-refuses-every-address-that-is-not-public-and-a-workspaces-named-destination-or-a-model-api-alone-may-be-at-an-internal-one.md) item 7 refuses the networks the host's interfaces are in, read again for each connection. A connection that is open when the host joins the network it leads to is not a new one. [ADR 0031](./0031-the-addresses-of-a-host-around-the-gateways-machine-are-read-from-a-file-that-lasts-30-seconds-and-refused-as-the-machines-own-amending-adr-0019-and-adr-0022.md) item 5 ends such a connection where the gateway follows the addresses of a host around its machine, and leaves it open everywhere else. A person's computer that runs the gateway itself moves between networks as much as one around a virtual machine does.

Item 7 of ADR 0019 also takes a network from an interface's prefix length. An IPv6 address that a DHCPv6 server gave has the length 128, which names the address alone. The router's word names the network beside the host, and it is in the host's routes: a route with no gateway.

## Decision

1. **The gateway reads the host's addresses and networks again every second, with `--host-addresses-file` or without,** and ends an open connection to one that became the host's or its networks'. It amends ADR 0031 item 5, and the rest of that item stays. There is no flag for it: what is refused to a new connection is refused to an open one.
2. **On Linux an IPv6 network that a route alone names counts as the host's,** where the route has no gateway, leads to an interface, and was made by the kernel for that interface or by a router's word (`RTPROT_KERNEL`, `RTPROT_RA`), in any routing table. A route over several routers has a gateway for each (`RTA_MULTIPATH`) and is not counted. A route to a single address, of length 128, names no network and is not counted, as where an interface's address has a peer. The network is refused as item 7 of ADR 0019 refuses an interface's network, with the same least length. A route that a person or a program added is not counted: a VPN writes one for every address it carries, and that is no network beside the host.
3. **Where the routes cannot be read, every new connection is refused,** as where the interfaces cannot.

## Consequences

- A bot's connection to a server on a network ends within a second of the computer joining it. The bot sees a connection that closed.
- On a cluster's node an open connection ends in the same way when an interface comes up in the network it leads to.
- A workspace's `internal` destination and a model API may still be on such a network, as ADR 0019 items 5 and 6 have it.
- Each new connection costs one more reading of the kernel's IPv6 routes, and so does each second.
- On macOS the interfaces' addresses alone say the host's networks.
- An IPv4 network that a route alone names is not counted. IPv4 gives an interface its network with its address.

## Signs the decision was wrong

- Connections end on a host whose interfaces come and go, to servers that are not beside it.
- A host with many thousands of routes answers a new connection late.

## Options considered

- **A flag that turns the reading on.** A caller that lacks it would have the gap and not know, and no caller was named that wants an open connection to outlive the rule.
- **Waiting for the kernel to say that an address changed.** It ends a connection a second sooner and is a second way to read the same thing, which has to hold when the kernel drops a message.
- **Every route with no gateway.** A VPN that carries everything has such a route to every address.
- **Refusing only the `/64` around each IPv6 address.** A router may name another length, and an address of a provider's own `/128` has strangers in its `/64`.
