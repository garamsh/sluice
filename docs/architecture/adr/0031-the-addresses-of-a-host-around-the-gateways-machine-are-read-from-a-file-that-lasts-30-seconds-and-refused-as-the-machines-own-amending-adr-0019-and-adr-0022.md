# ADR 0031: the addresses of a host around the gateway's machine are read from a file that lasts 30 seconds, and refused as the machine's own, amending ADR 0019 and ADR 0022

> Status: accepted
> Date: 2026-12-28

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

[ADR 0019](./0019-the-gateway-refuses-every-address-that-is-not-public-and-a-workspaces-named-destination-or-a-model-api-alone-may-be-at-an-internal-one.md) refuses the addresses of the host's interfaces and the networks they are in. A gateway in a virtual machine on a person's computer sees the machine's interfaces and not the computer's. A public address of the computer, or of its network, is then a public address like any other, and through the machine's way out it may lead to the computer. The computer moves between networks and sleeps, so what is true of it at the gateway's start does not last.

[ADR 0022](./0022-a-workspace-holds-at-most-1024-connections-and-a-new-table-ends-those-it-gives-no-right-to.md) ends an open connection only where a new table gives it no right any more.

## Decision

1. **`--host-addresses-file <file>` names a file with the addresses of the host around,** off by default. The gateway counts them with the machine's own: each address as the host's, and the network of its prefix length as a network of the host's. What ADR 0019 opens inside stays open, at a network and not at an address of the host's. The flag works on Linux alone, and the gateway does not start with it elsewhere, nor where it names no file.
2. **What the file says lasts for 30 seconds at most.** Whoever writes it says until when, by the uptime of the machine, and what the wall clock of the machine reads then. Where the two clocks no longer agree within a second, one of them went on without the other, as when the clock was set after a sleep, and the file holds no more. Where both stood still together, the gateway cannot tell, and what the file said holds for what was left of its 30 seconds after the machine wakes. Closing that is the part of whoever writes the file, who sees the host sleep: it takes the file away before the sleep, and writes the new one first after it. The 30 seconds stay as the bound where it was not told of the sleep. The form is in [egress.md](../egress.md).
3. **While the file is missing, cannot be read or holds no more, whatever is new is refused,** to a destination of any kind, before any name is looked up for it. The proxy and the transparent HTTP listener answer 503, the LLM listener 502, also where a connection to the model API is open, and a DNS query fails. The transparent TLS and TCP listeners close the connection, since they can give no answer. A connection made while the file ran out is closed. An answer under way and a tunnel that is open go on.
4. **The file and its folder belong to root or to the gateway's own account, and no other may write them.** Otherwise the file is not read, as if it were missing. The gateway does not know which account a workspace runs as: where that is its own, what keeps a workspace from the file is that its box does not show it.
5. **With the flag the gateway reads the addresses again every second, and ends an open connection to one that became the host's or its network's,** a workspace's and the gateway's own to a provider. Without it an open connection is held to the table and the limited names alone, as before. The gateway logs at its start whether it follows a file.

## Consequences

- Whoever writes the file has to go on writing it. When it stops, no workspace opens a connection once 30 seconds have passed, and the log says so once.
- An address the host is given is open until the file has it and for a second more.
- A connection open while the file holds no more may lead to an address that became the host's meanwhile. It ends once the file is written again.
- Two of the machine's clocks set apart from each other close the gateway until the file is written again.
- After a sleep that stopped both clocks and that the writer did not see, a public address the host was given meanwhile is open for up to 30 seconds. A private one is refused all the while by ADR 0019.

## Signs the decision was wrong

- Connections are refused for a file that was written late while the host's addresses had not changed.
- The host's addresses change so often that open connections are ended for networks the person passes through.

## Options considered

- **The addresses in the table's `forbidden`.** It closes an address to a workspace's connections but not to an `internal` destination or a model API, and a table lasts until the next one, so a writer that is gone leaves old addresses in force.
- **Asking the host at each connection.** The gateway would need a protocol with whatever runs around it, and each connection would wait for the answer.
- **The wall clock alone, or the uptime alone.** The first is set by a time server, and the second may stand still with the machine.
- **A shorter time than 30 seconds.** It narrows what is open after an unseen sleep and does not close it, and a writer that is late once refuses every bot.
- **Ending every open connection when the file holds no more.** A pause of the writer would cut work that leads nowhere near the host.
