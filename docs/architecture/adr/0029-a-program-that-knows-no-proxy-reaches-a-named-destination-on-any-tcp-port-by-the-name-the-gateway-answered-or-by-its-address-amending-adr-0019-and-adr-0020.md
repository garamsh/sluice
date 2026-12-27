# ADR 0029: a program that knows no proxy reaches a named destination on any TCP port, by the name the gateway answered or by its address, amending ADR 0019 and ADR 0020

> Status: accepted
> Date: 2026-12-27

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

A box may have one destination outside, such as a database, a robot's controller or a remote computer, at a public address or a private one (garamsh/sluice#51 What 4). `CONNECT` carries any TCP protocol there, a WebSocket among them, when the workspace's `hosts` names the destination with its port, and `internal` names it too where it is private ([ADR 0019](./0019-the-gateway-refuses-every-address-that-is-not-public-and-a-workspaces-named-destination-or-a-model-api-alone-may-be-at-an-internal-one.md) item 5). Two cases are left.

- **A program that knows no proxy,** as a database driver. It looks the name up and connects to the address. The host's firewall can send that connection to the transparent TCP listener, which has an address and no name, and so serves a workspace with `internet` alone ([ADR 0020](./0020-a-workspace-on-the-internet-reaches-every-public-address-over-tcp-but-port-25-and-a-secret-goes-only-to-a-host-its-hosts-name-amending-adr-0003-and-adr-0007.md) item 3).
- **A destination that has no name,** as a device on a local network. `hosts` and `internal` take names alone.

## Decision

1. **`hosts` and `internal` take an IP address with its port:** `192.0.2.7:5432`, or `[2001:db8::7]:5432`. The port is always written, and the address in the one form Go's `netip.Addr` prints, with no zone, no prefix length and no wildcard. An IPv4 address mapped into IPv6 is refused in the table, and in a request counts as the IPv4 address. A secret's `hosts` stay names: no address has a secret put in, and the gateway opens no TLS for one.
2. **A private destination is one written in full in both lists,** a name or an address, with its port. An address in `hosts` alone opens a public address, and one in `internal` alone opens nothing. ADR 0019's check decides as before what neither opens: loopback, link-local, metadata services, the host's own addresses, `workspacePrefixes` and the special-purpose ranges.
3. **The transparent TCP listener serves every workspace,** for the destinations its `hosts` name, on any port the firewall sends it. It takes where the connection was going, address and port, and finds the destination in this order:
   1. the address itself with its port, when `hosts` names it;
   2. a name of `hosts` with that port that the gateway answered this workspace with that address for, over DNS;
   3. the address, for a workspace with `internet`, as ADR 0020 has it.

   A connection that finds none is closed.
4. **An answered name says which destination is meant and opens no address.** The gateway resolves the name again for the connection, as it does for a `CONNECT`, checks each address, and connects to one the check admits. When one name fits, for a workspace without `internet`, that is the address the program chose if the name still leads there, else another of the name's: a name that has moved leads to where it is now, and an address it has left is reached through it no longer. When several fit, or the workspace has `internet`, item 5 holds.
5. **What was answered is remembered for each workspace apart,** in memory: the address, and the names of the workspace's `hosts` it was answered for. A name that `internet` alone admits is not remembered. A workspace keeps its 4096 latest pairs of address and name, for as long as it is in the table. When several names fit one address and port, which of them the program looked up cannot be told. Nor can it when one fits and the workspace has `internet`, since the program may have looked up a name that is not remembered. The gateway then looks the names that fit up again, 16 at most, and takes one that leads to the address now: one that `internal` holds as well before the others, then the one answered last. The connection goes to that address and to no other of the name's. When none leads there, item 3's last case decides, which closes the connection for a workspace without `internet`. So a name that has moved takes with it no connection meant for another.
6. **Ports 80 and 443 keep the name the connection gives.** Where a request on 80 has no name in `Host`, or a ClientHello on 443 gives no server name, the connection goes to the address it was going to when `hosts` names that address with that port, as it does for a workspace with `internet`.
7. **[ADR 0026](./0026-a-limited-names-addresses-are-reached-on-its-ports-alone-and-while-they-are-not-known-only-a-tables-named-destinations-are-amending-adr-0019.md) holds as it is.** The address connected to decides, on every way in, and an address in `hosts` is a named destination there: it is held to the ports of the limited names it is known to belong to. What `internal` opens stays apart from that, as ADR 0026 item 4 has it, for an address as for a name. The fake-IP range of [ADR 0024](./0024-a-flag-admits-a-fake-ip-range-for-the-destinations-a-table-names-and-for-no-other-amending-adr-0019.md) opens for names alone, so an address in it is refused in either list.
8. **No UDP.** The gateway's one UDP socket is the DNS listener's.

## Consequences

- The caller's firewall may send the other TCP ports of every workspace to the listener, or those the workspace's `hosts` name alone.
- `hosts` may name port 25, for one destination, and a program reaches it with no proxy too.
- A program that looked the name up before the gateway was started again, and kept the address, is refused until it looks it up again. An answer's lifetime is 30 seconds.
- A connection to an address several names were answered with is closed, or for a workspace with `internet` goes to the address itself, when none of them gives it in the lookup made for the connection: once they have moved, or where a name gives a few of its many addresses at a time. The program looks its name up again.
- One name that fits is taken for the one the program looked up, for a workspace without `internet`. That fails where the program holds the address for another name the gateway does not remember, from before it was started again or from beyond the 4096 pairs: if the name that fits has moved, the connection goes there.
- A program that learned the address from anywhere but the gateway's DNS is refused, unless `hosts` names the address.
- The gateway carries what is sent unread, so a log line holds the destination and the bytes and never the protocol. At a host that a bound secret goes to, it opens TLS inside, as for a `CONNECT` there.
- A protocol that is neither HTTP nor TLS on port 80 or 443 goes by `CONNECT` alone.
- A workspace known by its sockets has no address and no DNS here. A program in such a box uses `CONNECT` on its socket.
- An original destination is read on Linux and for IPv4 alone, as in ADR 0020. An IPv6 address in the lists is reached by `CONNECT`.

## Signs the decision was wrong

- Programs keep an address for days, so that a restarted gateway refuses them until someone restarts them too.
- Tables name many addresses of one service, because its name is not in DNS.

## Options considered

- **Open the address that was answered, without looking the name up again.** An answer would open an address after the name has left it, against ADR 0019 item 1.
- **Resolve every name of `hosts` with the port when a connection comes, and remember nothing.** A name that answers with a few of its many addresses at a time would often miss the one the program holds, and a wildcard cannot be resolved.
- **Answer each name with an address made up for it.** Two names at one address would always be told apart. But a program that shows or compares the address would see one that is not the server's, and answers would change for every workspace. Of two names that fit one address and port, item 5 takes one that is there now, so both lead to the same place.
- **Take a range of addresses in `internal`.** One entry would open a network where the caller meant a machine.
- **A field of its own for tunnels.** `hosts` and `internal` already say where a workspace may go and what may be private, and a third list would have to agree with both.
