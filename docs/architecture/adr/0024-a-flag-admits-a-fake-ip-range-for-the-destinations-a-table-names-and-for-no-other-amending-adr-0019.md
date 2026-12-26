# ADR 0024: a flag admits a fake-IP range for the destinations a table names, and for no other, amending ADR 0019

> Status: accepted
> Date: 2026-12-27

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

Some VPNs and proxies on a PC answer every name with an address of `198.18.0.0/15`, keep the real one to themselves, and take the connection made to the stand-in to where the name leads. ADR 0019 refuses that range on every way out, so a gateway run on such a PC refuses every destination by name. The gateway sees only the stand-in: it cannot check the address the connection goes to.

## Decision

1. **`--fake-ip-range <prefix>` admits a range**, off by default. It takes an IPv4 range within `198.18.0.0/15` and refuses to start with any other.
2. **Only for a destination a table names, written as a name:** a name one of the workspace's `hosts` matches, and the host of a token provider's or a model API's URL. A DNS query is answered by the same rule, on any port.
3. **Not for an address written as it is, nor for a name the workspace may ask for by `internet` alone.** The address behind a fake IP cannot be checked, so through the range a name may lead inside: to the PC, to its LAN. A name the table's caller wrote is one they chose; an internet name is the workspace's choice, and would let it pick a name that leads inside.
4. **Within the range the networks of the host's interfaces do not close an address**, since a VPN's own interface is in it. The host's own addresses and `workspacePrefixes` still do, and `forbidden` does where ADR 0019 has it close: to a workspace's connections, but not to its `internal` destinations or to the LLM listener's own connection to a model API. An address that carries one of the range in `64:ff9b::/96` stays refused.
5. **A workspace's connection made through the range is ended** by a table that no longer names its host.

## Consequences

- For a named destination on such a PC, where it really leads is the VPN's or proxy's to decide, and the address check says nothing about it.
- A workspace on the internet reaches, on such a PC, no name its `hosts` leaves out.
- A cluster has no use for the flag, and with it would admit a range its network may use.

## Signs the decision was wrong

- Workspaces on the internet on such PCs need names their tables cannot list ahead.
- A fake-IP tool answers from a range outside `198.18.0.0/15`.

## Options considered

- **Admit the range for every name.** A workspace on the internet could then name any host the proxy resolves inside.
- **Resolve names with a resolver the proxy does not answer.** The connection would leave past the VPN or proxy the user set up, or fail where only it has a route.
- **A field of the table.** What the PC's network does is its operator's to say, not the caller's of each table.
