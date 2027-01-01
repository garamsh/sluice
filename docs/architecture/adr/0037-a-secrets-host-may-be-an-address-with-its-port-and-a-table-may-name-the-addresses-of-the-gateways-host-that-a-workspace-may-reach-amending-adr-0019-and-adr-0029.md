# ADR 0037: a secret's host may be an address with its port, and a table may name the addresses of the gateway's host that a workspace may reach, amending ADR 0019 and ADR 0029

> Status: accepted
> Date: 2027-01-01

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

A workspace needs a secret put in when it reaches a node's own service at a fixed address. [ADR 0029](0029-a-program-that-knows-no-proxy-reaches-a-named-destination-on-any-tcp-port-by-the-name-the-gateway-answered-or-by-its-address-amending-adr-0019-and-adr-0020.md) item 1 keeps a secret's `hosts` to names, and [ADR 0019](0019-the-gateway-refuses-every-address-that-is-not-public-and-a-workspaces-named-destination-or-a-model-api-alone-may-be-at-an-internal-one.md) item 8 never opens an address of the gateway's own host.

## Decision

1. **A secret's `hosts` take an IP address with its port,** in the grammar of a workspace's `hosts` (ADR 0029 item 1): no wildcard and no range. This replaces the last sentence of that item. The secret is put in only when the request names that address and that port. A secret that names a name is not put in a request to an address the name resolves to, and one that names an address is not put in a request to a name.
2. **The gateway opens TLS to such an address as to a name,** in a `CONNECT`, in an `http://` request and at the transparent listeners, a ClientHello with no server name among them. At the transparent HTTP listener, a request with no name in `Host` goes where the proxy sends `http://<address>/`, to port 443 when a bound secret goes there and the connection was going to port 80. Where the gateway would open TLS to an address there, `Host` must name the address and port the connection was going to, and another, or none, is refused with 421. The destination's certificate is verified against the IP address among its subject alternative names, and nothing turns the check off.
3. **The workspace's CA permits that address alone,** and its leaf for it names the address as an IP address and has no subject, since a client may check a common name against the constraints on names. A CA still excludes every address of a family it permits none of.
4. **A table's `hostServices` names the addresses of the gateway's own host that may be reached,** each an address with its port. One is reached only by a workspace whose `hosts` and `internal` both name that address and port, and only by a connection or a request to the address itself. This is the one exception to "the host's own addresses" in ADR 0019 item 8.
5. **Everything else stays refused.** `internet`, a name that resolves to the address, another port, the LLM listener and a token provider's API reach no host service. The gateway refuses a whole table whose `hostServices` lists an address no destination may be at, as loopback, link-local and metadata addresses are, or the table's listen address. An address in `workspacePrefixes` is not reached though listed. A table with no `hostServices` is as one before this decision.

## Consequences

- A service on the gateway's host is reached where it is, once the table's writer, the workspace's `hosts` and its `internal` each name it.
- A table that no longer lists an address ends the connections to it.
- A destination's certificate names its address, or a secret put in for the address is never sent.
- A workspace's CA is made for the hosts it had first, so an address added later is not intercepted until the CA is made again, as for a name.
- An `llm` secret's host may be an address too.
- The public modules change, so the next release carries new library tags ([ADR 0001](0001-sluice-owns-the-gateway-its-control-api-and-the-sealed-format-a-caller-owns-who-may-use-what-and-the-three-modules-are-released-under-one-tag.md) item 5). A gateway of an earlier release refuses a table that states `hostServices` or an address in a secret's `hosts`.

## Signs the decision was wrong

- Callers list every port of their hosts in `hostServices`, so that the field no longer says which services are meant.
- A service's certificate cannot name its address, so callers need to verify it by another name than the one the workspace used.

## Options considered

- **Open the host's own address wherever `internal` names it.** A caller lets one workspace reach a service, and the host's owner says which services may be reached at all; `hostServices` keeps the second apart from each workspace's list.
- **Put an address's secret in a request to a name that resolves to it.** The name's owner would then choose where the secret's holder is.
- **Let a secret to an address skip verification.** The gateway would hand the value to whatever answers there.
