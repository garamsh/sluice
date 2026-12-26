# ADR 0019: the gateway refuses every address that is not public, and a workspace's named destination or a model API alone may be at an internal one

> Status: accepted
> Date: 2026-12-26

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

A workspace that may reach any public address, which garam's clusters decided ([garam ADR 0442](https://github.com/garamsh/garam/pull/3626) "Reaching the internet"), needs one rule for what is not public, held by the gateway and not by each caller's list. The rule until now was the kinds of address [mvmd ADR 0081](https://github.com/garamsh/mvmd/blob/dev/docs/architecture/adr/0081-a-machines-outbound-requests-go-through-an-egress-gateway-at-its-hosts-machine-gateway-address-which-puts-in-secrets-held-outside-the-machine-for-the-hosts-each-is-allowed-for.md) item 3 names and the prefixes a table's `forbidden` lists. A caller also has services of its own on its network, such as a tool proxy or a model API it hosts, that some workspaces reach.

## Decision

1. **One check, by the address connected to, for every way out.** `CONNECT`, an `http://` request in absolute form, the transparent listeners, a DNS answer, a token provider's API and a model API all pass `core.CheckAddress`. A name is resolved once for a connection, each address is checked, and the gateway connects to an address it checked. The name's text and an earlier answer decide nothing.
2. **It refuses, whatever the table holds:** what is not global unicast; private, shared and unique local addresses; and the ranges of IANA's special-purpose registries ([IPv4](https://www.iana.org/assignments/iana-ipv4-special-registry), [IPv6](https://www.iana.org/assignments/iana-ipv6-special-registry)) whose Globally Reachable is not True, as they stood on 2026-12-26, but for those item 3 reads as IPv4, which `internal/core/address.go` lists. `192.0.0.0/24` and `2001::/23` are refused whole, with the few anycast and infrastructure addresses in them that the registries call reachable. IPv6 is admitted from `2000::/3` and `64:ff9b::/96` alone, with unique local addresses where items 5 and 6 open them; the rest is refused, whether or not a registry names it. garam's `bot/api/publicaddr` keeps a list of its own; the one here is not imported from it, since the inside imports no caller's module. 6to4 and Teredo are refused whole.
3. **An IPv4 address carried in IPv6 is checked as the IPv4 address:** mapped, and `64:ff9b::/96`. `64:ff9b:1::/48`, NAT64's local-use range, is refused whole: where an address there carries its IPv4 address depends on the prefix length the installation chose, which the gateway does not know.
4. **The table names the caller's own ranges in two fields.** `workspacePrefixes` holds the prefixes the workspaces' own addresses are in, on this host and others; `forbidden` the rest, such as a cluster's Service, Pod and node ranges. They are apart because items 5 and 6 open the second and never the first. A table whose workspace has a source outside every `workspacePrefixes` is refused, so a caller cannot leave the first empty.
5. **A workspace's `internal` lists `<name>:<port>` destinations that may be internal.** One opens a private address, or one in `forbidden`, to that workspace alone, and only where its `hosts` names the same name and port exactly; a wildcard is refused in `internal` and opens nothing in `hosts`. An entry `hosts` does not name opens nothing, and does not refuse the table.
6. **A model API may be internal, for the LLM listener's connection alone.** The LLM listener's client reaches its secret's host at a private address or one in `forbidden`. Binding the secret opens no such address to the workspace's own connections.
7. **The networks the host's interfaces are in are refused as `forbidden` is,** IPv4 and IPv6, read again for each connection. A neighbour on a public network is inside the firewall that network has, and a PC's IPv6 network changes, so a list its caller writes would fall behind. An interface whose prefix length is below 8 in IPv4 or 16 in IPv6, `0.0.0.0/0` among them, states a network that does not exist and would close every public address: its own address is refused, its network is not, and the gateway logs it once.
8. **What items 5 and 6 never open:** the other ranges of item 2, the host's own addresses with the table's listen address, `workspacePrefixes`, and the clouds' metadata and platform services at addresses the rules above would admit. Each is one its cloud's documentation names, linked in `internal/core/address.go`:
   - [`168.63.129.16`](https://learn.microsoft.com/en-us/azure/virtual-network/what-is-ip-address-168-63-129-16) (Azure), a public address, refused for every destination
   - [`100.100.100.200`](https://www.alibabacloud.com/help/en/ecs/user-guide/view-instance-metadata/) (Alibaba Cloud)
   - [`fd00:ec2::/32`](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html) (AWS, whose resolver and clock are beside its metadata service)
   - [`fd20:ce::254`](https://docs.cloud.google.com/compute/docs/metadata/querying-metadata) (Google Cloud)
   - [`fd00:c1::a9fe:a9fe`](https://docs.oracle.com/en-us/iaas/Content/Compute/Tasks/gettingmetadata.htm) (Oracle Cloud)
   - [`fd00:42::42`](https://www.scaleway.com/en/docs/instances/how-to/use-cloud-init/) (Scaleway)
   - [`fd00:a9fe:a9fe::1`](https://techdocs.akamai.com/cloud-computing/docs/metadata-service-api) (Akamai)

## Consequences

- A caller gives `workspacePrefixes` when any workspace has a source address, and `internal` for each private service a workspace reaches ([the guide](../../operations/egress-gateway.md#change-a-caller-that-sets-the-table-itself) says what changes).
- A GitHub App's `api` or an OAuth `tokenUrl` at a private address is refused: no workspace's `internal` opens it, since the request is the gateway's own.
- The token broker `--token-broker` names is the operator's flag, not a table's, and is not checked.
- An installation behind a NAT64 prefix of its own in `2000::/3` lists that prefix in `forbidden`. One in `64:ff9b:1::/48` is refused with nothing listed, so there the gateway reaches IPv4 destinations over IPv4.
- A public address that leads to the host and is on none of its interfaces, a one-to-one NAT's or the outer address of its router, is listed in `forbidden`.
- A workspace that needs a neighbour of the host at a public address has it in its `internal`.
- A range IANA adds later is refused once the list here takes it.

## Signs the decision was wrong

- Callers put wide ranges of names in `internal`, so it has become an access rule nobody reads.
- A caller sets a `workspacePrefixes` wider than its workspaces' addresses to satisfy item 4, and then finds its own services closed by it.
- A public service answers from a range the list refuses, or from the network of a host whose provider puts strangers on one wide network.

## Options considered

- **One list for the table.** It would need a rule in the gateway for which workspace may use an entry; the caller knows that already.
- **Open whatever `hosts` names.** An organization's list would then reach into the network of whoever runs the gateway.
- **Take the workspaces' own prefixes from the sources in the table.** They are this host's alone, and a workspace on another host would be open.
- **Refuse every connection while an interface's prefix length is a mistake.** One wrong setting on an interface the gateway does not use would stop every workspace.
- **Refuse a table whose `internal` entry `hosts` lacks.** One workspace's mistake would keep every workspace on the table before.
