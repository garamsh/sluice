# ADR 0035: A workspace may be one container of a Pod, which the table names and the token request tells the broker in a Sandbox's place, amending ADR 0008 items 2 and 3

> Status: accepted
> Date: 2027-01-01

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

On a cluster the token request names the Sandbox that owns a workspace, and the broker decides by its own record of it. A container of a Pod that is no virtual machine has a socket of its own but no Sandbox, so the broker cannot tell whose it is. MICA's design of that socket ([mica ADR 0261](https://github.com/garamsh/mica/blob/dev/docs/architecture/adr/0261-a-container-of-a-pod-that-is-not-a-vm-gets-its-gateway-socket-through-an-ephemeral-csi-volume-that-names-its-egresspolicy-amending-adr-0174-items-2-and-7.md) items 10 to 12, garamsh/mica#1572) needs the request to say which container asks.

## Decision

1. A workspace of the table may name its `container`: the Pod's uid and the container's name, which are the box, and the Pod's namespace and name, which help the broker find it and decide nothing. All four are required.
2. A workspace names a `sandbox` or a `container`, never both, and a container has no `principal`. A table that does otherwise is refused whole.
3. `sluice.token.v1.Workspace` gains `container`, field 3. The gateway fills it from the table alone. A workspace with none is written and asked for as before.
4. The health gains nothing: a caller names a `container` only to a gateway whose `version` is of a release that has it. An empty `version`, of a build that is no release's, promises nothing.

## Consequences

- A broker from before does not see the field, and gets a request with no Sandbox: one that requires a Sandbox refuses it. One that serves workspaces by their id alone, as on a PC, would not, and no PC's table names a container.
- A gateway from before refuses a table that names a container, with every other workspace in it, so its caller asks its health first.
- A token is kept per container as well, so a table that gives a workspace another Pod's uid never reuses the other's token. The broker's word to drop tokens still picks them by the workspace's id.

## Signs the decision was wrong

- A broker needs the namespace or the Pod's name to decide, and not only to find its record.
- A caller cannot tell from a release's tag whether the gateway it runs takes the field.
