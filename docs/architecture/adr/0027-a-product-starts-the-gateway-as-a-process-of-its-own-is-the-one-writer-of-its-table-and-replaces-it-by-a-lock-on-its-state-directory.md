# ADR 0027: a product starts the gateway as a process of its own, is the one writer of its table, and replaces it by a lock on its state directory

> Status: accepted
> Date: 2026-12-27

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

A product that closes boxes, such as an agent's sandboxes on a PC, has the gateway as a part of it: the person who uses the product sets the hosts in the product's configuration and installs nothing else (garamsh/sluice#51). The gateway runs on its own already ([egress.md](../egress.md) §Current decisions, "The gateway run on its own"). Three things are not settled for a program that starts it unattended: how it knows that the gateway takes a table, what it does with a gateway that outlived it, and what stops two gateways in one folder. A second gateway started on the same control socket removes the first one's socket and serves in its place, while the first goes on with the boxes.

"The product" below is the one program that starts the gateway: a launcher on a PC, the host's agent where one runs the gateway on a host.

## Decision

1. **The gateway is a process, not a library.** The product carries the `sluice` binary of a release and requires `egressapi` and `sealed` at the same tag ([ADR 0001](./0001-sluice-owns-the-gateway-its-control-api-and-the-sealed-format-a-caller-owns-who-may-use-what-and-the-three-modules-are-released-under-one-tag.md) item 6). A PC runs one gateway for each instance of the product, each with a folder of its own: `--control`, `--state` and `--keys` name it, with `--create-key`. No other argument is needed.
2. **Ready is an answer of `GET /v1/health`.** From then on the gateway takes a table. A box is ready once the `PUT /v1/table` that holds it has answered 204: its socket is there and answers. The health names the gateway's release, `version`.
3. **One writer sets the table, whole.** The product keeps the table and sends all of it at each change. It is the only one that does, so no change is lost between two writers.
4. **A box is a workspace with sockets.** Each box has a workspace, a directory and a socket of its own, and the product puts that directory, read-only, into that box alone. It puts in the directory and not the socket, since a gateway started again makes a new socket at the same path. A table of sockets alone opens no TCP address, so a connection belongs to a box by its socket or does not exist. `llmSocket` may be left out by a workspace that binds no `llm` secret.
5. **The gateway goes on when the product's process ends.** What runs in a box may outlive the program that started it, and its connections with it. The product ends the gateway with SIGTERM when it means to.
6. **One gateway holds a state directory.** It takes a lock there before it touches its keys or its control socket, and the kernel lets go of it when the process ends, however it ends. A second gateway is refused and exits with status 1. With `--replace` it ends the first instead, by SIGTERM and after 10 seconds by SIGKILL, and takes its place.
7. **So a product that starts asks for the health and does one of two things.** An answer of its own release: it uses that gateway and sets the table. Anything else, another release or no answer within 2 seconds: it starts its own with `--replace`.
8. **A gateway started again holds no table and serves no box** until the product sets one; `table` in its health is false. Its key and the boxes' CAs are kept, so the product sends the same table, with the values as it sealed them, and a box needs no new CA. Connections that were open are gone, and a box connects again.
9. **Where the gateway cannot write its state directory** it warns and runs without the lock, as a gateway whose workspaces need no CA may on a cluster. `--replace` is then an error.

## Consequences

- The product needs no record of the gateway's process: the lock names it, and only while it runs.
- A new version of the product replaces the gateway, which ends every open connection once. The same version started again ends none.
- A product that never starts again leaves its gateway running, with the rights of the last table it set.
- Two gateways with one control socket and different state directories still take the socket from each other.
- A build that is no release answers no `version`, so its product tells it apart from another such build by nothing.
- On a host where a new gateway starts before the old one has ended, as in a rolling update, the new one is refused until it has.

## Signs the decision was wrong

- Products need two programs to change one table.
- A gateway left behind by a product that is gone is found in the field.

## Options considered

- **A library in the product's process.** The process that parses a box's untrusted HTTP would hold what the product holds, and a crash of one would be a crash of both ([mvmd ADR 0081](https://github.com/garamsh/mvmd/blob/dev/docs/architecture/adr/0081-a-machines-outbound-requests-go-through-an-egress-gateway-at-its-hosts-machine-gateway-address-which-puts-in-secrets-held-outside-the-machine-for-the-hosts-each-is-allowed-for.md)).
- **A file of the table that the gateway reads.** The product would learn from a log line that a table was refused, and a box could start before its door is there. The API answers both.
- **The gateway keeps its last table over a restart.** It would open doors by itself that the product may have closed meanwhile.
- **The gateway ends with the product's process.** Every restart of the product would end every connection of every box, one that takes a new secret among them.
- **A ready message on a descriptor, or systemd's notification.** It works for the process that started the gateway, and not for one that finds it running. The health answers both.
- **A file with the process number, or a call that ends the gateway.** The file outlives the process, and its number is given to another. A gateway that hangs answers no call.
