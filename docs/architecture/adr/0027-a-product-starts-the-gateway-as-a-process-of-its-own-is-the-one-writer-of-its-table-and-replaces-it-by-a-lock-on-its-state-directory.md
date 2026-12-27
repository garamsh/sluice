# ADR 0027: a product starts the gateway as a process of its own, is the one writer of its table, and replaces it by a lock on its state directory

> Status: accepted
> Date: 2026-12-27

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

A product that closes boxes, such as an agent's sandboxes on a PC, has the gateway as a part of it: the person who uses the product sets the hosts in the product's configuration and installs nothing else (garamsh/sluice#51). The gateway runs on its own already ([egress.md](../egress.md) §Current decisions, "The gateway run on its own"). Three things are not settled for a program that starts it unattended: how it knows that the gateway takes a table, what it does with a gateway that outlived it, and what stops two gateways in one folder. A second gateway started on the same control socket removes the first one's socket and serves in its place, while the first goes on with the boxes.

"The product" below is the one program that starts the gateway: a launcher on a PC, the host's agent where one runs the gateway on a host.

## Decision

1. **The gateway is a process, not a library.** The product carries the `sluice` binary of a release and requires `egressapi` and `sealed` at the same tag ([ADR 0001](./0001-sluice-owns-the-gateway-its-control-api-and-the-sealed-format-a-caller-owns-who-may-use-what-and-the-three-modules-are-released-under-one-tag.md) item 6). A PC runs one gateway for each instance of the product, each with a folder of its own: `--control`, `--state` and `--keys` name it, with `--create-key`.
2. **Ready is an answer of `GET /v1/health` with the instance the product started.** The health names the gateway's release, `version`, and `instance`, a value of that process and of no other. The product makes a random value for each start and gives it as `--instance`; a gateway given none makes its own. An answer alone is not enough: the gateway that is being replaced answers at the same socket until it ends, and may be of the same release.
3. **One writer sets the table, whole, for one instance.** The product keeps the table and sends all of it at each change. It is the only one that does, so no change is lost between two writers. The table names the `instance` it is for, and any other process answers 409 and keeps the table it holds, so nothing changes between the check and the write. A table that names none is taken by any gateway, as before this decision. A box is ready once the `PUT /v1/table` that holds it has answered 204: its socket is there and answers.
4. **A box is a workspace with sockets.** Each box has a workspace, a directory and a socket of its own, and the product puts that directory, read-only, into that box alone. It puts in the directory and not the socket, since a gateway started again makes a new socket at the same path. The boxes' directories are in one of their own, `boxes/`, so that no box's name is that of the private keys' or the CAs' directory. The gateway refuses a table with a socket whose directory is, or has below it, the directory of `--keys` or `--state`. That finds a caller's mistake; it is no guard against who can write where the boxes' directories are. A table of sockets alone opens no TCP address, so a connection belongs to a box by its socket or does not exist. `llmSocket` may be left out by a workspace that binds no `llm` secret.
5. **The gateway goes on when the product's process ends.** What runs in a box may outlive the program that started it, and its connections with it. The product ends the gateway with SIGTERM when it means to.
6. **`--replace` has the state directory alone.** Every gateway takes a lock there before it touches its keys or its control socket, and the kernel lets go of it when the process ends, however it ends. One started plainly shares it, so gateways that ran beside each other on one state directory before this decision still do. One started with `--replace` first ends each gateway that uses the directory, by SIGTERM and after 10 seconds by SIGKILL, and then holds it alone: a gateway started there plainly exits with status 1. One that is told to end while it waits for the directory ends at once and signals nobody more, since who holds it by then may have been started after it.
7. **So a product that starts asks for the health and does one of two things.** An answer of its own release: it uses that gateway and sets the table for the `instance` it answered. Anything else, another release or no answer within 2 seconds: it starts its own with `--replace`, always, and never plainly. The health waits for no table that is being set, so a gateway that is slow to take one is not taken for one that hangs.
8. **A gateway started again holds no table and serves no box** until the product sets one; `table` in its health is false. Its key and the boxes' CAs are kept, so the product sends the same table for the new instance, with the values as it sealed them, and a box needs no new CA. Connections that were open are gone, and a box connects again.
9. **Where the gateway cannot write its state directory** it warns and runs without the lock, as a gateway whose workspaces need no CA may on a cluster. `--replace` is then an error.

## Consequences

- The product needs no record of the gateway's process: the lock names it, and only while it runs.
- A new version of the product replaces the gateway, which ends every open connection once. The same version started again ends none.
- A product that never starts again leaves its gateway running, with the rights of the last table it set.
- A caller that starts its gateways plainly changes nothing. One that runs two releases beside each other on one state directory, to move its connections from one to the other, goes on doing so, and must not give `--replace` to either: it would end the other.
- A caller whose workspace has its socket in a directory that holds the private keys or the CAs, directly or further below, has its table refused until it moves the socket.
- Two gateways started plainly with one control socket still take the socket from each other, and so do two with different state directories.
- A gateway of a release before this decision takes no lock, so `--replace` does not end it. A product whose first release carries the lock never meets one.
- A build that is no release answers no `version`, so its product tells it apart from another such build by its instance alone, and replaces it.
- In a rolling update on a state directory the host keeps, a gateway with `--replace` cannot end one in another PID namespace, and exits until that one has ended. Such an update ends the old before it starts the new: `maxSurge: 0`.

## Signs the decision was wrong

- Products need two programs to change one table.
- A gateway left behind by a product that is gone is found in the field.

## Options considered

- **A library in the product's process.** The process that parses a box's untrusted HTTP would hold what the product holds, and a crash of one would be a crash of both ([mvmd ADR 0081](https://github.com/garamsh/mvmd/blob/dev/docs/architecture/adr/0081-a-machines-outbound-requests-go-through-an-egress-gateway-at-its-hosts-machine-gateway-address-which-puts-in-secrets-held-outside-the-machine-for-the-hosts-each-is-allowed-for.md)).
- **A file of the table that the gateway reads.** The product would learn from a log line that a table was refused, and a box could start before its door is there. The API answers both.
- **The gateway keeps its last table over a restart.** It would open doors by itself that the product may have closed meanwhile.
- **The gateway ends with the product's process.** Every restart of the product would end every connection of every box, one that takes a new secret among them.
- **A lock that every gateway holds alone.** It would refuse the second of two gateways that a caller runs beside each other on purpose. Having the second wait would not help such a caller: the first goes on until its last connection has ended, and the caller moves to the second only once it answers.
- **The process number, or the release, to tell the gateway that was started from the one before.** The number is given to another process later and differs by PID namespace, and two processes are of one release. Removing the control socket before the start leaves the connections a client kept open to the old one.
- **A ready message on a descriptor, or systemd's notification.** It works for the process that started the gateway, and not for one that finds it running. The health answers both.
- **A file with the process number, or a call that ends the gateway.** The file outlives the process, and its number is given to another. A gateway that hangs answers no call.
