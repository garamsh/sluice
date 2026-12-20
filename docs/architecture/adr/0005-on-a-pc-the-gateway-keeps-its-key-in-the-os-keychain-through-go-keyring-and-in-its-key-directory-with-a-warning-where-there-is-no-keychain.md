# ADR 0005: on a PC the gateway keeps its key in the OS keychain through go-keyring, and in its key directory, with a warning, where there is no keychain

> Status: accepted; item 3's read at each table superseded by ADR-0011
> Date: 2026-12-17

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

A PC's gateway holds that PC's personal secrets, sealed to its own key, "whose private half is in the OS keychain" ([mvmd ADR 0118](https://github.com/garamsh/mvmd/blob/dev/docs/architecture/adr/0118-a-workspace-is-an-agent-sandbox-sandbox-on-an-mvmd-runtimeclass-on-a-desktop-and-on-a-cluster-and-our-sleep-depths-node-wake-and-template-restore-go-under-it-through-its-extension-points-from-the-first-version.md) item 10). Until now the gateway read its keys only from a key directory, one PKCS #8 PEM file per key, mode 0600, and `--create-key` made one there for a gateway run on its own ([mvmd ADR 0124](https://github.com/garamsh/mvmd/blob/dev/docs/architecture/adr/0124-the-first-version-of-mvmd-is-for-clusters-a-desktop-bot-runs-in-garams-os-sandbox-and-takes-only-the-egress-gateway-from-mvmd-run-on-its-own-with-a-unix-socket-per-workspace.md) item 4). On a PC every program of the user can read such a file by its path; garamsh/sluice#4 asks for the keychain instead, through `github.com/zalando/go-keyring`, with the file kept where there is no keychain. A host or a cluster runs the gateway as a system user with no login session, where there is no keychain to use.

## Decision

1. **Where the keys are kept is the gateway's flag `--key-store`.** `file`, the default, is the key directory `--keys`, as before, for a host or a cluster. `keychain` is one key in the OS keychain's item of service `sh.garam.sluice` and account `--keychain-account`, `gateway-key` by default, for a PC. garam starts a PC's gateway with `--key-store keychain`.
2. **The keychain is reached through go-keyring** (MIT, no cgo): the Secret Service on the session's D-Bus on Linux, and the login keychain through `/usr/bin/security` on macOS. sluice calls no keychain API of its own, so it still builds for macOS without cgo. A release's notice names go-keyring and, in the Linux binaries, `github.com/godbus/dbus/v5` (BSD-2-Clause), with their licences.
3. **The item holds the key as a key file does:** an X25519 private key in PKCS #8 PEM. `--create-key` makes one there when the item is absent, refuses to write over an item that is not such a key, and reads the item back after writing it, so a write the keychain dropped stops the start rather than leaving a gateway with no key. The item is read at the start and again at each table, as the directory is; an item that is absent is no key, and one that is not a key is refused and logged by the item's name, never its content.
4. **With no keychain, the key directory, with a warning.** The gateway asks the keychain for the item at its start; when the keychain does not answer (no Secret Service, no session bus, no `/usr/bin/security`, or no answer within a minute, as a locked keychain with no one at its prompt), it logs `egress keeps its keys in the key directory: the OS keychain cannot be used` with the reason, at warning level, and keeps its keys in `--keys` for the rest of its run, `--create-key` included. A PC therefore always has a key; the warning tells its owner the key is a file.
5. **One key in the keychain.** A PC's gateway has one key of its own (mvmd ADR 0118 item 10); rotating it is replacing the item and sealing every secret again, as removing a key file is on a single host.
6. **What the keychain does and does not keep from the user's other programs** is recorded in [egress-gateway.md](../../operations/egress-gateway.md) §Run the gateway on its own. In short: a program has to ask the keychain for the item rather than read a file, but the keychain answers any program of the same user once it is unlocked, on Linux over the session bus and on macOS through `/usr/bin/security`, which made the item and so is on its access list. It is the OS sandbox around each bot that keeps a bot from the keychain (mvmd ADR 0124 item 6), as it keeps it from the key directory.

## Consequences

- garam passes `--key-store keychain` on a PC; a host's unit and mvmd's single-host setup change nothing.
- A PC whose keychain was passed over at one start and answers at the next holds a different key at the next (the item's, or a new one made there), so secrets sealed to the file's key are lacked until sealed again. The warning at the first start is the sign.
- A call to the keychain at each table spawns `/usr/bin/security` on macOS once per table.

## Signs the decision was wrong

- Users of a PC find the warning and run with their key as a file for long stretches, because their session's keychain is often unreachable from where garam starts the gateway.
- A Mac shows a prompt for the item each time the gateway reads it, which would make reading it at each table a nuisance.

## Options considered

- **Calling the Secret Service and Keychain Services ourselves.** More control over the macOS access list, but Keychain Services needs cgo, which the macOS cross-build without cgo rules out, and the issue names go-keyring.
- **Refusing to start with no keychain.** Safer for the key, but a PC with no Secret Service, such as a minimal Linux desktop, would have no gateway at all; the issue asks for the file with a warning.
- **Keychain by default.** A host's gateway runs with no session, so it would warn at every start; the default stays `file`, and the PC's caller asks for the keychain.
