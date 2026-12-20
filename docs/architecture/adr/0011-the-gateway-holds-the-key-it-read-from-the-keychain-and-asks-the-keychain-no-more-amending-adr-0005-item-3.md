# ADR 0011: the gateway holds the key it read from the keychain and asks the keychain no more, amending ADR 0005 item 3

> Status: accepted
> Date: 2026-12-20

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

[ADR 0005](0005-on-a-pc-the-gateway-keeps-its-key-in-the-os-keychain-through-go-keyring-and-in-its-key-directory-with-a-warning-where-there-is-no-keychain.md) item 3 has the gateway read its keychain item at the start and again at each table, as it reads its key directory. Its consequences name the cost: on macOS each read runs `/usr/bin/security`, and a locked keychain holds the read for up to a minute, so a table can wait on a keychain prompt. A key directory is read again so that a key file added for a second key is taken without a restart; the keychain holds one key (ADR 0005 item 5), and replacing it means sealing every secret again, which a caller does with the gateway's restart in any case.

## Decision

1. **The gateway holds the key once it has it.** The first read of the item that gives a key, at the start or at a table after it, or the key `--create-key` makes and reads back, is held for the rest of the run, and each later table takes that key without asking the keychain.
2. **What is not a key is asked again.** An absent item, a keychain that does not answer and an item that is not a key are not held: the next table reads the item again, as before.
3. **A key put in the item later is taken at the next start.** The rest of ADR 0005 item 3 stands.

## Consequences

- A table no longer spawns `/usr/bin/security` on macOS or waits on a locked keychain once the key is held.
- A key replaced in the item while the gateway runs is not seen until it restarts; secrets sealed to the new key are lacked until then.
- A key directory is still read at each table.

## Signs the decision was wrong

- Callers replace the keychain item while the gateway runs and expect the new key at the next table.
- The key held in memory for the whole run is found to matter more than the reads saved, for example when a PC's memory is inspected by another program of the user.
