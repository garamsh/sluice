# ADR 0038: a flag gives a destination a CA file of its own, which stands for the host's trust store there and nowhere else

> Status: accepted
> Date: 2027-01-01

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

The gateway verifies a destination's certificate against the host's trust store before it puts a secret in, so a destination whose certificate its own CA signs is refused. Installing that CA in the trust store would trust it for every destination.

## Decision

1. **`--destination-ca-file <host>:<port>[,<host>:<port>...]=<file>`** gives one or more destinations a PEM file of roots. The flag repeats. A destination is one name or IP address with its port, with no wildcard. The gateway does not start with a destination given twice. It is the operator's flag and no field of a table.
2. **The file's roots stand in place of the host's for those destinations, and only for them.** The destination is the name or address and the port the request names, never an address the name resolves to. Every other destination is verified as before.
3. **The file is read again at each handshake** (`internal/roots`). A read that fails keeps the roots last read. Until a read has found a certificate the gateway runs and refuses those destinations with 502, never verifying them against the host's roots.
4. **No connection carries an old file's roots forward.** A handshake that resumes a session is verified as a new one is, and a request to a model API whose destination has a file goes on a connection of its own.
5. **The name or IP address is verified as before** against the certificate's subject alternative names, and nothing turns the check off.
6. **A token provider's API and the token broker are not destinations here.** The request is the gateway's own, and `--token-broker-ca-file` is the broker's.

## Consequences

- A destination with a private CA is reached without installing the CA on the host or restarting the gateway, and the file may be written after the gateway starts.
- A workspace's tunnel to such a destination, one the gateway opens no TLS for, is not affected: the workspace verifies the certificate itself.
- A model API with a file pays a TCP and TLS handshake for each request.

## Signs the decision was wrong

- Callers start and stop destinations with their tables, so the gateway is started again to change which destinations have a file.
- One destination needs its private CA and the host's roots at once.

## Options considered

- **A field of the table.** A table's writer could then choose what the gateway trusts for a secret's host, which is the operator's to choose, and a CA would travel with each table.
- **Add the file's roots to the host's.** A public CA could then vouch for a destination its operator signs for itself.
- **Refuse to start when a file cannot be used.** One file written late would stop every workspace.
