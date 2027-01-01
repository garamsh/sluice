# sealed

`github.com/garamsh/sluice/sealed` seals a secret's value to an egress gateway key, and opens it (mvmd ADR 0104): HPKE in base mode (RFC 9180) with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305, from Go's `crypto/hpke`.

- `Seal(pub, info, plaintext)` and `Open(priv, info, sealed)`: a sealed value is the encapsulated key followed by the ciphertext, in standard base64. A value that does not open is `ErrNotOpened`, whatever was wrong.
- `Fields.Info(label)`: the HPKE info binding every field of a secret but its value, its label, a zero byte and the RFC 8785 encoding of those fields. `ValueLabel` (`sluice secret value v1`) is for a value and `ClientSecretLabel` (`sluice oauth client secret v1`) for an OAuth client secret; a value sealed with the labels mvmd used before sluice's first release does not open, and is sealed again ([ADR 0004](../docs/architecture/adr/0004-the-sealed-formats-labels-are-sluices-own-before-its-first-release-and-values-sealed-with-mvmds-labels-are-sealed-again.md)).
- `KeyID(pub)`: a key's ID, the SHA-256 of its 32 bytes in lowercase hexadecimal.
- `ParsePublicKey` and `ParsePrivateKey` read the PEM files openssl writes.
- `Fields.Header` is bound only when a secret names one, its name in lower case ([ADR 0036](../docs/architecture/adr/0036-a-secret-may-name-the-one-header-it-is-put-in-which-the-seal-binds-only-when-the-secret-names-one.md)). A new secret is sealed with `egressapi`'s `Secret.Seal`.
- `CheckForm(sealed, max)`: what can be checked of a sealed value without the private key.

Linked by the gateway, which opens values, and by a caller that seals them. It imports only the standard library. A change to what a seal binds is a new label, never a new meaning of an old one ([ADR 0001](../docs/architecture/adr/0001-sluice-owns-the-gateway-its-control-api-and-the-sealed-format-a-caller-owns-who-may-use-what-and-the-three-modules-are-released-under-one-tag.md) item 7).
