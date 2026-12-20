# ADR 0010: a release's package files are signed with the project's OpenPGP key, as mvmd's are, and the release store keeps no index, since a caller takes a release by its tag

> Status: accepted
> Date: 2026-12-20

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

sluice's release workflow (garamsh/sluice#1) puts a release under `<prefix>/<tag>/` of the release store and covers it with SHA256SUMS, cosign's keyless signature of it and the provenance attestation. The package files carry no OpenPGP signature, so `rpm -K` and `dnf` see an unsigned `.rpm`, and `pacman -U` installs the Arch package only where `LocalFileSigLevel` lets it. mvmd signs its packages with the project's key ([mvmd ADR 0106](https://github.com/garamsh/mvmd/blob/dev/docs/architecture/adr/0106-every-package-file-of-a-release-is-signed-with-the-projects-openpgp-key-an-rpm-signature-in-each-rpm-a-detached-sig-beside-each-arch-package-and-sha256sums-asc-over-the-rest-amending-adr-0080-items-10-and-11.md)), whose fingerprint garam.sh publishes (garamsh/discussions#10 §1-1), and lists its releases in `<prefix>/index.json` (`packaging/release-index.sh`). garamsh/sluice#9 asks for the signing and asks whether sluice needs the index.

Two facts bound the answer. A tag publishes once: a second run of a tag compares its SHA256SUMS with the published one and fails if they differ, so a signature must come out the same on a second run. And sluice's callers take a release by its tag ([ADR 0001](0001-sluice-owns-the-gateway-its-control-api-and-the-sealed-format-a-caller-owns-who-may-use-what-and-the-three-modules-are-released-under-one-tag.md) item 6): garam's desktop app and mvmd's install bundles name the tag they pin and read `<prefix>/<tag>/` directly, and neither looks a release up.

## Decision

1. **Signed as mvmd signs, by each format's own tool.** A `sign` job between the build and the publication runs `make sign-release`, which runs `packaging/sign.sh` over `build/release`: `rpmsign --addsign` puts a header signature in each `.rpm`, `gpg --detach-sign` writes `<file>.pkg.tar.zst.sig` beside each Arch package, the public key is written as `sluice.asc`, armored, and SHA256SUMS is written again over every file, those among them, in C order, and signed as `SHA256SUMS.asc`, a detached armored signature that covers the `.deb` files and the tarballs. The digest is SHA-512. cosign's signature and the provenance cover the signed files. A signed release is the 10 assets, the 2 `.sig` files and `sluice.asc`, all 13 in SHA256SUMS, with `SHA256SUMS.asc` and the cosign bundle beside it.
2. **The key.** The armored OpenPGP secret key in the secret `PACKAGES_SIGNING_KEY`, with its passphrase, if it has one, in `PACKAGES_SIGNING_PASSPHRASE`, secrets of the environment `releases`, which only a `v*` tag deploys to; the `sign` job is the one step that is given them. It holds one primary key; the signing key is the newest of it and its subkeys that can sign and is neither expired nor revoked. It is imported into a `GNUPGHOME` of its own, removed when the script exits. Nothing in the repository makes, stores or names a key or its fingerprint; the job prints the fingerprint in its run summary, and garamsh/garam#3015 puts the secrets in and the fingerprint on garam.sh.
3. **One date for every signature.** Every signature is dated at the time of the tag's commit, or at the signing key's creation if that is later, through gpg's `--faked-system-time`, so a second run over the same build signs to the same bytes and the comparison with a published release stays a `diff`. The script signs SHA256SUMS twice and fails if the two differ.
4. **Checked with the public key alone before the publication.** `rpmkeys --checksig` against an rpm database that imported only `sluice.asc` must answer `digests signatures OK` for each `.rpm`, and `gpgv` against a keyring of only `sluice.asc` must accept `SHA256SUMS.asc` and each `.sig`. The `publish` job checks the published `SHA256SUMS.asc` with the published `sluice.asc` after the upload.
5. **Without the secret.** A pre-release (a tag with a `-`) is published unsigned, with a warning in the run; a release fails, in the script and again in the `publish` job, which refuses a release's unsigned files.
6. **No index.** The release store keeps no `<prefix>/index.json`. A caller pins a tag and reads `<prefix>/<tag>/SHA256SUMS`, which names every file of the release, so an index would list what each tag's directory already says to a reader nobody runs.

## Consequences

- Until garamsh/garam#3015 puts the secrets in, a pre-release's files are unsigned and the run says so, and no tag without a `-` can be published.
- The `sign` job installs the distribution's `rpm` on the runner, not pinned: it moves with the runner label, as gpg and gpgv do.
- A signature's date is its commit's, not the moment of signing; a key that expires before a later run of the tag fails that run, naming the key.
- A user who wants the newest release reads it from the tags of this repository, not from the store.
- The checks are the tools a host runs and no second implementation, so a release is verified where gpg and rpm are installed.

## Signs the decision was wrong

- A run of a published tag whose build is reproducible fails at the comparison: a signature changed between runs, so the date or the algorithm is not what item 3 assumes.
- rpm, dnf or pacman on a supported distribution refuses a signature the job made and its checks accepted.
- A caller, an installer or garam.sh comes to look up sluice's releases rather than pin a tag, and reads the repository's tags or the store's listing to do it: then the index of item 6 is owed.

## Options considered

- **mvmd's Go tool (`mvm-pkgsign` and its own checks with `github.com/ProtonMail/go-crypto`).** It adds a third check that needs neither gpg nor rpm, at the cost of a module of its own under `tooling/`, with its dependencies, its tests and its advisories, for 4 package files. The script runs the same tools in the same way, and `make lint` runs shellcheck over it.
- **nfpm's own signing at build time.** The key would have to reach the `build` job, which runs the tree's tests, and the `.rpm` signature would be nfpm's library's rather than rpm's.
- **An index as mvmd keeps one.** mvmd's install bundle and its own tooling read it; nothing reads sluice's, and an index written by every run is one more object the store's key must write outside a tag's directory, which item 6 avoids.
