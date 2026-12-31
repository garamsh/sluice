# sluice

An egress gateway: the only way out to the network for a sandboxed agent. It lets through
the hosts a workspace is allowed, puts an API key into a request without
the agent ever holding it, and records what left.

- **Owns:** the gateway program, its control API, the sealed-secret
  format, and the types a caller configures it with.
- **Does not own:** who may use what (the caller decides), process
  sandboxes, microVMs, and the host's firewall rules.
- **Knows none of its callers.** garam's desktop app runs it beside its
  OS sandbox and mvmd runs it on a cluster node. Neither is named here.
- A Claude subscription's traffic passes through as an unopened tunnel.
  The gateway never reads or replaces a subscription token.

The code came from [garamsh/mvmd](https://github.com/garamsh/mvmd)
(`egress/`, `lib/egressapi`, `lib/sealed`) with its history.

## Layout

- `cmd/sluice`, `internal/`: the gateway program.
- `egressapi/`: the control API and its client, a Go module of its own
  (`github.com/garamsh/sluice/egressapi`).
- `sealed/`: the sealed-secret format, a Go module of its own
  (`github.com/garamsh/sluice/sealed`).
- `tokenapi/`: the token broker's gRPC API, `sluice.token.v1.TokenBroker`,
  which the gateway asks its caller's broker for an app's token with and
  the broker has it drop one over, and
  its generated Go code (`make gen`), a Go module of its own
  (`github.com/garamsh/sluice/tokenapi`).
- `packaging/`: the Linux packages' unit, system user and maintainer
  scripts, and the container image.
- `docs/`: [architecture/](docs/architecture/README.md), the index of what
  the gateway does and why ([egress.md](docs/architecture/egress.md)) and of
  the decisions made here, starting with
  [ADR 0001](docs/architecture/adr/0001-sluice-owns-the-gateway-its-control-api-and-the-sealed-format-a-caller-owns-who-may-use-what-and-the-three-modules-are-released-under-one-tag.md),
  the boundary and the version rules;
  [operations/egress-gateway.md](docs/operations/egress-gateway.md), how to
  run it and put secrets through it; [convention/](docs/convention/README.md),
  the rules a change follows ([AGENTS.md](AGENTS.md) says where to start).

## Build and release

`make ci` runs every check (lint, format, test, and the macOS cross-builds); the toolchain is the
`toolchain` line of `go.work`, and nfpm, which builds the Linux packages, is built with the `go`
line of `tooling/nfpm/go.mod`. A tag `vX` with `egressapi/vX`, `sealed/vX` and `tokenapi/vX` on the
same commit releases the binaries for Linux and macOS, the Linux packages and the container image
(`.github/workflows/release.yml`). The `.rpm` and Arch packages and SHA256SUMS
are signed with the project's OpenPGP key, `sluice.asc` in the release, whose
fingerprint garam.sh shows (`make sign-release`). SHA256SUMS and the image are
signed with cosign, keyless, by the release workflow. Check the image of a tag
after `v0.1.0-dev.12`, the first that is signed, by its digest:

    cosign verify --certificate-identity https://github.com/garamsh/sluice/.github/workflows/release.yml@refs/tags/<tag> --certificate-oidc-issuer https://token.actions.githubusercontent.com registry.garam.sh/sluice@<digest>

No license is granted yet. All rights reserved.
