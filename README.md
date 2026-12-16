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

The code still lives in [garamsh/mvmd](https://github.com/garamsh/mvmd)
(`egress/`, `lib/egressapi`, `lib/sealed`) and moves here with its
history. The issues say what is next.

No license is granted yet. All rights reserved.
