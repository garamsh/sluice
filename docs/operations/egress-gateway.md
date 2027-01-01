# Secrets through the egress gateway

What a host needs for its Machines to reach their hosts through the egress gateway, how a caller puts a secret and binds it, which clients work with what hostd puts in a Machine, what to do for a client that does not, and how to run the gateway on its own on a PC. Why the gateway behaves as it does is [egress.md](../architecture/egress.md), [mvmd ADR 0081](https://github.com/garamsh/mvmd/blob/dev/docs/architecture/adr/0081-a-machines-outbound-requests-go-through-an-egress-gateway-at-its-hosts-machine-gateway-address-which-puts-in-secrets-held-outside-the-machine-for-the-hosts-each-is-allowed-for.md) and [mvmd ADR 0104](https://github.com/garamsh/mvmd/blob/dev/docs/architecture/adr/0104-a-secret-reaches-the-egress-gateway-sealed-with-hpke-to-a-cluster-gateway-key-bound-to-every-field-but-its-value-and-only-mvm-egress-opens-it-amending-adr-0081-item-6.md).

This guide came from garamsh/mvmd (`docs/operations/egress-gateway.md`) with the gateway (garamsh/sluice#1), and the gateway's name, paths and flags in it are sluice's. Its sections up to [Run the gateway on its own](#run-the-gateway-on-its-own) are the gateway under mvmd, its first caller: mvm-hostd, orch, the Machine API and the paths inside a Machine, such as `/etc/mvm-egress/`, are mvmd's and change with mvmd. [ADR 0001](../architecture/adr/0001-sluice-owns-the-gateway-its-control-api-and-the-sealed-format-a-caller-owns-who-may-use-what-and-the-three-modules-are-released-under-one-tag.md) says what is the gateway's and what is its caller's.

Checked by reading garamsh/mvmd at commit 11342c2d6d5e33e6627001ea1cb349ca23b7ac3b with the changes of the pull request for garamsh/mvmd#1026. The fleet scenarios in `tooling/qemu/fleet/egress_test.go` run these steps on Debian 13 package hosts, one on a single host and one under orch, but no run is recorded yet (garamsh/mvmd#945, garamsh/mvmd#1026).

## Contents
- What the host needs
- The gateway key
- Put a secret and bind it
- Seal again after the labels changed
- What hostd puts in the Machine
- Clients
- Call a model API with an API key
- Run the gateway on its own
- Run the gateway as a part of a product
- Change a caller that sets the table itself
- Set the addresses of an internal name
- Read what the gateway did
- Take ports 80 and 443 without the proxy
- Reach a service on the gateway's own host
- Trust a CA for some destinations alone
- Reach a database or a device with no proxy
- Give a workspace the internet
- Show the token broker the cluster's SVID

## What the host needs

- **The gateway's package and unit.** `sluice` is installed with `mvm-hostd`, which depends on it ([install.md](https://github.com/garamsh/mvmd/blob/dev/docs/operations/install.md), step 2). `mvm-hostd.service` wants `sluice.service`, so starting hostd starts it, and `systemctl is-active sluice` prints `active`.
- **`--machine-gateway`** in `MVM_HOSTD_ARGS`, set to mvmd's `network.ipv4_gateway` ([install.md](https://github.com/garamsh/mvmd/blob/dev/docs/operations/install.md), step 5). The gateway listens there, on port 3128. Without the flag hostd refuses a Machine's create with 501 and names the flag. `mvmctl setup single-host` sets it from the template ([naru/set-up-a-single-host.md](https://github.com/garamsh/mvmd/blob/dev/docs/operations/naru/set-up-a-single-host.md)).
- **`--management-prefix`** on a host that serves other people's Machines. With it, hostd's table `inet naru` admits a Machine's own address at the gateway's port and drops everything else there, host processes included. Without it, which is single-host mode, the port is open to the host's processes and to the LAN wherever it routes to the gateway's address. The gateway still forwards nothing for them, since no workspace has their source address ([naru/host.md](https://github.com/garamsh/mvmd/blob/dev/docs/architecture/naru/host.md) §The egress gateway).
- **`--forbidden-prefix`** for each prefix of the host's LAN on such a host ([install.md](https://github.com/garamsh/mvmd/blob/dev/docs/operations/install.md) §Keep Machines off the host's LAN). The gateway refuses a name that resolves into one of them, or into a Machine prefix, the management prefix or orch's mesh, and every private address whether or not a prefix names it ([egress.md](../architecture/egress.md) §The address check).
- **The destinations' CAs in the host's trust store.** The gateway verifies a destination's certificate against the host's trust store before it puts a secret in, and answers 502 when it does not verify. hostd copies the host's roots into each Machine's CA bundle when it creates the Machine. A destination with a private CA needs that CA installed on the host before the Machine is created. On Debian, put it in `/usr/local/share/ca-certificates/<name>.crt` and run `update-ca-certificates`. Then run `systemctl restart sluice`, because Go's `crypto/x509` reads the system roots once per process (`systemRootsPool` in `src/crypto/x509/root.go`, Go 1.27.4). A CA that is to be trusted for some destinations alone is given to the gateway instead ([below](#trust-a-ca-for-some-destinations-alone)).

## The gateway key

A secret reaches the gateway sealed to a gateway key, and only the gateway opens it ([mvmd ADR 0104](https://github.com/garamsh/mvmd/blob/dev/docs/architecture/adr/0104-a-secret-reaches-the-egress-gateway-sealed-with-hpke-to-a-cluster-gateway-key-bound-to-every-field-but-its-value-and-only-mvm-egress-opens-it-amending-adr-0081-item-6.md)). Orch and hostd hold the sealed bytes and never the value. A cluster has one key at a time, two during a rotation. A single host is its own cluster.

A host set up by `mvmctl setup single-host` needs none of the steps below: setup makes its key, `/etc/mvmd/egress-keys/single-host.pem`, in a directory of root's that sluice reads by `--keys`, and gives the caller its public half as `gateway-key.pem` ([set-up-a-single-host.md](https://github.com/garamsh/mvmd/blob/dev/docs/operations/naru/set-up-a-single-host.md), [mvmd ADR 0113](https://github.com/garamsh/mvmd/blob/dev/docs/architecture/adr/0113-mvmctl-setup-single-host-makes-the-hosts-gateway-key-in-a-directory-of-roots-that-mvm-egress-reads-and-gives-the-caller-its-public-half-amending-adr-0089-and-adr-0104-item-2.md)). An operator's own key on such a host goes in `/etc/mvmd/egress-keys`, and a rotation there is setup's: rename `single-host.pem` to another name in the directory, run setup again, have the caller seal again, then remove the old file.

1. **Make the key pair** on a machine the operator trusts with it. OpenSSL 4.1.1 writes both halves in the forms sluice and orch read:

   ```
   openssl genpkey -algorithm X25519 -out gateway.pem
   openssl pkey -in gateway.pem -pubout -out gateway.pub.pem
   ```

2. **Place the private half on every gateway host**, in sluice's key directory, one file per key, mode 0600 and owned by `sluice`:

   ```
   install -d -m 0700 -o sluice -g sluice /var/lib/sluice/keys
   install -m 0600 -o sluice -g sluice gateway.pem /var/lib/sluice/keys/gateway.pem
   ```

   sluice reads the directory at its start and again at each table hostd gives it, so it needs no restart. It skips a file whose name starts with a dot, and refuses, by name in its journal (`egress refused a key`), a file another user may read or that is not an X25519 private key in PKCS #8 PEM. The `-keys` flag in `SLUICE_ARGS` of `/etc/sluice/sluice.env` names another directory. The private half goes nowhere else: not to orch, hostd or the signer.
3. **Under orch, give orch the public half:** `mvmctl gateway-key add gateway.pub.pem`, as an operator. mvmctl refuses a file that is not an X25519 public key before it sends anything, so a private key given by mistake does not leave the machine. `mvmctl gateway-key list` prints each key's ID, the SHA-256 of the public key in hexadecimal. On a single host there is no such step: the Machine API publishes the keys of the private halves the host's sluice holds.

**Rotate** by adding the new key on the hosts and in orch, having each caller seal its secrets again to the new ID, then `mvmctl gateway-key remove <old id>`, and last removing the old file from the hosts. Orch refuses the remove with 409 `gateway-key-in-use` while a secret is sealed to the key. A host that loses the file of a key a secret is still sealed to lacks that secret: the gateway refuses the requests that need it with 503 and names the secret. On a single host, removing the file is the whole removal, and nothing refuses it: seal every secret again before you remove the file.

## Put a secret and bind it

A caller does this through the Machine API, as the caller its certificate names. Orch's API and a single host's API at `https://127.0.0.1:7600` take the same calls ([naru/machines.md](https://github.com/garamsh/mvmd/blob/dev/docs/architecture/naru/machines.md), MA-51 to MA-53). The examples use the caller's files that `mvmctl setup single-host` writes. A Go caller uses `lib/machineapi` (`PutSecret`, `CreateMachine`).

1. **Seal the value and put the secret:** read the keys at `GET /machines/v1alpha1/gateway-keys`, seal the value to the key whose ID the caller was configured with (on a single host set up by setup, the key in the caller's `gateway-key.pem`, where the list holds its ID with the same public key), and `PUT /machines/v1alpha1/secrets/<name>` with the sealed value, its key ID and the hosts it may be put in for. A Go caller seals with `lib/machineapi` (`GatewayKeys`, `SealSecret`, then `PutSecret`); another seals with an HPKE implementation as mvmd ADR 0104 items 4 and 5 have it. The seal binds the caller, the name and every field of the secret but its value, so changing the hosts, `pathPrefix`, `header`, `body`, `query` or provider needs a new seal. The body is:

   ```
   {"sealed":"<base64 of the seal>","keyId":"<the key's ID>","hosts":["api.github.com"]}
   ```

   A host is a DNS name, optionally with a port, 443 when absent, and a leading `*.` matches one or more labels. The answer is 201 the first time and 200 after that, and holds the key ID but neither the value nor the sealed bytes. A body with a plaintext `value` or `oauthRefresh.clientSecret` is refused with 422, and so is a `keyId` that names no key the server holds. Putting the secret again with a new seal replaces the value, and the Machines that bind it get the new one without being created again. A value that does not open on a host, such as one sealed with other fields, is refused there: the gateway answers the requests that need it with 503, names the secret, and logs `egress lacks a secret's value` with the reason.
2. **Bind it in the Machine's spec.** `gatewayHosts` lists every host the Machine may reach through the gateway, with or without a secret. `secretBindings` pairs each placeholder the Machine sends with a secret's name:

   ```
   "gatewayHosts": ["api.github.com", "github.com", "proxy.golang.org"],
   "secretBindings": [{"placeholder": "GITHUB_TOKEN_PLACEHOLDER", "secret": "token"}]
   ```

   The Machine holds only the placeholder: put it where the client sends the token, such as an `Authorization` header or git's `http.extraHeader`. The gateway puts the value in place of the placeholder only in a request's header values (in the one header the secret names, when it names one), only to a host on both lists, and only over TLS it verified. A request it reads that carries the placeholder to a host the secret is not allowed for is refused with 403 and not forwarded. Inside a tunnel it reads nothing, so there the placeholder goes as sent and the value never does. A secret's `body` or `query` turns those on for a host that does not echo what it is sent ([egress.md](../architecture/egress.md) §Where a secret is put in).
3. **Under orch**, the Machine stays `pending` until its host has taken the secrets it binds. Its reason names the host. A host with no gateway never takes them ([naru/machines.md](https://github.com/garamsh/mvmd/blob/dev/docs/architecture/naru/machines.md) §The gateway's secrets).

A host of `gatewayHosts` that no bound secret goes to is a tunnel: the gateway checks the destination, records the connection and reads nothing in it.

## Seal again after the labels changed

From the release that carries [ADR 0004](../architecture/adr/0004-the-sealed-formats-labels-are-sluices-own-before-its-first-release-and-values-sealed-with-mvmds-labels-are-sealed-again.md), a seal's info begins with `sluice secret value v1`, and an OAuth client secret's with `sluice oauth client secret v1`. A value or client secret sealed before, under `mvmd egress secret value v1` or `mvmd egress oauth client secret v1`, does not open, and nothing opens both. Seal each one again once:

1. **Move the sealing and the gateway together.** Take the caller's sealing (`lib/machineapi` and `mvmctl` in mvmd, garam's own) and `sluice` to that release's tags, `sealed/<tag>`, `egressapi/<tag>` and `<tag>`, in one upgrade. A caller still on the old `sealed` seals values the new gateway cannot open.
2. **List what is sealed.** Every secret the caller has put: on an mvmd host or cluster, the caller's secrets on the Machine API; on a PC, every secret of garam's table. An `oauthRefresh` secret with a client secret has two sealed values, and both are sealed again.
3. **Seal each value again** with the same caller, name and fields, to the same key ID, from the value the caller holds or gets again from its source; the Machine API and the gateway hold only sealed bytes, so nothing re-seals for the caller. On an mvmd host, `PUT /machines/v1alpha1/secrets/<name>` with the new seal, as in [Put a secret and bind it](#put-a-secret-and-bind-it): the Machines that bind it get the new value without being created again. On a PC, garam sets the table again with the new seals.
4. **Check.** `journalctl -u sluice` (on a PC, the gateway's log) holds no `egress lacks a secret's value` line for a secret sealed again. Until a secret is sealed again, the gateway refuses with 503 the requests that need it, naming the secret, and logs that line once per table with the reason that the value does not open.

## What hostd puts in the Machine

Each is set unless the spec sets it ([naru/host.md](https://github.com/garamsh/mvmd/blob/dev/docs/architecture/naru/host.md) §The egress gateway):

| Variable | Value |
|---|---|
| `HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy`, `https_proxy` | `http://<machine gateway>:3128` |
| `NO_PROXY`, `no_proxy` | `<machine gateway>`, so that a request to the LLM listener goes there directly |
| `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO` | `/etc/mvm-egress/ca-bundle.pem`: the Machine's CA and the host's roots |
| `NODE_EXTRA_CA_CERTS` | `/etc/mvm-egress/ca.pem`: the Machine's CA alone |

The guest needs no resolver for these hosts, since the gateway resolves the names.

## Clients

- **curl and git** need no configuration beyond those variables: curl 8.14.1 and git 2.47.3, as Debian 13 ships them (`tooling/debian/fetch.sh`, `DEBIAN_CLIENT_DEBS`), with `https://` URLs. The fleet scenarios run them unmodified. git sends the placeholder with `git -c http.extraHeader="Authorization: Bearer <placeholder>"`.
- **Another client** works without configuration when it reads `HTTPS_PROXY` (or `https_proxy`) and takes its trust roots from one of the files above through the variable it reads. The rest, check in the client's own documentation for the version in the image.
- **A client that reads neither variable** gets the same two settings in its own configuration: the proxy `http://<machine gateway>:3128` and the CA file `/etc/mvm-egress/ca-bundle.pem`.
- **A client that can send `http://` URLs** may send plain HTTP to the gateway in place of `https://`. The gateway opens verified TLS upstream for a host a bound secret goes to, so the client needs no CA ([egress.md](../architecture/egress.md) §`http://` in absolute form).
- **What the gateway cannot carry** gets a direct exception. That covers a connection that is not HTTP and cannot use an HTTP proxy, as many database drivers cannot, and a client that speaks only HTTP/2 to a host a bound secret goes to, since the gateway offers only HTTP/1.1 there. A direct exception is an egress rule of the spec's `networkPolicy`, with the prefix, protocol and ports, which the Machine reaches directly, past the gateway ([mvmd ADR 0081](https://github.com/garamsh/mvmd/blob/dev/docs/architecture/adr/0081-a-machines-outbound-requests-go-through-an-egress-gateway-at-its-hosts-machine-gateway-address-which-puts-in-secrets-held-outside-the-machine-for-the-hosts-each-is-allowed-for.md) items 2 and 14). Its credential then goes in the spec's `env` or `files`, and the gateway puts no secret in. A rule that overlaps a forbidden prefix is refused `egress-forbidden`. ssh reaches a host of the list through the gateway as a tunnel, with a `ProxyCommand` that sends a `CONNECT`.

## Call a model API with an API key

An `llm` secret holds a model API's key, which the gateway puts in at its LLM listener, port 8090 of the Machine's gateway address, for the models the secret allows ([mvmd ADR 0111](https://github.com/garamsh/mvmd/blob/dev/docs/architecture/adr/0111-an-llm-secrets-key-is-put-in-only-at-the-gateways-llm-listener-for-a-model-it-allows-within-its-limits-and-the-gateway-counts-each-machines-usage-amending-adr-0104.md)). It covers API keys only. A Claude subscription is logged in to inside the Machine, and its hosts, when they are on the Machine's `gatewayHosts`, are tunnels the gateway reads nothing of.

1. **Put the secret.** Seal the key as any value, with `provider` `llm`, one host and the `llm` fields, which the seal binds too:

   ```
   {"sealed":"...","keyId":"...","hosts":["api.anthropic.com"],"provider":"llm",
    "llm":{"provider":"anthropic","allowedModels":["claude-sonnet-4-5"]}}
   ```

   `llm.provider` is `anthropic`, whose key goes in `x-api-key`, or `openai`, whose key goes in `Authorization: Bearer`. The secret may also name `pathPrefix`, such as `"pathPrefix":"/v1/"`, so that the key goes only to the model API's paths under it; the seal binds it, and the listener refuses another path with 403 before it reads the body ([ADR 0002](../architecture/adr/0002-a-secret-is-put-in-only-for-its-hosts-and-the-paths-under-its-path-prefix-which-the-seal-binds-only-when-the-secret-names-one.md)).

   A gateway of many models that speaks one of the two protocols under a path of its own takes two more fields, which the seal binds when they are stated ([ADR 0017](../architecture/adr/0017-an-llm-secret-may-name-the-base-path-its-model-api-is-below-and-the-header-its-key-goes-in-which-the-seal-binds-only-when-stated.md)): `llm.basePath`, the path its API is below, with no `/` at the end, and `llm.keyHeader`, `x-api-key` or `authorization`, when the key goes in another header than the provider's. For OpenRouter's Anthropic Messages endpoint, `https://openrouter.ai/api/v1/messages`:

   ```
   {"sealed":"...","keyId":"...","hosts":["openrouter.ai"],"pathPrefix":"/api/v1/messages","provider":"llm",
    "llm":{"provider":"anthropic","basePath":"/api","keyHeader":"authorization","allowedModels":["anthropic/claude-sonnet-4.5"]}}
   ```

   Update every gateway first: one that does not know the two fields refuses the whole table that holds them. The Machine calls `/llm/<secret>/v1/messages` as for any other. A `pathPrefix` is compared with the path the host gets, so it includes the base path. `allowedModels` holds the exact names the Machine may send, a name's suffix included; a name for which the gateway picks the model itself, such as a router's or a preset's, allows whatever it picks.

   A model API can search the web, fetch a page or call an MCP server itself, which takes the prompt past the Machine's `gatewayHosts`. `"remoteTools":"deny"` in `llm` refuses a request that asks for it, and the seal binds it; absent or `"allow"`, the request goes on. With `deny`, Claude Code's web search and images by URL stop working, among others; [ADR 0018](../architecture/adr/0018-an-llm-secret-may-deny-the-tools-a-model-api-runs-itself-and-with-deny-only-a-tool-known-to-run-at-the-client-passes.md) lists them, and what still leaves. Update every gateway before a secret states it, as above.
2. **Bind it,** with a placeholder drawn at random for the Machine. The secret's host need not be in `gatewayHosts`: the listener reaches it, and the Machine itself does not.
3. **Point the client at the gateway.** Its base URL is `http://<machine gateway>:8090/llm/<secret>/`, and its API key is the placeholder. hostd sets `NO_PROXY` and `no_proxy` to the gateway's address, so a client that reads the proxy variables reaches the listener directly.

**To rest a key,** set `paused` on the binding in the table: `{"placeholder":"...","secret":{"caller":"u","name":"claude"},"paused":{"reason":"the budget is spent","until":"2027-01-01T00:00:00Z"}}`. The listener then answers 429 with the reason, `x-should-retry: false` and, with `until`, `Retry-After`, at most 86400, to every request, a `GET` and a cancellation among them, and sends nothing to the model API; an answer already under way goes on. `until` may be left out. The key is used again once `until` comes, or with the next table that leaves `paused` out. The workspace reads the reason, which is 1 to 256 bytes on one line ([ADR 0025](../architecture/adr/0025-a-binding-may-pause-an-llm-key-which-the-llm-listener-answers-429-without-sending-anything-on.md)). Only an `llm` secret's binding takes it.

The listener answers 401 for another token, 404 for a secret the Machine does not bind, 400 for a body that holds a top-level key twice, `model`, `models`, `fallbacks` or `preset` in another case, a `preset`, or fallback models in a form it cannot read, 403 for a path outside the secret's `llm.basePath` or `pathPrefix`, a model or fallback model the secret does not allow, a body that asks the model API to run something when the secret's `llm.remoteTools` is `deny`, or a request with no model (such as `GET /v1/models`, so models cannot be listed through the listener), and 503 when the gateway cannot open the key. It limits no requests or tokens; a limit is the model API's own.


## Run the gateway on its own

On a PC there is no hostd: garam starts `sluice` as the user's process and sets its table itself, each desktop bot known by its own two Unix sockets instead of a source address ([egress.md](../architecture/egress.md) §The gateway run on its own, [mvmd ADR 0124](https://github.com/garamsh/mvmd/blob/dev/docs/architecture/adr/0124-the-first-version-of-mvmd-is-for-clusters-a-desktop-bot-runs-in-garams-os-sandbox-and-takes-only-the-egress-gateway-from-mvmd-run-on-its-own-with-a-unix-socket-per-workspace.md) items 4 to 6). Checked by the tests of `egressapi` and this repository and the macOS cross-builds of `sluice` at the pull request for garamsh/mvmd#1142, and the steps below by reading that code; no PC or Mac has run them yet.

1. **Take the binary** from the release, `sluice-<version>-<os>-<arch>.tar.gz` for `linux` or `darwin` on `amd64` or `arm64`. It holds `sluice`, its `NOTICE` and Go's licence, `LICENSE-go`. Take `egressapi` from the same release: the control API is internal to one release.
2. **Make its directories,** each the user's and mode 0700, since a socket's mode alone does not keep another of the user's processes out of it: one for the control socket and the bots' sockets, one for state (the workspaces' CAs) and one for keys. Keep each path short: a socket path is at most 103 bytes.

   ```
   install -d -m 0700 ~/.local/state/egress ~/.local/state/egress/keys ~/.local/state/egress/sock
   ```

3. **Start it:**

   ```
   sluice --control ~/.local/state/egress/sock/control \
     --state ~/.local/state/egress --keys ~/.local/state/egress/keys \
     --key-store keychain --create-key
   ```

   `--key-store keychain` keeps the key in the OS keychain, the item of service `sh.garam.sluice` and account `gateway-key` (`--keychain-account` names another), as the key's PKCS #8 PEM ([ADR 0005](../architecture/adr/0005-on-a-pc-the-gateway-keeps-its-key-in-the-os-keychain-through-go-keyring-and-in-its-key-directory-with-a-warning-where-there-is-no-keychain.md)). `--create-key` then makes the key in that item when it is absent, logs `made a key` with the item's name and the key's ID, and refuses to start when the item holds something that is not such a key. Where the keychain does not answer at the start (Linux with no Secret Service or no session bus, a Mac with no `/usr/bin/security`, or a locked keychain no one unlocks within a minute), sluice logs `egress keeps its keys in the key directory: the OS keychain cannot be used` at warning level with the reason and keeps its key in `--keys`, as without the flag:

   Without `--key-store keychain`, or with it and no keychain, `--create-key` makes `gateway.pem` in the key directory, an X25519 key in PKCS #8 PEM, mode 0600, when the directory holds no key the gateway takes, and logs `made a key` with its ID; it refuses to start when a `gateway.pem` it does not take is already there. The process listens on the control socket alone until a table gives it sockets, and no TCP address at all while every workspace has sockets.
   **What the keychain keeps from the user's other programs.** A program has to ask the keychain for the item instead of reading a file by its path, but an unlocked keychain answers any program of the same user. On Linux any process on the user's session bus reads it, as `secret-tool lookup service sh.garam.sluice username gateway-key` does. On macOS go-keyring makes the item with `/usr/bin/security add-generic-password` and no access list of its own, so the item trusts `/usr/bin/security`, the program that made it, and any program of the user can read it with no prompt by running `security find-generic-password -s sh.garam.sluice -a gateway-key -w`; that is what go-keyring's own read does. Neither keeps a bot out: garam's sandbox does, by giving a bot no session bus, no `/usr/bin/security` and no key directory (mvmd ADR 0124 item 6). The macOS reading above is from go-keyring's code and Apple's `security` manual; no Mac has run it yet.

4. **Seal secrets to its key.** `GET /v1/keys` answers the public halves the gateway holds, with their IDs; seal each value to one with `sealed`, as [The gateway key](#the-gateway-key) describes for a host.

   ```
   curl --unix-socket ~/.local/state/egress/sock/control http://egress/v1/keys
   ```

5. **Set the table,** whole, each time a bot is added or removed. A workspace names `socket`, and `llmSocket` when it binds an `llm` secret, absolute and different from every other socket's and from the control socket; it names no `source`, and the table no `listen`:

   ```
   curl --unix-socket ~/.local/state/egress/sock/control -X PUT http://egress/v1/table --data-binary @- <<'EOF'
   {"forbidden":[],
    "workspaces":[
     {"id":"bot-a","socket":"/home/u/.local/state/egress/sock/a.proxy","llmSocket":"/home/u/.local/state/egress/sock/a.llm",
      "hosts":["api.github.com"],"bindings":[{"placeholder":"GH_TOKEN_a81f","secret":{"caller":"u","name":"github"}}]},
     {"id":"bot-b","socket":"/home/u/.local/state/egress/sock/b.proxy","llmSocket":"/home/u/.local/state/egress/sock/b.llm",
      "hosts":["github.com"]}],
    "secrets":[{"caller":"u","name":"github","sealed":"...","keyId":"...","hosts":["api.github.com"]}]}
   EOF
   ```

   A secret may also name `pathPrefix`, such as `"pathPrefix":"/repos/u/"`, to be put in only for the requests on its hosts whose path is under it; the seal binds it ([egress.md](../architecture/egress.md) §Where a secret is put in, [ADR 0002](../architecture/adr/0002-a-secret-is-put-in-only-for-its-hosts-and-the-paths-under-its-path-prefix-which-the-seal-binds-only-when-the-secret-names-one.md)). An `llm` secret may name one too, which the LLM listener applies to the path it sends: the one after `/llm/<secret>`, below the secret's `llm.basePath` when it states one.

   A new `fixed`, `githubApp` or `oauthRefresh` secret states one of two things: `"header":{"name":"Authorization","scheme":"Bearer"}`, to be put in that header alone, or `"anywhere":true`. With a header the bot sends it as the header's whole value, here `Authorization: Bearer GH_TOKEN_a81f`, and another header, a longer value, the path or the query that carries it refuses the request; leave `scheme` out to send the placeholder alone. The gateway reads no body for such a secret: where no other secret that applies to the same host and path turns on `body`, a body of any size, compressed or not, is streamed as it was sent, with no value put in it. The seal binds the header, and `egressapi.Secret.Seal` seals and checks a secret as the gateway will ([egress.md](../architecture/egress.md) §Where a secret is put in, [ADR 0036](../architecture/adr/0036-a-secret-may-name-the-one-header-it-is-put-in-which-the-seal-binds-only-when-the-secret-names-one.md)). Upgrade the gateway to v0.1.0-dev.17 or a later release before you seal with either field: an earlier one refuses the whole table.

   It answers 204 once it has made each new socket, mode 0600, and closed the sockets of bots the table no longer holds; 400 for a table that does not check, such as a workspace with both a source and a socket or an `llmSocket` alone, or a socket path the table before gave another bot; and 503 when a socket cannot be made, keeping the table it had. Private addresses, loopback, the PC's own and the networks its interfaces are in, IPv6's among them, are refused with an empty `forbidden`, which lists public ranges to refuse beside them, such as the outer address of the PC's router. A service on the PC's LAN that a bot may reach is in that workspace's `hosts` and its `internal` both, such as `"hosts":["wiki.home.arpa"],"internal":["wiki.home.arpa:443"]`.
6. **Give each bot its CA and its sockets.** `GET /v1/workspaces/{id}/ca` answers, in PEM, the CA of a bot that binds a secret, which the bot trusts for the hosts the gateway opens TLS for:

   ```
   curl --unix-socket ~/.local/state/egress/sock/control http://egress/v1/workspaces/bot-a/ca
   ```

   The bot's proxy is its `socket`, and its model API's base URL `http://egress/llm/<secret>/` over its `llmSocket` ([Call a model API with an API key](#call-a-model-api-with-an-api-key)). The sandbox around the bot lets it reach its own two sockets and nothing else of these directories, which is garam's to do (mvmd ADR 0124 item 6).

**On a PC whose VPN or proxy answers names from `198.18.0.0/15`** (fake IPs), every request by name is refused, and the gateway's line says the address `is benchmarking`. Start it with `--fake-ip-range 198.18.0.0/15`, or the narrower range the tool is set to. That admits the range for the names each bot's `hosts` lists and for a token provider's and a model API's host, and for nothing else: a bot on the `internet` still reaches no other name. The gateway cannot see the address behind a fake IP, so a listed name may then lead wherever the VPN or proxy takes it, inside among other places ([ADR 0024](../architecture/adr/0024-a-flag-admits-a-fake-ip-range-for-the-destinations-a-table-names-and-for-no-other-amending-adr-0019.md)). Do not set the flag in a cluster.

**In a virtual machine on a PC,** the gateway sees the machine's interfaces and not the PC's. Have a program on the PC write the PC's addresses to a file in the machine at least every 30 seconds, at once when they change, and first of all when the PC wakes, and take the file away before the PC sleeps. Start the gateway with `--host-addresses-file <file>`. Keep the file in a folder of its own that only root or the gateway's account may write and that no box is shown: whoever writes it decides what is refused. The log line `egress host addresses` at the start has `outcome=followed`, which tells a gateway with the flag from one that lacks it. [egress.md](../architecture/egress.md) states the file's form. While the file is not written, whatever a bot newly asks for is refused, with 503 or, by the LLM listener, 502 ([ADR 0031](../architecture/adr/0031-the-addresses-of-a-host-around-the-gateways-machine-are-read-from-a-file-that-lasts-30-seconds-and-refused-as-the-machines-own-amending-adr-0019-and-adr-0022.md)).

The gateway logs to its standard error, one line per tunnel, request and refusal as [below](#read-what-the-gateway-did), with `socket=<path>` in place of the source address.

## Run the gateway as a part of a product

What a program that closes boxes on a PC, such as an agent's launcher, does to have the gateway as its own part ([ADR 0027](../architecture/adr/0027-a-product-starts-the-gateway-as-a-process-of-its-own-is-the-one-writer-of-its-table-and-replaces-it-by-a-lock-on-its-state-directory.md)). `TestProduct_*` in `cmd/sluice/product_test.go` runs these steps against the gateway as a process, on Linux.

1. **Carry the binary** `sluice` of a release and require `egressapi` and `sealed` at the same tag.
2. **Give it a folder** that no box holds, mode 0700, such as `<folder>` below, and in it `keys` and `boxes`, and in `boxes` a directory for each box, each mode 0700. The gateway makes `state` itself. A box's socket is `<folder>/boxes/<box>/gateway.sock`; keep the path within 103 bytes. A box's directory directly in `<folder>` could have the name of the private keys' directory. Keep the control socket out of `boxes` too: a box that is given its directory could set the table. The gateway refuses a box's directory that holds the keys or the CAs, which finds a mistake and stops nobody who can write in `boxes`, and it does not look for the control socket there.
3. **Ask whether a gateway runs:** `Client.Health` on `<folder>/control.sock`, for 2 seconds at most. If it answers with `version` your release, keep its `instance` and `revision` and go on at step 5.
4. **Start one,** with a random `<instance>` made for this start:

   ```
   sluice --control <folder>/control.sock --state <folder>/state \
     --keys <folder>/keys --create-key --replace --instance <instance>
   ```

   - Start it in a session of its own, so that a signal to your process group does not reach it, and with core dumps off, since it holds the secrets' values in memory.
   - Give `--replace` at every start. It ends a gateway of a release that takes the lock, and none of a release before [ADR 0027](../architecture/adr/0027-a-product-starts-the-gateway-as-a-process-of-its-own-is-the-one-writer-of-its-table-and-replaces-it-by-a-lock-on-its-state-directory.md).
   - Send its standard error to a file opened for appending. A pipe breaks when your process ends, and the gateway ends at its next line.
   - Ask for the health until it answers with your `instance`. An answer with another is the gateway that is being ended. If the process ends first, its last line says why. After `--replace` ends a gateway that hangs, this takes up to 15 seconds.
   - To give a start up, end it with SIGTERM and wait until it has ended before you start the next. While it waits for the directory it ends whoever holds that.
5. **Set the table,** whole: the `instance` of step 3 or 4, the health's `revision` as `replaces`, no `listen`, no `workspacePrefixes`, and a workspace for each box with its `id`, `socket` and `hosts`. Seal each secret's value with `sealed` to a key of `Client.Keys`. `SetTable` returns once every socket is there; start a box after it. Give the call a time limit: a gateway that hangs while it takes a table still answers its health.

   ```
   {"instance":"<instance>","replaces":0,"forbidden":[],
    "workspaces":[
     {"id":"brain","socket":"<folder>/boxes/brain/gateway.sock","hosts":["api.anthropic.com"]},
     {"id":"tools","socket":"<folder>/boxes/tools/gateway.sock","hosts":["mcp.example.com"],
      "bindings":[{"placeholder":"PLACEHOLDER_7c1e","secret":{"caller":"<body>","name":"tools-token"}}]}],
    "secrets":[{"caller":"<body>","name":"tools-token","sealed":"...","keyId":"...","hosts":["mcp.example.com"]}]}
   ```

   An error of status 409 is a table for another instance: step 3. 412 is one made for another `revision`: read the health and send your newest table. After a call you gave up, read the health again too, since that table may be held by now. 400 is a table that is wrong, and 503 one whose socket or CA could not be made, as when a box's directory is missing. Either way the table before stays, and no box of the new one is served. That holds for a right the new table takes away as well: leave out the box the error names and send the table again.

   204 does not say that every secret opened. Before you send values sealed earlier, see that `Client.Keys` holds each `keyId` of the table; seal again a value whose key is gone, as when the `keys` directory was lost and the gateway made a new key.
6. **Put into a box** its directory `<folder>/boxes/<box>`, read-only, and nothing else of `<folder>`. Mount the directory, not the socket: a gateway started again makes a new socket in it. For a box that binds a secret, `Client.Authority` answers the CA it trusts.
7. **Give a box a new `id` and directory when its hosts or its secrets' hosts change.** Its CA is made for the hosts it had first, and at a host added later the gateway puts nothing in. The table before gave the old path to the old `id`, so a new `id` on it is refused.
8. **Take a box out** by a table without it, which ends its connections and removes its socket. Delete its directory after.
9. **Watch it.** Ask for the health every few seconds. No answer within 2 seconds, or the process ended: step 4. `table` is false: step 5, with the same table, its values sealed as before. `instance` is not yours: step 3.
10. **End it** with SIGTERM when nothing in a box needs the network any more. If your process ends without that, the gateway goes on and step 3 finds it.

## Change a caller that sets the table itself

What such a program, a desktop app or a node agent, changes when it takes the release with [ADR 0019](../architecture/adr/0019-the-gateway-refuses-every-address-that-is-not-public-and-a-workspaces-named-destination-or-a-model-api-alone-may-be-at-an-internal-one.md), [ADR 0020](../architecture/adr/0020-a-workspace-on-the-internet-reaches-every-public-address-over-tcp-but-port-25-and-a-secret-goes-only-to-a-host-its-hosts-name-amending-adr-0003-and-adr-0007.md) and [ADR 0021](../architecture/adr/0021-an-llm-secret-has-no-limits-and-its-seal-binds-the-limits-member-as-zero-amending-adr-0006.md). Without items 1 and 6 a table is refused with 400; without items 2 to 5 the gateway refuses destinations it carried before.

1. **Give `workspacePrefixes`** when any workspace has a `source`: every prefix a workspace's address may be in, on this host and on the others. Take those prefixes out of `forbidden`. A table whose workspaces all have sockets leaves the field out.
2. **Keep in `forbidden` the other ranges** of the network the gateway stands in, such as a cluster's Service, Pod and node ranges. A public range there needs an entry; a private one is refused with or without it. The networks the host's interfaces are in are refused with nothing listed. List the public addresses that lead to the host and are on none of its interfaces: the one a one-to-one NAT gives it, as a cloud's virtual machine has, and the outer address of the router it is behind. Leave out an address that a `--limited-name` leads to: `forbidden` closes every port of an address, the ones the flag lists too ([below](#give-a-workspace-the-internet)).
3. **List each private service a workspace reaches** in that workspace's `internal`, as `<name>:<port>`, or `<address>:<port>` for one that has no name, with the port written, 443 too, and no `*.`. Name the same destination in its `hosts`: `internal` alone opens nothing, and neither does a wildcard in `hosts`. There is no list for the whole table. Where you know a service's addresses, set them ([below](#set-the-addresses-of-an-internal-name)).
4. **Expect no way to loopback, link-local, a cloud's metadata service, the host's own addresses or another workspace** through `internal`. A service on the gateway's own host that a workspace needs is listed in the table's `hostServices` as well ([below](#reach-a-service-on-the-gateways-own-host)).
5. **Give a token provider a public address.** A GitHub App's `api` and an OAuth `tokenUrl` at a private address are refused. An `llm` secret's host may be private with nothing listed, and the workspace reaches it at the LLM listener alone.
6. **Expect a table to end connections.** One whose workspace the new table no longer holds, or whose destination it no longer lets the workspace reach, is closed as the table is taken, a transfer under way among them. A request that waits on an open connection gets no secret the new table does not bind, or binds otherwise, and is answered 403. A table set again, or changed elsewhere, ends none ([ADR 0022](../architecture/adr/0022-a-workspace-holds-at-most-1024-connections-and-a-new-table-ends-those-it-gives-no-right-to.md)).
7. **Expect a workspace to hold at most 1024 connections**, and a silent one to be ended after 2 hours and 4 minutes. The gateway holds at most 128 MiB of its requests' bodies, and a request to the LLM listener, or one whose body a secret is put in, above that is answered 429. `--max-connections`, `--idle-timeout` and `--max-llm-bodies-mib` change them. An `egress refused` line with `outcome=limited` and a `count` says how many were above a limit in a minute. `egress holds fewer connections than it is asked to` in the log means that the process's file limit is low: raise `LimitNOFILE` in the unit, or `ulimit -n`.
6. **Take `limits` out of each `llm` secret.** Seal again the value of a secret that stated one above 0: the value sealed with it does not open. A value sealed with none, or with zeros, opens as before. Stop reading `llmLimit` records, the event `sh.garam.sluice.llm.limit` and the metric `sluice.llm.limits`.
7. **Take an `llm` secret's host out of the workspace's `hosts`** unless the workspace is to reach that host itself. The LLM listener no longer needs it there.
8. **Set `internet` to true** for a workspace that may reach every public address ([below](#give-a-workspace-the-internet)). Leave it out for one that reaches its `hosts` alone.
9. **Keep each connection's hosts in the workspace's `hosts`,** with `internet` too: a token is put in only for a host the workspace's `hosts`, the `broker` secret's `hosts` and the broker's answer all name. For workspaces that use one connection with different hosts, give each its own secret, with a name of its own and the same `connection`. A placeholder may stand for one secret in a workspace, so a name that is both a model route and a connection is bound for neither.
10. **Leave out `--replace`** where two gateways use one `--state` beside each other, as while a caller moves its connections from one release to the next: they go on as before [ADR 0027](../architecture/adr/0027-a-product-starts-the-gateway-as-a-process-of-its-own-is-the-one-writer-of-its-table-and-replaces-it-by-a-lock-on-its-state-directory.md), and `--replace` would end the other. A table with no `instance` is taken as before. Have a key in `--keys` before two gateways start at once: with `--create-key` and an empty directory each may make one, and a value sealed to the one that is replaced does not open.
11. **Keep each workspace's socket out of a directory that holds `--keys` or `--state`,** directly or further below: such a table is refused with 400. A socket in a directory below `--state` is taken.

## Set the addresses of an internal name

A name in `internal`, and the host of an `llm` secret, may be at any private address unless the table sets which ([ADR 0028](../architecture/adr/0028-an-internal-destination-and-a-model-api-are-reached-only-at-the-addresses-set-for-them-amending-adr-0019.md)):

```
{"workspaces":[
   {"id":"bot-a","socket":"...","llmSocket":"...",
    "hosts":["nas.home.arpa:8443","wiki.home.arpa","any.home.arpa"],
    "internal":["nas.home.arpa:8443","wiki.home.arpa:443","any.home.arpa:443"],
    "internalAddresses":{"nas.home.arpa:8443":["192.168.1.20","fd12::20"],"wiki.home.arpa:443":[]}}],
 "secrets":[
   {"caller":"u","name":"local-llm","provider":"llm","hosts":["llm.home.arpa"],"addresses":["192.168.1.30"],"...":"..."}]}
```

| The list | Private addresses connected to |
|---|---|
| no key in `internalAddresses`, no `addresses` | any, as `any.home.arpa` |
| addresses or prefixes | those in the list |
| `[]` | none, as `wiki.home.arpa`: for a name that is public now |

- A public address is connected to whatever the list holds. A private one is also one on a network of the gateway's host or in `forbidden`. A NAT64 prefix in public space other than `64:ff9b::/96` counts as public: put it in `forbidden` for a list to hold its addresses.
- A key is written as its entry of `internal` is, and an entry is an address or a prefix such as `192.168.1.0/24`, 256 at most. A key `internal` does not hold, or a list with anything else, is refused with 400.
- In Go, a nil `Secret.Addresses` is no field and an empty one is `[]`. A key of `InternalAddresses` with a nil list is `[]`.
- A connection refused for it is answered 403 by the proxy and 502 by the LLM listener, with `the destination resolves only to internal addresses that are not set for it`. `GET /v1/records` then holds the address, once a minute while it is asked for:

  ```
  {"seq":7,"refusedAddress":{"workspace":"bot-a","host":"nas.home.arpa","port":8443,"address":"192.168.1.21","at":"2026-12-27T03:00:00Z"}}
  ```

  One for a model API has the `secret` too, its `caller` and `name`. To admit the address, add it to the list and set the table again.
- A table that takes an address out ends the connections open to it. A change of `addresses` needs no new seal of the value.

## Read what the gateway did

`journalctl -u sluice` on the Machine's host holds one line for each tunnel (`egress tunnel`), each request it forwarded (`egress request`) and each refusal (`egress refused`), and one for each connection the gateway ended before its two sides did (`egress ended`). Each line has the source address, `workspace=<the Machine's id>`, the method, the host and port, and the outcome. A forwarded request also names the secrets put in, as `secrets=[<caller>/<name>]`, and a refusal its status and reason. No line holds a value, a sealed value, a header value, a path or a query. The LLM listener adds a line for each request (`egress llm`, with the secret, the model, the status and the tokens) and, once each minute ends, the minute's counts of each Machine, secret and model (`egress llm usage`: `requests`, `inputTokens`, `outputTokens`, `refused` and `unreadRequests`). `unreadRequests` are the requests sent and not answered, and those whose successful answer's usage the gateway could not read whole, so the minute's tokens are at least those shown; a Chat Completions stream is one unless the client asks for `stream_options.include_usage`. `requests` holds the requests that run a model alone, fewer than earlier releases counted: a `GET`, `HEAD`, `OPTIONS` or `DELETE`, a cancellation, a count of tokens and an update of a stored chat completion have their `egress llm` line, with no tokens, and are in no count of requests or tokens. That line is the one trace of their use of the key; `refused` holds them too, a `GET` among them. A response made with `background` is in `unreadRequests` when it is made, and the usage a later retrieval answers is not counted, so its tokens are in no count. No line holds a prompt, an answer or the key.

With `--metrics 127.0.0.1:9464`, the same counts are OpenTelemetry metrics at `http://127.0.0.1:9464/metrics` in Prometheus's format: `sluice_connections_total`, `sluice_secret_uses_total`, `sluice_llm_requests_total`, `sluice_llm_tokens_total` and `sluice_llm_usage_unread_total`, by workspace and secret and never by value, path or query. Bind it where only the collector reaches it.

With `--events-sink <URL>`, the gateway also posts each `LLMUsage` record, as it records it, to that URL as a CloudEvent ([ADR 0006](../architecture/adr/0006-the-gateway-sends-its-llm-usage-and-limits-as-cloudevents-in-batches-to-one-sink-its-caller-names-with-an-id-a-reader-drops-a-repeat-by.md)): `POST` with `Content-Type: application/cloudevents-batch+json`, up to 100 events, of type `sh.garam.sluice.llm.usage`, `subject` the workspace, `id` `<epoch>-<seq>` and `data` the record as `GET /v1/records` answers it (`egressapi/events.go`). `--events-token-file` names a file whose content goes as `Authorization: Bearer`, read again before each post, so a projected ServiceAccount token can be mounted there; `--events-ca-file` names the roots, PEM, an `https` sink's certificate must chain to, where it is not one the host trusts, such as a connector's in a cluster, read again at each new connection so a sink that re-issues its certificate needs no restart (a file that cannot be read or holds no PEM keeps the roots last read); `--events-source` names the events' `source`, `/sluice/<host name>` by default. A post the sink does not answer 2xx is sent again, after 1 second doubling to a minute, and a batch it answers 4xx other than 408 and 429 is dropped and logged as `egress events were refused by the sink and dropped`. The gateway holds at most 10000 events not yet taken and drops the oldest past that, logging `egress events were dropped`. The events are separate from the records: a host's `DELETE /v1/records` forgets nothing the sink has not taken.

With the gateway stopped, a Machine reaches nothing but its direct exceptions. Once the gateway runs again, hostd gives it its table within 5 seconds ([egress.md](../architecture/egress.md) §Fail closed).

## Take ports 80 and 443 without the proxy

A program that ignores `HTTPS_PROXY` leaves through the gateway when the host's firewall sends the workspace's TCP 80 and 443 to it (garamsh/mvmd#1146 does this on an mvmd host). Start the gateway with `--transparent-http-port 8080 --transparent-tls-port 8443` (any ports above 1024 the firewall sends to), and it takes them at the table's listen address: port 80 by the request's `Host`, port 443 by the TLS server name, each only to the workspace's hosts. A host a bound secret goes to is intercepted on 443 as through the proxy, so the workspace trusts its CA there as before.

A program that asks a resolver of its own gets an answer from the gateway when the firewall also sends the workspace's UDP and TCP 53 to it. Add `--transparent-dns-port 5353` (any port above 1024), and the gateway answers there only the names the workspace's hosts permit, with the addresses it would connect to itself; any other name is answered `REFUSED` and never looked up ([ADR 0007](../architecture/adr/0007-the-gateway-answers-a-workspaces-dns-only-for-the-names-its-hosts-permit-with-the-addresses-the-address-check-admits.md)). From the workspace, `dig example.com` answers the addresses of a permitted `example.com`, and `dig example.org` answers `status: REFUSED` when the workspace's hosts do not name it.

## Reach a service on the gateway's own host

A workspace may reach a node's own service at a fixed address ([ADR 0037](../architecture/adr/0037-a-secrets-host-may-be-an-address-with-its-port-and-a-table-may-name-the-addresses-of-the-gateways-host-that-a-workspace-may-reach-amending-adr-0019-and-adr-0029.md)). Write the address with its port in three places, and in the secret's `hosts` when the gateway puts a secret in:

```
{"hostServices":["192.168.1.10:8443"],
 "workspaces":[{"id":"tools","source":"10.88.0.5",
   "hosts":["192.168.1.10:8443"],"internal":["192.168.1.10:8443"],...}],
 "secrets":[{"hosts":["192.168.1.10:8443"],...}]}
```

- **Use the address, not a name,** in the request too. A name that resolves to the address is refused.
- **Give the service a certificate that names the IP address** as a subject alternative name, when a secret is put in.
- **Do not list loopback, link-local, a metadata service or the table's listen address.** The gateway refuses the whole table.
- **Upgrade the gateway to v0.1.0-dev.18 or a later release first.** An earlier one refuses a table with `hostServices`.

To go back to an earlier release:

1. **On the release that runs,** set a table without `hostServices` and without every workspace that was given a secret for an address. That removes their CAs.
2. **Install the earlier release,** and give it only tables with no `hostServices` and no address in a secret's `hosts`.

## Trust a CA for some destinations alone

Give the gateway the CA's PEM file and the destinations it signs for, once for each file ([ADR 0038](../architecture/adr/0038-a-flag-gives-a-destination-a-ca-file-of-its-own-which-stands-for-the-hosts-trust-store-there-and-nowhere-else.md)):

```
--destination-ca-file 192.168.1.10:8443,tools.internal.example:443=/etc/sluice/tools-ca.pem
```

- **Write each destination as the request names it,** a name or an IP address, with its port. One for a name does not cover its address.
- **The host's roots no longer count there.** A destination a public CA signs is refused while it is listed.
- **Replace the file to change the CA.** The next connection reads it; the gateway is not restarted.
- **Until a certificate is first read, its destinations are refused** with 502.
- **Deleting or emptying the file does not withdraw the CA.** The gateway keeps trusting the one it last read. To stop trusting it, put another CA in the file, or restart the gateway.

## Reach a database or a device with no proxy

A box may reach one destination on any TCP port, a private one too ([ADR 0029](../architecture/adr/0029-a-program-that-knows-no-proxy-reaches-a-named-destination-on-any-tcp-port-by-the-name-the-gateway-answered-or-by-its-address-amending-adr-0019-and-adr-0020.md)). Name it in the workspace's `hosts` with its port, by its name or, when it has none, by its address. Name it in `internal` as well when its address is private:

```
{"id":"tools","source":"10.88.0.5",
 "hosts":["db.example.com:5432","192.168.1.20:1883"],
 "internal":["db.example.com:5432","192.168.1.20:1883"]}
```

- **A program that knows a proxy,** or a box that has a socket and no network, sends `CONNECT db.example.com:5432` to the proxy and then speaks its own protocol. A WebSocket goes the same way.
- **A program that knows none,** as a database driver, connects as it always does. The host's firewall sends the workspace's port 53 to the DNS listener and its other TCP ports to `--transparent-tcp-port`, as in [the next section](#give-a-workspace-the-internet), whose rules are the same. `internet` is not needed.
- **The program has to look the name up through the gateway.** An address it kept from before the gateway was started again, or has from elsewhere, is refused until it does, unless `hosts` names the address. So is one that several names of `hosts` were answered with, on whatever ports, when none that has the connection's port leads there any more.
- **Write a private destination in one form in both lists.** With its address in `hosts` and its name in both, a connection with no proxy goes by the address, which `internal` does not hold, and is refused.
- **On ports 80 and 443** the destination is the name in the request's `Host` or in TLS, or the address when there is none and `hosts` names it. Another protocol there goes by `CONNECT`.
- **UDP does not leave,** and an IPv6 address is reached by `CONNECT` alone.

A connection that is refused is closed with an `egress refused` line that names the address and port.

## Give a workspace the internet

A workspace with `"internet":true` in the table reaches every public address over TCP on every port but 25, beside its `hosts` ([ADR 0020](../architecture/adr/0020-a-workspace-on-the-internet-reaches-every-public-address-over-tcp-but-port-25-and-a-secret-goes-only-to-a-host-its-hosts-name-amending-adr-0003-and-adr-0007.md)). Private addresses stay refused, and an `internal` destination still needs its entry in `hosts`.

A program that uses the proxy needs nothing more: `CONNECT` takes any name or address and port. For one that does not, the host's firewall redirects the workspace's connections in the network namespace the gateway runs in, on Linux:

1. Start the gateway with `--transparent-tcp-port 9000` beside the flags of [the section above](#take-ports-80-and-443-without-the-proxy).
2. Redirect the workspace's ports 80, 443 and 53 to their listeners, and its other TCP ports to 9000. Leave out the connections to the gateway's own address, where the proxy and the LLM listener are. With nftables, for the gateway address `10.88.0.1` and workspaces in `10.88.0.0/16`:

   ```
   table ip egress {
     chain prerouting {
       type nat hook prerouting priority dstnat;
       ip saddr != 10.88.0.0/16 return
       ip daddr 10.88.0.1 return
       udp dport 53 dnat to 10.88.0.1:5353
       tcp dport 53 dnat to 10.88.0.1:5353
       tcp dport 80 dnat to 10.88.0.1:8080
       tcp dport 443 dnat to 10.88.0.1:8443
       meta l4proto tcp dnat to 10.88.0.1:9000
     }
     chain forward {
       type filter hook forward priority filter;
       ip saddr 10.88.0.0/16 drop
     }
   }
   ```

   The `forward` chain drops everything the host would route on for a workspace. The redirects above send a connection to the gateway's own address, so none of them passes it; what does is what they leave: UDP, ICMP and every other protocol, and TCP that the kernel's connection tracking calls invalid, such as a segment with SYN and FIN both, which no redirect applies to. Without the chain those packets reach the network with no check and no record.

3. Drop the workspace's IPv6 as well, which the gateway does not take and the table above, an `ip` one, does not see.

The gateway asks the kernel where each redirected connection was going, checks that address and connects to it. It closes a connection on port 9000 to port 25, or to an address it refuses, with an `egress refused` line that names the address and port, unless the workspace's `hosts` names the destination ([above](#reach-a-database-or-a-device-with-no-proxy)). A workspace without `internet` reaches those alone.

A name its `hosts` do not hold that resolves inside is answered as one that does not exist, `NXDOMAIN` or 502; the `egress refused` line says which it was.

**When the installation stands behind one public address that publishes a few ports**, that address is public, so such a workspace may try its other ports too. Start the gateway with a name that always leads to the address and the ports it publishes, such as `--limited-name=www.example.com=80,443`, once for each name ([ADR 0026](../architecture/adr/0026-a-limited-names-addresses-are-reached-on-its-ports-alone-and-while-they-are-not-known-only-a-tables-named-destinations-are-amending-adr-0019.md)). The name's address is then reached on those ports alone, by whatever name or address a workspace asks for it.

- **Give the name a short TTL,** and change its record as the address changes or up to an hour before: until the gateway finds a new address, that address is open on every port.
- **Put the old address in `forbidden`** when the name leaves it for more than an hour while the installation still has it, as when the record is changed long ahead or points to a maintenance page. The gateway forgets an address an hour after the name leaves it, and it is then open on every port. Take it out before the name leads there again.
- **Take the name's address out of `forbidden`** otherwise: there it is closed on the listed ports too.
- **Check that the name resolves to its public address where the gateway runs.** One that resolves to private addresses alone there, or not at all, counts as not found, and so does one whose IPv4 or IPv6 lookup fails. An entry in `/etc/hosts` or a Pod's `hostAliases` takes the place of DNS for both, so it lists the IPv4 and the IPv6 address where the installation has both.
- **Set an alert on `sluice.limited_name.known`,** 0 for a name that is not found, and read the log line `egress limited name`. A name not found at the start, or for 10 minutes, has every public destination refused that a workspace's `hosts` do not name, until it is found.
- **List in `forbidden` the installation's public addresses the name does not lead to,** and a NAT64 prefix of its network other than `64:ff9b::/96`.
- **List the same ports for each name that leads to one address.** Otherwise a name whose lookup fails after the address changes leaves its own ports closed.
- **Mind the ports in a workspace's `hosts`.** Until the name is first found, a name there, a wildcard's among them, may lead to the installation's address on the port the entry names.

## Show the token broker the cluster's SVID

On a cluster the gateway can prove to a `dns:///` token broker that it runs on that cluster with the cluster's X.509-SVID ([ADR 0016](../architecture/adr/0016-on-a-cluster-the-gateway-shows-a-dns-broker-the-clusters-x509-svid-as-its-client-certificate-read-from-files-and-names-the-bot-in-the-request-amending-adr-0008-item-5.md)).

1. Have a SPIFFE Workload API helper or a CSI driver write the gateway's SVID and its key in PEM to two files the gateway can read, and replace them as the SVID rotates.
2. Start the gateway with both files named:

   ```
   sluice --token-broker dns:///token-broker.example:8443 \
     --token-broker-ca-file /run/token-broker/ca.pem \
     --token-broker-cert-file /run/spiffe/svid.pem --token-broker-key-file /run/spiffe/svid-key.pem
   ```

   The two go together, and only with a `dns:///` broker. The gateway reads them again at each new connection, so a rotated SVID needs no restart.
3. A pair that cannot be read refuses each request that needs a broker's token with 502, and the log holds `the token broker's client certificate and key cannot be used` with the two paths. Fix the files; the next connection takes them.

   The broker decides whether it asks for a certificate. One that does not ask never reads the pair, so a pair that cannot be read shows only at a broker that requires one.

A JWT-SVID needs neither flag: name its file with `--token-broker-token-file`, which is read before each call.
