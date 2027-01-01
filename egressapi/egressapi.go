// Package egressapi is the control API of the egress gateway, sluice: the table its caller sets
// on it over the unix socket of its control API, the rules a table that checks becomes, and a
// client (mvmd ADR 0081, 0083). It is the one API of this repository the gateway imports beside
// sealed, so it imports no other.
package egressapi

import (
	"errors"
	"fmt"
	"iter"
	"maps"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"
)

// The paths of the control API.
const (
	// TablePath takes a Table by PUT and answers 204 when the gateway took it, 409 when the table
	// names another instance, and 412 when it names another revision than the gateway is at.
	TablePath = "/v1/table"
	// HealthPath answers the gateway's Health by GET.
	HealthPath = "/v1/health"
	// AuthorityPattern answers, by GET, the Authority of the workspace whose id is in the path, and
	// 404 when the gateway holds none for it. AuthorityPath gives a workspace's path.
	AuthorityPattern = "/v1/workspaces/{id}/ca"
	// KeysPath answers, by GET, the Keys the gateway holds the private keys of, which a secret's
	// value is sealed to (mvmd ADR 0104 item 2): single-host mode answers them as its gateway keys.
	KeysPath = "/v1/keys"
)

// AuthorityPath returns the path of the Authority of the workspace id.
func AuthorityPath(id string) string { return "/v1/workspaces/" + id + "/ca" }

// Table is everything the gateway answers from, set whole: the address it listens on, the host's
// machine gateway (hostd's --machine-gateway), the prefixes of the caller's own network, every
// workspace, and the secrets the workspaces bind. No destination is reached at a private or
// special-purpose address, whatever the table holds, but as Workspace.Internal and an LLM secret
// open one (sluice ADR 0019).
//
// WorkspacePrefixes are the prefixes the workspaces' own addresses are in, on this host and on
// others, and nothing opens them; each workspace's source is in one of them. Forbidden are the
// caller's other ranges no destination may resolve into, such as a cluster's Service, Pod and node
// ranges, a public one among them. A table whose workspaces are all known by their sockets, as a
// gateway run on its own on a PC holds (mvmd ADR 0124 item 5), needs no listen address, and the gateway
// then listens on no TCP address.
//
// HostServices are the addresses of the gateway's own host, each "<address>:<port>" as ParseHost
// takes an address, that a workspace may be let reach: one opens only to a workspace whose Hosts and
// Internal both name that address and port, by a connection or a request to the address itself and
// never to a name that resolves to it (sluice ADR 0037). The gateway refuses a table that lists a
// loopback, link-local or metadata address, or its Listen address. A gateway of a release before
// v0.1.0-dev.18 refuses the whole table.
//
// Instance, when it is not empty, is the Health.Instance of the one process that may take the table:
// any other answers 409 and keeps the table it holds (sluice ADR 0027).
//
// Replaces, when it is set, is the Health.Revision that the table was made for, and Instance is then
// set too. A gateway at another answers 412 and keeps the table it holds, so a table whose sender gave
// it up takes the place of none that came after it (sluice ADR 0033).
type Table struct {
	Instance          string         `json:"instance,omitempty"`
	Replaces          *uint64        `json:"replaces,omitempty"`
	Listen            netip.Addr     `json:"listen,omitzero"`
	WorkspacePrefixes []netip.Prefix `json:"workspacePrefixes,omitempty"`
	Forbidden         []netip.Prefix `json:"forbidden"`
	HostServices      []string       `json:"hostServices,omitempty"`
	Workspaces        []Workspace    `json:"workspaces"`
	Secrets           []Secret       `json:"secrets,omitempty"`
}

// Workspace is one workspace the gateway carries connections for: its id (a Machine's id in
// mvmd), how the gateway knows its connections, the destination hosts it may reach, each as
// ParseDestination takes it or an IP address with its port (sluice ADR 0029), and the placeholders it binds to secrets. A workspace's connections
// come either from its source address, as a Machine's do on a host, or into its own unix sockets,
// Socket for the proxy and LLMSocket for the LLM listener, as a desktop bot's do on a PC, where
// every bot's address is loopback (mvmd ADR 0124 item 5): a workspace names the one or the other,
// never both. LLMSocket is left out by a workspace that binds no LLM secret (sluice ADR 0027).
//
// Internal are the destinations, each "<name>:<port>" or "<address>:<port>" with no "*.", that may be
// at a private address, on a network an interface of the gateway's host is in, or in one of the
// table's forbidden prefixes. One opens such an address only to
// this workspace, and only when Hosts names the same name or address and port exactly; it opens no loopback,
// link-local, metadata, unspecified or multicast address, none of the gateway's host's own but one of the
// table's HostServices, and none in the table's workspacePrefixes (sluice ADR 0019, 0037).
//
// InternalAddresses are, by an entry of Internal as it is written there, the addresses that
// destination may be at of those Internal opens to it, each an address or a prefix: any for an entry
// with no key, and none for one whose list is empty. A public address is open to it either way (sluice
// ADR 0028).
//
// Internet lets the workspace reach every public address over TCP beside its Hosts, on every port
// but 25, by a name or a literal address. It opens no Internal destination and puts in no secret:
// one goes only to a host that Hosts names as well (sluice ADR 0020).
//
// Sandbox and Principal are what the gateway tells the token broker the workspace is, when it asks
// for a ProviderBroker secret's token (sluice ADR 0008, mvmd ADR 0174 item 2): on a cluster, the
// Sandbox that owns the workspace and the principal its caller set on it; on a PC, neither, since
// the broker knows the workspace by the socket its request comes in on.
//
// Container is told in Sandbox's place for a workspace that is one container of a Pod, which has no
// principal: a workspace names one of the two at most (sluice ADR 0035). A gateway of a release
// before v0.1.0-dev.16 refuses the whole table, so a caller names it only to a gateway whose
// Health.Version is v0.1.0-dev.16 or a later release.
type Workspace struct {
	ID        string     `json:"id"`
	Source    netip.Addr `json:"source,omitzero"`
	Socket    string     `json:"socket,omitempty"`
	LLMSocket string     `json:"llmSocket,omitempty"`
	Hosts     []string   `json:"hosts"`
	Internal  []string   `json:"internal,omitempty"`

	InternalAddresses map[string][]string `json:"internalAddresses,omitempty"`

	Internet  bool      `json:"internet,omitempty"`
	Bindings  []Binding `json:"bindings,omitempty"`
	Sandbox   *Sandbox  `json:"sandbox,omitempty"`
	Principal string    `json:"principal,omitempty"`

	Container *Container `json:"container,omitempty"`
}

// Container is one container of one Pod: the Pod's uid and the container's name, which are the box,
// and the Pod's namespace and name, which help the token broker find it and decide nothing.
type Container struct {
	PodUID    string `json:"podUID"`
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	Pod       string `json:"pod"`
}

// Sandbox is a Kubernetes agent-sandbox Sandbox: its namespace, a DNS label; its name, a DNS
// subdomain; and its uid.
type Sandbox struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	UID       string `json:"uid"`
}

// The bounds of a workspace's Sandbox, container and principal.
const (
	// MaxSandboxName is the longest a Sandbox's name may be, a DNS subdomain's.
	MaxSandboxName = 253
	// MaxUID is the longest a Sandbox's uid, or a container's Pod's, may be.
	MaxUID = 128
	// MaxPrincipal is the longest a workspace's principal may be, in bytes.
	MaxPrincipal = 1024
)

// MaxSocketPath is the longest path, in bytes, of a workspace's socket: a unix socket's sun_path
// on macOS holds 104 bytes with the terminating NUL, Linux's 108.
const MaxSocketPath = 103

// Health is what the gateway answers at HealthPath: its release's tag, empty in a build that is no
// release's; its instance, a value of this process and of no other; its revision, how many tables this
// process has taken; whether it holds a table, the address it listens on when it does, and how many
// workspaces the table holds. An answer means that the gateway takes a table (sluice ADR 0027).
type Health struct {
	Version    string         `json:"version,omitempty"`
	Instance   string         `json:"instance,omitempty"`
	Revision   uint64         `json:"revision"`
	Table      bool           `json:"table"`
	Listen     netip.AddrPort `json:"listen,omitzero"`
	Workspaces int            `json:"workspaces"`
}

// Authority is what the gateway answers at AuthorityPath: the certificate of the workspace's CA,
// in PEM, which a client in the workspace trusts for the hosts the gateway opens TLS for.
type Authority struct {
	Certificate string `json:"certificate"`
}

// Keys is what the gateway answers at KeysPath: the public key of each private key it read from
// its key directory, ordered by ID.
type Keys struct {
	Keys []Key `json:"keys"`
}

// Key is a gateway key: its ID, the SHA-256 of PublicKey in lowercase hexadecimal, and the
// X25519 public key's 32 bytes, base64 in JSON.
type Key struct {
	ID        string `json:"id"`
	PublicKey []byte `json:"publicKey"`
}

// ErrorAnswer is the body of a refusal or failure the control API answers.
type ErrorAnswer struct {
	Message string `json:"message"`
}

// Rules is a table that checked, in the form the gateway answers connections from.
type Rules struct {
	listen     netip.Addr
	services   []netip.AddrPort
	workspaces []netip.Prefix
	forbidden  []netip.Prefix
	bySource   map[netip.Addr]Allowed
	// bySocket holds the workspaces known by their sockets, by the path of their proxy socket, and
	// llmSockets the path of each one's proxy socket by the path of its LLM socket.
	bySocket   map[string]Allowed
	llmSockets map[string]string
	// secrets are the table's secrets by name, as it gave them, sealed, for Open.
	secrets map[SecretRef]Secret
}

// Allowed is what one workspace may reach: its id, its destinations, those that may be at an internal
// address, whether it reaches the internet, the destinations among them that a secret it binds may be put in for, which a CA made for it permits (mvmd ADR 0081 item 13), the
// placeholders it binds, and apart from those the placeholders it binds to an LLM secret, which
// only the LLM listener puts in and whose hosts are not intercepted (mvmd ADR 0111).
// InternalAddresses holds the addresses set for a destination of Internal, never nil, and nothing for
// one that may be at any.
//
// Socket and LLMSocket are the paths of the workspace's sockets, empty for a workspace known by its
// source address. Sandbox, Container and Principal are the workspace's, each zero when it names
// none.
type Allowed struct {
	ID           string
	Socket       string
	LLMSocket    string
	Sandbox      Sandbox
	Container    Container
	Principal    string
	Destinations []Destination
	Internal     []Destination

	InternalAddresses map[Destination][]netip.Prefix

	Internet    bool
	Intercepted []Destination
	Bindings    []Bound
	LLM         []Bound
}

// LLMBinding returns the binding of a's to the LLM secret of its caller named name, and false when
// a binds none.
func (a Allowed) LLMBinding(name string) (Bound, bool) {
	for _, b := range a.LLM {
		if b.Secret.Name == name {
			return b, true
		}
	}
	return Bound{}, false
}

// Check returns the rules of t, or refuses t whole: a listen address that is not IPv4 or is
// unspecified, multicast or the broadcast address, or none while a workspace names a source; a
// prefix that is not in its masked form; a workspace whose source is in none of the
// workspacePrefixes, or whose internal destinations are more than MaxHosts or one of them not
// "<name>:<port>", or whose internalAddresses have a key that is no entry of internal or a list
// parseAddresses refuses; a workspace whose id is not a DNS label, that names
// neither a source address nor a proxy socket, or a source and a socket, whose source address is
// not IPv4 or IPv6 in its own form or is unspecified or multicast, whose socket checkSocket
// refuses, whose hosts are more than MaxHosts or one of them not a destination, or whose Sandbox,
// container or principal checkIdentity refuses; two workspaces
// of one id or one source address, and two sockets of one path; and a secret or a binding
// checkSecrets or checkBindings refuses.
func (t Table) Check() (Rules, error) {
	if t.Replaces != nil && t.Instance == "" {
		return Rules{}, errors.New("the table names the revision it replaces and not the instance that is at it")
	}
	if t.Listen.IsValid() {
		switch {
		case !t.Listen.Is4():
			return Rules{}, fmt.Errorf("the listen address %v is not IPv4", t.Listen)
		case t.Listen.IsUnspecified(), t.Listen.IsMulticast(), t.Listen == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
			return Rules{}, fmt.Errorf("the listen address %v is not one address of the host", t.Listen)
		}
	}
	if err := checkPrefixes("workspacePrefixes", t.WorkspacePrefixes); err != nil {
		return Rules{}, err
	}
	if err := checkPrefixes("forbidden", t.Forbidden); err != nil {
		return Rules{}, err
	}
	if len(t.HostServices) > MaxHosts {
		return Rules{}, fmt.Errorf("the table names more than %d hostServices", MaxHosts)
	}
	var services []netip.AddrPort
	for i, s := range t.HostServices {
		at, err := parseAddrPort(s)
		if err != nil {
			return Rules{}, fmt.Errorf("hostServices[%d]: %w", i, err)
		}
		services = append(services, at)
	}
	secrets, err := checkSecrets(t.Secrets)
	if err != nil {
		return Rules{}, err
	}
	r := Rules{listen: t.Listen, services: services, workspaces: t.WorkspacePrefixes, forbidden: t.Forbidden, bySource: make(map[netip.Addr]Allowed, len(t.Workspaces)),
		bySocket: map[string]Allowed{}, llmSockets: map[string]string{}, secrets: make(map[SecretRef]Secret, len(t.Secrets))}
	for _, s := range t.Secrets {
		r.secrets[s.SecretRef] = s
	}
	ids := make(map[string]bool, len(t.Workspaces))
	paths := map[string]bool{}
	for i, w := range t.Workspaces {
		switch {
		case !label.MatchString(w.ID):
			return Rules{}, fmt.Errorf("workspaces[%d]: the id %q is not a DNS label", i, w.ID)
		case ids[w.ID]:
			return Rules{}, fmt.Errorf("workspaces[%d]: the id %q is another workspace's", i, w.ID)
		case len(w.Hosts) > MaxHosts:
			return Rules{}, fmt.Errorf("workspaces[%d]: names more than %d hosts", i, MaxHosts)
		case len(w.Internal) > MaxHosts:
			return Rules{}, fmt.Errorf("workspaces[%d]: names more than %d internal destinations", i, MaxHosts)
		}
		if err := w.checkKnownBy(paths); err != nil {
			return Rules{}, fmt.Errorf("workspaces[%d]: %w", i, err)
		}
		if err := w.checkIdentity(); err != nil {
			return Rules{}, fmt.Errorf("workspaces[%d]: %w", i, err)
		}
		if w.Source.IsValid() {
			if !t.Listen.IsValid() {
				return Rules{}, fmt.Errorf("workspaces[%d] names a source and the table no listen address", i)
			}
			if !slices.ContainsFunc(t.WorkspacePrefixes, func(p netip.Prefix) bool { return p.Contains(w.Source) }) {
				return Rules{}, fmt.Errorf("workspaces[%d]: the source %v is in none of the workspacePrefixes", i, w.Source)
			}
			if _, taken := r.bySource[w.Source]; taken {
				return Rules{}, fmt.Errorf("workspaces[%d]: the source %v is another workspace's", i, w.Source)
			}
		}
		a := Allowed{ID: w.ID, Socket: w.Socket, LLMSocket: w.LLMSocket, Internet: w.Internet, Principal: w.Principal, Destinations: make([]Destination, 0, len(w.Hosts))}
		if w.Sandbox != nil {
			a.Sandbox = *w.Sandbox
		}
		if w.Container != nil {
			a.Container = *w.Container
		}
		for j, h := range w.Hosts {
			d, err := ParseHost(h)
			if err != nil {
				return Rules{}, fmt.Errorf("workspaces[%d].hosts[%d]: %w", i, j, err)
			}
			a.Destinations = append(a.Destinations, d)
		}
		for j, s := range w.Internal {
			d, err := parseInternal(s)
			if err != nil {
				return Rules{}, fmt.Errorf("workspaces[%d].internal[%d]: %w", i, j, err)
			}
			a.Internal = append(a.Internal, d)
			if set, ok := w.InternalAddresses[s]; ok {
				if a.InternalAddresses == nil {
					a.InternalAddresses = make(map[Destination][]netip.Prefix, len(w.InternalAddresses))
				}
				if a.InternalAddresses[d], err = parseAddresses(set); err != nil {
					return Rules{}, fmt.Errorf("workspaces[%d].internalAddresses[%q]: %w", i, s, err)
				}
			}
		}
		for s := range w.InternalAddresses {
			if !slices.Contains(w.Internal, s) {
				return Rules{}, fmt.Errorf("workspaces[%d].internalAddresses: %q is no entry of internal", i, s)
			}
		}
		bound, err := checkBindings(w.Bindings, secrets)
		if err != nil {
			return Rules{}, fmt.Errorf("workspaces[%d]: %w", i, err)
		}
		var hosts []Destination
		for _, b := range bound {
			if b.LLM != nil {
				a.LLM = append(a.LLM, b)
				continue
			}
			a.Bindings = append(a.Bindings, b)
			hosts = append(hosts, b.Hosts...)
		}
		if w.Socket != "" && w.LLMSocket == "" && len(a.LLM) > 0 {
			return Rules{}, fmt.Errorf("workspaces[%d]: binds the %s secret %s and names no llmSocket", i, ProviderLLM, a.LLM[0].Secret.Name)
		}
		a.Intercepted = intersect(a.Destinations, hosts)
		ids[w.ID] = true
		r.put(a, w.Source)
	}
	return r, nil
}

// HostServices returns the table's HostServices, parsed.
func (r Rules) HostServices() []netip.AddrPort { return slices.Clone(r.services) }

// checkPrefixes refuses a prefix of ps, the table's field name, that is not in its masked form or
// that is of IPv4 addresses mapped into IPv6, which would hold no address: each is checked as IPv4.
func checkPrefixes(name string, ps []netip.Prefix) error {
	for i, p := range ps {
		if !p.IsValid() || p != p.Masked() || p.Addr().Is4In6() {
			return fmt.Errorf("%s[%d] %v is not an IPv4 or IPv6 prefix in its masked form", name, i, p)
		}
	}
	return nil
}

// checkKnownBy refuses a workspace that names neither a source nor a proxy socket, or a source
// and a socket, whose source is not one address, or whose socket checkSocket refuses or is a path
// in paths, which holds the paths of the workspaces before it and takes w's.
func (w Workspace) checkKnownBy(paths map[string]bool) error {
	switch {
	case w.Source.IsValid() && (w.Socket != "" || w.LLMSocket != ""):
		return fmt.Errorf("names both the source %v and a socket", w.Source)
	case w.Source.IsValid():
		if w.Source.Is4In6() || w.Source.Zone() != "" || w.Source.IsUnspecified() || w.Source.IsMulticast() {
			return fmt.Errorf("the source %v is not one address", w.Source)
		}
		return nil
	case w.Socket == "" && w.LLMSocket == "":
		return fmt.Errorf("the source %v is not one address, and the workspace names no socket", w.Source)
	case w.Socket == "":
		return fmt.Errorf("names the llmSocket %q and no socket", w.LLMSocket)
	}
	for _, p := range []string{w.Socket, w.LLMSocket} {
		if p == "" {
			continue
		}
		if err := checkSocket(p); err != nil {
			return err
		}
		if paths[p] {
			return fmt.Errorf("the socket %s is another socket's", p)
		}
		paths[p] = true
	}
	return nil
}

// checkIdentity refuses both a Sandbox and a container, a container whose Pod's uid is not 1 to
// MaxUID visible ASCII characters, whose name or namespace is not a DNS label or whose Pod's name is
// not a DNS subdomain of at most MaxSandboxName characters, a Sandbox whose namespace is not a DNS label, whose name is not a DNS
// subdomain of at most MaxSandboxName characters, or whose uid is not 1 to MaxUID visible ASCII
// characters, and a principal without a Sandbox, or one that is longer than MaxPrincipal bytes, not
// UTF-8 or holds a control character.
func (w Workspace) checkIdentity() error {
	if c := w.Container; c != nil {
		switch {
		case w.Sandbox != nil:
			return errors.New("names both a sandbox and a container")
		case !isUID(c.PodUID):
			return fmt.Errorf("the container's podUID is not 1 to %d visible ASCII characters", MaxUID)
		case !label.MatchString(c.Name):
			return fmt.Errorf("the container's name %q is not a DNS label", c.Name)
		case !label.MatchString(c.Namespace):
			return fmt.Errorf("the container's namespace %q is not a DNS label", c.Namespace)
		case len(c.Pod) > MaxSandboxName || !isName(c.Pod):
			return fmt.Errorf("the container's pod %q is not a DNS subdomain", c.Pod)
		}
	}
	if sb := w.Sandbox; sb != nil {
		switch {
		case !label.MatchString(sb.Namespace):
			return fmt.Errorf("the sandbox's namespace %q is not a DNS label", sb.Namespace)
		case len(sb.Name) > MaxSandboxName || !isName(sb.Name):
			return fmt.Errorf("the sandbox's name %q is not a DNS subdomain", sb.Name)
		case !isUID(sb.UID):
			return fmt.Errorf("the sandbox's uid is not 1 to %d visible ASCII characters", MaxUID)
		}
	}
	switch {
	case w.Principal == "":
		return nil
	case w.Sandbox == nil:
		return errors.New("names a principal and no sandbox")
	case len(w.Principal) > MaxPrincipal || !utf8.ValidString(w.Principal) ||
		strings.ContainsFunc(w.Principal, func(c rune) bool { return c < ' ' || c == 0x7f }):
		return fmt.Errorf("the principal is longer than %d bytes, not UTF-8 or holds a control character", MaxPrincipal)
	}
	return nil
}

// isUID reports whether s is 1 to MaxUID visible ASCII characters.
func isUID(s string) bool {
	return s != "" && len(s) <= MaxUID && !strings.ContainsFunc(s, func(c rune) bool { return c <= ' ' || c > '~' })
}

// checkSocket refuses a socket path that is not absolute and clean, as filepath.Clean leaves it,
// that holds a NUL, or that is longer than MaxSocketPath.
func checkSocket(p string) error {
	switch {
	case !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsRune(p, 0):
		return fmt.Errorf("the socket %q is not an absolute path in its clean form", p)
	case len(p) > MaxSocketPath:
		return fmt.Errorf("the socket %s is longer than %d bytes", p, MaxSocketPath)
	}
	return nil
}

// put holds a in r: by src when a is known by its source address, else by its sockets.
func (r Rules) put(a Allowed, src netip.Addr) {
	if a.Socket == "" {
		r.bySource[src] = a
		return
	}
	r.bySocket[a.Socket] = a
	if a.LLMSocket != "" {
		r.llmSockets[a.LLMSocket] = a.Socket
	}
}

// Opener opens the sealed value of s and, for an oauthRefresh secret whose client authenticates by
// secret, its sealed client secret, or says, without either, why it cannot: no key of s's KeyID,
// or a seal that does not open with it and s's fields.
type Opener func(s Secret) (value, clientSecret []byte, err error)

// Open returns r with the value of each secret its workspaces bind opened by open, once each,
// and checked by CheckValue, and an oauthRefresh secret's client secret by CheckClientSecret. A
// secret open cannot open, or whose value or client secret does not check, is one the gateway
// lacks, and its Bound's Lacks says why, naming neither (mvmd ADR 0104 item 6). r is not changed.
func (r Rules) Open(open Opener) Rules {
	out := r
	out.bySource = make(map[netip.Addr]Allowed, len(r.bySource))
	out.bySocket = make(map[string]Allowed, len(r.bySocket))
	opened := map[SecretRef]Bound{}
	each := func(in []Bound) []Bound {
		if in == nil {
			return nil
		}
		bs := make([]Bound, len(in))
		for i, b := range in {
			o, ok := opened[b.Secret]
			if !ok {
				o = r.open(b, open)
				opened[b.Secret] = o
			}
			o.Placeholder = b.Placeholder
			bs[i] = o
		}
		return bs
	}
	for src, a := range r.bySource {
		a.Bindings, a.LLM = each(a.Bindings), each(a.LLM)
		out.bySource[src] = a
	}
	for path, a := range r.bySocket {
		a.Bindings, a.LLM = each(a.Bindings), each(a.LLM)
		out.bySocket[path] = a
	}
	return out
}

// open returns b with its value, and its client secret, opened, or with Lacks set. A broker
// secret has nothing to open.
func (r Rules) open(b Bound, open Opener) Bound {
	if b.Lacks != "" || b.Connection != "" {
		return b
	}
	s := r.secrets[b.Secret]
	v, cs, err := open(s)
	defer clear(v)
	defer clear(cs)
	if err != nil {
		b.Lacks = err.Error()
		return b
	}
	if err := CheckValue(s.Provider, v); err != nil {
		b.Lacks = err.Error()
		return b
	}
	if b.OAuth != nil && b.OAuth.ClientAuth != ClientAuthNone {
		if err := CheckClientSecret(cs); err != nil {
			b.Lacks = err.Error()
			return b
		}
		o := *b.OAuth
		o.ClientSecret = Value(cs)
		b.OAuth = &o
	}
	b.Value = Value(v)
	return b
}

// Listen returns the address the gateway listens on, and the zero Addr when it listens on no TCP
// address.
func (r Rules) Listen() netip.Addr { return r.listen }

// WorkspacePrefixes returns the prefixes the workspaces' own addresses are in.
func (r Rules) WorkspacePrefixes() []netip.Prefix { return r.workspaces }

// Forbidden returns the caller's other ranges no destination may resolve into.
func (r Rules) Forbidden() []netip.Prefix { return r.forbidden }

// Workspaces returns how many workspaces the rules hold, by source address and by socket.
func (r Rules) Workspaces() int { return len(r.bySource) + len(r.bySocket) }

// All returns every workspace of the rules, those known by their source address and those by
// their sockets, in no set order.
func (r Rules) All() iter.Seq[Allowed] {
	return func(yield func(Allowed) bool) {
		for a := range maps.Values(r.bySource) {
			if !yield(a) {
				return
			}
		}
		for a := range maps.Values(r.bySocket) {
			if !yield(a) {
				return
			}
		}
	}
}

// LookupSocket returns the workspace one of whose sockets is at path, and false when none is.
func (r Rules) LookupSocket(path string) (Allowed, bool) {
	if proxy, ok := r.llmSockets[path]; ok {
		path = proxy
	}
	a, ok := r.bySocket[path]
	return a, ok
}

// Lookup returns the workspace whose source address is src, and false when none is.
func (r Rules) Lookup(src netip.Addr) (Allowed, bool) {
	a, ok := r.bySource[src]
	return a, ok
}

// Intercepts reports whether one of a's intercepted destinations matches host and port.
func (a Allowed) Intercepts(host string, port uint16) bool {
	for _, d := range a.Intercepted {
		if d.Matches(host, port) {
			return true
		}
	}
	return false
}

// Permits reports whether one of a's destinations matches host and port.
func (a Allowed) Permits(host string, port uint16) bool {
	for _, d := range a.Destinations {
		if d.Matches(host, port) {
			return true
		}
	}
	return false
}
