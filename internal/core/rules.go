// Package core is sluice's inside (docs/architecture/structure.md, sluice ADR 0009): the rules a
// table becomes, in types of its own, and the decisions over them — which workspace a connection
// is, which destination it may reach and at which address, which secret is put in where, and how
// an LLM secret's usage is counted. It knows no connection, operating system,
// Kubernetes object or published contract: an adapter translates each into these types.
package core

import (
	"iter"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

// Rules are the workspaces the gateway answers connections from, the address it listens on, the
// prefixes the workspaces' own addresses are in and the caller's other ranges.
type Rules struct {
	listen     netip.Addr
	services   []netip.AddrPort
	workspaces []netip.Prefix
	forbidden  []netip.Prefix
	bySource   map[netip.Addr]Workspace
	// bySocket holds the workspaces known by their sockets, by the path of their proxy socket, and
	// llmSockets the path of each one's proxy socket by the path of its LLM socket.
	bySocket   map[string]Workspace
	llmSockets map[string]string
	// models are the model APIs of the LLM secrets the workspaces bind.
	models map[SecretRef]ModelAPI
}

// WithHostServices returns r with services, the addresses of the gateway's own host that a workspace
// may be let reach (sluice ADR 0037).
func (r Rules) WithHostServices(services []netip.AddrPort) Rules {
	r.services = services
	return r
}

// ListsHostService reports whether at is one of the host services of r, and not at the address r
// listens at.
func (r Rules) ListsHostService(at netip.AddrPort) bool {
	at = netip.AddrPortFrom(plain(at.Addr()), at.Port())
	return at.Addr() != r.listen && slices.Contains(r.services, at)
}

// HostService returns the address of the gateway's host that w may reach for host and port, and the
// zero Addr when there is none: host is that address itself, never a name, r lists it with port, and
// w's destinations and internal destinations both name it (sluice ADR 0037).
func (r Rules) HostService(w Workspace, host string, port uint16) netip.Addr {
	a, err := netip.ParseAddr(host)
	if err != nil || w.Reach(host, port) != ReachInternal || !r.ListsHostService(netip.AddrPortFrom(a, port)) {
		return netip.Addr{}
	}
	return plain(a)
}

// ModelAPI is where an LLM secret's model API is: its host, and the addresses set for it.
type ModelAPI struct {
	Host      Destination
	Addresses Addresses
}

// NewRules returns rules that listen at listen, the zero Addr for no TCP address, whose workspaces'
// addresses are in workspaces, and that forbid forbidden, holding no workspace until Add gives one.
func NewRules(listen netip.Addr, workspaces, forbidden []netip.Prefix) Rules {
	return Rules{listen: listen, workspaces: workspaces, forbidden: forbidden, bySource: map[netip.Addr]Workspace{},
		bySocket: map[string]Workspace{}, llmSockets: map[string]string{}, models: map[SecretRef]ModelAPI{}}
}

// Add holds w in r: by its sockets when it names them, else by src, its source address. The
// caller gives each workspace once, with a source or sockets no other workspace has.
func (r Rules) Add(w Workspace, src netip.Addr) {
	for _, b := range w.LLM {
		r.models[b.Secret] = ModelAPI{Host: b.Hosts[0], Addresses: b.LLM.Addresses}
	}
	if w.Socket == "" {
		r.bySource[src] = w
		return
	}
	r.bySocket[w.Socket] = w
	if w.LLMSocket != "" {
		r.llmSockets[w.LLMSocket] = w.Socket
	}
}

// ModelAPI returns the model API of the LLM secret ref, and false when no workspace binds it.
func (r Rules) ModelAPI(ref SecretRef) (ModelAPI, bool) {
	m, ok := r.models[ref]
	return m, ok
}

// Listen returns the address the gateway listens on, and the zero Addr when it listens on no TCP
// address.
func (r Rules) Listen() netip.Addr { return r.listen }

// Networks returns what the address check refuses beside the ranges it knows, on a host whose
// interfaces have the addresses own, each with its network's prefix length: the address the gateway
// listens at is the host's too.
func (r Rules) Networks(own []netip.Prefix) Networks {
	n := Networks{Workspaces: r.workspaces, Forbidden: r.forbidden}
	for _, p := range own {
		n.Own = append(n.Own, p.Addr())
		if network, ok := Neighbours(p); ok {
			n.Neighbours = append(n.Neighbours, network)
		}
	}
	if r.listen.IsValid() {
		n.Own = append(n.Own, r.listen)
	}
	return n
}

// Workspaces returns how many workspaces the rules hold, by source address and by socket.
func (r Rules) Workspaces() int { return len(r.bySource) + len(r.bySocket) }

// All returns every workspace of the rules, those known by their source address and those by
// their sockets, in no set order.
func (r Rules) All() iter.Seq[Workspace] {
	return func(yield func(Workspace) bool) {
		for w := range maps.Values(r.bySource) {
			if !yield(w) {
				return
			}
		}
		for w := range maps.Values(r.bySocket) {
			if !yield(w) {
				return
			}
		}
	}
}

// LookupSocket returns the workspace one of whose sockets is at path, and false when none is.
func (r Rules) LookupSocket(path string) (Workspace, bool) {
	if proxy, ok := r.llmSockets[path]; ok {
		path = proxy
	}
	w, ok := r.bySocket[path]
	return w, ok
}

// Lookup returns the workspace whose source address is src, and false when none is.
func (r Rules) Lookup(src netip.Addr) (Workspace, bool) {
	w, ok := r.bySource[src]
	return w, ok
}

// Workspace is what one workspace may reach: its id, its destinations, the destinations among them
// that a secret it binds may be put in for, which a CA made for it permits (mvmd ADR 0081 item 13),
// the placeholders it binds, and apart from those the placeholders it binds to an LLM secret, which
// only the LLM listener puts in and whose hosts are not intercepted (mvmd ADR 0111).
//
// Socket and LLMSocket are the paths of the workspace's sockets, empty for a workspace known by its
// source address. Sandbox, Container and Principal are the workspace's, each zero when it names
// none. Internal are the destinations that may be at an internal address, each only when
// Destinations names it exactly (sluice ADR 0019), and InternalAddresses the addresses set for one of
// them, with nothing for one that may be at any. Internet is whether it reaches every public address
// beside its destinations (sluice ADR 0020).
type Workspace struct {
	ID           string
	Socket       string
	LLMSocket    string
	Sandbox      Sandbox
	Container    Container
	Principal    string
	Destinations []Destination
	Internal     []Destination

	InternalAddresses map[Destination]Addresses

	Internet    bool
	Intercepted []Destination
	Bindings    []Binding
	LLM         []Binding
}

// Sandbox is the Kubernetes agent-sandbox Sandbox a workspace belongs to, as the token broker is
// told it: its namespace, its name and its uid.
type Sandbox struct {
	Namespace string
	Name      string
	UID       string
}

// Container is the container of a Pod a workspace is, as the token broker is told it: the Pod's uid
// and the container's name, and the Pod's namespace and name.
type Container struct {
	PodUID    string
	Name      string
	Namespace string
	Pod       string
}

// LLMBinding returns the binding of w's to the LLM secret of its caller named name, and false when
// w binds none.
func (w Workspace) LLMBinding(name string) (Binding, bool) {
	for _, b := range w.LLM {
		if b.Secret.Name == name {
			return b, true
		}
	}
	return Binding{}, false
}

// Binds reports whether w binds b, the same in every field but its pause, which gives no right and
// takes none from a request already past it.
func (w Workspace) Binds(b Binding) bool {
	same := func(o Binding) bool {
		o.Paused = b.Paused
		return reflect.DeepEqual(o, b)
	}
	return slices.ContainsFunc(w.Bindings, same) || slices.ContainsFunc(w.LLM, same)
}

// Equal reports whether r and o are the same rules.
func (r Rules) Equal(o Rules) bool { return reflect.DeepEqual(r, o) }

// Intercepts reports whether one of w's intercepted destinations matches host and port.
func (w Workspace) Intercepts(host string, port uint16) bool {
	for _, d := range w.Intercepted {
		if d.Matches(host, port) {
			return true
		}
	}
	return false
}

// smtpPort is the port the internet does not hold: a workspace that could send mail to any server
// would have the caller's addresses listed as a sender of spam.
const smtpPort = 25

// Permits reports whether w may ask for host and port: one of w's destinations matches them, or w
// is on the internet, the port is not 25 and host is a DNS name or an IP address. Where the address
// may lead is Reach's and CheckAddress's to say.
func (w Workspace) Permits(host string, port uint16) bool {
	return w.Names(host, port) || w.Internet && port != smtpPort && isHost(host)
}

// Names reports whether one of w's destinations matches host and port. What is put in a request is
// decided by it and never by Internet.
func (w Workspace) Names(host string, port uint16) bool {
	for _, d := range w.Destinations {
		if d.Matches(host, port) {
			return true
		}
	}
	return false
}

// Reach returns how far host and port may lead w: inside only when w's internal destinations and
// its destinations both name exactly them, so that no wildcard opens an internal address.
func (w Workspace) Reach(host string, port uint16) Reach {
	exactly := func(d Destination) bool { return !d.wildcard && d.Matches(host, port) }
	if slices.ContainsFunc(w.Internal, exactly) && slices.ContainsFunc(w.Destinations, exactly) {
		return ReachInternal
	}
	return ReachPublic
}

// AddressesOf returns the addresses set for host and port, and nil when none are.
func (w Workspace) AddressesOf(host string, port uint16) Addresses {
	for d, set := range w.InternalAddresses {
		if d.Matches(host, port) {
			return set
		}
	}
	return nil
}

// InternalPorts returns the ports name may lead w inside on, which the DNS listener answers a name by,
// since a query names no port.
func (w Workspace) InternalPorts(name string) []uint16 {
	var ports []uint16
	for _, d := range w.Internal {
		if !d.addr.IsValid() && d.name == name && w.Reach(name, d.port) == ReachInternal && !slices.Contains(ports, d.port) {
			ports = append(ports, d.port)
		}
	}
	return ports
}

// PermitsName reports whether w may ask for name on some port, as the DNS listener answers a name
// (sluice ADR 0007).
func (w Workspace) PermitsName(name string) bool {
	return w.Internet && isHost(name) || w.NamesHost(name)
}

// NamesHost reports whether one of w's destinations that is a name matches name on some port. A workspace is told
// why such a name leads nowhere, and not why another one does.
func (w Workspace) NamesHost(name string) bool {
	for _, d := range w.Destinations {
		if !d.addr.IsValid() && d.Matches(name, d.Port()) {
			return true
		}
	}
	return false
}

// Destination is one destination host: a name, whether a leading "*." widened it to every name
// one or more labels below it, and its port; or one IP address, with no name, and its port.
type Destination struct {
	addr     netip.Addr
	name     string
	wildcard bool
	port     uint16
}

// NewDestination returns the destination of name, a lowercase DNS name, widened to the names below
// it when wildcard is set, on port. The caller has checked the name.
func NewDestination(name string, wildcard bool, port uint16) Destination {
	return Destination{name: name, wildcard: wildcard, port: port}
}

// NewAddressDestination returns the destination of the IP address addr on port (sluice ADR 0029).
func NewAddressDestination(addr netip.Addr, port uint16) Destination {
	return Destination{addr: plain(addr), port: port}
}

// Matches reports whether a request for host and port goes to d: the port is d's, and host is a
// lowercase DNS name that is d's name or, for a wildcard, a name one or more labels below it. A
// caller lowercases the name it was sent, since DNS names are compared without case. An address is
// matched by itself alone, also mapped into IPv6, and with no zone.
func (d Destination) Matches(host string, port uint16) bool {
	if d.addr.IsValid() {
		a, err := netip.ParseAddr(host)
		return err == nil && a.Unmap() == d.addr && port == d.port
	}
	if port != d.port || !isName(host) {
		return false
	}
	if !d.wildcard {
		return host == d.name
	}
	below, ok := strings.CutSuffix(host, "."+d.name)
	return ok && below != ""
}

// Name returns d's name, without the "*." of a wildcard, and "" when d is an address.
func (d Destination) Name() string { return d.name }

// Host returns what a request to d names: its address, or its name.
func (d Destination) Host() string {
	if d.addr.IsValid() {
		return d.addr.String()
	}
	return d.name
}

// Addr returns the address d is, and the zero Addr when d is a name.
func (d Destination) Addr() netip.Addr { return d.addr }

// Wildcard reports whether d matches the names below its name rather than its name.
func (d Destination) Wildcard() bool { return d.wildcard }

// Port returns d's port.
func (d Destination) Port() uint16 { return d.port }

// String returns d as a destination host is written, "*." before a wildcard's name and its port
// always named.
func (d Destination) String() string {
	if d.addr.IsValid() {
		return netip.AddrPortFrom(d.addr, d.port).String()
	}
	s := d.name + ":" + strconv.FormatUint(uint64(d.port), 10)
	if d.wildcard {
		return "*." + s
	}
	return s
}

// isName reports whether s is a lowercase DNS name of 253 characters at most, each label of
// lowercase letters, digits and inner hyphens, 63 characters at most.
func isName(s string) bool {
	if len(s) > 253 {
		return false
	}
	for l := range strings.SplitSeq(s, ".") {
		if !isLabel(l) {
			return false
		}
	}
	return true
}

// isLabel reports whether l is a DNS label: 1 to 63 lowercase letters, digits and hyphens, with no
// hyphen first or last.
func isLabel(l string) bool {
	if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for i := range len(l) {
		if c := l[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// isHost reports whether s is what a workspace on the internet may name: an IP address with no zone,
// or a DNS name, whose labels may hold an underscore, as some public servers' do.
func isHost(s string) bool {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Zone() == ""
	}
	return isName(strings.ReplaceAll(s, "_", "a"))
}
