// Package core is sluice's inside (docs/architecture/structure.md, sluice ADR 0009): the rules a
// table becomes, in types of its own, and the decisions over them — which workspace a connection
// is, which destination it may reach and at which address, which secret is put in where, and how
// an LLM secret's usage and limits are counted. It knows no connection, operating system,
// Kubernetes object or published contract: an adapter translates each into these types.
package core

import (
	"iter"
	"maps"
	"net/netip"
	"strconv"
	"strings"
)

// Rules are the workspaces the gateway answers connections from, the address it listens on and the
// prefixes no destination may resolve into.
type Rules struct {
	listen    netip.Addr
	forbidden []netip.Prefix
	bySource  map[netip.Addr]Workspace
	// bySocket holds the workspaces known by their sockets, by the path of their proxy socket, and
	// llmSockets the path of each one's proxy socket by the path of its LLM socket.
	bySocket   map[string]Workspace
	llmSockets map[string]string
}

// NewRules returns rules that listen at listen, the zero Addr for no TCP address, and forbid
// forbidden, holding no workspace until Add gives one.
func NewRules(listen netip.Addr, forbidden []netip.Prefix) Rules {
	return Rules{listen: listen, forbidden: forbidden, bySource: map[netip.Addr]Workspace{},
		bySocket: map[string]Workspace{}, llmSockets: map[string]string{}}
}

// Add holds w in r: by its sockets when it names them, else by src, its source address. The
// caller gives each workspace once, with a source or sockets no other workspace has.
func (r Rules) Add(w Workspace, src netip.Addr) {
	if w.Socket == "" {
		r.bySource[src] = w
		return
	}
	r.bySocket[w.Socket] = w
	r.llmSockets[w.LLMSocket] = w.Socket
}

// Listen returns the address the gateway listens on, and the zero Addr when it listens on no TCP
// address.
func (r Rules) Listen() netip.Addr { return r.listen }

// Forbidden returns the prefixes no destination may resolve into.
func (r Rules) Forbidden() []netip.Prefix { return r.forbidden }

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
// source address. Sandbox and Principal are the workspace's, the zero Sandbox and "" when it names
// none.
type Workspace struct {
	ID           string
	Socket       string
	LLMSocket    string
	Sandbox      Sandbox
	Principal    string
	Destinations []Destination
	Intercepted  []Destination
	Bindings     []Binding
	LLM          []Binding
}

// Sandbox is the Kubernetes agent-sandbox Sandbox a workspace belongs to, as the token broker is
// told it: its namespace, its name and its uid.
type Sandbox struct {
	Namespace string
	Name      string
	UID       string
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

// Intercepts reports whether one of w's intercepted destinations matches host and port.
func (w Workspace) Intercepts(host string, port uint16) bool {
	for _, d := range w.Intercepted {
		if d.Matches(host, port) {
			return true
		}
	}
	return false
}

// Permits reports whether one of w's destinations matches host and port.
func (w Workspace) Permits(host string, port uint16) bool {
	for _, d := range w.Destinations {
		if d.Matches(host, port) {
			return true
		}
	}
	return false
}

// PermitsName reports whether one of w's destinations permits name, whatever its port, as the DNS
// listener answers a name (sluice ADR 0007).
func (w Workspace) PermitsName(name string) bool {
	for _, d := range w.Destinations {
		if d.Matches(name, d.Port()) {
			return true
		}
	}
	return false
}

// Destination is one destination host: a name, whether a leading "*." widened it to every name
// one or more labels below it, and its port.
type Destination struct {
	name     string
	wildcard bool
	port     uint16
}

// NewDestination returns the destination of name, a lowercase DNS name, widened to the names below
// it when wildcard is set, on port. The caller has checked the name.
func NewDestination(name string, wildcard bool, port uint16) Destination {
	return Destination{name: name, wildcard: wildcard, port: port}
}

// Matches reports whether a request for host and port goes to d: the port is d's, and host is a
// lowercase DNS name that is d's name or, for a wildcard, a name one or more labels below it. A
// caller lowercases the name it was sent, since DNS names are compared without case.
func (d Destination) Matches(host string, port uint16) bool {
	if port != d.port || !isName(host) {
		return false
	}
	if !d.wildcard {
		return host == d.name
	}
	below, ok := strings.CutSuffix(host, "."+d.name)
	return ok && below != ""
}

// Name returns d's name, without the "*." of a wildcard.
func (d Destination) Name() string { return d.name }

// Wildcard reports whether d matches the names below its name rather than its name.
func (d Destination) Wildcard() bool { return d.wildcard }

// Port returns d's port.
func (d Destination) Port() uint16 { return d.port }

// String returns d as a destination host is written, "*." before a wildcard's name and its port
// always named.
func (d Destination) String() string {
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
