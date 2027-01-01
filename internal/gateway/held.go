package gateway

import (
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/garamsh/sluice/internal/core"
)

const (
	// DefaultMaxConnections is how many connections a workspace may hold at once, Config's
	// MaxConnections when it is 0: above the 900 a browser opens at most, and far above a package
	// manager or git (sluice ADR 0022).
	DefaultMaxConnections = 1024
	// DefaultIdleTimeout is how long a connection may carry no byte, Config's IdleTimeout when it is
	// 0: the shortest a translator may keep a silent TCP connection (RFC 5382, REQ-5).
	DefaultIdleTimeout = 2*time.Hour + 4*time.Minute
	// halfClosedTimeout is how long a tunnel one side of which has ended may carry no byte, Config's
	// HalfClosedTimeout when it is 0: the shortest a translator may keep such a connection (RFC 5382,
	// REQ-5).
	halfClosedTimeout = 4 * time.Minute
	// maxQueries is how many names a workspace may have the gateway resolve at once, for its DNS queries
	// and for its connections to an address that several names were answered with.
	maxQueries = 128
	// reservedFiles are the file descriptors no workspace's connection takes: the control API's, the
	// listeners' and the gateway's own files.
	reservedFiles = 256
	// filesPerConnection is the most descriptors a connection or a query holds at once: its own and
	// two while it resolves a name.
	filesPerConnection = 3
	// maxFiles is the most descriptors counted on, for a process with no limit.
	maxFiles = 1 << 20
)

// keepAlive finds a peer that is gone within two minutes, so that the idle timeout is left to end
// only the connections whose both ends are there.
var keepAlive = net.KeepAliveConfig{Enable: true, Idle: time.Minute, Interval: 15 * time.Second, Count: 4}

// fileLimit returns how many file descriptors the process may hold.
func fileLimit() uint64 {
	var l syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &l); err != nil {
		return maxFiles
	}
	return min(l.Cur, maxFiles)
}

// holding is what the gateway holds open for the workspaces, and how much of it each may hold.
type holding struct {
	// each is the most connections of one workspace, half the most connections and queries of one
	// together, and all those of every workspace, which leaves reservedFiles free.
	each, half, all int
	// maxBodies is the most bytes of requests' bodies one workspace holds, beside a body that came
	// alone.
	maxBodies int

	mu      sync.Mutex
	total   int
	counts  map[string]int
	queries map[string]int
	bodies  map[string]int
	conns   map[*held]struct{}
	dialed  map[*dialed]struct{}
}

// newHolding returns the holding of a process that may open files descriptors, where a workspace
// holds at most each connections and maxBodies bytes of bodies, and never more than half of the
// connections and queries the process can.
func newHolding(each, maxBodies int, files uint64) *holding {
	all := int((files - min(reservedFiles, files/2)) / filesPerConnection)
	half := max(1, all/2)
	return &holding{each: min(each, half), half: half, all: all, maxBodies: maxBodies,
		counts: map[string]int{}, queries: map[string]int{}, bodies: map[string]int{},
		conns: map[*held]struct{}{}, dialed: map[*dialed]struct{}{}}
}

// add counts one more of workspace's in counts, at most limit, and returns why it cannot. It is
// called with mu held.
func (o *holding) add(counts map[string]int, workspace string, limit int) string {
	switch {
	case counts[workspace] >= limit, o.counts[workspace]+o.queries[workspace] >= o.half:
		return "the workspace holds as many connections and queries as it may"
	case o.total >= o.all:
		return "the gateway holds as many connections as its file limit allows"
	}
	counts[workspace]++
	o.total++
	return ""
}

// remove takes back what add counted. It is called with mu held.
func (o *holding) remove(counts map[string]int, workspace string) {
	if counts[workspace]--; counts[workspace] == 0 {
		delete(counts, workspace)
	}
	o.total--
}

// query counts n names resolved for workspace, all or none, and returns what ends them, or why it may
// have no n more now.
func (o *holding) query(workspace string, n int) (done func(), reason string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	remove := func(n int) {
		for range n {
			o.remove(o.queries, workspace)
		}
	}
	for i := range n {
		if reason := o.add(o.queries, workspace, maxQueries); reason != "" {
			remove(i)
			return nil, reason
		}
	}
	return func() {
		o.mu.Lock()
		defer o.mu.Unlock()
		remove(n)
	}, ""
}

// held is a connection of a workspace that the gateway accepted. It counts against the workspace
// until it is closed, and ends when it carries nothing for its idle time or when a table takes away
// its workspace or its right to where it goes.
type held struct {
	net.Conn
	g      *Gateway
	source netip.Addr
	tag    *socketTag
	quiet  *time.Timer
	// idle is the time.Duration quiet runs for: Config.IdleTimeout, or HalfClosedTimeout once one side
	// has ended.
	idle atomic.Int64

	// workspace is the id of the workspace of source or tag when it was accepted, "" for none.
	workspace string
	// The rest is guarded by the holding's mu. right is whether ws may go on to where the connection
	// goes, nil while it goes nowhere, and up the connection there.
	host   string
	port   uint16
	right  right
	up     net.Conn
	ended  bool
	closed bool
	// left is whether it ended because the workspace closed it.
	left bool
}

// right reports whether ws may go on to where a connection of its goes, under a table that admits
// an address for a reach and the addresses set as admits says.
type right func(ws core.Workspace, admits func(reached, core.Reach, core.Addresses) bool) bool

// heldListener accepts the connections of a listener as held ones.
type heldListener struct {
	net.Listener
	g   *Gateway
	via string
	tag *socketTag
}

// next returns the next connection the holding has room for, closing and recording each it has not.
func (l heldListener) next() (*held, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if h := l.g.hold(c, l.via, l.tag); h != nil {
			return h, nil
		}
	}
}

// Accept is next, for the servers that take a net.Listener.
func (l heldListener) Accept() (net.Conn, error) {
	h, err := l.next()
	if err != nil {
		return nil, err
	}
	return h, nil
}

// hold takes c, accepted by the listener via, or closes and records it and returns nil when its
// workspace or the gateway holds as many as it may.
func (g *Gateway) hold(c net.Conn, via string, tag *socketTag) *held {
	h := &held{Conn: c, g: g, tag: tag}
	rec := record{via: via}
	if tag != nil {
		rec.socket = tag.path
	} else {
		h.source = addrOf(c.RemoteAddr())
		rec.source = h.source
	}
	o := g.holding
	o.mu.Lock()
	// The state is read under mu, so that a table taken since finds h among conns.
	h.workspace = g.state.Load().idOf(h)
	reason := o.add(o.counts, h.workspace, o.each)
	if reason == "" {
		o.conns[h] = struct{}{}
		h.idle.Store(int64(g.conf.IdleTimeout))
		h.quiet = time.AfterFunc(g.conf.IdleTimeout, func() { h.end("the connection carried nothing for " + h.idleTime().String()) })
	}
	o.mu.Unlock()
	if reason != "" {
		rec.workspace = h.workspace
		g.limited(rec, reason)
		_ = c.Close()
		return nil
	}
	return h
}

// idOf returns the id of the workspace h belongs to under st, and "" when it is none's.
func (st *state) idOf(h *held) string {
	if st == nil {
		return ""
	}
	ws, _, ok := st.workspaceOf(h.source, h.tag)
	if !ok {
		return ""
	}
	return ws.ID
}

func (h *held) idleTime() time.Duration { return time.Duration(h.idle.Load()) }

// carried starts h's idle time again. halfClosed may shorten it meanwhile, so it is read once more.
func (h *held) carried() {
	d := h.idleTime()
	h.quiet.Reset(d)
	if now := h.idleTime(); now != d {
		h.quiet.Reset(now)
	}
}

// halfClosed gives h the shorter idle time of a connection one side of which has ended.
func (h *held) halfClosed() {
	d := min(h.g.conf.HalfClosedTimeout, h.g.conf.IdleTimeout)
	h.idle.Store(int64(d))
	h.quiet.Reset(d)
}

func (h *held) Read(p []byte) (int, error) {
	n, err := h.Conn.Read(p)
	if n > 0 {
		h.carried()
	}
	return n, err
}

func (h *held) Write(p []byte) (int, error) {
	n, err := h.Conn.Write(p)
	if n > 0 {
		h.carried()
	}
	return n, err
}

// CloseWrite ends the connection's sending side, which the embedded net.Conn's method set hides.
func (h *held) CloseWrite() error {
	if cw, ok := h.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return h.Conn.Close()
}

// Close closes the connection and gives back its place.
func (h *held) Close() error {
	o := h.g.holding
	o.mu.Lock()
	if !h.closed {
		h.closed = true
		delete(o.conns, h)
		o.remove(o.counts, h.workspace)
	}
	o.mu.Unlock()
	h.quiet.Stop()
	return h.Conn.Close()
}

// end closes both sides of the connection and records why, once. Whoever serves it reads the end
// and closes it.
func (h *held) end(reason string) {
	h.cut(false, func(rec record) {
		h.g.conf.Log.Warn("egress ended", append(rec.attrs(), "outcome", "ended", "reason", reason)...)
	})
}

// leave is end for a connection the workspace itself closed, which its request's own record says.
func (h *held) leave() { h.cut(true, func(record) {}) }

// cut gives log the connection's record and closes both sides, unless it has ended. left is whether
// the workspace closed it.
func (h *held) cut(left bool, log func(record)) {
	o := h.g.holding
	o.mu.Lock()
	if h.ended || h.closed {
		o.mu.Unlock()
		return
	}
	h.ended, h.left = true, left
	up := h.up
	rec := record{source: h.source, workspace: h.workspace, host: h.host, port: h.port}
	o.mu.Unlock()
	if h.tag != nil {
		rec.socket = h.tag.path
	}
	log(rec)
	_ = h.Conn.Close()
	if up != nil {
		_ = up.Close()
	}
}

// hasLeft reports whether the workspace closed the connection.
func (h *held) hasLeft() bool {
	o := h.g.holding
	o.mu.Lock()
	defer o.mu.Unlock()
	return h.left
}

// sendOn writes h's request req to up, and then waits for the workspace to close the connection,
// which ends the request, or for its answer to end. A workspace that has ended its sending side
// alone still waits for the answer.
func (h *held) sendOn(req *http.Request, up net.Conn) {
	_ = req.Write(up)
	sc, ok := h.Conn.(syscall.Conn)
	if !ok {
		return
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return
	}
	gone := false
	if err := raw.Read(func(fd uintptr) bool { gone = hungUp(fd); return gone }); err == nil && gone {
		h.leave()
	}
}

// bodyOf is the body of h's request as it is sent on: first, which the gateway held, when there is
// one, and then the rest, read from the workspace. One that ends before it is whole can never be
// sent whole, so it ends the request.
type bodyOf struct {
	io.ReadCloser
	h     *held
	first *llmBody
	from  io.Reader
}

func (b *bodyOf) Read(p []byte) (int, error) {
	if b.first != nil {
		n, err := b.from.Read(p)
		if err == io.EOF {
			b.first.free()
			b.first, err = nil, nil
		}
		return n, err
	}
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF {
		b.h.leave()
	}
	return n, err
}

// to says where h goes from now on, by r and over up, which is nil when another connection of the
// gateway's carries it, and returns false when h has ended or the table the gateway holds gives no
// such right.
func (h *held) to(host string, port uint16, up net.Conn, r right) bool {
	o := h.g.holding
	o.mu.Lock()
	defer o.mu.Unlock()
	h.host, h.port, h.up, h.right = host, port, up, r
	return !h.ended && !h.closed && h.g.stands(h.g.state.Load(), h)
}

// nowhere takes back to: h waits for its workspace's next request.
func (h *held) nowhere() {
	o := h.g.holding
	o.mu.Lock()
	defer o.mu.Unlock()
	h.host, h.port, h.up, h.right = "", 0, nil, nil
}

// stands reports whether st holds h's workspace and lets it go on to where h goes. It is called
// with the holding's mu held.
func (g *Gateway) stands(st *state, h *held) bool {
	if st.idOf(h) != h.workspace {
		return false
	}
	if h.right == nil {
		return true
	}
	ws, _, ok := st.workspaceOf(h.source, h.tag)
	return ok && h.right(ws, func(a reached, reach core.Reach, set core.Addresses) bool { return g.admits(st, a, reach, set) })
}

// binds reports whether the table the gateway holds still binds each of bs, as it is, to h's
// workspace, which was was and has its Sandbox, container and principal still. It is asked right before a value goes in a request, however long ago the request came.
func (g *Gateway) binds(h *held, was core.Workspace, bs ...core.Binding) bool {
	st := g.state.Load()
	if st.idOf(h) != h.workspace {
		return false
	}
	ws, _, ok := st.workspaceOf(h.source, h.tag)
	return ok && ws.Sandbox == was.Sandbox && ws.Container == was.Container && ws.Principal == was.Principal && !slices.ContainsFunc(bs, func(b core.Binding) bool { return !ws.Binds(b) })
}

// admits reports whether st's own ranges, the limited names and, where the gateway follows them, the
// host's addresses admit a, an address the check admitted for a connection when it was made. Whether
// the fake-IP range is open to the connection's host was decided then, and a workspace's right asks it again. set
// are the addresses set for the destination now. An address that needed core.ReachInternal is held to
// them by itself, since it may have needed it for a network of the host's.
func (g *Gateway) admits(st *state, a reached, reach core.Reach, set core.Addresses) bool {
	addr, port := a.addr.Addr(), a.addr.Port()
	if a.needs == core.ReachInternal && (reach != core.ReachInternal || !set.Admit(addr) && !g.conf.FakeIP.Contains(addr.Unmap())) {
		return false
	}
	// A host service the table no longer lists is let go of whether or not the host's addresses are known.
	if a.service && !st.ListsHostService(a.addr) {
		return false
	}
	n := st.Networks(g.hostAddrs())
	n.FakeIP, n.Set = g.conf.FakeIP, set
	if a.service {
		n.Service = addr.Unmap()
	}
	return g.checkAddress(addr, n, reach) == nil && g.limitedAt(addr, port, reach, true) == refusal{}
}

// endRevoked ends each connection st, the table the gateway holds, and the limited names no longer
// allow, and leaves the others as they are. It logs why for a workspace's, and whyOwn for one of the
// gateway's own to a provider. It is called with g.mu held.
func (g *Gateway) endRevoked(st *state, why, whyOwn string) {
	var conns []*held
	var dials []*dialed
	o := g.holding
	o.mu.Lock()
	for h := range o.conns {
		if !g.stands(st, h) {
			conns = append(conns, h)
		}
	}
	for d := range o.dialed {
		if !g.keeps(st, d) {
			dials = append(dials, d)
		}
	}
	o.mu.Unlock()
	for _, h := range conns {
		h.end(why)
	}
	for _, d := range dials {
		g.conf.Log.Warn("egress ended", "outcome", "ended", "address", d.at.addr.Addr().String(), "reason", whyOwn)
		_ = d.Close()
	}
}

// dialed is a connection of the gateway's own to a token provider or a model API, which its client
// may keep for the next request.
type dialed struct {
	net.Conn
	o  *holding
	at reached
	to provider
}

// provider is what a connection of the gateway's own is made to: how far it may lead and, for the
// model API of an LLM secret, the secret, whose addresses hold.
type provider struct {
	reach  core.Reach
	secret core.SecretRef
}

// addresses returns the addresses st sets for p, and false when p's secret is one no workspace binds.
func (p provider) addresses(st *state) (core.Addresses, bool) {
	if p.secret == (core.SecretRef{}) {
		return nil, true
	}
	m, ok := st.ModelAPI(p.secret)
	return m.Addresses, ok
}

// keeps reports whether st lets d go on.
func (g *Gateway) keeps(st *state, d *dialed) bool {
	set, ok := d.to.addresses(st)
	return ok && g.admits(st, d.at, d.to.reach, set)
}

// keep returns up, a connection to to, as a dialed one, or closes it and returns nil when the table the
// gateway holds does not admit its address.
func (g *Gateway) keep(up *connected, to provider) *dialed {
	d := &dialed{Conn: up.Conn, o: g.holding, at: up.at, to: to}
	d.o.mu.Lock()
	ok := g.keeps(g.state.Load(), d)
	if ok {
		d.o.dialed[d] = struct{}{}
	}
	d.o.mu.Unlock()
	if !ok {
		_ = up.Close()
		return nil
	}
	return d
}

func (d *dialed) Close() error {
	d.o.mu.Lock()
	delete(d.o.dialed, d)
	d.o.mu.Unlock()
	return d.Conn.Close()
}
