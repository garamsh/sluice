// Package gateway is the egress gateway: an HTTP forward proxy that knows a workspace by the
// source address of its connection, or by the workspace's own unix socket it came in on (mvmd ADR 0124
// item 5), carries a CONNECT tunnel only to a destination host the
// workspace may reach and only to an address it checked, and records each tunnel and refusal
// (mvmd ADR 0081 items 3, 4, 8, 9 and 14; mvmd ADR 0083 items 1 and 2).
package gateway

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/garamsh/sluice/egressapi"
	"github.com/garamsh/sluice/internal/core"
	"github.com/garamsh/sluice/internal/roots"
	"github.com/garamsh/sluice/sealed"
)

// Config is what a Gateway is made from. A nil function is the default named beside it.
type Config struct {
	// Log takes one line for each tunnel and each refusal.
	Log *slog.Logger
	// ProxyPort is the port of the proxy listener at the table's address: DefaultProxyPort when 0.
	ProxyPort uint16
	// LLMPort is the port of the LLM listener at the table's address, which its records name:
	// DefaultLLMPort when 0.
	LLMPort uint16
	// Listen opens the proxy listener at the table's address: ListenFreebind on ProxyPort.
	Listen func(addr netip.Addr) (net.Listener, error)
	// Resolve returns the addresses of a destination name: DefaultResolve, the host's resolvers.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	// FakeIP is a range within core.FakeIPs that the address check admits for a destination a table
	// names, its host written as a name: a workspace's hosts, and a token provider's or a model
	// API's host. None when zero (sluice ADR 0024).
	FakeIP netip.Prefix
	// LimitedNames are the names whose addresses are reached on the ports each lists alone (sluice ADR
	// 0026): none when empty.
	LimitedNames []core.LimitedName
	// LookupLimited returns a limited name's addresses of network, "ip4" or "ip6", and the
	// error net.Resolver's LookupNetIP gives when it has none: DefaultLookupLimited, the host's resolvers.
	LookupLimited func(ctx context.Context, network, name string) ([]netip.Addr, error)
	// LimitedWait returns a channel that says when the wait before a limited name's next lookup is over:
	// time.After.
	LimitedWait func(time.Duration) <-chan time.Time
	// Dial connects to the address the gateway checked: DefaultDial, admitting FakeIP.
	Dial func(ctx context.Context, to netip.AddrPort) (net.Conn, error)
	// HostAddrs returns the host's own addresses, which no destination may resolve to, each with the
	// prefix length of the network its interface is in, which is refused as the table's forbidden is:
	// DefaultHostAddrs.
	HostAddrs func() ([]netip.Prefix, error)
	// HostAddrsTick is when the gateway reads HostAddrs again to end the open connections to an address
	// that became the host's or its networks' (sluice ADR 0031, 0032): never when nil.
	HostAddrsTick <-chan time.Time
	// Authorities keeps each workspace's CA (internal/ca's Store in the state directory). It is
	// required.
	Authorities core.Authorities
	// Roots verifies a destination's certificate where the gateway opens TLS: the host's trust
	// store when nil.
	Roots *x509.CertPool
	// Keys returns the private keys a secret's value is sealed to, by ID, and an error for each
	// key file it refused (mvmd ADR 0104 item 3). It is called at each table and each GET of the keys,
	// so a key placed for a rotation needs no restart. Nil holds no key: every secret is lacked.
	Keys func() (map[string]*ecdh.PrivateKey, []error)
	// ListenLLM opens the LLM listener at the table's address: ListenFreebind on LLMPort.
	ListenLLM func(addr netip.Addr) (net.Listener, error)
	// Now is the time an LLM secret's usage is counted at and a limited name's addresses are found at:
	// time.Now.
	Now func() time.Time
	// UsageTick is when the gateway logs the LLM usage of each minute that ended: every minute
	// when nil.
	UsageTick <-chan time.Time
	// ListenSocket opens a workspace's socket, the proxy's or the LLM listener's: ListenUnix.
	ListenSocket func(path string) (net.Listener, error)
	// ControlSocket is the path of the control API's socket, which no workspace's socket may be.
	ControlSocket string
	// Version is the release the gateway is, which its health answers: "" for none.
	Version string
	// Instance is what the health answers as this process's own: a random value when "" (sluice ADR
	// 0027).
	Instance string
	// Private are the directories of the private keys and of the workspaces' CAs, which no directory
	// of a workspace's socket may be or hold.
	Private []string
	// HTTPPort is the port of the transparent HTTP listener at the table's address, where the
	// host's firewall sends a workspace's TCP port 80 (sluice ADR 0003): none when 0.
	HTTPPort uint16
	// TLSPort is the port of the transparent TLS listener at the table's address, where the host's
	// firewall sends a workspace's TCP port 443: none when 0.
	TLSPort uint16
	// TCPPort is the port of the transparent TCP listener at the table's address, where the host's
	// firewall redirects a workspace's other TCP ports (sluice ADR 0020, 0029): none when 0.
	TCPPort uint16
	// OriginalDst returns where a redirected connection was going: DefaultOriginalDst.
	OriginalDst func(net.Conn) (netip.AddrPort, error)
	// ListenTransparent opens a transparent listener at the table's address on port:
	// ListenFreebind.
	ListenTransparent func(addr netip.Addr, port uint16) (net.Listener, error)
	// DNSPort is the port of the DNS listener, UDP and TCP, at the table's address, where the host's
	// firewall sends a workspace's port 53 (sluice ADR 0007): none when 0.
	DNSPort uint16
	// ListenDNSUDP opens the DNS listener's UDP socket at the table's address on port:
	// ListenFreebindUDP. Its TCP listener is ListenTransparent's.
	ListenDNSUDP func(addr netip.Addr, port uint16) (net.PacketConn, error)
	// Metrics takes the counts of the listeners (sluice ADR 0003 item 5; internal/metrics's Metrics,
	// with OpenTelemetry): none is counted when nil.
	Metrics core.Metrics
	// Ledger holds the records the host reads, and hands the LLM ones to the events sink (sluice
	// ADR 0006): a ledger of a new epoch with no sink when nil.
	Ledger *core.Ledger
	// DestinationRoots are the CA files of the destinations that have one, each by DestinationKey: the
	// gateway verifies such a destination's certificate against its file's roots alone, as it is
	// named by a workspace's request (sluice ADR 0038). The token providers' and the broker's
	// certificates are not among them.
	DestinationRoots map[string]*roots.File
	// Dialer, when set, is bound to the gateway, so the clients made with it dial through the
	// gateway's address check against the table the gateway holds.
	Dialer *Dialer
	// Tokens issues a GitHub App's or an OAuth refresh's token for a secret (internal/provider's
	// Tokens, with TokenClient's client). It is required.
	Tokens core.Tokens
	// LLMClient sends the LLM listener's requests on to a model API: LLMClient's client. It is
	// required.
	LLMClient *http.Client
	// MaxConnections is how many connections a workspace may hold at once, at every listener
	// together: DefaultMaxConnections when 0. One more is closed.
	MaxConnections int
	// IdleTimeout is how long a workspace's connection may carry no byte either way before the
	// gateway ends it: DefaultIdleTimeout when 0.
	IdleTimeout time.Duration
	// HalfClosedTimeout is IdleTimeout for a tunnel one side of which has ended: 4 minutes when 0.
	HalfClosedTimeout time.Duration
	// MaxLLMBodies is how many bytes of requests' bodies a workspace may have the gateway hold at once,
	// at the LLM listener, to put a secret in and to send a request twice, beside one body that came when it held none:
	// DefaultMaxLLMBodies when 0.
	MaxLLMBodies int
	// LLMBodyTimeout is how long the gateway waits for a body it holds: a minute when 0.
	LLMBodyTimeout time.Duration
	// LimitedEvery is how long the gateway gathers what a workspace asked for above its limits into
	// one log line: a minute when 0.
	LimitedEvery time.Duration
	// Files is how many file descriptors the process may hold, which bounds the connections of every
	// workspace together: its RLIMIT_NOFILE when 0.
	Files uint64
	// Broker asks the caller's token broker for a broker secret's token (sluice ADR 0008): none
	// when nil, and a request that needs one is refused. The caller closes it after the gateway.
	Broker core.Broker
}

// DefaultStateDir is the gateway's state directory, which systemd makes for sluice.service,
// mode 0700: it holds the workspaces' CAs.
const DefaultStateDir = "/var/lib/sluice"

// DefaultControlSocket is the unix socket the control API is served on, in the runtime directory
// systemd makes for sluice.service, mode 0700. A caller names another with --control.
const DefaultControlSocket = "/run/sluice/control.sock"

// DefaultProxyPort is the port the proxy listener takes connections on at the table's address,
// and DefaultLLMPort the port of the LLM listener at the same address: Config's ProxyPort and
// LLMPort when they are 0. A caller names others with --proxy-port and --llm-port.
const (
	DefaultProxyPort uint16 = 3128
	DefaultLLMPort   uint16 = 8090
)

// DefaultKeyDir is the directory of the gateway's private keys (mvmd ADR 0104 item 3): in its state
// directory, which only the gateway's user reads.
const DefaultKeyDir = DefaultStateDir + "/keys"

// ErrInvalid is a table that did not check; the gateway keeps the table it had.
var ErrInvalid = errors.New("the table does not check")

// ErrOtherInstance is a table for another process than this one; the gateway keeps the table it had.
var ErrOtherInstance = errors.New("the table names another instance of the gateway")

// ErrOtherRevision is a table made for another than the gateway holds, which it keeps.
var ErrOtherRevision = errors.New("the gateway took another table since the one this replaces")

// Gateway carries workspaces' CONNECT tunnels by the table it was last given, and opens TLS inside
// those to a destination its workspace's CA was made for.
type Gateway struct {
	conf   Config
	ctx    context.Context
	cancel context.CancelFunc
	conns  sync.WaitGroup

	state atomic.Pointer[state]
	// secrets decides what is put in for a binding, asking the token issuers and the broker.
	secrets *core.Secrets
	// cas decides which workspace has a CA, keeping them through Config.Authorities.
	cas *core.CAs

	// llm serves the LLM listener; Config.LLMClient sends its requests on, and meter counts them.
	llm   *http.Server
	meter *core.Meter
	// ledger holds what the host reads: counts of use, seals that did not open, LLM counts.
	ledger *core.Ledger
	// metrics counts what the records and log lines hold.
	metrics core.Metrics
	// checkAddress is core.CheckAddress, which every address the gateway connects to or answers passes.
	checkAddress func(netip.Addr, core.Networks, core.Reach) error
	// limitedNames are Config.LimitedNames and where they lead.
	limitedNames *core.LimitedNames
	// answered is which name each workspace was answered an address for.
	answered *core.Answered
	// wide holds the host's interface prefixes that networks logged as too wide.
	wide sync.Map
	// host are the host's addresses the open connections are held to, nil where they are not followed.
	host atomic.Pointer[[]netip.Prefix]
	// nonces are the latest DPoP-Nonce of each origin, for the proofs of bound tokens.
	nonces nonces

	// holding is what the gateway holds open for the workspaces.
	holding *holding
	// turns bounds the bodies the LLM listener reads for what they ask at once, and smallTurns those
	// of at most smallBody bytes.
	turns, smallTurns *turns
	// limits are the log lines of what the workspaces asked for above their limits.
	limits limitedLog

	mu sync.Mutex // held while a table is set; guards tcp and sockets
	// tcp are the listeners at the table's address.
	tcp *tcpListeners
	// sockets are the listeners of the workspaces' sockets, by path.
	sockets map[string]openSocket
}

// openSocket is the listener of a workspace's socket and the tag it was opened with.
type openSocket struct {
	tag socketTag
	l   net.Listener
}

// state is a table that checked and the CA of each of its workspaces that has one.
type state struct {
	core.Rules
	authorities map[string]core.Authority
	// listen is where the proxy listens, and zero where the table has no listen address.
	listen netip.AddrPort
	// revision is how many tables the gateway has taken with this one.
	revision uint64
}

// New returns a Gateway that holds no table: it listens nowhere and so carries nothing until
// SetTable gives it one (mvmd ADR 0081 item 9).
func New(conf Config) *Gateway {
	if conf.Log == nil {
		conf.Log = slog.Default()
	}
	if conf.Instance == "" {
		conf.Instance = rand.Text()
	}
	if conf.ProxyPort == 0 {
		conf.ProxyPort = DefaultProxyPort
	}
	if conf.LLMPort == 0 {
		conf.LLMPort = DefaultLLMPort
	}
	if conf.Listen == nil {
		conf.Listen = listenOn(conf.ProxyPort)
	}
	if conf.Resolve == nil {
		conf.Resolve = DefaultResolve
	}
	if conf.LookupLimited == nil {
		conf.LookupLimited = DefaultLookupLimited
	}
	if conf.LimitedWait == nil {
		conf.LimitedWait = time.After
	}
	if conf.Dial == nil {
		conf.Dial = dialAdmitting(conf.FakeIP)
	}
	if conf.OriginalDst == nil {
		conf.OriginalDst = DefaultOriginalDst
	}
	if conf.HostAddrs == nil {
		conf.HostAddrs = DefaultHostAddrs
	}
	if conf.ListenLLM == nil {
		conf.ListenLLM = listenOn(conf.LLMPort)
	}
	if conf.Now == nil {
		conf.Now = time.Now
	}
	if conf.ListenSocket == nil {
		conf.ListenSocket = ListenUnix
	}
	if conf.ListenTransparent == nil {
		conf.ListenTransparent = func(addr netip.Addr, port uint16) (net.Listener, error) {
			return ListenFreebind(netip.AddrPortFrom(addr, port))
		}
	}
	if conf.ListenDNSUDP == nil {
		conf.ListenDNSUDP = func(addr netip.Addr, port uint16) (net.PacketConn, error) {
			return ListenFreebindUDP(netip.AddrPortFrom(addr, port))
		}
	}
	if conf.Ledger == nil {
		conf.Ledger = core.NewLedger(core.NewEpoch(), nil)
	}
	if conf.Metrics == nil {
		conf.Metrics = uncounted{}
	}
	if conf.MaxConnections == 0 {
		conf.MaxConnections = DefaultMaxConnections
	}
	if conf.IdleTimeout == 0 {
		conf.IdleTimeout = DefaultIdleTimeout
	}
	if conf.Files == 0 {
		conf.Files = fileLimit()
	}
	if conf.HalfClosedTimeout == 0 {
		conf.HalfClosedTimeout = halfClosedTimeout
	}
	if conf.MaxLLMBodies == 0 {
		conf.MaxLLMBodies = DefaultMaxLLMBodies
	}
	if conf.LLMBodyTimeout == 0 {
		conf.LLMBodyTimeout = time.Minute
	}
	if conf.LimitedEvery == 0 {
		conf.LimitedEvery = time.Minute
	}
	holding := newHolding(conf.MaxConnections, conf.MaxLLMBodies, conf.Files)
	if holding.each < conf.MaxConnections {
		conf.Log.Warn("egress holds fewer connections than it is asked to: the process's file limit is low",
			"files", conf.Files, "maxConnections", conf.MaxConnections, "each", holding.each, "all", holding.all)
	}
	ctx, cancel := context.WithCancel(context.Background())
	g := &Gateway{conf: conf, ctx: ctx, cancel: cancel, meter: core.NewMeter(), cas: core.NewCAs(conf.Authorities, time.Now),
		ledger: conf.Ledger, metrics: conf.Metrics, checkAddress: core.CheckAddress, limitedNames: core.NewLimitedNames(conf.LimitedNames), answered: core.NewAnswered(), sockets: map[string]openSocket{}, holding: holding, turns: newTurns(), smallTurns: newTurns(), limits: limitedLog{m: map[string]*limitedCount{}}}
	if conf.Dialer != nil {
		conf.Dialer.gw.Store(g)
	}
	g.secrets = core.NewSecrets(conf.Tokens, conf.Broker, time.Now)
	g.llm = &http.Server{Handler: http.HandlerFunc(g.serveLLM), ReadHeaderTimeout: requestTimeout,
		IdleTimeout: idleLLM,
		BaseContext: func(net.Listener) context.Context { return ctx }, ConnContext: heldContext}
	tick := conf.UsageTick
	if tick == nil {
		t := time.NewTicker(time.Minute)
		tick = t.C
		context.AfterFunc(ctx, t.Stop)
	}
	g.conns.Go(func() { g.logUsage(tick) })
	g.followLimitedNames()
	g.followHostAddrs()
	return g
}

// uncounted is the metrics of a gateway given none: it counts nothing.
type uncounted struct{}

func (uncounted) Connection(string, string, string)        {}
func (uncounted) SecretUse(core.Use, string)               {}
func (uncounted) LLM(core.Use, string, int64, int64, bool) {}
func (uncounted) LimitedName(string, bool)                 {}

// dialChecked connects to addr, a host and port, as the gateway connects for a workspace: resolved
// once and admitted by the address check for to. It is how the gateway reaches a token provider,
// whose API URL a secret names, and a model API, so a secret cannot lead the gateway to the host or
// another workspace either. A refusal is a *core.AddressRefusal with its reason.
func (g *Gateway) dialChecked(addr string, to provider) (*dialed, error) {
	host, port, ok := splitAuthority(addr)
	if !ok {
		return nil, &core.AddressRefusal{Reason: "the provider's address is not a host and a port"}
	}
	st := g.state.Load()
	if st == nil {
		return nil, &core.AddressRefusal{Reason: "the gateway holds no table"}
	}
	set, ok := to.addresses(st)
	if !ok {
		return nil, &core.AddressRefusal{Reason: "no workspace binds the secret any more"}
	}
	up, r, refused := g.dial(host, port, &st.Rules, way{reach: to.reach, set: set, listed: true})
	if up == nil {
		return nil, &core.AddressRefusal{Reason: r.reason, NotSet: refused}
	}
	d := g.keep(up, to)
	if d == nil {
		return nil, &core.AddressRefusal{Reason: insideOnly.reason}
	}
	return d, nil
}

// SetTable replaces the gateway's whole table. A table that does not check is refused with
// ErrInvalid, and one whose listen address or sockets cannot be opened, or whose CAs cannot be read
// or made, with that error; either way the gateway keeps the table and the listeners it had. A
// table with a new listen address opens the new listener before it closes the old one, and one
// with no listen address closes it. A connection already open goes on when the new table holds its
// workspace and lets it go where it goes, and is ended when it does not (sluice ADR 0022).
//
// Each workspace known by its sockets has them opened, mode 0600 (mvmd ADR 0124 item 5): a
// table opens the sockets it adds before it is taken, keeps open the ones the table before held
// for the same workspace, and closes the ones it drops once it is taken. A socket the table before
// gave to another workspace, or to the same workspace's other listener, is refused with
// ErrInvalid, so that a connection already accepted on it never becomes another's; so is a socket
// at the control API's path.
//
// A workspace keeps the CA it has for as long as tables hold it, and a table that no longer holds
// it removes its CA. A workspace that has none gets one when a table first gives it a destination
// that a secret it binds may be put in for, and the CA permits the destinations of that table
// alone (#920, the decision on its plan's item 3). The first table after the gateway starts takes
// the CAs the store kept.
//
// Each secret a workspace binds is opened with the key its KeyID names and its own fields (ADR
// 0104), and the opened values are held in memory alone, in the rules: a table that no longer
// binds a secret drops its value with the rules it replaces. A secret the gateway cannot open is
// one it lacks, and each is logged once a table by name and reason, never by value. The tokens the
// token broker issued are dropped for every workspace, Sandbox, container, principal and connection
// the table no longer binds (sluice ADR 0008).
//
// A table that names the revision it replaces is taken at that one alone (sluice ADR 0033).
func (g *Gateway) SetTable(t egressapi.Table) error {
	if t.Instance != "" && t.Instance != g.conf.Instance {
		return ErrOtherInstance
	}
	checked, err := t.Check()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	for i, s := range checked.HostServices() {
		if err := core.CheckHostService(s.Addr(), t.Listen); err != nil {
			return fmt.Errorf("%w: hostServices[%d]: %v", ErrInvalid, i, err)
		}
	}
	rules := rulesOf(t, checked.Open(open(g.keys())))
	lacked := map[core.SecretRef]bool{}
	lacking := map[core.Use]string{}
	for a := range rules.All() {
		for _, b := range slices.Concat(a.Bindings, a.LLM) {
			if b.Lacks == "" {
				continue
			}
			lacking[core.Use{Workspace: a.ID, Secret: b.Secret}] = b.Lacks
			if !lacked[b.Secret] {
				lacked[b.Secret] = true
				g.conf.Log.Warn("egress lacks a secret's value", "secret", b.Secret.String(), "reason", b.Lacks)
			}
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ctx.Err() != nil {
		return errors.New("the gateway is closed")
	}
	old := g.state.Load()
	revision := g.Health().Revision
	if t.Replaces != nil && *t.Replaces != revision {
		return ErrOtherRevision
	}
	want, err := g.wantSockets(rules)
	if err != nil {
		return err
	}
	authorities, err := g.cas.For(rules)
	if err != nil {
		return err
	}
	opened, err := g.openSockets(want)
	if err != nil {
		return err
	}
	var oldListen netip.Addr
	if old != nil {
		oldListen = old.Listen()
	}
	moved := rules.Listen() != oldListen
	var tcp *tcpListeners
	if moved && rules.Listen().IsValid() {
		if tcp, err = g.listenTCP(rules.Listen()); err != nil {
			closeSockets(opened)
			return err
		}
	}
	taken := &state{Rules: rules, authorities: authorities, revision: revision + 1}
	switch {
	case tcp != nil:
		taken.listen, _ = netip.ParseAddrPort(tcp.proxy.Addr().String())
	case !moved && old != nil:
		taken.listen = old.listen
	}
	g.state.Store(taken)
	if old == nil || !old.Equal(rules) {
		g.conf.LLMClient.CloseIdleConnections()
	}
	g.endRevoked(taken, "the table no longer holds the workspace, or its way to the destination", "the table no longer admits the provider's address")
	for path, s := range g.sockets {
		if _, kept := want[path]; !kept {
			_ = s.l.Close()
			delete(g.sockets, path)
		}
	}
	for path, s := range opened {
		g.sockets[path] = s
		if s.tag.llm {
			g.serveLLMListener(heldListener{s.l, g, "llm", &s.tag}, path)
		} else {
			g.conns.Go(func() { g.accept(heldListener{s.l, g, "proxy", &s.tag}, g.serve) })
		}
	}
	if moved {
		if g.tcp != nil {
			_ = g.tcp.close()
		}
		g.tcp = tcp
		if tcp != nil {
			g.conns.Go(func() { g.accept(heldListener{tcp.proxy, g, "proxy", nil}, g.serve) })
			g.serveLLMListener(heldListener{tcp.llm, g, "llm", nil}, tcp.llm.Addr().String())
			if tcp.http != nil {
				g.conns.Go(func() { g.accept(heldListener{tcp.http, g, "http", nil}, g.serveHTTP) })
			}
			if tcp.tls != nil {
				g.conns.Go(func() { g.accept(heldListener{tcp.tls, g, "tls", nil}, g.serveTLS) })
			}
			if tcp.tcp != nil {
				g.conns.Go(func() { g.accept(heldListener{tcp.tcp, g, "tcp", nil}, g.serveTCP) })
			}
			if tcp.dns != nil {
				g.serveDNSServers(tcp.dns)
			}
		}
	}
	g.ledger.Seals(g.conf.Now(), lacking)
	g.secrets.Forget(rules)
	g.answered.Keep(rules)
	// The table is taken already; a CA a removal leaves behind is removed by the next start's first
	// table.
	for id, err := range g.cas.Take(authorities) {
		g.conf.Log.Error("egress remove a workspace's CA", "workspace", id, "err", err)
	}
	return nil
}

// tcpListeners are the TCP listeners at the table's address: the proxy's and the LLM listener's,
// and the transparent ones the gateway was configured with, nil when it was not.
type tcpListeners struct {
	proxy, llm, http, tls, tcp net.Listener
	dns                        *dnsServers
}

// close closes every listener of t.
func (t *tcpListeners) close() error {
	var err error
	for _, l := range []net.Listener{t.proxy, t.llm, t.http, t.tls, t.tcp} {
		if l != nil {
			err = errors.Join(err, l.Close())
		}
	}
	if t.dns != nil {
		err = errors.Join(err, t.dns.close())
	}
	return err
}

// listenTCP opens the proxy's, the LLM listener's and the configured transparent listeners at
// addr, or none of them.
func (g *Gateway) listenTCP(addr netip.Addr) (*tcpListeners, error) {
	t := &tcpListeners{}
	var err error
	if t.proxy, err = g.conf.Listen(addr); err != nil {
		return nil, fmt.Errorf("listen at %v: %w", addr, err)
	}
	if t.llm, err = g.conf.ListenLLM(addr); err != nil {
		_ = t.close()
		return nil, fmt.Errorf("listen for the LLM listener at %v: %w", addr, err)
	}
	if g.conf.HTTPPort != 0 {
		if t.http, err = g.conf.ListenTransparent(addr, g.conf.HTTPPort); err != nil {
			_ = t.close()
			return nil, fmt.Errorf("listen for transparent HTTP at %v: %w", addr, err)
		}
	}
	if g.conf.TLSPort != 0 {
		if t.tls, err = g.conf.ListenTransparent(addr, g.conf.TLSPort); err != nil {
			_ = t.close()
			return nil, fmt.Errorf("listen for transparent TLS at %v: %w", addr, err)
		}
	}
	if g.conf.TCPPort != 0 {
		if t.tcp, err = g.conf.ListenTransparent(addr, g.conf.TCPPort); err != nil {
			_ = t.close()
			return nil, fmt.Errorf("listen for transparent TCP at %v: %w", addr, err)
		}
	}
	if g.conf.DNSPort != 0 {
		if t.dns, err = g.listenDNS(addr); err != nil {
			_ = t.close()
			return nil, fmt.Errorf("listen for DNS at %v: %w", addr, err)
		}
	}
	return t, nil
}

// serveLLMListener serves the LLM listener on l, which is at where, until l is closed.
func (g *Gateway) serveLLMListener(l net.Listener, where string) {
	g.conns.Go(func() {
		// A listener closed by a move, by a table that drops it or by Close ends Serve; anything
		// else leaves the LLM listener closed, so it is logged.
		if err := g.llm.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			g.conf.Log.Error("egress llm listener stopped", "listen", where, "err", err)
		}
	})
}

// wantSockets returns the tag of each socket of rules's workspaces, by path, or refuses with
// ErrInvalid a socket at the control API's path, one whose directory holds one of Config.Private or
// one the gateway holds open with another tag.
// It is called with g.mu held.
func (g *Gateway) wantSockets(rules core.Rules) (map[string]socketTag, error) {
	want := map[string]socketTag{}
	for a := range rules.All() {
		if a.Socket == "" {
			continue
		}
		for _, t := range []socketTag{socketOf(a, false), socketOf(a, true)} {
			if t.path == "" {
				continue
			}
			if g.conf.ControlSocket != "" && t.path == filepath.Clean(g.conf.ControlSocket) {
				return nil, fmt.Errorf("%w: workspace %s: the socket %s is the control API's", ErrInvalid, a.ID, t.path)
			}
			held, err := g.privateIn(filepath.Dir(t.path))
			if err != nil {
				return nil, fmt.Errorf("look whether the directory of the socket %s of workspace %s holds a private one: %w", t.path, a.ID, err)
			}
			if held != "" {
				return nil, fmt.Errorf("%w: workspace %s: the directory of the socket %s holds %s, whose files are the gateway's alone", ErrInvalid, a.ID, t.path, held)
			}
			if s, ok := g.sockets[t.path]; ok && s.tag != t {
				return nil, fmt.Errorf("%w: workspace %s: the socket %s is workspace %s's in the table before, and a connection on it may still be open",
					ErrInvalid, a.ID, t.path, s.tag.workspace)
			}
			want[t.path] = t
		}
	}
	return want, nil
}

// privateIn returns the one of Config.Private that dir is or has below it, and "" when there is none.
// A caller puts a socket's directory into the workspace, and this finds its mistake: whoever may write
// beside the directory can put another in its place after. The directories are compared as files, so a
// link or a name in another case is found; one that does not exist holds nothing.
func (g *Gateway) privateIn(dir string) (string, error) {
	in, err := os.Stat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	for _, private := range g.conf.Private {
		at, err := filepath.Abs(private)
		if err == nil {
			at, err = filepath.EvalSymlinks(at)
		}
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		for {
			fi, err := os.Stat(at)
			if err != nil {
				return "", err
			}
			if os.SameFile(fi, in) {
				return private, nil
			}
			up := filepath.Dir(at)
			if up == at {
				break
			}
			at = up
		}
	}
	return "", nil
}

// openSockets opens each socket of want the gateway does not hold open, in the order of their
// paths, or none: on a failure it closes those it opened. It is called with g.mu held.
func (g *Gateway) openSockets(want map[string]socketTag) (map[string]openSocket, error) {
	opened := map[string]openSocket{}
	for _, path := range slices.Sorted(maps.Keys(want)) {
		t := want[path]
		if _, ok := g.sockets[path]; ok {
			continue
		}
		l, err := g.conf.ListenSocket(path)
		if err != nil {
			closeSockets(opened)
			return nil, fmt.Errorf("listen on the socket %s of workspace %s: %w", path, t.workspace, err)
		}
		opened[path] = openSocket{tag: t, l: l}
	}
	return opened, nil
}

// closeSockets closes each listener of s, which removes its socket.
func closeSockets(s map[string]openSocket) {
	for _, o := range s {
		_ = o.l.Close()
	}
}

// keys returns the private keys Config.Keys reads, logging each file it refused.
func (g *Gateway) keys() map[string]*ecdh.PrivateKey {
	if g.conf.Keys == nil {
		return nil
	}
	keys, errs := g.conf.Keys()
	for _, err := range errs {
		g.conf.Log.Error("egress refused a key", "err", err)
	}
	return keys
}

// Keys returns the public key of each private key the gateway reads, ordered by ID.
func (g *Gateway) Keys() []egressapi.Key {
	keys := g.keys()
	out := make([]egressapi.Key, 0, len(keys))
	for _, id := range slices.Sorted(maps.Keys(keys)) {
		out = append(out, egressapi.Key{ID: id, PublicKey: keys[id].PublicKey().Bytes()})
	}
	return out
}

// open returns the Opener of keys: a secret's value, and its client secret, opened with the key
// its KeyID names and the info of its own fields.
func open(keys map[string]*ecdh.PrivateKey) egressapi.Opener {
	return func(s egressapi.Secret) ([]byte, []byte, error) {
		k, ok := keys[s.KeyID]
		if !ok {
			return nil, nil, fmt.Errorf("the gateway holds no key %s, which the value is sealed to", s.KeyID)
		}
		f := s.Fields()
		info, err := f.Info(sealed.ValueLabel)
		if err != nil {
			return nil, nil, fmt.Errorf("the secret's fields have no info to open its value with: %w", err)
		}
		v, err := sealed.Open(k, info, s.Sealed)
		if err != nil {
			return nil, nil, errors.New("the sealed value does not open with the key and the secret's fields: it was sealed for another caller, secret, key or fields, or under the labels mvmd sealed with before sluice ADR 0004")
		}
		if s.OAuth == nil || s.OAuth.SealedClientSecret == "" {
			return v, nil, nil
		}
		info, err = f.Info(sealed.ClientSecretLabel)
		if err != nil {
			clear(v)
			return nil, nil, fmt.Errorf("the secret's fields have no info to open its client secret with: %w", err)
		}
		cs, err := sealed.Open(k, info, s.OAuth.SealedClientSecret)
		if err != nil {
			clear(v)
			return nil, nil, errors.New("the sealed client secret does not open with the key and the secret's fields")
		}
		return v, cs, nil
	}
}

// Authority returns the certificate of the workspace id's CA in PEM, and false when the table
// holds no such workspace or the workspace has no CA.
func (g *Gateway) Authority(id string) ([]byte, bool) {
	s := g.state.Load()
	if s == nil || s.authorities[id] == nil {
		return nil, false
	}
	return s.authorities[id].CertificatePEM(), true
}

// Health returns the gateway's release and instance, whether it holds a table, where it listens and
// how many workspaces the table holds. It waits for no table that is being set, so an answer that
// does not come is a gateway that hangs.
func (g *Gateway) Health() egressapi.Health {
	r := g.state.Load()
	if r == nil {
		return egressapi.Health{Version: g.conf.Version, Instance: g.conf.Instance}
	}
	return egressapi.Health{Version: g.conf.Version, Instance: g.conf.Instance, Revision: r.revision, Table: true, Listen: r.listen, Workspaces: r.Workspaces()}
}

// Close stops listening, removes the workspaces' sockets, ends every connection the gateway holds
// and waits for them.
func (g *Gateway) Close() error {
	g.mu.Lock()
	g.cancel()
	// Closing the LLM server closes the LLM listeners it serves, the sockets' among them.
	err := g.llm.Close()
	if g.tcp != nil {
		// The LLM server closed the LLM listener already, so its second close is not an error.
		_ = g.tcp.llm.Close()
		g.tcp.llm = nil
		err = errors.Join(err, g.tcp.close())
		g.tcp = nil
	}
	for path, s := range g.sockets {
		if s.tag.llm {
			// Serve may not have taken it yet, so the LLM server may not have closed it.
			_ = s.l.Close()
		} else {
			err = errors.Join(err, s.l.Close())
		}
		delete(g.sockets, path)
	}
	g.mu.Unlock()
	g.conns.Wait()
	g.logEveryLimited()
	return err
}

// acceptRetry is how long the gateway waits after an accept that failed before it accepts again.
const acceptRetry = 100 * time.Millisecond

// idleLLM is how long the LLM listener keeps a workspace's connection for its next request.
const idleLLM = 5 * time.Minute

// accept serves each connection l accepts with serve until l is closed.
func (g *Gateway) accept(l heldListener, serve func(*held)) {
	for {
		c, err := l.next()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			// Out of descriptors, or a connection reset before it was taken: the next may work.
			g.conf.Log.Error("egress accept", "listen", l.Addr().String(), "err", err)
			time.Sleep(acceptRetry)
			continue
		}
		g.conns.Go(func() { serve(c) })
	}
}
