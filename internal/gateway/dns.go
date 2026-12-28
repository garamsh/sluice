package gateway

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"

	"github.com/miekg/dns"

	"github.com/garamsh/sluice/internal/core"
)

// The DNS listener takes a workspace's UDP and TCP port 53 that the host's firewall sends to the
// gateway (sluice ADR 0007), so a program that asks a resolver of its own still reaches only names
// its workspace may. A query's workspace is its source address, as at the proxy listener. A name
// one of the workspace's hosts permits, on whatever port, is resolved by the host's resolver and
// answered with the addresses CheckAddress admits; any other name is answered REFUSED, and so is a
// permitted name that resolves only to addresses CheckAddress refuses. Only A and AAAA queries get
// addresses: another type of a permitted name is answered with no data.

const (
	// dnsTTL is the lifetime, in seconds, an answer gives its addresses: short, so a table's change
	// is felt soon.
	dnsTTL = 30
	// maxDNSAnswers bounds the addresses of one answer.
	maxDNSAnswers = 16
)

// dnsServers are the servers of the DNS listener at one address, and the sockets they serve.
type dnsServers struct {
	udp, tcp *dns.Server
	pc       net.PacketConn
	l        net.Listener
}

// close stops both servers and closes their sockets. Shutdown alone leaves a socket open when its
// server has not started yet, and that server would then serve it once started, so the sockets
// are closed whatever Shutdown says, and a server started later stops at once.
func (s *dnsServers) close() error {
	for _, srv := range []*dns.Server{s.udp, s.tcp} {
		_ = srv.Shutdown()
	}
	var err error
	if e := s.pc.Close(); e != nil && !errors.Is(e, net.ErrClosed) {
		err = errors.Join(err, e)
	}
	if e := s.l.Close(); e != nil && !errors.Is(e, net.ErrClosed) {
		err = errors.Join(err, e)
	}
	return err
}

// listenDNS opens the DNS listener's UDP and TCP sockets at addr, or neither.
func (g *Gateway) listenDNS(addr netip.Addr) (*dnsServers, error) {
	pc, err := g.conf.ListenDNSUDP(addr, g.conf.DNSPort)
	if err != nil {
		return nil, err
	}
	l, err := g.conf.ListenTransparent(addr, g.conf.DNSPort)
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	h := dns.HandlerFunc(g.serveDNS)
	return &dnsServers{
		udp: &dns.Server{PacketConn: pc, Handler: h},
		tcp: &dns.Server{Listener: heldListener{l, g, "dns", nil}, Handler: h},
		pc:  pc,
		l:   l,
	}, nil
}

// serveDNSServers serves s until it is shut down.
func (g *Gateway) serveDNSServers(s *dnsServers) {
	for _, srv := range []*dns.Server{s.udp, s.tcp} {
		g.conns.Go(func() {
			if err := srv.ActivateAndServe(); err != nil && g.ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
				g.conf.Log.Error("egress dns listener stopped", "err", err)
			}
		})
	}
}

// serveDNS answers one query.
func (g *Gateway) serveDNS(w dns.ResponseWriter, req *dns.Msg) {
	rec := record{source: addrOf(w.RemoteAddr()), via: "dns", method: "DNS"}
	reply := new(dns.Msg)
	reply.SetReply(req)
	reply.RecursionAvailable = true
	code, outcome, reason := g.answerDNS(req, reply, &rec)
	reply.Rcode = code
	if outcome == "limited" {
		g.limited(rec, reason)
	} else if reason != "" {
		g.conf.Log.Warn("egress refused", append(rec.attrs(), "outcome", outcome, "rcode", dns.RcodeToString[code], "reason", reason)...)
	} else {
		g.conf.Log.Info("egress dns", append(rec.attrs(), "outcome", outcome, "rcode", dns.RcodeToString[code])...)
	}
	if outcome != "limited" {
		g.metrics.Connection(rec.workspace, rec.via, outcome)
	}
	if _, udp := w.RemoteAddr().(*net.UDPAddr); udp {
		size := 512
		if opt := req.IsEdns0(); opt != nil {
			size = max(size, int(opt.UDPSize()))
		}
		reply.Truncate(size)
	}
	_ = w.WriteMsg(reply)
}

// answerDNS fills reply for req, and returns its response code, the outcome to count, answered,
// refused, limited or failed, and for a refused or limited one the reason, which no answer holds. It
// sets rec's workspace and host. A name the workspace's hosts do not hold that resolves to internal
// addresses alone is answered as one that does not exist.
func (g *Gateway) answerDNS(req, reply *dns.Msg, rec *record) (int, string, string) {
	if req.Opcode != dns.OpcodeQuery || len(req.Question) != 1 {
		return dns.RcodeFormatError, "failed", ""
	}
	q := req.Question[0]
	rec.host = strings.ToLower(strings.TrimSuffix(q.Name, "."))
	st := g.state.Load()
	if st == nil {
		return dns.RcodeRefused, "refused", "the gateway holds no table"
	}
	ws, reason, ok := st.workspaceOf(rec.source, nil)
	if !ok {
		return dns.RcodeRefused, "refused", reason
	}
	rec.workspace = ws.ID
	if q.Qclass != dns.ClassINET || !ws.PermitsName(rec.host) {
		return dns.RcodeRefused, "refused", "the name is not one of the workspace's hosts"
	}
	if q.Qtype != dns.TypeA && q.Qtype != dns.TypeAAAA {
		return dns.RcodeSuccess, "answered", ""
	}
	if g.lostHost() {
		return dns.RcodeServerFailure, "failed", ""
	}
	done, reason := g.holding.query(ws.ID, 1)
	if reason != "" {
		return dns.RcodeServerFailure, "limited", reason
	}
	defer done()
	ctx, cancel := context.WithTimeout(g.ctx, requestTimeout)
	defer cancel()
	addrs, err := g.conf.Resolve(ctx, rec.host)
	if err != nil || len(addrs) == 0 {
		var nx *net.DNSError
		if errors.As(err, &nx) && nx.IsNotFound {
			return dns.RcodeNameError, "answered", ""
		}
		return dns.RcodeServerFailure, "failed", ""
	}
	networks, err := g.networks(&st.Rules)
	if err != nil {
		return dns.RcodeServerFailure, "failed", ""
	}
	if ws.NamesHost(rec.host) && named(rec.host) {
		networks.FakeIP = g.conf.FakeIP
	}
	ports, admitted := ws.InternalPorts(rec.host), false
	refused := map[uint16][]netip.Addr{}
	var given []netip.Addr
	for _, a := range addrs {
		if !g.answers(a, networks, ws, rec.host, ports, refused) {
			continue
		}
		admitted = true
		a = a.Unmap()
		hdr := dns.RR_Header{Name: q.Name, Class: dns.ClassINET, Ttl: dnsTTL}
		switch {
		case a.Is4() && q.Qtype == dns.TypeA:
			hdr.Rrtype = dns.TypeA
			reply.Answer = append(reply.Answer, &dns.A{Hdr: hdr, A: a.AsSlice()})
		case a.Is6() && q.Qtype == dns.TypeAAAA:
			hdr.Rrtype = dns.TypeAAAA
			reply.Answer = append(reply.Answer, &dns.AAAA{Hdr: hdr, AAAA: a.AsSlice()})
		default:
			continue
		}
		given = append(given, a)
		if len(reply.Answer) == maxDNSAnswers {
			break
		}
	}
	if len(given) > 0 && ws.NamesHost(rec.host) {
		g.answered.Add(ws.ID, rec.host, given)
	}
	switch {
	case len(reply.Answer) > 0:
		return dns.RcodeSuccess, "answered", ""
	case !ws.NamesHost(rec.host) && !admitted:
		return dns.RcodeNameError, "refused", unnamedInside.reason
	case !hasFamily(addrs, q.Qtype), !ws.NamesHost(rec.host):
		// Addresses of the other family alone: no data, as a resolver answers.
		return dns.RcodeSuccess, "answered", ""
	}
	if len(refused) == 0 {
		return dns.RcodeRefused, "refused", insideOnly.reason
	}
	if !admitted {
		for port, as := range refused {
			g.ledger.Refuse(core.RefusedAddress{Workspace: ws.ID, Host: rec.host, Port: port}, as, g.conf.Now())
		}
	}
	return dns.RcodeRefused, "refused", notSet.reason
}

// answers reports whether the check admits a for name on some port: as a public address, or on one of
// ports, those name may lead ws inside on. It adds a to refused by each port it is not set for.
func (g *Gateway) answers(a netip.Addr, n core.Networks, ws core.Workspace, name string, ports []uint16, refused map[uint16][]netip.Addr) bool {
	if g.checkAddress(a, n, core.ReachPublic) == nil {
		return true
	}
	open := false
	for _, port := range ports {
		n.Set = ws.AddressesOf(name, port)
		switch err := g.checkAddress(a, n, core.ReachInternal); {
		case err == nil:
			open = true
		case errors.Is(err, core.ErrNotSet):
			refused[port] = append(refused[port], a)
		}
	}
	return open
}

// hasFamily reports whether addrs holds an address of the family qtype asks for.
func hasFamily(addrs []netip.Addr, qtype uint16) bool {
	for _, a := range addrs {
		if a.Unmap().Is4() == (qtype == dns.TypeA) {
			return true
		}
	}
	return false
}
