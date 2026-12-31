// Package brokertest is a fake token broker for tests: a sluice.token.v1.TokenBroker served at a
// Unix socket, or over TLS at a TCP address, that records what it is asked, and the SPIFFE ID of the
// client certificate it was asked on, and answers as told.
package brokertest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/garamsh/sluice/tokenapi/tokenv1"
)

// Marker begins every token Default issues, so a test can look for one in a log or an answer.
const Marker = "BROKERTOKEN-"

// Server is the fake broker. Answer, when set, answers the n-th call, counted from 1; Default
// answers otherwise. Discards, when set before it is served, serves each DiscardTokens stream;
// otherwise the broker lacks the method. Options are added to the server's, after a keepalive
// policy that lets a client ping as often as token.proto asks of a broker.
type Server struct {
	tokenv1.UnimplementedTokenBrokerServer
	Answer   func(n int, req *tokenv1.IssueTokenRequest) (*tokenv1.IssueTokenResponse, error)
	Discards func(tokenv1.TokenBroker_DiscardTokensServer) error
	Options  []grpc.ServerOption

	mu       sync.Mutex
	requests []*tokenv1.IssueTokenRequest
	auth     []string
	devices  []string
}

// Default issues Marker and n, for api.github.com, in Authorization as a bearer token, expiring
// in an hour.
func Default(n int) *tokenv1.IssueTokenResponse {
	return &tokenv1.IssueTokenResponse{AccessToken: fmt.Sprintf("%s%d", Marker, n), ExpiresAt: timestamppb.New(time.Now().Add(time.Hour)),
		Hosts: []string{"api.github.com"}, Header: &tokenv1.Header{Name: "Authorization", Scheme: "Bearer"}}
}

// IssueToken records req and its authorization metadata, and answers it.
func (s *Server) IssueToken(ctx context.Context, req *tokenv1.IssueTokenRequest) (*tokenv1.IssueTokenResponse, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	s.mu.Lock()
	s.requests = append(s.requests, req)
	s.auth = append(s.auth, md.Get("authorization")...)
	if len(md.Get("authorization")) == 0 {
		s.auth = append(s.auth, "")
	}
	s.devices = append(s.devices, deviceOf(ctx))
	n, answer := len(s.requests), s.Answer
	s.mu.Unlock()
	if answer != nil {
		return answer(n, req)
	}
	return Default(n), nil
}

// DiscardTokens serves stream with Discards, or answers as a broker without the method.
func (s *Server) DiscardTokens(stream tokenv1.TokenBroker_DiscardTokensServer) error {
	if s.Discards == nil {
		return s.UnimplementedTokenBrokerServer.DiscardTokens(stream)
	}
	return s.Discards(stream)
}

// Requests returns what the broker was asked, in order.
func (s *Server) Requests() []*tokenv1.IssueTokenRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*tokenv1.IssueTokenRequest(nil), s.requests...)
}

// Devices returns the SPIFFE ID of the client certificate each call came in on, "" for a call
// with none.
func (s *Server) Devices() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.devices...)
}

// deviceOf returns the spiffe:// URI of the client certificate of the call ctx is of, or "".
func deviceOf(ctx context.Context) string {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return ""
	}
	info, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(info.State.PeerCertificates) == 0 {
		return ""
	}
	for _, u := range info.State.PeerCertificates[0].URIs {
		if u.Scheme == "spiffe" {
			return u.String()
		}
	}
	return ""
}

// Auth returns the authorization metadata of each call, "" for a call that sent none.
func (s *Server) Auth() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.auth...)
}

// ServeUnix serves s at a Unix socket in a directory of t's and returns its target,
// unix:///<path>.
func ServeUnix(t testing.TB, s *Server) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "broker")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "broker.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	serve(t, s, l)
	return "unix://" + path
}

// ServeTLS serves s over TLS at a TCP address of loopback, with a certificate for 127.0.0.1 that a
// root of its own signs, and returns its target, dns:///127.0.0.1:<port>, and a file holding the
// root in PEM.
func ServeTLS(t testing.TB, s *Server) (target, caFile string) {
	t.Helper()
	b := ServeRotatingTLS(t, s)
	caFile = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, b.Root, 0o600); err != nil {
		t.Fatal(err)
	}
	return b.Target, caFile
}

// RotatingTLS is a broker served over TLS whose certificate Rotate replaces, as a connector that
// re-issues its own does at each start.
type RotatingTLS struct {
	// Target is dns:///127.0.0.1:<port>.
	Target string
	// Root is the PEM of the root that signs the certificate served now.
	Root []byte

	cert  atomic.Pointer[tls.Certificate]
	mu    sync.Mutex
	conns []net.Conn
}

// ServeRotatingTLS serves s over TLS at a TCP address of loopback with a certificate for 127.0.0.1
// that a root of its own signs.
func ServeRotatingTLS(t testing.TB, s *Server) *RotatingTLS {
	t.Helper()
	return ServeRotatingMTLS(t, s, nil)
}

// ServeRotatingMTLS is ServeRotatingTLS that, when clients is not nil, refuses a connection whose
// client certificate does not chain to clients, as a broker that knows its devices by their
// X.509-SVIDs does.
func ServeRotatingMTLS(t testing.TB, s *Server, clients *x509.CertPool) *RotatingTLS {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b := &RotatingTLS{Target: "dns:///" + netip.MustParseAddrPort(l.Addr().String()).String()}
	b.Rotate(t)
	conf := &tls.Config{MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return b.cert.Load(), nil }}
	if clients != nil {
		conf.ClientAuth, conf.ClientCAs = tls.RequireAndVerifyClientCert, clients
	}
	creds := credentials.NewTLS(conf)
	serve(t, s, &tracked{Listener: l, b: b}, grpc.Creds(creds))
	return b
}

// Rotate serves a certificate a new root signs from the next handshake on, sets Root to that root
// and closes the connections open, so a client connects again.
func (b *RotatingTLS) Rotate(t testing.TB) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "broker"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	b.cert.Store(&tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key})
	b.Root = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	b.Drop()
}

// Drop closes the connections open, so a client connects again with a new handshake.
func (b *RotatingTLS) Drop() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, c := range b.conns {
		_ = c.Close()
	}
	b.conns = nil
}

// tracked is a listener that keeps what it accepts for RotatingTLS.Drop.
type tracked struct {
	net.Listener
	b *RotatingTLS
}

func (l *tracked) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.b.mu.Lock()
		l.b.conns = append(l.b.conns, c)
		l.b.mu.Unlock()
	}
	return c, err
}

func serve(t testing.TB, s *Server, l net.Listener, opts ...grpc.ServerOption) {
	opts = append(opts, grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 20 * time.Second}))
	srv := grpc.NewServer(append(opts, s.Options...)...)
	tokenv1.RegisterTokenBrokerServer(srv, s)
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(srv.Stop)
}

// TrustDomain is a SPIFFE trust domain's CA, which signs X.509-SVIDs.
type TrustDomain struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// NewTrustDomain makes a trust domain's CA.
func NewTrustDomain(t testing.TB) *TrustDomain {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "trust domain"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &TrustDomain{cert: cert, key: key}
}

// Pool returns a pool of the CA alone.
func (d *TrustDomain) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(d.cert)
	return p
}

// WriteSVID writes an X.509-SVID of id, a spiffe:// URI, and its key to certFile and keyFile in
// PEM, replacing what they held.
func (d *TrustDomain) WriteSVID(t testing.TB, id, certFile, keyFile string) {
	t.Helper()
	u, err := url.Parse(id)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), URIs: []*url.URL{u},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, d.cert, &key.PublicKey, d.key)
	if err != nil {
		t.Fatal(err)
	}
	p8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8}), 0o600); err != nil {
		t.Fatal(err)
	}
}
