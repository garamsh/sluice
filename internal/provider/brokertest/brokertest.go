// Package brokertest is a fake token broker for tests: a sluice.token.v1.TokenBroker served at a
// Unix socket, or over TLS at a TCP address, that records what it is asked and answers as told.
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
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/garamsh/sluice/tokenapi/tokenv1"
)

// Marker begins every token Default issues, so a test can look for one in a log or an answer.
const Marker = "BROKERTOKEN-"

// Server is the fake broker. Answer, when set, answers the n-th call, counted from 1; Default
// answers otherwise.
type Server struct {
	tokenv1.UnimplementedTokenBrokerServer
	Answer func(n int, req *tokenv1.IssueTokenRequest) (*tokenv1.IssueTokenResponse, error)

	mu       sync.Mutex
	requests []*tokenv1.IssueTokenRequest
	auth     []string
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
	n, answer := len(s.requests), s.Answer
	s.mu.Unlock()
	if answer != nil {
		return answer(n, req)
	}
	return Default(n), nil
}

// Requests returns what the broker was asked, in order.
func (s *Server) Requests() []*tokenv1.IssueTokenRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*tokenv1.IssueTokenRequest(nil), s.requests...)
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
	serve(t, grpc.NewServer(), s, l)
	return "unix://" + path
}

// ServeTLS serves s over TLS at a TCP address of loopback, with a certificate for 127.0.0.1 that a
// root of its own signs, and returns its target, dns:///127.0.0.1:<port>, and a file holding the
// root in PEM.
func ServeTLS(t testing.TB, s *Server) (target, caFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "broker"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	caFile = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	creds := credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12})
	serve(t, grpc.NewServer(grpc.Creds(creds)), s, l)
	return "dns:///" + netip.MustParseAddrPort(l.Addr().String()).String(), caFile
}

func serve(t testing.TB, srv *grpc.Server, s *Server, l net.Listener) {
	tokenv1.RegisterTokenBrokerServer(srv, s)
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(srv.Stop)
}
