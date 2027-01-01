package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/egressapi"
	"github.com/garamsh/sluice/sealed"
)

// ownPrivateAddress returns an IPv4 address of this host that a table's hostServices may open, which
// is the one kind of destination a test can serve to a gateway that runs as a process.
func ownPrivateAddress(t *testing.T) netip.Addr {
	addrs, err := net.InterfaceAddrs()
	require.NoError(t, err)
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && p.Addr().IsPrivate() {
			return p.Addr()
		}
	}
	require.FailNow(t, "the host has no private IPv4 address")
	return netip.Addr{}
}

// ownCA serves TLS at each of n ports of addr with a certificate for addr that a CA of its own signs,
// and returns the ports and the CA in PEM.
func ownCA(t *testing.T, addr netip.Addr, n int) ([]netip.AddrPort, []byte) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "own"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	require.NoError(t, err)
	ca, err = x509.ParseCertificate(caDER)
	require.NoError(t, err)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), IPAddresses: []net.IP{addr.AsSlice()},
		NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, key)
	require.NoError(t, err)
	conf := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
	var at []netip.AddrPort
	for range n {
		l, err := tls.Listen("tcp", netip.AddrPortFrom(addr, 0).String(), conf)
		require.NoError(t, err)
		t.Cleanup(func() { _ = l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					defer func() { _ = c.Close() }()
					_, _ = io.Copy(io.Discard, c)
				}()
			}
		}()
		at = append(at, netip.MustParseAddrPort(l.Addr().String()))
	}
	return at, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
}

func TestProduct_ADestinationsCAFileReachesTheGatewayThatRuns(t *testing.T) {
	at, root := ownCA(t, ownPrivateAddress(t), 2)
	named, other := at[0].String(), at[1].String()
	p := newProduct(t)
	file := filepath.Join(p.dir, "ca.pem")
	require.NoError(t, os.WriteFile(file, root, 0o600))
	p.start("v1", "--destination-ca-file", named+"="+file)

	keys, err := p.client.Keys(t.Context())
	require.NoError(t, err)
	ref := egressapi.SecretRef{Caller: "body", Name: "node"}
	s := egressapi.Secret{SecretRef: ref, Hosts: []string{named, other}, KeyID: keys[0].ID}
	info, err := s.Fields().Info(sealed.ValueLabel)
	require.NoError(t, err)
	s.Sealed, err = sealed.Seal(keys[0].PublicKey, info, []byte("the-value"))
	require.NoError(t, err)
	w := p.box("tools", named, other)
	w.Internal = []string{named, other}
	w.Bindings = []egressapi.Binding{{Placeholder: "PLACEHOLDER_node", Secret: ref}}
	require.NoError(t, p.client.SetTable(t.Context(), egressapi.Table{HostServices: []string{named, other},
		Workspaces: []egressapi.Workspace{w}, Secrets: []egressapi.Secret{s}}))

	// The gateway verifies the destination's certificate before it answers a CONNECT.
	connect := func(to string) int {
		c, err := net.Dial("unix", w.Socket)
		require.NoError(t, err)
		defer func() { _ = c.Close() }()
		require.NoError(t, c.SetDeadline(time.Now().Add(10*time.Second)))
		_, err = io.WriteString(c, "CONNECT "+to+" HTTP/1.1\r\nHost: "+to+"\r\n\r\n")
		require.NoError(t, err)
		resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
		require.NoError(t, err)
		return resp.StatusCode
	}
	assert.Equal(t, http.StatusOK, connect(named))
	assert.Equal(t, http.StatusBadGateway, connect(other), "control: the host's roots do not hold the CA")
}
