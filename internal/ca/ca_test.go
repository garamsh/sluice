package ca_test

import (
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/egressapi"
	"github.com/garamsh/sluice/internal/ca"
	"github.com/garamsh/sluice/internal/core"
)

func destinations(t *testing.T, hosts ...string) []core.Destination {
	var out []core.Destination
	for _, h := range hosts {
		d, err := egressapi.ParseDestination(h)
		require.NoError(t, err)
		out = append(out, core.NewDestination(d.Name(), d.Wildcard(), d.Port()))
	}
	return out
}

// roots returns a pool holding only the certificate c answers.
func roots(t *testing.T, c *ca.CA) *x509.CertPool {
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(c.CertificatePEM()))
	return pool
}

func TestCA_LeafVerifiesForTheHostItWasMadeFor(t *testing.T) {
	now := time.Now()
	c, err := ca.New("ws", destinations(t, "api.example.com", "*.github.com"), now)
	require.NoError(t, err)

	for _, host := range []string{"api.example.com", "objects.github.com"} {
		leaf, err := c.Leaf(host, 443, now)
		require.NoError(t, err)
		_, err = leaf.Leaf.Verify(x509.VerifyOptions{Roots: roots(t, c), DNSName: host, CurrentTime: now,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
		assert.NoError(t, err, host)
		assert.LessOrEqual(t, leaf.Leaf.NotAfter.Sub(now), 24*time.Hour, "a leaf is short-lived")
	}
}

func TestCA_LeafRefusesAHostItWasNotMadeFor(t *testing.T) {
	now := time.Now()
	c, err := ca.New("ws", destinations(t, "api.example.com", "*.github.com"), now)
	require.NoError(t, err)

	_, err = c.Leaf("api.example.com", 443, now)
	require.NoError(t, err, "control: the CA issues for a host it was made for")
	for _, tt := range []struct {
		host string
		port uint16
	}{{"evil.example.net", 443}, {"github.com", 443}, {"api.example.com", 8443}} {
		_, err := c.Leaf(tt.host, tt.port, now)
		assert.ErrorIs(t, err, ca.ErrNotCovered, "%s:%d", tt.host, tt.port)
	}
}

func TestCA_LeafIsCachedUntilItNearsItsEnd(t *testing.T) {
	now := time.Now()
	c, err := ca.New("ws", destinations(t, "api.example.com"), now)
	require.NoError(t, err)

	first, err := c.Leaf("api.example.com", 443, now)
	require.NoError(t, err)
	again, err := c.Leaf("api.example.com", 443, now.Add(time.Hour))
	require.NoError(t, err)
	assert.Equal(t, first.Leaf.SerialNumber, again.Leaf.SerialNumber, "a leaf with time left is used again")
	renewed, err := c.Leaf("api.example.com", 443, now.Add(23*time.Hour+30*time.Minute))
	require.NoError(t, err)
	assert.NotEqual(t, first.Leaf.SerialNumber, renewed.Leaf.SerialNumber, "a leaf near its end is replaced")
}

func TestCA_RefusesToBeMadeForNoHost(t *testing.T) {
	_, err := ca.New("ws", nil, time.Now())
	assert.Error(t, err, "a CA with no permitted name would be constrained by nothing")
}

func TestStore_KeepsACAAcrossARestartInAFileOnlyItsUserReads(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	now := time.Now()
	c, err := ca.New("ws", destinations(t, "api.example.com", "*.github.com:8443"), now)
	require.NoError(t, err)
	require.NoError(t, ca.NewStore(dir).Save("ws", c))

	di, err := os.Stat(dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), di.Mode().Perm(), "the state directory")
	fi, err := os.Stat(filepath.Join(dir, "ws.json"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm(), "the file holding the key")

	loaded, err := ca.NewStore(dir).LoadAll()
	require.NoError(t, err)
	require.Contains(t, loaded, "ws")
	again := loaded["ws"]
	assert.Equal(t, c.CertificatePEM(), again.CertificatePEM(), "the same certificate after a restart")
	assert.Equal(t, c.Hosts(), again.Hosts())
	leaf, err := again.Leaf("x.github.com", 8443, now)
	require.NoError(t, err, "the loaded CA signs with the key it was saved with")
	_, err = leaf.Leaf.Verify(x509.VerifyOptions{Roots: roots(t, c), DNSName: "x.github.com", CurrentTime: now})
	assert.NoError(t, err, "a leaf of the loaded CA verifies against the certificate the guest already trusts")
}

func TestStore_RemoveDeletesTheCA(t *testing.T) {
	dir := t.TempDir()
	s := ca.NewStore(dir)
	c, err := ca.New("ws", destinations(t, "api.example.com"), time.Now())
	require.NoError(t, err)
	require.NoError(t, s.Save("ws", c))
	loaded, err := s.LoadAll()
	require.NoError(t, err)
	require.Contains(t, loaded, "ws", "control: the store holds the CA before the removal")

	require.NoError(t, s.Remove("ws"))
	loaded, err = s.LoadAll()
	require.NoError(t, err)
	assert.Empty(t, loaded)
	assert.NoError(t, s.Remove("ws"), "removing a CA the store does not hold")
}

func TestStore_LoadAllRefusesAFileThatIsNotACA(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "ws.json"), []byte(`{"hosts":["api.example.com"]}`), 0o600))
	_, err := ca.NewStore(dir).LoadAll()
	assert.ErrorContains(t, err, "ws.json")
}

func TestStore_LoadAllOfNoDirectoryIsEmpty(t *testing.T) {
	loaded, err := ca.NewStore(filepath.Join(t.TempDir(), "absent")).LoadAll()
	require.NoError(t, err)
	assert.Empty(t, loaded)
}

func TestCA_CertificatePEMIsOneCertificate(t *testing.T) {
	c, err := ca.New("ws", destinations(t, "api.example.com"), time.Now())
	require.NoError(t, err)
	block, rest := pem.Decode(c.CertificatePEM())
	require.NotNil(t, block)
	assert.Equal(t, "CERTIFICATE", block.Type)
	assert.Empty(t, rest)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	assert.True(t, cert.IsCA)
	assert.True(t, cert.PermittedDNSDomainsCritical)
	assert.Equal(t, []string{"api.example.com"}, cert.PermittedDNSDomains)
}

func TestStore_MakesAndKeepsACAAsTheInsidesAuthorities(t *testing.T) {
	s := ca.NewStore(filepath.Join(t.TempDir(), "state"))
	now := time.Now()
	made, err := s.Make("ws", destinations(t, "api.example.com"), now)
	require.NoError(t, err)
	assert.True(t, made.Covers("api.example.com", 443))
	assert.False(t, made.Covers("other.example.com", 443), "the CA permits the hosts it was made with alone")

	kept, err := s.Kept()
	require.NoError(t, err)
	require.Contains(t, kept, "ws", "a CA made is kept before it is returned")
	assert.Equal(t, made.CertificatePEM(), kept["ws"].CertificatePEM())

	_, err = s.Make("empty", nil, now)
	assert.Error(t, err, "a CA permits at least one host")
	_, err = ca.NewStore(filepath.Join(t.TempDir(), "absent")).Kept()
	assert.NoError(t, err)
}

func TestCA_IssuesTheLeafAsTheInsideNamesIt(t *testing.T) {
	now := time.Now()
	c, err := ca.New("ws", destinations(t, "api.example.com"), now)
	require.NoError(t, err)
	cert, err := c.Issue("api.example.com", 443, now)
	require.NoError(t, err)
	require.Len(t, cert.Chain, 2, "the leaf, then the CA's certificate")
	leaf, err := x509.ParseCertificate(cert.Chain[0])
	require.NoError(t, err)
	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots(t, c), DNSName: "api.example.com", CurrentTime: now})
	require.NoError(t, err)
	assert.True(t, leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool }).Equal(cert.Key.Public()), "the key is the leaf's")

	_, err = c.Issue("other.example.com", 443, now)
	assert.ErrorIs(t, err, ca.ErrNotCovered)
}

func TestCA_IssuesALeafForAnAddressThatVerifiesForItAloneAndComesBackFromItsFile(t *testing.T) {
	at := netip.MustParseAddr("192.0.2.7")
	state := t.TempDir()
	hosts := []core.Destination{core.NewAddressDestination(at, 7443)}
	first := ca.NewStore(state)
	c, err := ca.New("ws", hosts, time.Now())
	require.NoError(t, err)
	require.NoError(t, first.Save("ws", c))

	all, err := ca.NewStore(state).LoadAll()
	require.NoError(t, err)
	again := all["ws"]
	require.NotNil(t, again)
	assert.Equal(t, c.CertificatePEM(), again.CertificatePEM())
	assert.True(t, again.Covers(at.String(), 7443))
	assert.False(t, again.Covers(at.String(), 443))
	leaf, err := again.Issue(at.String(), 7443, time.Now())
	require.NoError(t, err)
	parsed, err := x509.ParseCertificate(leaf.Chain[0])
	require.NoError(t, err)
	assert.Empty(t, parsed.DNSNames)
	assert.Empty(t, parsed.Subject.CommonName, "no common name holds the address")
	_, err = parsed.Verify(x509.VerifyOptions{Roots: roots(t, c), DNSName: at.String()})
	require.NoError(t, err)
	_, err = parsed.Verify(x509.VerifyOptions{Roots: roots(t, c), DNSName: "192.0.2.8"})
	assert.Error(t, err)
	_, err = again.Issue("192.0.2.8", 7443, time.Now())
	assert.Error(t, err)
}

// verifyWithOpenSSL connects Python's ssl module, which is OpenSSL's, to addr, and has it verify the
// server's certificate against the root in CA_PEM for SERVER_NAME.
const verifyWithOpenSSL = `
import os, socket, ssl, sys
context = ssl.create_default_context(cadata=os.environ["CA_PEM"])
with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=10) as raw:
    with context.wrap_socket(raw, server_hostname=os.environ["SERVER_NAME"]) as s:
        s.recv(1)
`

// OpenSSL reads a leaf otherwise than crypto/x509 does, and only in a handshake: a common name that
// looks like a DNS name is held to the CA's name constraints when no DNS name stands beside it.
func TestCA_LeafIsTakenByAnOpenSSLHandshake(t *testing.T) {
	for _, host := range []string{"api.example.com", "192.0.2.7", "2001:db8::7"} {
		t.Run(host, func(t *testing.T) {
			d, err := egressapi.ParseHost(net.JoinHostPort(host, "7443"))
			require.NoError(t, err)
			dest := core.NewDestination(d.Name(), false, d.Port())
			if d.Addr().IsValid() {
				dest = core.NewAddressDestination(d.Addr(), d.Port())
			}
			c, err := ca.New("ws", []core.Destination{dest}, time.Now())
			require.NoError(t, err)
			leaf, err := c.Leaf(host, 7443, time.Now())
			require.NoError(t, err)
			l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{*leaf}, MinVersion: tls.VersionTLS12})
			require.NoError(t, err)
			t.Cleanup(func() { _ = l.Close() })
			go func() {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				defer func() { _ = conn.Close() }()
				_, _ = conn.Write([]byte("."))
			}()

			cmd := exec.Command("python3", "-I", "-c", verifyWithOpenSSL, strconv.Itoa(l.Addr().(*net.TCPAddr).Port))
			cmd.Env = append(os.Environ(), "CA_PEM="+string(c.CertificatePEM()), "SERVER_NAME="+host)
			out, err := cmd.CombinedOutput()
			assert.NoError(t, err, string(out))
		})
	}
}
