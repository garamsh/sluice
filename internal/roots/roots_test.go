package roots_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/internal/roots"
)

// authority is a root and the certificate for broker.garam.svc and 127.0.0.1 it signs.
type authority struct {
	root []byte // PEM
	leaf tls.Certificate
}

func newAuthority(t *testing.T) authority {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "broker"},
		DNSNames: []string{"broker.garam.svc"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	require.NoError(t, err)
	return authority{root: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		leaf: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}}
}

// handshake runs a TLS handshake of conf against a server at loopback that serves a's
// certificate.
func handshake(t *testing.T, conf *tls.Config, a authority) error {
	t.Helper()
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{a.leaf}, MinVersion: tls.VersionTLS12})
	require.NoError(t, err)
	defer func() { _ = l.Close() }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if c, err := l.Accept(); err == nil {
			_ = c.(*tls.Conn).Handshake()
			_ = c.Close()
		}
	}()
	c, err := tls.Dial("tcp", l.Addr().String(), conf)
	if err == nil {
		_ = c.Close()
	}
	<-done
	return err
}

func write(t *testing.T, path string, b []byte) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, b, 0o600))
}

func TestLoad_RefusesAFileItCannotReadOrThatHoldsNoPEM(t *testing.T) {
	dir := t.TempDir()
	_, err := roots.Load(filepath.Join(dir, "absent.pem"), slog.New(slog.DiscardHandler))
	assert.ErrorIs(t, err, os.ErrNotExist)
	empty := filepath.Join(dir, "empty.pem")
	write(t, empty, []byte("not a certificate"))
	_, err = roots.Load(empty, slog.New(slog.DiscardHandler))
	assert.ErrorContains(t, err, "holds no PEM certificate")
}

func TestFile_ANewHandshakeTrustsTheRootsTheFileHoldsThen(t *testing.T) {
	a, b := newAuthority(t), newAuthority(t)
	path := filepath.Join(t.TempDir(), "ca.pem")
	write(t, path, a.root)
	var logs bytes.Buffer
	f, err := roots.Load(path, slog.New(slog.NewTextHandler(&logs, nil)))
	require.NoError(t, err)
	conf := f.ClientConfig("broker.garam.svc")

	require.NoError(t, handshake(t, conf, a), "the root the file held at start")
	assert.Error(t, handshake(t, conf, b), "a root the file does not hold")

	write(t, path, b.root)
	require.NoError(t, handshake(t, conf, b), "the root the file holds after it changed")
	assert.Error(t, handshake(t, conf, a), "the root the file no longer holds")
	assert.Contains(t, logs.String(), "read the roots again")

	write(t, path, append(append([]byte{}, a.root...), b.root...))
	require.NoError(t, handshake(t, conf, a), "a bundle holding the next root beside the current one")
	require.NoError(t, handshake(t, conf, b))
}

func TestFile_KeepsTheRootsLastReadWhenTheFileCannotBeUsedAndWarnsOnce(t *testing.T) {
	a := newAuthority(t)
	path := filepath.Join(t.TempDir(), "ca.pem")
	write(t, path, a.root)
	var logs bytes.Buffer
	f, err := roots.Load(path, slog.New(slog.NewTextHandler(&logs, nil)))
	require.NoError(t, err)
	conf := f.ClientConfig("127.0.0.1")

	write(t, path, []byte("half written"))
	require.NoError(t, handshake(t, conf, a), "a file that holds no PEM keeps the roots last read")
	require.NoError(t, handshake(t, conf, a))
	assert.Equal(t, 1, strings.Count(logs.String(), "level=WARN"), "the same failure is logged once: %s", logs.String())
	assert.Contains(t, logs.String(), "no PEM certificate")

	require.NoError(t, os.Remove(path))
	require.NoError(t, handshake(t, conf, a), "a file that is gone keeps the roots last read")
	assert.Equal(t, 2, strings.Count(logs.String(), "level=WARN"), "another failure is logged: %s", logs.String())
}

func TestFile_RefusesAServerOfAnotherNameOrWithNoName(t *testing.T) {
	a := newAuthority(t)
	path := filepath.Join(t.TempDir(), "ca.pem")
	write(t, path, a.root)
	f, err := roots.Load(path, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	assert.ErrorContains(t, handshake(t, f.ClientConfig("other.garam.svc"), a), "other.garam.svc")
	assert.ErrorContains(t, handshake(t, f.ClientConfig(""), a), "no server name")
}

func TestFollow_TakesAFileThatHoldsNoCertificateAndVerifiesNothingUntilItDoes(t *testing.T) {
	a := newAuthority(t)
	path := filepath.Join(t.TempDir(), "ca.pem")
	f := roots.Follow(path, slog.New(slog.DiscardHandler))
	assert.Nil(t, f.Pool(), "no file")
	assert.ErrorIs(t, handshake(t, f.ClientConfig("127.0.0.1"), a), roots.ErrNone)

	require.NoError(t, os.WriteFile(path, nil, 0o600))
	assert.Nil(t, f.Pool(), "an empty file")
	require.NoError(t, os.WriteFile(path, []byte("no certificate"), 0o600))
	assert.Nil(t, f.Pool())

	require.NoError(t, os.WriteFile(path, a.root, 0o600))
	assert.NoError(t, handshake(t, f.ClientConfig("127.0.0.1"), a))
}
