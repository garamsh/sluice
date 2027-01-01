// Package roots keeps the TLS roots a PEM file names current while the gateway runs. A caller that
// re-issues its certificate, as garam's connector does at each start and before two thirds of its
// lifetime pass (garam operator ADR 0122), puts the next root in the file before it serves with
// it, and on a cluster the file is a mounted ConfigMap that kubelet replaces. So a handshake reads
// the file again and verifies the peer with what it holds then, and a connection already open is
// left as it is.
package roots

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
)

// File is the roots a PEM file holds, read again at each handshake of a client that verifies with
// it. A read that fails, or a file that holds no PEM certificate, leaves the roots it last read in
// place and is logged once until the file changes again.
type File struct {
	path string
	log  *slog.Logger

	mu     sync.Mutex
	pem    []byte
	pool   *x509.CertPool
	warned string
}

// Load reads the roots at path, and refuses a file that cannot be read or holds no PEM
// certificate. log receives the warnings of a later read that fails.
func Load(path string, log *slog.Logger) (*File, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("%s holds no PEM certificate", path)
	}
	return &File{path: path, log: log, pem: b, pool: pool}, nil
}

// ErrNone is the error of a handshake that verifies with a File no roots were read from yet.
var ErrNone = errors.New("no roots were read from the file")

// Follow returns the roots at path as Load does, but takes a file that cannot be read or holds no
// PEM certificate: until a read finds one, Pool returns nil and ClientConfig's handshakes fail with
// ErrNone.
func Follow(path string, log *slog.Logger) *File {
	f := &File{path: path, log: log}
	f.Pool()
	return f
}

// Pool returns the roots the file holds now: it reads the file again, and keeps the roots it last
// read when the read fails or what it holds has no PEM certificate. It returns nil when it has read
// none.
func (f *File) Pool() *x509.CertPool {
	b, err := os.ReadFile(f.path)
	f.mu.Lock()
	defer f.mu.Unlock()
	if err == nil && f.pool != nil && bytes.Equal(b, f.pem) {
		f.warned = ""
		return f.pool
	}
	if err == nil {
		pool := x509.NewCertPool()
		if pool.AppendCertsFromPEM(b) {
			f.pem, f.pool, f.warned = b, pool, ""
			f.log.Info("read the roots again", "file", f.path)
			return f.pool
		}
		err = errors.New("it holds no PEM certificate")
	}
	if msg := err.Error(); msg != f.warned {
		f.warned = msg
		if f.pool == nil {
			f.log.Warn("no roots are read: the roots file cannot be used", "file", f.path, "err", err)
		} else {
			f.log.Warn("kept the roots last read: the roots file cannot be used", "file", f.path, "err", err)
		}
	}
	return f.pool
}

// ClientConfig returns a TLS client configuration for a server named serverName, a DNS name or an
// IP address, that verifies the server's certificate chain against Pool and its names against
// serverName at each handshake, a resumed one included. Go's own verification reads RootCAs once,
// from the configuration a connection starts with, so it is turned off and VerifyConnection does
// the same checks, as crypto/tls documents for custom verification. serverName is held here, not
// read from the handshake, since a client sends no server name for an IP address; so a client
// given this configuration connects to that server alone.
func (f *File) ClientConfig(serverName string) *tls.Config {
	return &tls.Config{
		ServerName:         serverName,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // VerifyConnection verifies the chain and the name.
		VerifyConnection: func(cs tls.ConnectionState) error {
			if serverName == "" {
				return errors.New("no server name to verify the certificate against")
			}
			if len(cs.PeerCertificates) == 0 {
				return errors.New("the server sent no certificate")
			}
			// x509 takes nil Roots as the host's, which a File never stands for.
			pool := f.Pool()
			if pool == nil {
				return ErrNone
			}
			opts := x509.VerifyOptions{DNSName: serverName, Roots: pool, Intermediates: x509.NewCertPool()}
			for _, c := range cs.PeerCertificates[1:] {
				opts.Intermediates.AddCert(c)
			}
			if _, err := cs.PeerCertificates[0].Verify(opts); err != nil {
				return &tls.CertificateVerificationError{UnverifiedCertificates: cs.PeerCertificates, Err: err}
			}
			return nil
		},
	}
}
