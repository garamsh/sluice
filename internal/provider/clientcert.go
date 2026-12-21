package provider

import (
	"crypto/tls"
	"errors"
	"log/slog"
	"sync"
)

// clientPair is a client certificate and its key in two PEM files, read again at each handshake, so
// a rotated X.509-SVID is shown on the next connection with no restart (sluice ADR 0016).
type clientPair struct {
	certFile, keyFile string
	log               *slog.Logger

	mu     sync.Mutex
	warned string
}

// certificate returns the pair the files hold now. A pair that cannot be read or does not match
// fails the handshake, and is logged once until the failure changes, by its files and never by
// what they hold.
func (p *clientPair) certificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	c, err := tls.LoadX509KeyPair(p.certFile, p.keyFile)
	p.mu.Lock()
	defer p.mu.Unlock()
	if err == nil {
		p.warned = ""
		return &c, nil
	}
	const msg = "the token broker's client certificate and key cannot be used"
	if err.Error() != p.warned {
		p.warned = err.Error()
		p.log.Warn(msg, "cert", p.certFile, "key", p.keyFile, "err", err)
	}
	return nil, errors.New(msg)
}
