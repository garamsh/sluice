package core

import (
	"crypto"
	"fmt"
	"time"
)

// Authority is one workspace's CA, as the inside and the listeners ask it (mvmd ADR 0081 item 13):
// whether it was made for a destination, the certificate the workspace trusts, in PEM, and a leaf
// for a destination it was made for.
type Authority interface {
	Covers(host string, port uint16) bool
	CertificatePEM() []byte
	Issue(host string, port uint16, now time.Time) (Certificate, error)
}

// Certificate is a leaf an Authority issued: its chain in DER, the leaf first and the CA's
// certificate after it, and the leaf's key, which only the gateway's process holds.
type Certificate struct {
	Chain [][]byte
	Key   crypto.Signer
}

// Authorities is the port of the workspaces' CAs and the place that keeps them. Kept returns every
// CA it keeps, by its workspace's id; Make makes a CA for the workspace that permits hosts alone and
// keeps it before it returns it; Remove drops the workspace's CA, and one it does not keep is no
// error.
type Authorities interface {
	Kept() (map[string]Authority, error)
	Make(workspace string, hosts []Destination, now time.Time) (Authority, error)
	Remove(workspace string) error
}

// CAs decides which workspace has a CA and for which destinations. A workspace keeps the CA it has
// for as long as the rules taken hold it, and rules that no longer hold it remove it. A workspace
// that has none gets one when rules first give it a destination a secret it binds is put in for,
// and the CA permits the intercepted destinations of those rules alone (#920, the decision on its
// plan's item 3). Until rules are first taken, the CAs are the ones the port keeps.
type CAs struct {
	port Authorities
	now  func() time.Time
	// held is the CA of each workspace of the rules taken last; nil until rules are first taken.
	held map[string]Authority
	// kept is what the port kept when For last read it, before rules were first taken.
	kept map[string]Authority
}

// NewCAs returns CAs that keep their CAs through port and make each at now's time.
func NewCAs(port Authorities, now func() time.Time) *CAs {
	return &CAs{port: port, now: now}
}

// For returns the CA of each workspace of rules: the one it has, else a new one for its
// intercepted destinations, kept before it is returned; a workspace with neither has none. It holds
// nothing new until Take is given what it returned, so rules that are not taken leave the CAs as
// they were. It is not called while another call of For or Take runs.
func (c *CAs) For(rules Rules) (map[string]Authority, error) {
	had := c.held
	if had == nil {
		var err error
		if had, err = c.port.Kept(); err != nil {
			return nil, fmt.Errorf("read the workspaces' CAs: %w", err)
		}
		c.kept = had
	}
	out := make(map[string]Authority)
	for w := range rules.All() {
		if a, ok := had[w.ID]; ok {
			out[w.ID] = a
			continue
		}
		if len(w.Intercepted) == 0 {
			continue
		}
		a, err := c.port.Make(w.ID, w.Intercepted, c.now())
		if err != nil {
			return nil, fmt.Errorf("make the CA of workspace %s: %w", w.ID, err)
		}
		out[w.ID] = a
	}
	return out, nil
}

// Take holds taken, what For returned for the rules that were taken, and removes each CA it held
// before, or the port kept when For read it, that taken does not hold. It returns the error of each
// removal that failed, by workspace; what such a removal leaves behind is removed when rules are
// first taken after a restart.
func (c *CAs) Take(taken map[string]Authority) map[string]error {
	had := c.held
	if had == nil {
		had = c.kept
	}
	c.held, c.kept = taken, nil
	var failed map[string]error
	for id := range had {
		if taken[id] != nil {
			continue
		}
		if err := c.port.Remove(id); err != nil {
			if failed == nil {
				failed = map[string]error{}
			}
			failed[id] = err
		}
	}
	return failed
}
