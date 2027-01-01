// Package ca is a workspace's certificate authority: an ECDSA P-256 CA whose critical X.509 name
// constraints permit only the destinations it was made for, and the short-lived leaf certificates
// it issues for them (mvmd ADR 0081 item 13). Its key never leaves the gateway's process and the
// gateway's state directory.
package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/garamsh/sluice/internal/core"
)

const (
	// authorityLife is how long a CA is valid: longer than any Machine is expected to live, since
	// the guest trusts the one certificate it was given at its first boot.
	authorityLife = 10 * 365 * 24 * time.Hour
	// leafLife is how long a leaf is valid, and leafRenew how long before its end the CA issues
	// another in its place.
	leafLife  = 24 * time.Hour
	leafRenew = time.Hour
	// skew is how far before now a certificate's validity starts, for a guest whose clock is behind.
	skew = 5 * time.Minute
	// maxLeaves bounds the leaves a CA keeps; a wildcard admits any number of names.
	maxLeaves = 1024
)

// ErrNotCovered is a leaf asked for a name the CA was not made for.
var ErrNotCovered = errors.New("the name is not one the CA was made for")

// CA is one workspace's certificate authority.
type CA struct {
	hosts []core.Destination
	cert  *x509.Certificate
	key   *ecdsa.PrivateKey

	mu     sync.Mutex
	leaves map[string]*tls.Certificate
}

// New makes a CA for the workspace id that permits the names and addresses of hosts and no other: a
// host's name for an exact destination, the names below it for a wildcard, and an address for itself
// alone (sluice ADR 0037). hosts must not be empty, since
// a CA with no permitted name would be constrained by nothing.
func New(id string, hosts []core.Destination, now time.Time) (*CA, error) {
	if len(hosts) == 0 {
		return nil, errors.New("a CA permits at least one host")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := serialNumber()
	if err != nil {
		return nil, err
	}
	names, addresses := permitted(hosts)
	// A CA with no permitted name of one kind would be constrained in none of that kind: with no name,
	// one that no destination is, and with no address of a family, the whole family excluded.
	if len(names) == 0 {
		names = []string{noName}
	}
	tmpl := &x509.Certificate{
		SerialNumber:                serial,
		Subject:                     pkix.Name{CommonName: "sluice workspace " + id},
		NotBefore:                   now.Add(-skew),
		NotAfter:                    now.Add(authorityLife),
		KeyUsage:                    x509.KeyUsageCertSign,
		ExtKeyUsage:                 []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLenZero:              true,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         names,
		PermittedIPRanges:           addresses,
		ExcludedIPRanges:            excluded(addresses),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{hosts: slices.Clone(hosts), cert: cert, key: key, leaves: map[string]*tls.Certificate{}}, nil
}

// noName is the name a CA made for addresses alone permits: one under .invalid, which is no
// destination's (RFC 2606).
const noName = "sluice.invalid"

// permitted returns the name constraints of hosts: a name, which X.509 reads as the name and every
// name below it, for an exact destination, ".name", the names below it alone, for a wildcard, and the
// range of itself alone for an address.
func permitted(hosts []core.Destination) (names []string, addresses []*net.IPNet) {
	for _, h := range hosts {
		if a := h.Addr(); a.IsValid() {
			n := &net.IPNet{IP: a.AsSlice(), Mask: net.CIDRMask(a.BitLen(), a.BitLen())}
			if !slices.ContainsFunc(addresses, func(o *net.IPNet) bool { return o.IP.Equal(n.IP) }) {
				addresses = append(addresses, n)
			}
			continue
		}
		c := h.Name()
		if h.Wildcard() {
			c = "." + c
		}
		if !slices.Contains(names, c) {
			names = append(names, c)
		}
	}
	return names, addresses
}

// excluded returns every address of each family that addresses holds none of.
func excluded(addresses []*net.IPNet) []*net.IPNet {
	var out []*net.IPNet
	for _, family := range []*net.IPNet{
		{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)},
		{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
	} {
		if !slices.ContainsFunc(addresses, func(a *net.IPNet) bool { return len(a.IP) == len(family.IP) }) {
			out = append(out, family)
		}
	}
	return out
}

// Hosts returns the destinations the CA was made for.
func (c *CA) Hosts() []core.Destination { return slices.Clone(c.hosts) }

// Covers reports whether one of the destinations the CA was made for matches host and port.
func (c *CA) Covers(host string, port uint16) bool {
	return slices.ContainsFunc(c.hosts, func(d core.Destination) bool { return d.Matches(host, port) })
}

// CertificatePEM returns the CA's certificate in PEM.
func (c *CA) CertificatePEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.cert.Raw})
}

// Leaf returns a certificate for host on port, signed by the CA and valid for leafLife, with the
// CA's certificate after it. It returns the leaf it issued before for host while that one has more
// than leafRenew left, and ErrNotCovered for a host and port the CA was not made for.
func (c *CA) Leaf(host string, port uint16, now time.Time) (*tls.Certificate, error) {
	if !c.Covers(host, port) {
		return nil, ErrNotCovered
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if l, ok := c.leaves[host]; ok && now.Add(leafRenew).Before(l.Leaf.NotAfter) {
		return l, nil
	}
	l, err := c.issue(host, now)
	if err != nil {
		return nil, err
	}
	if len(c.leaves) >= maxLeaves {
		clear(c.leaves)
	}
	c.leaves[host] = l
	return l, nil
}

// Issue returns Leaf's certificate for host on port as the inside names it: its chain and its key.
func (c *CA) Issue(host string, port uint16, now time.Time) (core.Certificate, error) {
	l, err := c.Leaf(host, port, now)
	if err != nil {
		return core.Certificate{}, err
	}
	// issue made the leaf's key, an ECDSA key, which signs.
	return core.Certificate{Chain: l.Certificate, Key: l.PrivateKey.(crypto.Signer)}, nil
}

// issue signs a new leaf for host with a key of its own, which only this process holds.
func (c *CA) issue(host string, now time.Time) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := serialNumber()
	if err != nil {
		return nil, err
	}
	end := now.Add(leafLife)
	if c.cert.NotAfter.Before(end) {
		end = c.cert.NotAfter
	}
	var subject pkix.Name
	var names []string
	var addresses []net.IP
	if a, err := netip.ParseAddr(host); err == nil {
		// No subject: OpenSSL reads a common name as a DNS name when a certificate has none among
		// its alternative names, and holds an IPv4 address there to the CA's name constraints.
		addresses = []net.IP{a.Unmap().AsSlice()}
	} else {
		subject.CommonName, names = host, []string{host}
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      subject,
		DNSNames:     names,
		IPAddresses:  addresses,
		NotBefore:    now.Add(-skew),
		NotAfter:     end,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return nil, fmt.Errorf("sign a leaf for %s: %w", host, err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der, c.cert.Raw}, PrivateKey: key, Leaf: leaf}, nil
}

// serialNumber returns a random serial number of 127 bits, positive as RFC 5280 requires.
func serialNumber() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}
