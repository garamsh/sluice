package egressapi_test

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/egressapi"
)

func TestCheckHostService_TakesAPublicOrPrivateAddressWithItsPort(t *testing.T) {
	listen := netip.MustParseAddr("10.88.0.1")
	for _, s := range []string{"93.184.215.7:7443", "10.20.0.7:1", "192.168.1.10:65535", "100.64.0.1:443", "[fd12::7]:7443", "[2606:4700::7]:443", "[64:ff9b::a00:1]:443"} {
		at, err := egressapi.CheckHostService(s, listen)
		require.NoError(t, err, s)
		assert.Equal(t, netip.MustParseAddrPort(s), at, s)
	}
}

func TestCheckHostService_Refuses(t *testing.T) {
	for s, reason := range map[string]string{
		"0.0.0.0:443":               "is this network",
		"127.0.0.1:443":             "is loopback",
		"169.254.169.254:80":        "is link-local",
		"192.0.0.1:443":             "is IETF protocol assignments",
		"192.0.2.1:443":             "is documentation",
		"192.88.99.1:443":           "is 6to4 relay anycast",
		"198.18.0.1:443":            "is benchmarking",
		"198.51.100.1:443":          "is documentation",
		"203.0.113.1:443":           "is documentation",
		"224.0.0.1:443":             "is multicast",
		"255.255.255.255:443":       "is reserved or broadcast",
		"[::]:443":                  "is not a global unicast address",
		"[::1]:443":                 "is not a global unicast address",
		"[fe80::1]:443":             "is not a global unicast address",
		"[ff02::1]:443":             "is not a global unicast address",
		"[64:ff9b:1::1]:443":        "is not a global unicast address",
		"[2001::1]:443":             "is IETF protocol assignments, Teredo among them",
		"[2001:db8::1]:443":         "is documentation",
		"[2002::1]:443":             "is 6to4",
		"[3fff::1]:443":             "is documentation",
		"168.63.129.16:80":          "is a cloud's metadata or platform service",
		"100.100.100.200:80":        "is a cloud's metadata or platform service",
		"[fd00:ec2::254]:80":        "is a cloud's metadata or platform service",
		"[fd20:ce::254]:80":         "is a cloud's metadata or platform service",
		"[fd00:c1::a9fe:a9fe]:80":   "is a cloud's metadata or platform service",
		"[fd00:42::42]:80":          "is a cloud's metadata or platform service",
		"[fd00:a9fe:a9fe::1]:80":    "is a cloud's metadata or platform service",
		"[64:ff9b::7f00:1]:443":     "carries an IPv4 address",
		"10.88.0.1:443":             "is the gateway's listen address",
		"[::ffff:93.184.215.7]:443": "is not an IP address in its shortest form",
		"[fd12::7%eth0]:443":        "is not an IP address in its shortest form",
		"[fd12:0::7]:443":           "is not an IP address in its shortest form",
		"93.184.215.7:0":            "is not an IP address in its shortest form",
		"93.184.215.7":              "is not an IP address in its shortest form",
		"node.example.com:443":      "is not an IP address in its shortest form",
	} {
		at, err := egressapi.CheckHostService(s, netip.MustParseAddr("10.88.0.1"))
		assert.ErrorContains(t, err, reason, s)
		assert.Zero(t, at, s)
	}
}

func TestCheckHostService_SkipsTheListenAddressAloneWhenThereIsNone(t *testing.T) {
	_, err := egressapi.CheckHostService("10.88.0.1:443", netip.Addr{})
	assert.NoError(t, err)
	_, err = egressapi.CheckHostService("127.0.0.1:443", netip.Addr{})
	assert.Error(t, err)
}
