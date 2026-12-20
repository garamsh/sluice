package core_test

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/garamsh/sluice/internal/core"
)

func TestCheckAddress(t *testing.T) {
	own := []netip.Addr{netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("2001:db8::7")}
	forbidden := []netip.Prefix{netip.MustParsePrefix("10.88.0.0/16"), netip.MustParsePrefix("fd00:88::/64")}
	tests := []struct {
		addr string
		ok   bool
	}{
		{"192.0.2.10", true},
		{"2001:db8::10", true},
		{"10.89.0.1", true},
		{"0.0.0.0", false},
		{"::", false},
		{"127.0.0.1", false},
		{"127.1.2.3", false},
		{"::1", false},
		{"::ffff:127.0.0.1", false},
		{"169.254.169.254", false},
		{"fe80::1", false},
		{"fe80::1%eth0", false},
		{"224.0.0.1", false},
		{"239.1.1.1", false},
		{"ff02::1", false},
		{"ff05::2", false},
		{"255.255.255.255", false},
		{"198.51.100.7", false},
		{"::ffff:198.51.100.7", false},
		{"2001:db8::7", false},
		{"10.88.0.5", false},
		{"::ffff:10.88.0.5", false},
		{"fd00:88::5", false},
	}
	for _, tt := range tests {
		t.Run(tt.addr, func(t *testing.T) {
			err := core.CheckAddress(netip.MustParseAddr(tt.addr), own, forbidden)
			assert.Equal(t, tt.ok, err == nil, "err: %v", err)
		})
	}
	assert.Error(t, core.CheckAddress(netip.Addr{}, nil, nil))
}
