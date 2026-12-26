//go:build !linux

package gateway

import (
	"errors"
	"net"
	"net/netip"
)

// DefaultOriginalDst reads no original destination on this OS, so each connection that needs one is
// refused.
func DefaultOriginalDst(net.Conn) (netip.AddrPort, error) {
	return netip.AddrPort{}, errors.ErrUnsupported
}
