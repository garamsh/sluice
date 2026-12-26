package gateway

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

// soOriginalDst is SO_ORIGINAL_DST of linux/netfilter_ipv4.h: the destination a connection had
// before the host's firewall redirected it.
const soOriginalDst = 80

// DefaultOriginalDst returns the IPv4 address and port c was going to before the host's firewall
// redirected it to this host, or its own local address when nothing did, as the kernel keeps it
// (SO_ORIGINAL_DST). The redirect is one of the network namespace the gateway runs in.
func DefaultOriginalDst(c net.Conn) (netip.AddrPort, error) {
	t, ok := c.(*net.TCPConn)
	if !ok {
		return netip.AddrPort{}, errors.New("the connection is not TCP")
	}
	raw, err := t.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("read the original destination: %w", err)
	}
	// The option answers a sockaddr_in, 16 bytes; the standard library reads them as the first 16 of
	// an ipv6_mreq: the family, the port and the address, the last two in network order.
	var m *syscall.IPv6Mreq
	var serr error
	if err := raw.Control(func(fd uintptr) { m, serr = syscall.GetsockoptIPv6Mreq(int(fd), syscall.SOL_IP, soOriginalDst) }); err != nil {
		return netip.AddrPort{}, fmt.Errorf("read the original destination: %w", err)
	}
	if serr != nil {
		return netip.AddrPort{}, fmt.Errorf("read the original destination: %w", serr)
	}
	b := m.Multiaddr
	if binary.NativeEndian.Uint16(b[:2]) != syscall.AF_INET {
		return netip.AddrPort{}, errors.New("the original destination is not IPv4")
	}
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[4:8])), binary.BigEndian.Uint16(b[2:4])), nil
}
