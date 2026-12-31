package gateway

import (
	"fmt"
	"net/netip"
	"slices"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// routeTable asks the kernel for its routes. It is a variable for the tests.
var routeTable = syscall.NetlinkRIB

// routedBeside returns the IPv6 networks beside the host that a route names: one with no gateway,
// which the kernel made for an interface or a router's word did, in any table (sluice ADR 0032). One
// to a single address names no network.
func routedBeside() ([]netip.Prefix, error) {
	rib, err := routeTable(unix.RTM_GETROUTE, unix.AF_INET6)
	if err != nil {
		return nil, fmt.Errorf("read the host's routes: %w", err)
	}
	messages, err := syscall.ParseNetlinkMessage(rib)
	if err != nil {
		return nil, fmt.Errorf("read the host's routes: %w", err)
	}
	var beside []netip.Prefix
	for _, m := range messages {
		if m.Header.Type != unix.RTM_NEWROUTE || len(m.Data) < unix.SizeofRtMsg {
			continue
		}
		route := (*unix.RtMsg)(unsafe.Pointer(&m.Data[0]))
		// A kernel without IPv6 answers with the routes of other families.
		if route.Family != unix.AF_INET6 || route.Type != unix.RTN_UNICAST ||
			route.Dst_len == 128 || route.Protocol != unix.RTPROT_KERNEL && route.Protocol != unix.RTPROT_RA {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(&m)
		if err != nil {
			return nil, fmt.Errorf("read a route of the host's: %w", err)
		}
		// A route to every address names none.
		to, direct := netip.IPv6Unspecified(), true
		for _, a := range attrs {
			switch a.Attr.Type {
			case unix.RTA_DST:
				to, _ = netip.AddrFromSlice(a.Value)
			case unix.RTA_GATEWAY, unix.RTA_MULTIPATH: // Each of several ways has a gateway in IPv6.
				direct = false
			}
		}
		network := netip.PrefixFrom(to, int(route.Dst_len))
		if !network.IsValid() {
			return nil, fmt.Errorf("read a route of the host's: %d bits of %v are no network", route.Dst_len, to)
		}
		if direct {
			beside = append(beside, network)
		}
	}
	slices.SortFunc(beside, netip.Prefix.Compare)
	return slices.Compact(beside), nil
}
