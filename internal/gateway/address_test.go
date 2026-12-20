package gateway_test

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/internal/gateway"
)

func TestDefaultDial_RefusesLoopback(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	accepted := make(chan struct{}, 2)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- struct{}{}
			_ = c.Close()
		}
	}()
	to := netip.MustParseAddrPort(l.Addr().String())

	c, err := net.Dial("tcp", to.String())
	require.NoError(t, err, "control: the listener takes a plain connection")
	_ = c.Close()
	<-accepted

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = gateway.DefaultDial(ctx, to)
	require.Error(t, err)
	_, err = gateway.DefaultDial(ctx, netip.AddrPortFrom(netip.MustParseAddr("::ffff:127.0.0.1"), to.Port()))
	require.Error(t, err)
	select {
	case <-accepted:
		t.Fatal("DefaultDial reached a loopback listener")
	case <-time.After(100 * time.Millisecond):
	}
}

// 192.0.2.1 (TEST-NET-1) is on no interface of the machine the test runs on.
func TestListenFreebind_BindsAnAddressNoInterfaceHolds(t *testing.T) {
	absent := netip.MustParseAddr("192.0.2.1")
	_, err := net.Listen("tcp4", netip.AddrPortFrom(absent, 0).String())
	require.Error(t, err, "control: a plain listen at an address no interface holds fails")

	l, err := gateway.ListenFreebind(netip.AddrPortFrom(absent, 0))
	require.NoError(t, err)
	assert.Equal(t, absent.String(), netip.MustParseAddrPort(l.Addr().String()).Addr().String())
	require.NoError(t, l.Close())
}
