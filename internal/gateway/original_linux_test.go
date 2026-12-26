package gateway_test

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/internal/gateway"
)

// inNamespace is set in the process a test runs itself as, in namespaces of its own.
const inNamespace = "SLUICE_TEST_IN_NAMESPACE"

// redirectRequired, set to 1, makes the test fail where it would be skipped, as CI sets it so that its
// pass says the test ran.
const redirectRequired = "SLUICE_TEST_REDIRECT_REQUIRED"

// redirects are the network of that process: a public address on the loopback interface, whose port
// 5432 the firewall redirects to 9000, as a host's firewall redirects a workspace's connections.
const redirects = `set -e
ip link set lo up
ip addr add 93.184.215.14/32 dev lo
nft add table ip t
nft add chain ip t out '{ type nat hook output priority -100; }'
nft add rule ip t out tcp dport 5432 redirect to :9000`

// inNamespaces reports whether t runs in a user and a network namespace of its own, which need no
// root. In the process that does not, it runs t in another that does, and fails when that one fails,
// or skips t where the host does not let setup, shell commands, run in such namespaces.
func inNamespaces(t *testing.T, setup string) bool {
	t.Helper()
	if os.Getenv(inNamespace) != "" {
		return true
	}
	skip := t.Skipf
	if os.Getenv(redirectRequired) == "1" {
		skip = t.Fatalf
	}
	for _, tool := range []string{"ip", "nft"} {
		if _, err := exec.LookPath(tool); err != nil {
			skip("the host has no %s: %v", tool, err)
		}
	}
	spawn := func(name string, args ...string) *exec.Cmd {
		cmd := exec.CommandContext(t.Context(), name, args...)
		cmd.Env = append(os.Environ(), inNamespace+"=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
			GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}}}
		return cmd
	}
	if out, err := spawn("sh", "-c", setup).CombinedOutput(); err != nil {
		skip("the host lets no user redirect in a namespace of its own: %v: %s", err, out)
	}
	out, err := spawn(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v").CombinedOutput()
	require.NoError(t, err, "%s", out)
	require.Contains(t, string(out), "--- PASS: "+t.Name(), "the test ran in its namespace")
	return false
}

// The kernel, and not a fake, answers where a redirected connection was going.
func TestDefaultOriginalDst_IsWhereTheFirewallRedirectedTheConnectionFrom(t *testing.T) {
	if !inNamespaces(t, redirects) {
		return
	}
	out, err := exec.CommandContext(t.Context(), "sh", "-c", redirects).CombinedOutput()
	require.NoError(t, err, "%s", out)
	l, err := net.Listen("tcp4", "0.0.0.0:9000")
	require.NoError(t, err)
	defer func() { _ = l.Close() }()
	for to, want := range map[string]string{
		"93.184.215.14:5432": "93.184.215.14:5432",
		"93.184.215.14:9000": "93.184.215.14:9000", // redirected by nothing: its own address
	} {
		c, err := net.DialTimeout("tcp4", to, 5*time.Second)
		require.NoError(t, err)
		in, err := l.Accept()
		require.NoError(t, err)
		got, err := gateway.DefaultOriginalDst(in)
		require.NoError(t, err)
		assert.Equal(t, netip.MustParseAddrPort(want), got)
		assert.True(t, strings.HasSuffix(in.LocalAddr().String(), ":9000"), "control: the gateway sees the port it listens on")
		_, _ = c.Close(), in.Close()
	}

	a, b := net.Pipe()
	defer func() { _, _ = a.Close(), b.Close() }()
	_, err = gateway.DefaultOriginalDst(a)
	assert.Error(t, err, "a connection that is not TCP has none")
}

// A peer that is gone is found by the kernel, on the connections the gateway accepts and on those it
// makes, which are checked at a public address, since DefaultDial makes none to loopback.
func TestGateway_AsksWhetherAQuietConnectionsPeerIsThere(t *testing.T) {
	if !inNamespaces(t, redirects) {
		return
	}
	out, err := exec.CommandContext(t.Context(), "sh", "-c", redirects).CombinedOutput()
	require.NoError(t, err, "%s", out)
	at := netip.MustParseAddrPort("93.184.215.14:9001")
	l, err := gateway.ListenFreebind(at)
	require.NoError(t, err)
	defer func() { _ = l.Close() }()
	up, err := gateway.DefaultDial(t.Context(), at)
	require.NoError(t, err)
	defer func() { _ = up.Close() }()
	in, err := l.Accept()
	require.NoError(t, err)
	defer func() { _ = in.Close() }()
	for what, c := range map[string]net.Conn{"accepted": in, "dialed": up} {
		raw, err := c.(*net.TCPConn).SyscallConn()
		require.NoError(t, err)
		require.NoError(t, raw.Control(func(fd uintptr) {
			for opt, want := range map[int]int{syscall.TCP_KEEPIDLE: 60, syscall.TCP_KEEPINTVL: 15, syscall.TCP_KEEPCNT: 4} {
				got, err := syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, opt)
				assert.NoError(t, err)
				assert.Equal(t, want, got, "%s, option %d", what, opt)
			}
			on, err := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_KEEPALIVE)
			assert.NoError(t, err)
			assert.Equal(t, 1, on, what)
		}))
	}
}
