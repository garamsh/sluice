package gateway_test

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/internal/gateway"
)

// hostRole is set in the processes the test of the guide's firewall runs itself as beside the
// gateway's host, each in a network namespace of its own: the workspace and the network outside.
const hostRole = "SLUICE_TEST_HOST_ROLE"

// The addresses of that network, those of the guide's rules among them: outside has a public one and
// a private one, both reached through the gateway's host.
const (
	outsideAddr = "93.184.215.14"
	insideAddr  = "10.1.2.3"
	setHost     = `set -e
ip link set lo up
ip link add ws type veth peer name eth0 netns $WORKSPACE
ip link add net type veth peer name eth0 netns $OUTSIDE
ip addr add 10.88.0.1/16 dev ws && ip link set ws up
ip addr add 93.184.215.1/24 dev net && ip link set net up
ip route add 10.1.2.3/32 via 93.184.215.14
echo 1 > /proc/sys/net/ipv4/ip_forward`
	setWorkspace = `set -e
ip addr add 10.88.0.5/16 dev eth0 && ip link set eth0 up
ip route add default via 10.88.0.1`
	setOutside = `set -e
ip addr add 93.184.215.14/24 dev eth0 && ip link set eth0 up
ip addr add 10.1.2.3/32 dev eth0
ip route add 10.88.0.0/16 via 93.184.215.1`
)

// packetMark comes before the name of each packet the test sends, after headers of any bytes.
const packetMark = "packet-of-the-test:"

// tcpFlags are the segments, by name, that no connection starts with.
var tcpFlags = map[string]byte{"TCP RST": 0x04, "TCP SYN+FIN": 0x03, "TCP with no flag": 0, "TCP SYN+ACK": 0x12}

// otherProtocols are IP protocols that are not TCP, UDP or ICMP.
var otherProtocols = map[string]int{"GRE": syscall.IPPROTO_GRE, "SCTP": 132, "an unassigned protocol": 253}

// guideRules returns the nftables rules the guide gives for a workspace on the internet.
func guideRules(t *testing.T) string {
	b, err := os.ReadFile("../../docs/operations/egress-gateway.md")
	require.NoError(t, err)
	_, after, ok := strings.Cut(string(b), "## Give a workspace the internet")
	require.True(t, ok)
	_, after, ok = strings.Cut(after, "```\n")
	require.True(t, ok)
	rules, _, ok := strings.Cut(after, "```")
	require.True(t, ok)
	require.Contains(t, rules, "table ip egress {")
	return rules
}

// segment is a TCP segment from src to dst with flags, a checksum that holds and data.
func segment(src, dst string, flags byte, data string) []byte {
	h := make([]byte, 20, 20+len(data))
	binary.BigEndian.PutUint16(h, 4444)
	binary.BigEndian.PutUint16(h[2:], 5432)
	h[4], h[12], h[13] = 1, 5<<4, flags
	binary.BigEndian.PutUint16(h[14:], 1024)
	h = append(h, data...)
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	sum := uint32(syscall.IPPROTO_TCP) + uint32(len(h)) //nolint:gosec // a test's short segment
	for _, b := range [][]byte{s[:], d[:], h} {
		for i, v := range b {
			sum += uint32(v) << (8 * (1 - i%2))
		}
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	binary.BigEndian.PutUint16(h[16:], ^uint16(sum)) //nolint:gosec // folded to 16 bits above
	return h
}

// sendRaw sends payload to dst as the IP protocol proto.
func sendRaw(t *testing.T, dst string, proto int, payload []byte) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, proto)
	require.NoError(t, err)
	defer func() { _ = syscall.Close(fd) }()
	require.NoError(t, syscall.Sendto(fd, payload, 0, &syscall.SockaddrInet4{Addr: netip.MustParseAddr(dst).As4()}))
}

// beWorkspace sends, at each line of its input, a packet of each kind to both addresses outside.
func beWorkspace(t *testing.T, lines *bufio.Reader) {
	for {
		_, _ = fmt.Println("ready")
		if _, err := lines.ReadString('\n'); err != nil {
			return
		}
		for _, dst := range []string{outsideAddr, insideAddr} {
			for name, flags := range tcpFlags {
				sendRaw(t, dst, syscall.IPPROTO_TCP, segment("10.88.0.5", dst, flags, packetMark+name+" to "+dst))
			}
			for name, proto := range otherProtocols {
				sendRaw(t, dst, proto, []byte(packetMark+name+" to "+dst))
			}
		}
		c, err := net.DialTimeout("tcp4", outsideAddr+":5432", 5*time.Second)
		require.NoError(t, err, "a connection is redirected to the gateway")
		_ = c.Close()
	}
}

// beOutside prints what the packets that reach it say, as they were named by who sent them.
func beOutside(t *testing.T, lines *bufio.Reader) {
	for _, proto := range append(slices.Collect(func(yield func(int) bool) {
		for _, p := range otherProtocols {
			if !yield(p) {
				return
			}
		}
	}), syscall.IPPROTO_TCP) {
		fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, proto)
		require.NoError(t, err)
		go func() {
			b := make([]byte, 2048)
			for {
				n, _, err := syscall.Recvfrom(fd, b, 0)
				if err != nil {
					return
				}
				if _, name, ok := bytes.Cut(b[:n], []byte(packetMark)); ok {
					_, _ = fmt.Println("got", string(name))
				}
			}
		}()
	}
	_, _ = fmt.Println("ready")
	_, _ = io.Copy(io.Discard, lines)
}

// The guide's firewall sends on nothing of a workspace's: a real kernel routes between the
// workspace, the gateway's host and the network outside.
func TestGuide_ItsFirewallForwardsNoPacketOfAWorkspaces(t *testing.T) {
	if role := os.Getenv(hostRole); role != "" {
		in := bufio.NewReader(os.Stdin)
		_, err := in.ReadString('\n') // its link is there
		require.NoError(t, err)
		set, be := setWorkspace, beWorkspace
		if role == "outside" {
			set, be = setOutside, beOutside
		}
		out, err := exec.CommandContext(t.Context(), "sh", "-c", set).CombinedOutput()
		require.NoError(t, err, "%s", out)
		be(t, in)
		return
	}
	if !inNamespaces(t, redirects) {
		return
	}

	type host struct {
		cmd  *exec.Cmd
		in   io.Writer
		out  *bufio.Reader
		errs *bytes.Buffer
	}
	start := func(role string) host {
		h := host{cmd: exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$"), errs: &bytes.Buffer{}}
		h.cmd.Env = append(os.Environ(), hostRole+"="+role)
		h.cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
		h.cmd.Stderr = h.errs
		in, err := h.cmd.StdinPipe()
		require.NoError(t, err)
		out, err := h.cmd.StdoutPipe()
		require.NoError(t, err)
		require.NoError(t, h.cmd.Start())
		t.Cleanup(func() { _ = in.Close(); _ = h.cmd.Wait() })
		h.in, h.out = in, bufio.NewReader(out)
		return h
	}
	// until reads h's lines until want, and returns those before it.
	until := func(h host, want string) []string {
		var got []string
		for {
			l, err := h.out.ReadString('\n')
			require.NoError(t, err, "before %q came %q: %s", want, got, h.errs)
			if l = strings.TrimSpace(l); l == want {
				return got
			}
			got = append(got, l)
		}
	}
	run := func(script string, env ...string) {
		cmd := exec.CommandContext(t.Context(), "sh", "-c", script)
		cmd.Env = append(os.Environ(), env...)
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", out)
	}
	ws, outside := start("workspace"), start("outside")
	run(setHost, fmt.Sprintf("WORKSPACE=%d", ws.cmd.Process.Pid), fmt.Sprintf("OUTSIDE=%d", outside.cmd.Process.Pid))
	for _, h := range []host{ws, outside} {
		_, err := io.WriteString(h.in, "\n")
		require.NoError(t, err)
		until(h, "ready")
	}
	l, err := net.Listen("tcp4", "10.88.0.1:9000")
	require.NoError(t, err)
	defer func() { _ = l.Close() }()

	// arrived has the workspace send its packets and connect, and returns what came outside before a
	// packet the gateway's host sends after them.
	arrived := func() []string {
		_, err := io.WriteString(ws.in, "\n")
		require.NoError(t, err)
		c, err := l.Accept()
		require.NoError(t, err)
		dst, err := gateway.DefaultOriginalDst(c)
		require.NoError(t, err)
		assert.Equal(t, netip.MustParseAddrPort(outsideAddr+":5432"), dst, "a connection reaches the gateway")
		_ = c.Close()
		until(ws, "ready")
		for _, proto := range otherProtocols {
			sendRaw(t, outsideAddr, proto, []byte(packetMark+"last"))
		}
		sendRaw(t, outsideAddr, syscall.IPPROTO_TCP, segment("93.184.215.1", outsideAddr, 0x04, packetMark+"last"))
		var got []string
		for range len(otherProtocols) + 1 {
			got = append(got, until(outside, "got last")...)
		}
		slices.Sort(got)
		return got
	}
	var all []string
	for _, dst := range []string{outsideAddr, insideAddr} {
		for name := range tcpFlags {
			all = append(all, "got "+name+" to "+dst)
		}
		for name := range otherProtocols {
			all = append(all, "got "+name+" to "+dst)
		}
	}
	slices.Sort(all)

	rules := t.TempDir() + "/rules"
	require.NoError(t, os.WriteFile(rules, []byte(guideRules(t)), 0o600))
	run("nft -f " + rules)
	assert.Empty(t, arrived(), "with the guide's rules")
	run("nft delete chain ip egress forward")
	assert.Equal(t, all, arrived(), "control: without its forward chain each of them arrives")
}
