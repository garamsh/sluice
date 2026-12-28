package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/egressapi"
)

// answers is the status the socket at path answers a CONNECT to target with.
func answers(t *testing.T, path, target string) string {
	c, err := net.Dial("unix", path)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	require.NoError(t, c.SetDeadline(time.Now().Add(10*time.Second)))
	_, err = fmt.Fprintf(c, "CONNECT %[1]s HTTP/1.1\r\nHost: %[1]s\r\n\r\n", target)
	require.NoError(t, err)
	status := make([]byte, len("HTTP/1.1 000"))
	_, err = io.ReadFull(c, status)
	require.NoError(t, err)
	return strings.TrimPrefix(string(status), "HTTP/1.1 ")
}

func TestProduct_TheAddressesOfTheHostAroundAreRefusedAndEveryOneWhileTheyAreNotTold(t *testing.T) {
	const target = "93.184.216.34:443"
	p := newProduct(t)
	file := filepath.Join(p.dir, "addresses")
	uptime, err := os.ReadFile("/proc/uptime")
	require.NoError(t, err)
	var up float64
	_, err = fmt.Sscan(string(uptime), &up)
	require.NoError(t, err)
	wall := float64(time.Now().UnixNano())/1e9 + 25
	require.NoError(t, os.WriteFile(file, fmt.Appendf(nil, `{"until":%f,"wall":%f,"networks":["93.184.216.34/32"]}`, up+25, wall), 0o600))

	c, _ := p.command("v1", "--host-addresses-file", file)
	log, err := os.Create(filepath.Join(p.dir, "log"))
	require.NoError(t, err)
	defer func() { _ = log.Close() }()
	c.Stderr = log
	p.run(c, nil, "v1")
	box := p.box("tools", target)
	require.NoError(t, p.client.SetTable(t.Context(), egressapi.Table{Workspaces: []egressapi.Workspace{box}}))
	assert.Equal(t, fmt.Sprint(http.StatusForbidden), answers(t, box.Socket, target))

	require.NoError(t, os.Remove(file))
	assert.Equal(t, fmt.Sprint(http.StatusServiceUnavailable), answers(t, box.Socket, target))
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		said, err := os.ReadFile(log.Name())
		require.NoError(c, err)
		assert.Contains(c, string(said), "egress host addresses outcome=unknown", "the gateway reads the file again and again")
	}, 5*time.Second, 50*time.Millisecond)
}

func TestProduct_AFlagThatNamesNoFileOfAddressesIsRefused(t *testing.T) {
	c, log := newProduct(t).command("v1", "--host-addresses-file=")
	require.Error(t, c.Run())
	assert.Contains(t, log.String(), "it names no file")
}
