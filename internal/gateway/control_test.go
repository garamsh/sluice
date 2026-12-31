package gateway_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/egressapi"
	"github.com/garamsh/sluice/internal/ca"
	"github.com/garamsh/sluice/internal/gateway"
)

// control serves a gateway's control API on a unix socket and returns a client for it.
func control(t *testing.T, gw *gateway.Gateway) (*egressapi.Client, string) {
	// t.TempDir carries the test's name, which with a long TMPDIR passes the 107 bytes of a socket path.
	dir, err := os.MkdirTemp("", "s")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "s.sock")
	l, err := net.Listen("unix", socket)
	require.NoError(t, err)
	srv := &http.Server{Handler: gw.ControlHandler()}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return egressapi.NewClient(socket), socket
}

func TestControl_SetsTheTableAndAnswersHealth(t *testing.T) {
	f := newFixture(t)
	c, _ := control(t, f.gw)
	ctx := context.Background()

	h, err := c.Health(ctx)
	require.NoError(t, err)
	assert.False(t, h.Table)

	require.NoError(t, c.SetTable(ctx, table("api.example.com")))
	h, err = c.Health(ctx)
	require.NoError(t, err)
	assert.True(t, h.Table)
	assert.Equal(t, 1, h.Workspaces)
	assert.Equal(t, f.gatewayAddr(), h.Listen.String())
}

func TestControl_RefusesATableThatDoesNotCheckWith400(t *testing.T) {
	f := newFixture(t)
	c, _ := control(t, f.gw)
	err := c.SetTable(context.Background(), table("10.0.0.1"))
	var e *egressapi.Error
	require.ErrorAs(t, err, &e)
	assert.Equal(t, http.StatusBadRequest, e.Status)
	assert.Contains(t, e.Message, "hosts[0]")
	assert.Empty(t, f.listens)
}

func TestControl_RefusesATableItCannotListenForWith503(t *testing.T) {
	gw := gateway.New(wired(gateway.Config{
		Authorities: ca.NewStore(t.TempDir()),
		Log:         slog.New(slog.NewJSONHandler(io.Discard, nil)),
		Listen:      func(netip.Addr) (net.Listener, error) { return nil, errors.New("address not available") },
	}))
	t.Cleanup(func() { _ = gw.Close() })
	c, _ := control(t, gw)
	err := c.SetTable(context.Background(), table("api.example.com"))
	var e *egressapi.Error
	require.ErrorAs(t, err, &e)
	assert.Equal(t, http.StatusServiceUnavailable, e.Status)
}

func TestControl_RefusesATableForAnotherInstanceWith409(t *testing.T) {
	f := newFixture(t)
	c, _ := control(t, f.gw)
	ctx := context.Background()
	mine, others := table("api.example.com"), table("api.example.com")
	mine.Instance, others.Instance = testInstance, "another"
	err := c.SetTable(ctx, others)
	var e *egressapi.Error
	require.ErrorAs(t, err, &e)
	assert.Equal(t, http.StatusConflict, e.Status)
	h, err := c.Health(ctx)
	require.NoError(t, err)
	assert.Equal(t, egressapi.Health{Instance: testInstance}, h, "it took nothing")

	require.NoError(t, c.SetTable(ctx, mine))
	require.NoError(t, c.SetTable(ctx, table("api.example.com")), "a table that names no instance is taken by any")
}

// A table its sender gave up takes the place of none that came after it.
func TestControl_RefusesATableMadeForAnotherRevisionWith412(t *testing.T) {
	f := newFixture(t)
	c, _ := control(t, f.gw)
	ctx := context.Background()
	replacing := func(revision uint64, host string) egressapi.Table {
		made := table(host)
		made.Instance, made.Replaces = testInstance, &revision
		return made
	}
	at := func() uint64 {
		h, err := c.Health(ctx)
		require.NoError(t, err)
		return h.Revision
	}
	require.Zero(t, at())
	late := replacing(at(), "late.example.com")
	require.NoError(t, c.SetTable(ctx, replacing(at(), "api.example.com")), "the first replaces none")
	assert.Equal(t, uint64(1), at())

	for _, made := range []egressapi.Table{late, replacing(2, "early.example.com")} {
		err := c.SetTable(ctx, made)
		var e *egressapi.Error
		require.ErrorAs(t, err, &e)
		assert.Equal(t, http.StatusPreconditionFailed, e.Status)
	}
	assert.Equal(t, uint64(1), at(), "it kept the table it had")
	resp, _, _ := f.send(connectTo("late.example.com:443"))
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)

	require.Error(t, c.SetTable(ctx, replacing(at(), "10.0.0.1")))
	assert.Equal(t, uint64(1), at(), "a table that is refused is none")
	require.NoError(t, c.SetTable(ctx, replacing(at(), "api.example.com")))
	require.NoError(t, c.SetTable(ctx, table("api.example.com")), "a table that names no revision is taken at any")
	assert.Equal(t, uint64(3), at())

	unnamed := replacing(at(), "api.example.com")
	unnamed.Instance = ""
	err := c.SetTable(ctx, unnamed)
	var e *egressapi.Error
	require.ErrorAs(t, err, &e)
	assert.Equal(t, http.StatusBadRequest, e.Status, "a gateway started again counts anew")
}

// Of the tables made for one revision the gateway takes one.
func TestControl_TakesOneOfTheTablesMadeForARevision(t *testing.T) {
	f := newFixture(t)
	c, _ := control(t, f.gw)
	taken := make(chan error, 8)
	for range cap(taken) {
		go func() {
			made, first := table("api.example.com"), uint64(0)
			made.Instance, made.Replaces = testInstance, &first
			taken <- c.SetTable(context.Background(), made)
		}()
	}
	took := 0
	for range cap(taken) {
		if err := <-taken; err == nil {
			took++
		}
	}
	assert.Equal(t, 1, took)
}

func TestControl_AnswersAnInstanceOfItsOwnWhenGivenNone(t *testing.T) {
	instance := func() string {
		conf := wired(gateway.Config{Authorities: ca.NewStore(t.TempDir())})
		conf.Instance = ""
		gw := gateway.New(conf)
		t.Cleanup(func() { _ = gw.Close() })
		return gw.Health().Instance
	}
	first := instance()
	assert.NotEmpty(t, first)
	assert.NotEqual(t, first, instance())
}

func TestControl_AnswersTheHealthWhileATableIsSet(t *testing.T) {
	setting, finish := make(chan struct{}), make(chan struct{})
	gw := gateway.New(wired(gateway.Config{
		Authorities: ca.NewStore(t.TempDir()),
		Listen: func(netip.Addr) (net.Listener, error) {
			close(setting)
			<-finish
			return nil, errors.New("address not available")
		},
	}))
	t.Cleanup(func() { _ = gw.Close() })
	c, _ := control(t, gw)
	done := make(chan error, 1)
	go func() { done <- gw.SetTable(table("api.example.com")) }()
	<-setting
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	h, err := c.Health(ctx)
	close(finish)
	require.NoError(t, err)
	assert.False(t, h.Table)
	require.Error(t, <-done)
}

func TestControl_RefusesAFieldTheTableDoesNotHave(t *testing.T) {
	f := newFixture(t)
	_, socket := control(t, f.gw)
	hc := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", socket)
	}}}
	body := `{"listen":"10.88.0.1","workspaces":[],"rateLimit":10}`
	req, err := http.NewRequest(http.MethodPut, "http://egress"+egressapi.TablePath, strings.NewReader(body))
	require.NoError(t, err)
	resp, err := hc.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.Empty(t, f.listens)

	req, err = http.NewRequest(http.MethodPut, "http://egress"+egressapi.TablePath, strings.NewReader(`{"listen":"10.88.0.1","workspaces":[]}`))
	require.NoError(t, err)
	resp, err = hc.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusNoContent, resp.StatusCode, "control: the same table without the field is taken")
}

func TestControl_AnswersAWorkspacesCAAnd404ForOneWithout(t *testing.T) {
	f := newFixture(t)
	c, _ := control(t, f.gw)
	ctx := context.Background()
	require.NoError(t, c.SetTable(ctx, table("api.github.com")))

	_, err := c.Authority(ctx, workspaceID)
	var e *egressapi.Error
	require.ErrorAs(t, err, &e)
	assert.Equal(t, http.StatusNotFound, e.Status, "a workspace that binds no secret has no CA")

	require.NoError(t, c.SetTable(ctx, boundTable([]string{"api.github.com"}, "api.github.com")))
	got, err := c.Authority(ctx, workspaceID)
	require.NoError(t, err)
	want, ok := f.gw.Authority(workspaceID)
	require.True(t, ok)
	assert.Equal(t, string(want), got)
	assert.True(t, strings.HasPrefix(got, "-----BEGIN CERTIFICATE-----"))

	_, err = c.Authority(ctx, "absent")
	require.ErrorAs(t, err, &e)
	assert.Equal(t, http.StatusNotFound, e.Status, "a workspace the table does not hold")
}
