package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPort_TakesATCPPortAndRefusesZeroAndAboveIt(t *testing.T) {
	p, err := port("llm-port", 18090)
	require.NoError(t, err)
	assert.EqualValues(t, 18090, p)
	p, err = port("proxy-port", 65535)
	require.NoError(t, err)
	assert.EqualValues(t, 65535, p, "the highest port is a port")

	for _, bad := range []uint{0, 65536, 1 << 20} {
		_, err := port("proxy-port", bad)
		assert.ErrorContains(t, err, "--proxy-port", "%d is no TCP port", bad)
	}
}

func TestOptionalPort_TakesZeroAsNoneAndRefusesAboveTheHighestPort(t *testing.T) {
	p, err := optionalPort("transparent-tls-port", 0)
	require.NoError(t, err)
	assert.Zero(t, p, "0 opens no listener")
	p, err = optionalPort("transparent-tls-port", 8443)
	require.NoError(t, err)
	assert.EqualValues(t, 8443, p)
	_, err = optionalPort("transparent-http-port", 65536)
	assert.ErrorContains(t, err, "--transparent-http-port")
}

func TestMetricsHandler_ServesWhatTheMeterCountsInPrometheusFormat(t *testing.T) {
	meter, h, err := metricsHandler()
	require.NoError(t, err)
	c, err := meter.Int64Counter("sluice.connections")
	require.NoError(t, err)
	c.Add(context.Background(), 2)

	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	require.Equal(t, http.StatusOK, w.Code)
	b, err := io.ReadAll(w.Body)
	require.NoError(t, err)
	assert.Regexp(t, `(?m)^sluice_connections_total\{.*\} 2$`, string(b))
}

func TestEventsConfig_TakesAnHTTPSinkAndRefusesTheRestAndFlagsWithoutOne(t *testing.T) {
	none, err := eventsConfig("", "", "")
	require.NoError(t, err)
	assert.Empty(t, none.URL, "no sink sends no event")

	c, err := eventsConfig("http://garam-connector-usage.garam.svc:8080/events", "/var/run/secrets/usage/token", "")
	require.NoError(t, err)
	assert.Equal(t, "/var/run/secrets/usage/token", c.TokenFile)
	assert.Regexp(t, `^/sluice/.+`, c.Source, "the source defaults to the host's name")

	c, err = eventsConfig("https://sink.example/events", "", "/sluice/node-a")
	require.NoError(t, err)
	assert.Equal(t, "/sluice/node-a", c.Source)

	for _, bad := range []string{"ftp://sink.example", "/events", "https://user@sink.example/"} {
		_, err := eventsConfig(bad, "", "")
		assert.ErrorContains(t, err, "--events-sink", bad)
	}
	_, err = eventsConfig("", "/token", "")
	assert.ErrorContains(t, err, "need --events-sink")
}
