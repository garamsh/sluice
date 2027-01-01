package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/internal/core"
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

func TestFakeIPRange_TakesARangeWithinTheBenchmarkingRangeAndRefusesTheRest(t *testing.T) {
	p, err := fakeIPRange("")
	require.NoError(t, err)
	assert.False(t, p.IsValid(), "no flag opens nothing")
	for given, want := range map[string]string{"198.18.0.0/15": "198.18.0.0/15", "198.19.0.0/16": "198.19.0.0/16", "198.18.5.9/24": "198.18.5.0/24"} {
		p, err = fakeIPRange(given)
		require.NoError(t, err, given)
		assert.Equal(t, want, p.String())
	}
	for _, bad := range []string{"198.18.0.0", "198.18.0.0/14", "198.20.0.0/16", "10.0.0.0/8", "0.0.0.0/0", "::ffff:198.18.0.0/112", "fd00::/8", "all"} {
		_, err := fakeIPRange(bad)
		assert.ErrorContains(t, err, "--fake-ip-range", bad)
	}
}

func TestAddLimitedName_TakesANameWithItsPortsOnceAndRefusesTheRest(t *testing.T) {
	names, err := addLimitedName(nil, "WWW.example.com=80,443")
	require.NoError(t, err)
	names, err = addLimitedName(names, "git.example.com=22")
	require.NoError(t, err)
	require.Len(t, names, 2)
	l := core.NewLimitedNames(names)
	at := netip.MustParseAddr("93.184.215.10")
	l.Answer("www.example.com", []netip.Addr{at}, true, time.Now())
	for port, closed := range map[uint16]bool{80: false, 443: false, 22: true} {
		assert.Equal(t, closed, l.Closes(at, port), port)
	}
	for _, bad := range []string{"", "www.example.net", "www.example.net=", "www.example.net=0", "www.example.net=65536", "www.example.net=80,",
		"www.example.net=80, 443", "=80", "*.example.net=80", "93.184.215.10=80", "www.example.net=80=443", "www.EXAMPLE.com=80"} {
		_, err := addLimitedName(names, bad)
		assert.Error(t, err, bad)
	}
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
	none, err := eventsConfig("", "", "", "", discard)
	require.NoError(t, err)
	assert.Empty(t, none.URL, "no sink sends no event")

	c, err := eventsConfig("http://garam-connector-usage.garam.svc:8080/events", "/var/run/secrets/usage/token", "", "", discard)
	require.NoError(t, err)
	assert.Equal(t, "/var/run/secrets/usage/token", c.TokenFile)
	assert.Regexp(t, `^/sluice/.+`, c.Source, "the source defaults to the host's name")

	c, err = eventsConfig("https://sink.example/events", "", "", "/sluice/node-a", discard)
	require.NoError(t, err)
	assert.Equal(t, "/sluice/node-a", c.Source)

	for _, bad := range []string{"ftp://sink.example", "/events", "https://user@sink.example/"} {
		_, err := eventsConfig(bad, "", "", "", discard)
		assert.ErrorContains(t, err, "--events-sink", bad)
	}
	_, err = eventsConfig("", "/token", "", "", discard)
	assert.ErrorContains(t, err, "need --events-sink")

	ca := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: selfSigned(t)}), 0o600))
	c, err = eventsConfig("https://garam-connector.garam.svc:8443/usage-events", "", ca, "", discard)
	require.NoError(t, err)
	assert.NotNil(t, c.Roots, "an https sink is verified with the roots named")
	_, err = eventsConfig("http://sink.example/", "", ca, "", discard)
	assert.ErrorContains(t, err, "needs an https --events-sink")
	_, err = eventsConfig("https://sink.example/", "", filepath.Join(t.TempDir(), "absent"), "", discard)
	assert.ErrorContains(t, err, "--events-ca-file")
}

func TestTokenBroker_TakesABrokerAndRefusesItsFilesWithoutOne(t *testing.T) {
	none, err := tokenBroker("", "", "", "", "", discard)
	require.NoError(t, err)
	assert.Nil(t, none, "no --token-broker asks none")

	b, err := tokenBroker("unix:///run/garam/token-broker.sock", "", "", "", "", discard)
	require.NoError(t, err)
	require.NoError(t, b.Close())

	ca := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: selfSigned(t)}), 0o600))
	b, err = tokenBroker("dns:///token-broker.garam.svc:8443", "/var/run/secrets/tokens/token-broker", ca, "", "", discard)
	require.NoError(t, err)
	require.NoError(t, b.Close())

	_, err = tokenBroker("", "/var/run/secrets/tokens/token-broker", "", "", "", discard)
	assert.ErrorContains(t, err, "need --token-broker")
	_, err = tokenBroker("", "", ca, "", "", discard)
	assert.ErrorContains(t, err, "need --token-broker")
	_, err = tokenBroker("http://token-broker:8443", "", "", "", "", discard)
	assert.ErrorContains(t, err, "--token-broker")

	b, err = tokenBroker("dns:///token-broker.garam.svc:8443", "", ca, "/run/spiffe/svid.pem", "/run/spiffe/svid-key.pem", discard)
	require.NoError(t, err, "a dns broker with a client certificate and its key")
	require.NoError(t, b.Close())
	_, err = tokenBroker("", "", "", "/run/spiffe/svid.pem", "/run/spiffe/svid-key.pem", discard)
	assert.ErrorContains(t, err, "need --token-broker")
	_, err = tokenBroker("dns:///token-broker.garam.svc:8443", "", ca, "/run/spiffe/svid.pem", "", discard)
	assert.ErrorContains(t, err, "needs its key")
	_, err = tokenBroker("unix:///run/garam/token-broker.sock", "", "", "/run/spiffe/svid.pem", "/run/spiffe/svid-key.pem", discard)
	assert.ErrorContains(t, err, "takes no client certificate")
}

// discard drops what the code under test logs.
var discard = slog.New(slog.DiscardHandler)

// selfSigned is a self-signed certificate, DER.
func selfSigned(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return der
}

func TestAddDestinationCA_TakesOneOrMoreDestinationsAndOneFile(t *testing.T) {
	got := map[string]string{}
	require.NoError(t, addDestinationCA(got, "192.0.2.7:7443=/etc/ca/one.pem"))
	require.NoError(t, addDestinationCA(got, "api.example.com:443,[2001:db8::7]:7443=/etc/ca/two.pem"))
	assert.Equal(t, map[string]string{
		"192.0.2.7:7443":      "/etc/ca/one.pem",
		"api.example.com:443": "/etc/ca/two.pem",
		"[2001:db8::7]:7443":  "/etc/ca/two.pem",
	}, got)

	for name, value := range map[string]string{
		"no file":                  "192.0.2.7:443",
		"an empty file":            "192.0.2.7:443=",
		"no destination":           "=/etc/ca.pem",
		"a name with no port":      "api.example.com=/etc/ca.pem",
		"an address with no port":  "192.0.2.7=/etc/ca.pem",
		"a wildcard":               "*.example.com:443=/etc/ca.pem",
		"a range":                  "192.0.2.0/24:443=/etc/ca.pem",
		"an empty one of the list": "a.example.com:443,=/etc/ca.pem",
		"one given before":         "192.0.2.7:7443=/etc/ca/three.pem",
		"one given twice":          "b.example.com:443,b.example.com:443=/etc/ca.pem",
	} {
		assert.Error(t, addDestinationCA(got, value), name)
	}
}
