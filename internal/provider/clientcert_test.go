package provider_test

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/sluice/internal/core"
	"github.com/garamsh/sluice/internal/provider"
	"github.com/garamsh/sluice/internal/provider/brokertest"
)

// The SPIFFE IDs of the test's devices: the cluster a gateway runs on.
const (
	clusterA = "spiffe://garam.example/cluster/a/sluice"
	clusterB = "spiffe://garam.example/cluster/b/sluice"
)

// svidBroker serves s over TLS that asks for a client certificate of domain's, and returns a Broker
// that shows the pair in certFile and keyFile, an SVID of clusterA's, and the server.
func svidBroker(t *testing.T, s *brokertest.Server, domain *brokertest.TrustDomain, log *slog.Logger) (b *provider.Broker, srv *brokertest.RotatingTLS, certFile, keyFile string) {
	srv = brokertest.ServeRotatingMTLS(t, s, domain.Pool())
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	require.NoError(t, os.WriteFile(caFile, srv.Root, 0o600))
	certFile, keyFile = filepath.Join(dir, "svid.pem"), filepath.Join(dir, "svid-key.pem")
	domain.WriteSVID(t, clusterA, certFile, keyFile)
	b, err := provider.NewBroker(srv.Target, "", caFile, log, provider.WithClientCert(certFile, keyFile))
	require.NoError(t, err)
	t.Cleanup(func() { _ = b.Close() })
	return b, srv, certFile, keyFile
}

func TestBroker_ShowsTheDevicesSVIDAndNamesTheBotInTheRequest(t *testing.T) {
	s := &brokertest.Server{}
	domain := brokertest.NewTrustDomain(t)
	b, _, _, _ := svidBroker(t, s, domain, discard)
	other := clusterKey
	other.Workspace, other.Sandbox.Name, other.Sandbox.UID, other.Principal = "ws2", "bot-2", "uid-2", "bot:bob"
	for _, key := range []core.BrokerKey{clusterKey, other} {
		_, err := b.Token(t.Context(), key, time.Now())
		require.NoError(t, err)
	}
	assert.Equal(t, []string{clusterA, clusterA}, s.Devices(), "the device is the cluster, the same for both bots")
	reqs := s.Requests()
	require.Len(t, reqs, 2)
	assert.Equal(t, []string{"uid-1", "bot:alice"}, []string{reqs[0].GetWorkspace().GetSandbox().GetUid(), reqs[0].GetPrincipal()})
	assert.Equal(t, []string{"uid-2", "bot:bob"}, []string{reqs[1].GetWorkspace().GetSandbox().GetUid(), reqs[1].GetPrincipal()},
		"the bot is in the request, apart from the certificate")
}

func TestBroker_IsRefusedByABrokerThatDoesNotTrustItsCertificate(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	trusted, _, _, _ := svidBroker(t, &brokertest.Server{}, brokertest.NewTrustDomain(t), discard)
	_, err := trusted.Token(ctx, clusterKey, time.Now())
	require.NoError(t, err, "control: a broker that trusts the trust domain of the gateway's SVID answers")

	s := &brokertest.Server{}
	srv := brokertest.ServeRotatingMTLS(t, s, brokertest.NewTrustDomain(t).Pool())
	dir := t.TempDir()
	caFile, certFile, keyFile := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "svid.pem"), filepath.Join(dir, "key.pem")
	require.NoError(t, os.WriteFile(caFile, srv.Root, 0o600))
	brokertest.NewTrustDomain(t).WriteSVID(t, clusterA, certFile, keyFile)
	b, err := provider.NewBroker(srv.Target, "", caFile, discard, provider.WithClientCert(certFile, keyFile))
	require.NoError(t, err)
	t.Cleanup(func() { _ = b.Close() })
	_, err = b.Token(ctx, clusterKey, time.Now())
	var e *provider.Error
	require.ErrorAs(t, err, &e, "a broker of another trust domain refuses the connection")
	assert.Contains(t, e.Reason, "(Unavailable)")
	assert.Empty(t, s.Requests(), "and reads no request")
}

func TestBroker_ShowsThePairOnDiskAtEachNewConnection(t *testing.T) {
	s := &brokertest.Server{}
	domain := brokertest.NewTrustDomain(t)
	b, srv, certFile, keyFile := svidBroker(t, s, domain, discard)
	now := time.Now()
	_, err := b.Token(t.Context(), clusterKey, now)
	require.NoError(t, err)

	domain.WriteSVID(t, clusterB, certFile, keyFile)
	srv.Drop()
	require.Eventually(t, func() bool {
		now = now.Add(provider.BrokerReuse)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		_, err := b.Token(ctx, clusterKey, now)
		return err == nil
	}, 10*time.Second, 50*time.Millisecond)
	devices := s.Devices()
	assert.Equal(t, clusterA, devices[0])
	assert.Equal(t, clusterB, devices[len(devices)-1], "the pair replaced on disk, with no restart")
}

func TestBroker_RefusesTheCallsWhileThePairCannotBeReadAndLogsNoKey(t *testing.T) {
	s := &brokertest.Server{}
	var log bytes.Buffer
	b, srv, _, keyFile := svidBroker(t, s, brokertest.NewTrustDomain(t), slog.New(slog.NewJSONHandler(&log, nil)))
	key, err := os.ReadFile(keyFile)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(keyFile, []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"), 0o600))
	srv.Drop()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, err = b.Token(ctx, clusterKey, time.Now())
	var e *provider.Error
	require.ErrorAs(t, err, &e)
	assert.Contains(t, e.Reason, "(Unavailable)")
	assert.Empty(t, s.Requests())
	assert.Contains(t, log.String(), "the token broker's client certificate and key cannot be used")
	assert.Contains(t, log.String(), keyFile, "the log names the file")
	assert.NotContains(t, log.String(), "AAAA", "and never what it holds")
	assert.NotContains(t, log.String(), string(key[30:60]))
}

func TestNewBroker_TakesAClientCertificateOnlyWithItsKeyForADNSBroker(t *testing.T) {
	for name, tc := range map[string]struct{ target, cert, key, refusal string }{
		"a certificate without its key": {"dns:///broker.example:8443", "/run/svid/svid.pem", "", "needs its key"},
		"a key without its certificate": {"dns:///broker.example:8443", "", "/run/svid/svid-key.pem", "needs its key"},
		"a unix broker":                 {"unix:///run/broker.sock", "/run/svid/svid.pem", "/run/svid/svid-key.pem", "takes no client certificate"},
		"both for a dns broker":         {"dns:///broker.example:8443", "/run/svid/svid.pem", "/run/svid/svid-key.pem", ""},
	} {
		t.Run(name, func(t *testing.T) {
			b, err := provider.NewBroker(tc.target, "", "", discard, provider.WithClientCert(tc.cert, tc.key))
			if tc.refusal == "" {
				require.NoError(t, err)
				require.NoError(t, b.Close())
				return
			}
			assert.ErrorContains(t, err, tc.refusal)
		})
	}
}
