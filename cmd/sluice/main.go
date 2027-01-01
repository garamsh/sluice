// Command sluice is the egress gateway: it carries the CONNECT tunnels of the workspaces its
// caller gives it, by their source addresses on a host, or by their own unix sockets on a PC, to
// the destination hosts each may reach, and serves its control API on a unix socket
// (docs/architecture/egress.md).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	otelprom "go.opentelemetry.io/otel/exporters/prometheus"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"

	"github.com/garamsh/sluice/egressapi"
	"github.com/garamsh/sluice/internal/ca"
	"github.com/garamsh/sluice/internal/core"
	"github.com/garamsh/sluice/internal/events"
	"github.com/garamsh/sluice/internal/gateway"
	"github.com/garamsh/sluice/internal/hostaddr"
	"github.com/garamsh/sluice/internal/keys"
	"github.com/garamsh/sluice/internal/metrics"
	"github.com/garamsh/sluice/internal/provider"
	"github.com/garamsh/sluice/internal/roots"
	"github.com/garamsh/sluice/internal/statelock"
)

// version is the release's tag, which `make release` sets, and empty in any other build.
var version string

func main() {
	if err := run(); err != nil {
		slog.Error("sluice", "err", err)
		os.Exit(1)
	}
}

func run() error {
	control := flag.String("control", gateway.DefaultControlSocket, "the unix socket the control API is served on")
	proxyPort := flag.Uint("proxy-port", uint(gateway.DefaultProxyPort), "the TCP port of the proxy listener at the table's listen address")
	llmPort := flag.Uint("llm-port", uint(gateway.DefaultLLMPort), "the TCP port of the LLM listener at the table's listen address")
	state := flag.String("state", gateway.DefaultStateDir, "the directory, mode 0700, that keeps each workspace's CA")
	replace := flag.Bool("replace", false, "end each sluice that uses the --state directory, by SIGTERM and after 10 seconds by SIGKILL, and have the directory alone: a sluice started there later without --replace is refused")
	instance := flag.String("instance", "", "the value the health answers as this process's own, which a table may name to be taken by no other; a random one when empty")
	keyDir := flag.String("keys", gateway.DefaultKeyDir, "the directory of the private keys secrets are sealed to, one PKCS#8 PEM file each, mode 0600")
	httpPort := flag.Uint("transparent-http-port", 0, "the TCP port at the table's listen address where the host's firewall sends a workspace's port 80; 0 opens no transparent HTTP listener")
	tlsPort := flag.Uint("transparent-tls-port", 0, "the TCP port at the table's listen address where the host's firewall sends a workspace's port 443; 0 opens no transparent TLS listener")
	tcpPort := flag.Uint("transparent-tcp-port", 0, "the TCP port at the table's listen address where the host's firewall redirects a workspace's other TCP ports (sluice ADR 0020, 0029); 0 opens no transparent TCP listener, and it works on Linux alone")
	dnsPort := flag.Uint("transparent-dns-port", 0, "the port, UDP and TCP, at the table's listen address where the host's firewall sends a workspace's port 53; 0 opens no DNS listener")
	maxConnections := flag.Int("max-connections", gateway.DefaultMaxConnections, "the connections one workspace may hold at once, at every listener together; one more is closed")
	idleTimeout := flag.Duration("idle-timeout", gateway.DefaultIdleTimeout, "how long a workspace's connection may carry nothing before the gateway ends it")
	maxLLMBodies := flag.Int("max-llm-bodies-mib", gateway.DefaultMaxLLMBodies>>20, "the MiB of requests' bodies one workspace may have the gateway hold at once, beside one that came when it held none; a request to the LLM listener, or one whose body a secret is put in, above it is answered 429")
	metricsAt := flag.String("metrics", "", "the TCP address, host:port, where the gateway's OpenTelemetry metrics are served for Prometheus at /metrics; empty serves none")
	fakeIP := flag.String("fake-ip-range", "", "a range within "+core.FakeIPs.String()+" that a destination a table names by name may resolve into, for a PC whose VPN or proxy answers names from it (sluice ADR 0024); empty, as in a cluster, admits none")
	hostAddrs, hostAddrsTick, hostAddrsFile := gateway.DefaultHostAddrs, time.Tick(time.Second), ""
	flag.Func("host-addresses-file", "a `file` with the addresses of the host around the virtual machine the gateway runs in, which are refused as the machine's own are, on Linux alone (sluice ADR 0031); while it is missing or holds no more, whatever is new is refused; without the flag the machine's own addresses are all", func(s string) error {
		if s == "" {
			return errors.New("it names no file")
		}
		if err := hostaddr.Supported(); err != nil {
			return err
		}
		hostAddrs, hostAddrsFile = hostaddr.File(s).Beside(gateway.DefaultHostAddrs), s
		return nil
	})
	var limitedNames []core.LimitedName
	flag.Func("limited-name", "a `<name>=<port>[,<port>...]`, such as www.example.com=80,443: each public address the host's resolvers give for the name is reached on those ports alone, by whatever name or address a workspace asks for it (sluice ADR 0026); while the name cannot be found, a public destination no hosts entry names is refused; give the flag once for each name", func(s string) (err error) {
		limitedNames, err = addLimitedName(limitedNames, s)
		return err
	})
	destinationCAs := map[string]string{}
	flag.Func("destination-ca-file", "a `<host>:<port>[,<host>:<port>...]=<file>`, such as 192.0.2.7:7443=/etc/sluice/ca.pem: a PEM file of the roots the certificates of those destinations must chain to in place of the host's, read again at each new connection; a destination is one name or IP address, as a request names it, with its port; while the file cannot be read or holds no certificate, those destinations are refused; give the flag once for each file (sluice ADR 0038)", func(s string) error {
		return addDestinationCA(destinationCAs, s)
	})
	createKey := flag.Bool("create-key", false, "make an X25519 key where --key-store keeps it, PKCS#8 PEM, when none is held there, as a gateway run on its own on a PC needs: in the --keys directory, mode 0600, or in the OS keychain's item")
	keyStore := flag.String("key-store", keys.StoreFile, "where the private keys are kept: \"file\", the --keys directory, or \"keychain\", one key in the OS keychain's item "+keys.KeychainService+"/--keychain-account (the Secret Service on Linux, the login keychain on macOS), or the --keys directory, with a warning, when there is no keychain")
	keychainAccount := flag.String("keychain-account", keys.DefaultKeychainAccount, "the account of the OS keychain's item the key is kept in with --key-store keychain")
	eventsSink := flag.String("events-sink", "", "the URL, http or https, the gateway posts its LLM usage to as CloudEvents in batches (sluice ADR 0006); empty sends none")
	eventsToken := flag.String("events-token-file", "", "a file holding the bearer token sent with each post to --events-sink, read again before each post; empty sends none")
	eventsCA := flag.String("events-ca-file", "", "a PEM file of the roots an https --events-sink's certificate must chain to, read again at each new connection; empty trusts the host's roots")
	eventsSource := flag.String("events-source", "", "the source of each CloudEvent the gateway sends; empty is /sluice/<the host's name>")
	brokerAt := flag.String("token-broker", "", "the token broker a broker secret's token is asked for (sluice ADR 0008): unix:///<path>, a Unix socket, or dns:///<host>:<port>, over TLS; empty asks none, and a request that needs one is refused")
	brokerToken := flag.String("token-broker-token-file", "", "a file holding the token sent as a bearer token in the authorization metadata of each call to --token-broker, read again before each call, such as a projected service account token; empty sends none")
	brokerCA := flag.String("token-broker-ca-file", "", "a PEM file of the roots a dns:/// --token-broker's certificate must chain to, read again at each new connection; empty trusts the host's roots")
	brokerCert := flag.String("token-broker-cert-file", "", "a PEM file of the client certificate shown to a dns:/// --token-broker, such as the cluster's X.509-SVID (sluice ADR 0016), read again at each new connection; needs --token-broker-key-file")
	brokerKey := flag.String("token-broker-key-file", "", "a PEM file of the key of --token-broker-cert-file, read again at each new connection; needs --token-broker-cert-file")
	flag.Parse()
	log := slog.Default()
	if hostAddrsFile != "" {
		log.Info("egress host addresses", "outcome", "followed", "file", hostAddrsFile)
	} else {
		log.Info("egress host addresses", "outcome", "the machine's own alone")
	}
	eventsConf, err := eventsConfig(*eventsSink, *eventsToken, *eventsCA, *eventsSource, log)
	if err != nil {
		return err
	}
	broker, err := tokenBroker(*brokerAt, *brokerToken, *brokerCA, *brokerCert, *brokerKey, log)
	if err != nil {
		return err
	}
	if broker != nil {
		defer func() { _ = broker.Close() }()
	}
	proxyAt, err := port("proxy-port", *proxyPort)
	if err != nil {
		return err
	}
	llmAt, err := port("llm-port", *llmPort)
	if err != nil {
		return err
	}
	httpAt, err := optionalPort("transparent-http-port", *httpPort)
	if err != nil {
		return err
	}
	tlsAt, err := optionalPort("transparent-tls-port", *tlsPort)
	if err != nil {
		return err
	}
	tcpAt, err := optionalPort("transparent-tcp-port", *tcpPort)
	if err != nil {
		return err
	}
	dnsAt, err := optionalPort("transparent-dns-port", *dnsPort)
	if err != nil {
		return err
	}
	fake, err := fakeIPRange(*fakeIP)
	if err != nil {
		return err
	}
	if *maxConnections <= 0 {
		return fmt.Errorf("--max-connections %d is not above 0", *maxConnections)
	}
	if *maxLLMBodies <= 0 || *maxLLMBodies > 1<<20 {
		return fmt.Errorf("--max-llm-bodies-mib %d is not from 1 to %d", *maxLLMBodies, 1<<20)
	}
	if *idleTimeout <= 0 {
		return fmt.Errorf("--idle-timeout %v is not above 0", *idleTimeout)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	hold := statelock.Share
	if *replace {
		hold = func(dir string) (io.Closer, error) { return statelock.Replace(ctx, dir) }
	}
	held, err := hold(*state)
	switch {
	case err == nil:
		defer func() { _ = held.Close() }()
	case errors.Is(err, statelock.ErrHeld) || *replace:
		return fmt.Errorf("take the state directory %s: %w", *state, err)
	default:
		// A gateway whose workspaces need no CA runs with no directory it can write.
		log.Warn("egress cannot lock its state directory: another sluice may use it", "state", *state, "err", err)
	}

	src, passedOver, err := keys.Choose(*keyStore, keys.Dir(*keyDir), keys.NewKeychain(*keychainAccount))
	if err != nil {
		return err
	}
	if passedOver != nil {
		log.Warn("egress keeps its keys in the key directory: the OS keychain cannot be used", "dir", *keyDir, "err", passedOver)
	}
	if *createKey {
		id, err := src.Create()
		if err != nil {
			return fmt.Errorf("make a key: %w", err)
		}
		if id != "" {
			log.Info("made a key", "in", src.String(), "id", id)
		}
	}
	l, err := gateway.ListenUnix(*control)
	if err != nil {
		return err
	}
	privateKeys, refused := src.Load()
	for _, err := range refused {
		log.Error("egress refused a key", "err", err)
	}
	log.Info("keys", "in", src.String(), "ids", keys.IDs(privateKeys))
	meter, metricsSrv, err := serveMetrics(*metricsAt, log)
	if err != nil {
		return err
	}
	// A nil *provider.Broker in the interface would be a broker that is there; none is a nil
	// core.Broker.
	var tokenBrokerPort core.Broker
	if broker != nil {
		tokenBrokerPort = broker
	}
	// The records are numbered under one epoch, which the events' ids carry too; with no sink, the
	// ledger hands its records to none.
	epoch := core.NewEpoch()
	var sink core.Sink
	var sinkRuns sync.WaitGroup
	sinkCtx, stopSink := context.WithCancel(context.Background())
	defer func() {
		stopSink()
		sinkRuns.Wait()
	}()
	if eventsConf.URL != "" {
		s := events.New(eventsConf, epoch, log)
		sink = s
		sinkRuns.Go(func() { s.Run(sinkCtx) })
	}
	dialer := gateway.NewDialer()
	g := gateway.New(gateway.Config{Metrics: metrics.New(meter), Log: log, Authorities: ca.NewStore(*state), ControlSocket: *control, Version: version, Instance: *instance, Private: []string{*state, *keyDir},
		ProxyPort:      proxyAt,
		LLMPort:        llmAt,
		HTTPPort:       httpAt,
		TLSPort:        tlsAt,
		TCPPort:        tcpAt,
		DNSPort:        dnsAt,
		FakeIP:         fake,
		LimitedNames:   limitedNames,
		HostAddrs:      hostAddrs,
		HostAddrsTick:  hostAddrsTick,
		MaxConnections: *maxConnections,
		MaxLLMBodies:   *maxLLMBodies << 20,
		IdleTimeout:    *idleTimeout,
		Keys:           src.Load,
		Ledger:         core.NewLedger(epoch, sink),
		Dialer:         dialer,
		// A file that cannot be used refuses its destinations, not the start.
		DestinationRoots: destinationRoots(destinationCAs, log),
		Tokens:           provider.NewTokens(gateway.TokenClient(dialer, nil)),
		LLMClient:        gateway.LLMClient(dialer, nil),
		Broker:           tokenBrokerPort})
	srv := &http.Server{Handler: g.ControlHandler(), ReadHeaderTimeout: 5 * time.Second}
	errs := make(chan error, 1)
	go func() { errs <- srv.Serve(l) }()
	log.Info("serving", "control", *control)
	select {
	case <-ctx.Done():
	case err = <-errs:
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = errors.Join(err, srv.Shutdown(sctx), g.Close())
	if metricsSrv != nil {
		err = errors.Join(err, metricsSrv.Shutdown(sctx))
	}
	return err
}

// eventsConfig checks the events flags: a sink that is an http or https URL with a host, a token
// file, roots and a source only with a sink, roots only for https, and a source that defaults to
// /sluice/<the host's name>.
func eventsConfig(sink, tokenFile, caFile, source string, log *slog.Logger) (events.Config, error) {
	if sink == "" {
		if tokenFile != "" || caFile != "" || source != "" {
			return events.Config{}, errors.New("--events-token-file, --events-ca-file and --events-source need --events-sink")
		}
		return events.Config{}, nil
	}
	u, err := url.Parse(sink)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return events.Config{}, fmt.Errorf("--events-sink %q is not an http or https URL with a host", sink)
	}
	var sinkRoots *roots.File
	if caFile != "" {
		if u.Scheme != "https" {
			return events.Config{}, errors.New("--events-ca-file needs an https --events-sink")
		}
		if sinkRoots, err = roots.Load(caFile, log); err != nil {
			return events.Config{}, fmt.Errorf("--events-ca-file: %w", err)
		}
	}
	if source == "" {
		host, err := os.Hostname()
		if err != nil {
			return events.Config{}, fmt.Errorf("name the events' source: %w", err)
		}
		source = "/sluice/" + host
	}
	return events.Config{URL: sink, TokenFile: tokenFile, Roots: sinkRoots, Source: source}, nil
}

// tokenBroker returns the Broker of the token broker flags, or nil when --token-broker is empty, or
// refuses a token file, a CA file or a client certificate or key without a broker.
func tokenBroker(target, tokenFile, caFile, certFile, keyFile string, log *slog.Logger) (*provider.Broker, error) {
	if target == "" {
		if tokenFile != "" || caFile != "" || certFile != "" || keyFile != "" {
			return nil, errors.New("--token-broker-token-file, --token-broker-ca-file, --token-broker-cert-file and --token-broker-key-file need --token-broker")
		}
		return nil, nil
	}
	var opts []provider.BrokerOption
	if certFile != "" || keyFile != "" {
		opts = append(opts, provider.WithClientCert(certFile, keyFile))
	}
	b, err := provider.NewBroker(target, tokenFile, caFile, log, opts...)
	if err != nil {
		return nil, fmt.Errorf("--token-broker: %w", err)
	}
	return b, nil
}

// port returns the flag name's value as a TCP port, or an error when it is 0 or above 65535.
func port(name string, p uint) (uint16, error) {
	if p == 0 || p > 65535 {
		return 0, fmt.Errorf("--%s %d is not a TCP port", name, p)
	}
	return uint16(p), nil
}

// optionalPort returns the flag name's value as a TCP port, 0 for none, or an error when it is
// above 65535.
func optionalPort(name string, p uint) (uint16, error) {
	if p == 0 {
		return 0, nil
	}
	return port(name, p)
}

// fakeIPRange returns the --fake-ip-range flag's value, the zero Prefix for none, or an error when it
// is not an IPv4 range within core.FakeIPs.
func fakeIPRange(s string) (netip.Prefix, error) {
	if s == "" {
		return netip.Prefix{}, nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Bits() < core.FakeIPs.Bits() || !core.FakeIPs.Contains(p.Addr()) {
		return netip.Prefix{}, fmt.Errorf("--fake-ip-range %q is not a range within %v", s, core.FakeIPs)
	}
	return p.Masked(), nil
}

// addLimitedName returns names with the one a --limited-name flag's value gives, <name>=<port>[,<port>...],
// or an error when it gives none or a name names already holds.
func addLimitedName(names []core.LimitedName, s string) ([]core.LimitedName, error) {
	name, list, _ := strings.Cut(s, "=")
	var ports []uint16
	for p := range strings.SplitSeq(list, ",") {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("%q is not a TCP port", p)
		}
		ports = append(ports, uint16(n))
	}
	n, err := core.NewLimitedName(name, ports...)
	if err != nil {
		return nil, err
	}
	if slices.ContainsFunc(names, func(o core.LimitedName) bool { return o.Name() == n.Name() }) {
		return nil, fmt.Errorf("%s is given twice", n.Name())
	}
	return append(names, n), nil
}

// serveMetrics serves the gateway's OpenTelemetry metrics in Prometheus's format at /metrics on
// addr, and returns the meter the gateway's metrics count with and the server. An empty addr serves
// none and returns no meter, so the metrics count with one that records nothing.
func serveMetrics(addr string, log *slog.Logger) (metric.Meter, *http.Server, error) {
	if addr == "" {
		return nil, nil, nil
	}
	meter, h, err := metricsHandler()
	if err != nil {
		return nil, nil, err
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("listen for metrics at %s: %w", addr, err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
			log.Error("serve metrics", "err", err)
		}
	}()
	log.Info("serving metrics", "listen", l.Addr().String())
	return meter, srv, nil
}

// metricsHandler returns a meter and the handler that serves what it counts at /metrics in
// Prometheus's format, from a registry of its own.
func metricsHandler() (metric.Meter, http.Handler, error) {
	reg := prometheus.NewRegistry()
	exporter, err := otelprom.New(otelprom.WithRegisterer(reg))
	if err != nil {
		return nil, nil, fmt.Errorf("make the metrics exporter: %w", err)
	}
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	return sdkmetric.NewMeterProvider(sdkmetric.WithReader(exporter)).Meter("github.com/garamsh/sluice"), mux, nil
}

// addDestinationCA adds to into the file of each destination of s, a --destination-ca-file's value,
// by gateway.DestinationKey. It refuses a destination that is not one name or address with its port,
// and one that was added before.
func addDestinationCA(into map[string]string, s string) error {
	list, file, ok := strings.Cut(s, "=")
	if !ok || file == "" {
		return errors.New("it is not <host>:<port>[,<host>:<port>...]=<file>")
	}
	for one := range strings.SplitSeq(list, ",") {
		d, err := egressapi.ParseHost(one)
		if err != nil {
			return err
		}
		if d.Wildcard() || !strings.Contains(one, ":") {
			return fmt.Errorf("%q is not one name or address with its port", one)
		}
		host := d.Name()
		if d.Addr().IsValid() {
			host = d.Addr().String()
		}
		key := gateway.DestinationKey(host, d.Port())
		if _, ok := into[key]; ok {
			return fmt.Errorf("%q is given a file twice", one)
		}
		into[key] = file
	}
	return nil
}

// destinationRoots follows the file of each destination of files, one roots.File for each file.
func destinationRoots(files map[string]string, log *slog.Logger) map[string]*roots.File {
	read := map[string]*roots.File{}
	out := map[string]*roots.File{}
	for destination, file := range files {
		if read[file] == nil {
			read[file] = roots.Follow(file, log)
		}
		out[destination] = read[file]
	}
	return out
}
