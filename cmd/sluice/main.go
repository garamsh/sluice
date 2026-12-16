// Command sluice is the egress gateway: it carries the CONNECT tunnels of the workspaces its
// caller gives it, by their source addresses on a host, or by their own unix sockets on a PC, to
// the destination hosts each may reach, and serves its control API on a unix socket
// (docs/egress.md).
package main

import (
	"context"
	"crypto/ecdh"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/garamsh/sluice/internal/ca"
	"github.com/garamsh/sluice/internal/gateway"
	"github.com/garamsh/sluice/internal/keys"
)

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
	keyDir := flag.String("keys", gateway.DefaultKeyDir, "the directory of the private keys secrets are sealed to, one PKCS#8 PEM file each, mode 0600")
	httpPort := flag.Uint("transparent-http-port", 0, "the TCP port at the table's listen address where the host's firewall sends a workspace's port 80; 0 opens no transparent HTTP listener")
	tlsPort := flag.Uint("transparent-tls-port", 0, "the TCP port at the table's listen address where the host's firewall sends a workspace's port 443; 0 opens no transparent TLS listener")
	createKey := flag.Bool("create-key", false, "make an X25519 key in the --keys directory, PKCS#8 PEM, mode 0600, when it holds none, as a gateway run on its own on a PC needs")
	flag.Parse()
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
	log := slog.Default()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *createKey {
		id, err := keys.Create(*keyDir)
		if err != nil {
			return fmt.Errorf("make a key: %w", err)
		}
		if id != "" {
			log.Info("made a key", "dir", *keyDir, "id", id)
		}
	}
	l, err := gateway.ListenUnix(*control)
	if err != nil {
		return err
	}
	held, refused := keys.Load(*keyDir)
	for _, err := range refused {
		log.Error("egress refused a key", "err", err)
	}
	log.Info("keys", "dir", *keyDir, "ids", keys.IDs(held))
	g := gateway.New(gateway.Config{Log: log, Authorities: ca.NewStore(*state), ControlSocket: *control,
		ProxyPort: proxyAt,
		LLMPort:   llmAt,
		HTTPPort:  httpAt,
		TLSPort:   tlsAt,
		Keys:      func() (map[string]*ecdh.PrivateKey, []error) { return keys.Load(*keyDir) }})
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
	return errors.Join(err, srv.Shutdown(sctx), g.Close())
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
