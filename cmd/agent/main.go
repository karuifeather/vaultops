// Command vaultops-agent runs an optional, narrowly scoped mTLS node agent.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"vaultops.local/foundation/internal/agent"
	"vaultops.local/foundation/internal/inventory"
	"vaultops.local/foundation/internal/preflight"
	"vaultops.local/foundation/internal/transport"
)

type localBackend struct {
	nodeID string
}

func (b localBackend) Inspect(ctx context.Context) (inventory.HostFacts, error) {
	return inventory.InspectLocal(ctx, "/tmp", "", preflight.Runner(transport.DefaultRunner))
}

func (b localBackend) ApplyBundle(ctx context.Context, bundle transport.NodeBundle) error {
	return transport.ApplyNodeBundleLocally(ctx, bundle)
}

func (b localBackend) Observe(ctx context.Context, deploymentName, root string) (transport.NodeHealth, error) {
	return transport.ObserveNodeLocally(ctx, b.nodeID, deploymentName, root)
}

func (b localBackend) RemoveOwned(ctx context.Context, deploymentName, root string) error {
	return transport.RemoveNodeOwnedLocally(ctx, deploymentName, root)
}

func main() {
	nodeID := flag.String("node-id", "", "enrolled node identifier")
	listen := flag.String("listen", "127.0.0.1:9443", "private listen host:port")
	caFile := flag.String("ca", "", "cluster CA certificate path")
	certFile := flag.String("cert", "", "node TLS certificate path")
	keyFile := flag.String("key", "", "node TLS private key path")
	flag.Parse()

	if *nodeID == "" || *caFile == "" || *certFile == "" || *keyFile == "" {
		fmt.Fprintln(os.Stderr, "usage: vaultops-agent --node-id ID --listen IP:PORT --ca FILE --cert FILE --key FILE")
		os.Exit(2)
	}
	srv, tlsCfg, err := agent.NewServer(agent.ServerConfig{
		NodeID:     *nodeID,
		ListenAddr: *listen,
		CAFile:     *caFile,
		CertFile:   *certFile,
		KeyFile:    *keyFile,
		Backend:    localBackend{nodeID: *nodeID},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "agent startup failed: %v\n", err)
		os.Exit(1)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	if err := agent.ListenAndServeTLS(ctx, srv, tlsCfg); err != nil {
		fmt.Fprintf(os.Stderr, "agent stopped with error: %v\n", err)
		os.Exit(1)
	}
}
