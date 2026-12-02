package agent

import (
	"context"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/inventory"
	"vaultops.local/foundation/internal/transport"
)

func TestAgentHealthApplyRemoveAndMethodValidation(t *testing.T) {
	root := filepath.Join(t.TempDir(), "root")
	now := time.Now().UTC()
	caPEM, _, _, err := inventory.EnsureClusterCA(root, now)
	if err != nil {
		t.Fatal(err)
	}
	srvCert, srvKey, _, err := inventory.IssueNodeCert(root, "pi", netip.MustParseAddr("127.0.0.1"), false, now)
	if err != nil {
		t.Fatal(err)
	}
	cliCert, cliKey, _, err := inventory.IssueNodeCert(root, "vaultops-coordinator", netip.MustParseAddr("127.0.0.1"), true, now)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		_ = os.WriteFile(p, b, 0600)
		return p
	}
	backend := &fakeBackend{}
	srv, tlsCfg, err := NewServer(ServerConfig{
		NodeID: "pi", CAFile: write("ca.crt", caPEM),
		CertFile: write("srv.crt", srvCert), KeyFile: write("srv.key", srvKey),
		Backend: backend,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(srv.Handler())
	ts.TLS = tlsCfg
	ts.StartTLS()
	defer ts.Close()

	client, err := transport.NewAgentClient("pi", config.NodeAgent{
		Endpoint: ts.URL, CAFile: write("ca2.crt", caPEM),
		CertFile: write("cli.crt", cliCert), KeyFile: write("cli.key", cliKey),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	h, err := client.Observe(ctx, "home", "/srv/vaultops/home")
	if err != nil || !h.Healthy || !h.MeshVerified {
		t.Fatalf("Observe failed: %+v, %v", h, err)
	}
	b := transport.NodeBundle{DeploymentName: "home", NodeID: "pi", Root: "/srv/vaultops/home", Components: []string{"backup"}}
	b.Digest, _ = b.ComputeDigest()
	if err := client.ApplyBundle(ctx, b); err != nil {
		t.Fatalf("ApplyBundle failed: %v", err)
	}
	if err := client.RemoveOwned(ctx, "home", "/srv/vaultops/home"); err != nil || !backend.removed {
		t.Fatalf("RemoveOwned failed: %v, removed=%v", err, backend.removed)
	}
	// Relative path in health query must be rejected.
	if _, err := client.Observe(ctx, "home", "relative/path"); err == nil {
		t.Fatal("expected relative path rejection on /v1/health")
	}
}
