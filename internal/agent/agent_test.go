package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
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

type fakeBackend struct {
	removed bool
}

func (f *fakeBackend) Inspect(_ context.Context) (inventory.HostFacts, error) {
	return inventory.HostFacts{Platform: "linux/arm64", Arch: "arm64", CPUs: 4, MemoryAvailableMiB: 2048, DiskFreeMiB: 10000}, nil
}
func (f *fakeBackend) ApplyBundle(_ context.Context, _ transport.NodeBundle) error { return nil }
func (f *fakeBackend) Observe(_ context.Context, _, _ string) (transport.NodeHealth, error) {
	return transport.NodeHealth{NodeID: "pi", Healthy: true, MeshVerified: true}, nil
}
func (f *fakeBackend) RemoveOwned(_ context.Context, _, _ string) error {
	f.removed = true
	return nil
}

func TestAgentMTLSAuthzAndRevocation(t *testing.T) {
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
	cliCert, cliKey, cliSerial, err := inventory.IssueNodeCert(root, "vaultops-coordinator", netip.MustParseAddr("127.0.0.1"), true, now)
	if err != nil {
		t.Fatal(err)
	}
	wrongCert, wrongKey, _, err := inventory.IssueNodeCert(root, "rogue-node", netip.MustParseAddr("127.0.0.1"), true, now)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	caPath := write("ca.crt", caPEM)
	srvCertPath := write("srv.crt", srvCert)
	srvKeyPath := write("srv.key", srvKey)
	cliCertPath := write("cli.crt", cliCert)
	cliKeyPath := write("cli.key", cliKey)
	wrongCertPath := write("wrong.crt", wrongCert)
	wrongKeyPath := write("wrong.key", wrongKey)

	backend := &fakeBackend{}
	srv, tlsCfg, err := NewServer(ServerConfig{
		NodeID: "pi", CAFile: caPath, CertFile: srvCertPath, KeyFile: srvKeyPath, Backend: backend,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(srv.Handler())
	ts.TLS = tlsCfg
	ts.StartTLS()
	defer ts.Close()

	// Unauthenticated plain HTTP / client without cert must be rejected.
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	noCertHTTP := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	if _, err := noCertHTTP.Get(ts.URL + "/v1/inspect"); err == nil {
		t.Fatal("expected unauthenticated client rejection")
	}

	// Wrong CN client must receive 403 Forbidden.
	wrongClient, err := transport.NewAgentClient("pi", config.NodeAgent{
		Endpoint: ts.URL, CAFile: caPath, CertFile: wrongCertPath, KeyFile: wrongKeyPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrongClient.Inspect(context.Background()); err == nil {
		t.Fatal("expected wrong CN client rejection")
	}

	// Valid coordinator mTLS client succeeds.
	client, err := transport.NewAgentClient("pi", config.NodeAgent{
		Endpoint: ts.URL, CAFile: caPath, CertFile: cliCertPath, KeyFile: cliKeyPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	facts, err := client.Inspect(context.Background())
	if err != nil || facts.Arch != "arm64" {
		t.Fatalf("Inspect failed: %+v, %v", facts, err)
	}
	// Cross-node bundle targeting a different nodeID must be rejected (T06).
	otherBundle := transport.NodeBundle{DeploymentName: "home", NodeID: "other", Root: "/srv/vaultops/home"}
	otherBundle.Digest, _ = otherBundle.ComputeDigest()
	if err := client.ApplyBundle(context.Background(), otherBundle); err == nil {
		t.Fatal("accepted bundle targeting a different nodeID")
	}
	// Revoking client cert serial must immediately block requests.
	srv.RevokeSerial(cliSerial)
	if _, err := client.Inspect(context.Background()); err == nil {
		t.Fatal("expected revoked client certificate rejection")
	}
}
