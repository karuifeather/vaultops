package compose

import (
	"net/netip"
	"strings"
	"testing"

	"vaultops.local/foundation/internal/networkpolicy"
)

func TestRenderNodeFilesDistributed(t *testing.T) {
	imgs, err := QualifiedImages()
	if err != nil {
		t.Fatal(err)
	}
	p, err := networkpolicy.New(networkpolicy.Spec{
		Name:       "home",
		Private:    netip.MustParsePrefix("10.80.0.0/23"),
		LAN:        netip.MustParsePrefix("192.168.1.0/24"),
		LANAddress: netip.MustParseAddr("192.168.1.101"),
		LANDevice:  "eth0",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Laptop hosts vault+db; Pi hosts proxy+backup+monitoring.
	laptopFiles, err := RenderNodeFiles(NodeRenderOptions{
		DeploymentName: "home",
		NodeID:         "laptop",
		Root:           "/srv/vaultops/home",
		Policy:         p,
		Images:         imgs,
		Hostname:       "home.home.arpa",
		DatabaseEngine: "sqlite",
		Components:     []string{"vault", "db"},
		BindIP:         netip.MustParseAddr("10.82.0.1"),
		VaultUpstream:  "expose",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(laptopFiles.Compose, `"10.82.0.1:8080:8080/tcp"`) ||
		strings.Contains(laptopFiles.Compose, "0.0.0.0") ||
		strings.Contains(laptopFiles.Compose, "proxy:") {
		t.Fatalf("unexpected laptop compose:\n%s", laptopFiles.Compose)
	}

	piFiles, err := RenderNodeFiles(NodeRenderOptions{
		DeploymentName: "home",
		NodeID:         "pi",
		Root:           "/srv/vaultops/home",
		Policy:         p,
		Images:         imgs,
		Hostname:       "home.home.arpa",
		DatabaseEngine: "sqlite",
		Components:     []string{"proxy", "backup", "monitoring"},
		BindIP:         netip.MustParseAddr("10.82.0.2"),
		VaultUpstream:  "10.82.0.1:8080",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(piFiles.Caddy, "reverse_proxy 10.82.0.1:8080") ||
		strings.Contains(piFiles.Compose, "vault:") {
		t.Fatalf("unexpected pi files:\n%s\n%s", piFiles.Compose, piFiles.Caddy)
	}

	// Worker-only node (backup + monitoring only) emits no unnecessary vault/proxy compose file.
	workerOnly, err := RenderNodeFiles(NodeRenderOptions{
		DeploymentName: "home",
		NodeID:         "pi-backup",
		Root:           "/srv/vaultops/home",
		Policy:         p,
		Images:         imgs,
		Hostname:       "home.home.arpa",
		DatabaseEngine: "sqlite",
		Components:     []string{"backup", "monitoring"},
	})
	if err != nil || workerOnly.Compose != "" {
		t.Fatalf("expected empty compose for worker-only node, got %+v, %v", workerOnly, err)
	}
}
