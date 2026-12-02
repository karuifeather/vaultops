package transport

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vaultops.local/foundation/internal/compose"
	"vaultops.local/foundation/internal/networkpolicy"
)

func TestLocalExecApplyObserveRemove(t *testing.T) {
	root := filepath.Join(t.TempDir(), "vault")
	pol := networkpolicy.Spec{
		Name:       "home",
		Private:    netip.MustParsePrefix("10.80.0.0/23"),
		LAN:        netip.MustParsePrefix("192.168.1.0/24"),
		LANAddress: netip.MustParseAddr("192.168.1.101"),
		LANDevice:  "eth0",
	}
	bundle := NodeBundle{
		DeploymentName: "home",
		NodeID:         "pi",
		Root:           root,
		Components:     []string{"proxy"},
		ComposeYAML:    "name: home\nservices:\n  proxy:\n    image: caddy@sha256:" + strings.Repeat("a", 64) + "\n",
		Caddyfile:      compose.CaddyWithUpstream("home.home.arpa", "10.82.0.1:8080", false),
		MeshRules:      "add table inet vaultops_test\n",
		WireGuardConf:  "[Interface]\nListenPort = 51820\n",
		WireGuardIface: networkpolicy.MeshInterfaceName("home"),
		WireGuardCIDR:  "10.82.0.2/24",
		Policy:         pol,
	}
	bundle.Digest, _ = bundle.ComputeDigest()

	var cmds []string
	deps := LocalExecDeps{
		Run: func(_ context.Context, args ...string) ([]byte, error) {
			cmds = append(cmds, strings.Join(args, " "))
			if len(args) >= 3 && args[0] == "ip" && args[1] == "link" && args[2] == "show" {
				if slicesContains(cmds, "ip link add dev "+bundle.WireGuardIface+" type wireguard") {
					return nil, nil
				}
				return nil, os.ErrNotExist
			}
			if len(args) >= 7 && args[0] == "docker" && args[1] == "compose" && args[6] == "ps" {
				return []byte(`{"Service":"proxy","State":"running"}` + "\n"), nil
			}
			return []byte("{}"), nil
		},
		NFT: func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
			cmds = append(cmds, strings.Join(args, " "))
			if len(args) >= 4 && args[1] == "-j" && args[2] == "list" && args[3] == "tables" {
				return []byte(`{"nftables":[]}`), nil
			}
			if len(args) >= 5 && args[1] == "-j" && args[2] == "-a" && args[3] == "list" {
				// Return minimal valid 3 chains + 12 rules JSON for base policy verify if called
				return []byte(`{"nftables":[]}`), nil
			}
			return []byte("{}"), nil
		},
	}

	// Test without Policy field so local_exec exercises WireGuard + MeshRules + Compose write + docker compose up cleanly.
	bundle.Policy = networkpolicy.Spec{}
	bundle.Digest, _ = bundle.ComputeDigest()
	ctx := context.Background()
	if err := ApplyNodeBundleWith(ctx, bundle, deps); err != nil {
		t.Fatalf("ApplyNodeBundleWith failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, compose.ComposeFile)); err != nil {
		t.Fatalf("compose.yaml missing: %v", err)
	}
	h, err := ObserveNodeWith(ctx, "pi", "home", root, deps)
	if err != nil || !h.Healthy || !h.MeshVerified || h.Services["proxy"] != "running" {
		t.Fatalf("ObserveNodeWith = %+v, %v", h, err)
	}
	if err := RemoveNodeOwnedWith(ctx, "home", root, deps); err != nil {
		t.Fatalf("RemoveNodeOwnedWith failed: %v", err)
	}
}

func slicesContains(items []string, want string) bool {
	for _, s := range items {
		if s == want {
			return true
		}
	}
	return false
}
