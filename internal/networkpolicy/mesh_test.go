package networkpolicy

import (
	"net/netip"
	"strings"
	"testing"
)

func TestMeshPolicyAndRemoteFenceNonBypass(t *testing.T) {
	meshIPs := map[string]netip.Addr{
		"laptop": netip.MustParseAddr("10.82.0.1"),
		"pi":     netip.MustParseAddr("10.82.0.2"),
	}
	lanIPs := map[string]netip.Addr{
		"laptop": netip.MustParseAddr("192.168.1.101"),
		"pi":     netip.MustParseAddr("192.168.1.102"),
	}
	assignments := map[string]string{
		"vault":      "laptop",
		"db":         "laptop",
		"proxy":      "laptop",
		"remote":     "pi",
		"backup":     "pi",
		"monitoring": "pi",
	}

	// Remote disabled: remote(pi) -> vault(laptop):8080 MUST NOT be allowed over the overlay!
	closedSpec, err := BuildNodeMeshSpec("home", "laptop", "wireguard", MeshInterfaceName("home"), 51820, meshIPs, lanIPs, assignments, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, flow := range closedSpec.AllowedInbound {
		if flow.Port == AppPort {
			t.Fatalf("remote->vault overlay flow emitted while remote disabled: %+v", flow)
		}
	}
	rules, err := MeshRules(closedSpec)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rules, "ip saddr 192.168.1.102 udp dport 51820") ||
		!strings.Contains(rules, "udp dport 51820 drop") ||
		!strings.Contains(rules, "tcp dport 443") ||
		strings.Contains(rules, "tcp dport 8080") {
		t.Fatalf("unexpected closed mesh rules:\n%s", rules)
	}

	// Remote enabled: remote(pi) -> vault(laptop):8080 becomes explicitly allowed.
	openSpec, err := BuildNodeMeshSpec("home", "laptop", "wireguard", MeshInterfaceName("home"), 51820, meshIPs, lanIPs, assignments, true)
	if err != nil {
		t.Fatal(err)
	}
	openRules, err := MeshRules(openSpec)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(openRules, "ip saddr 10.82.0.2 ip daddr 10.82.0.1 tcp dport 8080") {
		t.Fatalf("expected remote->vault flow when remote enabled:\n%s", openRules)
	}
}
