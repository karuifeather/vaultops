package networking

import (
	"encoding/base64"
	"net/netip"
	"strings"
	"testing"
)

func TestChooseOverlay24AndMerge(t *testing.T) {
	n1 := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("10.80.0.0/23")}
	n2 := []netip.Prefix{netip.MustParsePrefix("10.82.0.0/24"), netip.MustParsePrefix("192.168.1.0/24")}
	merged := MergeOccupied([][]netip.Prefix{n1, n2})
	if len(merged) != 3 {
		t.Fatalf("expected 3 deduplicated prefixes, got %v", merged)
	}
	if _, err := ChooseOverlay24(merged, "10.82.0.0/24"); err == nil {
		t.Fatal("accepted overlapping requested overlayCIDR")
	}
	chosen, err := ChooseOverlay24(merged, "")
	if err != nil {
		t.Fatalf("ChooseOverlay24 failed: %v", err)
	}
	if chosen != netip.MustParsePrefix("10.82.1.0/24") {
		t.Fatalf("unexpected overlay CIDR: %s", chosen)
	}
}

func TestValidateBYOVLAN(t *testing.T) {
	occupied := []netip.Prefix{netip.MustParsePrefix("10.80.0.0/23"), netip.MustParsePrefix("10.90.0.0/24")}
	addrs := []netip.Addr{netip.MustParseAddr("10.90.0.10"), netip.MustParseAddr("10.90.0.11")}
	if _, err := ValidateBYOVLAN(occupied, "10.90.0.0/24", addrs); err != nil {
		t.Fatalf("ValidateBYOVLAN failed: %v", err)
	}
	if _, err := ValidateBYOVLAN(occupied, "10.80.0.0/24", addrs); err == nil {
		t.Fatal("accepted VLAN colliding with owned /23")
	}
	if _, err := ValidateBYOVLAN(occupied, "10.90.0.0/24", []netip.Addr{netip.MustParseAddr("10.91.0.5")}); err == nil {
		t.Fatal("accepted VLAN address outside subnet")
	}
}

func TestWireGuardKeypairAndConfig(t *testing.T) {
	priv, pub, err := GenerateWireGuardKeypair()
	if err != nil {
		t.Fatal(err)
	}
	pb, err := base64.StdEncoding.DecodeString(priv)
	if err != nil || len(pb) != 32 {
		t.Fatalf("invalid private key length: %d, %v", len(pb), err)
	}
	pubb, err := base64.StdEncoding.DecodeString(pub)
	if err != nil || len(pubb) != 32 {
		t.Fatalf("invalid public key length: %d, %v", len(pubb), err)
	}
	cfg := RenderWireGuardConfig(priv, 51820, []MeshPeer{{
		NodeID:     "pi",
		Address:    netip.MustParseAddr("192.168.1.102"),
		OverlayIP:  netip.MustParseAddr("10.82.1.2"),
		PublicKey:  pub,
		ListenPort: 51820,
	}})
	if !strings.Contains(cfg, "AllowedIPs = 10.82.1.2/32") || strings.Contains(cfg, "0.0.0.0/0") || strings.Contains(cfg, "Address =") {
		t.Fatalf("unexpected WireGuard config:\n%s", cfg)
	}
}
