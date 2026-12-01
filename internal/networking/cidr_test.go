package networking

import (
	"net/netip"
	"strings"
	"testing"
)

func TestChooseSkipsConflicts(t *testing.T) {
	occupied := []netip.Prefix{
		netip.MustParsePrefix("192.168.0.0/24"),
		netip.MustParsePrefix("10.80.0.0/24"),
		netip.MustParsePrefix("172.17.0.0/16"),
	}
	got, err := Choose(occupied, "")
	if err != nil || got.String() != "10.80.2.0/23" {
		t.Fatalf("Choose() = %v, %v", got, err)
	}
	if _, err := Choose(occupied, "10.80.0.0/23"); err == nil {
		t.Fatal("accepted requested CIDR overlapping the host")
	}
	got, err = Choose(occupied, "10.90.0.0/23")
	if err != nil || got.String() != "10.90.0.0/23" {
		t.Fatalf("requested CIDR = %v, %v", got, err)
	}
}

func TestRejectUnsafeCIDR(t *testing.T) {
	for _, value := range []string{
		"", "0.0.0.0/23", "8.8.8.0/23", "10.80.1.0/23",
		"10.80.0.0/24", "10.80.0.0/16", "fd00::/23", "10.80.0.1/23",
	} {
		if _, err := ParseOwnedCIDR(value); err == nil {
			t.Errorf("accepted %q", value)
		}
	}
}

func TestChooseFailsWhenPoolsOccupied(t *testing.T) {
	occupied := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
	}
	if _, err := Choose(occupied, ""); err == nil || !strings.Contains(err.Error(), "no conflict-free") {
		t.Fatalf("expected exhaustion error, got %v", err)
	}
}
