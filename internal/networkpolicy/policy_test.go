package networkpolicy

import (
	"net/netip"
	"strings"
	"testing"
)

func fixture() Spec {
	return Spec{
		Name: "home-vault", Private: netip.MustParsePrefix("10.80.0.0/23"),
		LAN:        netip.MustParsePrefix("192.168.40.0/24"),
		LANAddress: netip.MustParseAddr("192.168.40.10"), LANDevice: "eno1",
	}
}

func TestRulesScopeAndAllowedFlow(t *testing.T) {
	p, err := New(fixture())
	if err != nil {
		t.Fatal(err)
	}
	if p.Front.String() != "10.80.0.0/24" || p.App.String() != "10.80.1.0/24" ||
		p.ProxyFront.String() != "10.80.0.10" || p.ProxyApp.String() != "10.80.1.10" ||
		p.VaultApp.String() != "10.80.1.11" {
		t.Fatalf("unexpected owned addresses: %+v", p)
	}
	rules := p.Rules()
	for _, want := range []string{
		"add table inet " + p.Table,
		"hook forward priority -150; policy accept",
		"ip saddr 192.168.40.0/24 ip daddr 10.80.0.10 tcp dport 8443",
		"ct status dnat ct original ip daddr 192.168.40.10 ct original proto-dst 443",
		"iifname \"" + p.FrontBridge + "\" drop",
		"oifname \"" + p.FrontBridge + "\" drop",
		"iifname \"" + p.AppBridge + "\" drop",
		"oifname \"" + p.AppBridge + "\" drop",
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(rules, "flush ruleset") || strings.Contains(rules, "delete table") ||
		strings.Contains(rules, "policy drop") || strings.Contains(rules, "ip6 daddr") {
		t.Fatal("rules change unrelated policy or create an IPv6 allowance")
	}
	if got := strings.Count(rules, "add rule "); got != 12 {
		t.Fatalf("got %d scoped rules, want 12", got)
	}
}

func TestRejectInvalidPolicy(t *testing.T) {
	for _, change := range []func(*Spec){
		func(s *Spec) { s.Name = "bad; flush ruleset" },
		func(s *Spec) { s.LANDevice = "eth0;delete" },
		func(s *Spec) { s.LAN = netip.MustParsePrefix("10.80.0.0/24") },
		func(s *Spec) { s.LANAddress = netip.MustParseAddr("8.8.8.8") },
		func(s *Spec) { s.Private = netip.MustParsePrefix("10.80.1.0/23") },
		func(s *Spec) { s.Private = netip.MustParsePrefix("fd00::/23") },
	} {
		spec := fixture()
		change(&spec)
		if _, err := New(spec); err == nil {
			t.Errorf("accepted unsafe policy %+v", spec)
		}
	}
}
