package networkpolicy

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func remoteBackupFixture() Spec {
	s := fixture()
	s.HasRemote = true
	s.HasBackupEgress = true
	return s
}

func TestRemoteAndBackupSubnetsAndRules(t *testing.T) {
	p, err := New(remoteBackupFixture())
	if err != nil {
		t.Fatal(err)
	}
	if p.App.String() != "10.80.1.0/25" || p.Remote.String() != "10.80.1.128/27" ||
		p.Origin.String() != "10.80.1.160/27" || p.Backup.String() != "10.80.1.192/26" {
		t.Fatalf("unexpected CIDR partitioning: %+v", p)
	}
	for _, pair := range [][2]netip.Prefix{
		{p.Front, p.App}, {p.App, p.Remote}, {p.Remote, p.Origin}, {p.Origin, p.Backup},
	} {
		if pair[0].Overlaps(pair[1]) {
			t.Fatalf("subnets overlap: %s and %s", pair[0], pair[1])
		}
	}
	if !p.Remote.Contains(p.TunnelRemote) || !p.Remote.Contains(p.RemoteGateway) || !p.Origin.Contains(p.ProxyOrigin) || !p.App.Contains(p.OriginApp) || !p.Backup.Contains(p.BackupWorker) {
		t.Fatalf("host addresses outside owned subnets: %+v", p)
	}

	closed := p.RemoteRules(false)
	if strings.Contains(closed, " accept ") || strings.Count(closed, " drop ") != 8 {
		t.Fatalf("closed remote rules are not fail-closed:\n%s", closed)
	}
	open := p.RemoteRules(true)
	for _, want := range []string{
		p.TunnelRemote.String() + " ip daddr " + p.ProxyOrigin.String() + " tcp dport 8444",
		"ct original ip daddr " + p.RemoteGateway.String() + " ct original proto-dst 8444",
		"10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16",
		"tcp dport { 443, 7844, 53 }",
		"udp dport { 7844, 53 }",
	} {
		if !strings.Contains(open, want) {
			t.Errorf("open remote rules missing %q", want)
		}
	}
	if strings.Count(open, "add rule ") != 14 {
		t.Fatalf("open remote rules count = %d, want 14", strings.Count(open, "add rule "))
	}

	bClosed := p.BackupRules(false)
	if strings.Contains(bClosed, " accept ") || strings.Count(bClosed, " drop ") != 4 {
		t.Fatalf("closed backup rules are not fail-closed:\n%s", bClosed)
	}
	bOpen := p.BackupRules(true)
	if !strings.Contains(bOpen, p.BackupWorker.String()) || strings.Count(bOpen, "add rule ") != 8 {
		t.Fatalf("unexpected open backup rules:\n%s", bOpen)
	}
}

func TestRemoteBridgesAndScopedTableVerification(t *testing.T) {
	p, err := New(remoteBackupFixture())
	if err != nil {
		t.Fatal(err)
	}
	specs := bridgeSpecs(p)
	if len(specs) != 5 {
		t.Fatalf("bridgeSpecs len = %d, want 5", len(specs))
	}
	if err := ApplyScopedTable(context.Background(), p.RemoteRules(false), func(_ context.Context, _ []byte, _ ...string) ([]byte, error) {
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	marker := "vaultops:" + p.Spec.Name + ":remote:v1"
	var items []any
	for _, name := range []string{"forward", "input", "output"} {
		items = append(items, map[string]any{"chain": map[string]any{"name": name}})
	}
	for i := 0; i < 8; i++ {
		items = append(items, map[string]any{"rule": map[string]any{"comment": marker}})
	}
	payload, _ := json.Marshal(map[string]any{"nftables": items})
	exec := func(_ context.Context, _ []byte, _ ...string) ([]byte, error) { return payload, nil }
	if err := VerifyScopedTable(context.Background(), p.RemoteTable, marker, 8, exec); err != nil {
		t.Fatal(err)
	}
	if err := VerifyScopedTable(context.Background(), p.RemoteTable, marker, 14, exec); err == nil {
		t.Fatal("VerifyScopedTable accepted wrong rule count")
	}
}
