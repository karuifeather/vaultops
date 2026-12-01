package networkpolicy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
)

// RemoteRules returns an atomic nftables transaction for the isolated remote
// connector and remote-origin bridges. Closed mode drops all traffic on both.
func (p Policy) RemoteRules(open bool) string {
	if !p.Spec.HasRemote {
		return ""
	}
	marker := "vaultops:" + p.Spec.Name + ":remote:v1"
	t := p.RemoteTable
	header := fmt.Sprintf(`add table inet %s
flush table inet %s
add chain inet %s forward { type filter hook forward priority -150; policy accept; }
add chain inet %s input { type filter hook input priority 0; policy accept; }
add chain inet %s output { type filter hook output priority 0; policy accept; }
`, t, t, t, t, t)
	if !open {
		return header + fmt.Sprintf(`add rule inet %s forward iifname %q drop comment %q
add rule inet %s forward oifname %q drop comment %q
add rule inet %s forward iifname %q drop comment %q
add rule inet %s forward oifname %q drop comment %q
add rule inet %s input iifname %q drop comment %q
add rule inet %s input iifname %q drop comment %q
add rule inet %s output oifname %q drop comment %q
add rule inet %s output oifname %q drop comment %q
`,
			t, p.RemoteBridge, marker,
			t, p.RemoteBridge, marker,
			t, p.OriginBridge, marker,
			t, p.OriginBridge, marker,
			t, p.RemoteBridge, marker,
			t, p.OriginBridge, marker,
			t, p.RemoteBridge, marker,
			t, p.OriginBridge, marker)
	}
	return header + fmt.Sprintf(`add rule inet %s forward iifname %q oifname %q ip saddr %s ip daddr %s tcp dport %d ct state new,established ct status dnat ct original ip daddr %s ct original proto-dst %d accept comment %q
add rule inet %s forward iifname %q oifname %q ip saddr %s ip daddr %s ct state established,related ct status dnat ct original ip daddr %s ct original proto-dst %d accept comment %q
add rule inet %s forward iifname %q oifname != %q ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 127.0.0.0/8, 100.64.0.0/10 } drop comment %q
add rule inet %s forward iifname %q oifname != %q ip saddr %s tcp dport { 443, 7844, 53 } ct state new,established accept comment %q
add rule inet %s forward iifname %q oifname != %q ip saddr %s udp dport { 7844, 53 } ct state new,established accept comment %q
add rule inet %s forward oifname %q ip daddr %s ct state established,related accept comment %q
add rule inet %s forward iifname %q drop comment %q
add rule inet %s forward oifname %q drop comment %q
add rule inet %s forward iifname %q drop comment %q
add rule inet %s forward oifname %q drop comment %q
add rule inet %s input iifname %q drop comment %q
add rule inet %s input iifname %q drop comment %q
add rule inet %s output oifname %q drop comment %q
add rule inet %s output oifname %q drop comment %q
`,
		t, p.RemoteBridge, p.OriginBridge, p.TunnelRemote, p.ProxyOrigin, RemoteOriginPort, p.RemoteGateway, RemoteOriginPort, marker,
		t, p.OriginBridge, p.RemoteBridge, p.ProxyOrigin, p.TunnelRemote, p.RemoteGateway, RemoteOriginPort, marker,
		t, p.RemoteBridge, p.RemoteBridge, marker,
		t, p.RemoteBridge, p.RemoteBridge, p.TunnelRemote, marker,
		t, p.RemoteBridge, p.RemoteBridge, p.TunnelRemote, marker,
		t, p.RemoteBridge, p.TunnelRemote, marker,
		t, p.RemoteBridge, marker,
		t, p.RemoteBridge, marker,
		t, p.OriginBridge, marker,
		t, p.OriginBridge, marker,
		t, p.RemoteBridge, marker,
		t, p.OriginBridge, marker,
		t, p.RemoteBridge, marker,
		t, p.OriginBridge, marker)
}

// BackupRules returns an atomic nftables transaction for the isolated offsite
// backup egress bridge. Closed by default; open only permits WAN HTTPS/DNS.
func (p Policy) BackupRules(open bool) string {
	if !p.Spec.HasBackupEgress {
		return ""
	}
	marker := "vaultops:" + p.Spec.Name + ":backup:v1"
	t := p.BackupTable
	header := fmt.Sprintf(`add table inet %s
flush table inet %s
add chain inet %s forward { type filter hook forward priority -150; policy accept; }
add chain inet %s input { type filter hook input priority 0; policy accept; }
add chain inet %s output { type filter hook output priority 0; policy accept; }
`, t, t, t, t, t)
	if !open {
		return header + fmt.Sprintf(`add rule inet %s forward iifname %q drop comment %q
add rule inet %s forward oifname %q drop comment %q
add rule inet %s input iifname %q drop comment %q
add rule inet %s output oifname %q drop comment %q
`, t, p.BackupBridge, marker, t, p.BackupBridge, marker, t, p.BackupBridge, marker, t, p.BackupBridge, marker)
	}
	return header + fmt.Sprintf(`add rule inet %s forward iifname %q oifname != %q ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 127.0.0.0/8, 100.64.0.0/10 } drop comment %q
add rule inet %s forward iifname %q oifname != %q ip saddr %s tcp dport { 443, 53 } ct state new,established accept comment %q
add rule inet %s forward iifname %q oifname != %q ip saddr %s udp dport 53 ct state new,established accept comment %q
add rule inet %s forward oifname %q ip daddr %s ct state established,related accept comment %q
add rule inet %s forward iifname %q drop comment %q
add rule inet %s forward oifname %q drop comment %q
add rule inet %s input iifname %q drop comment %q
add rule inet %s output oifname %q drop comment %q
`,
		t, p.BackupBridge, p.BackupBridge, marker,
		t, p.BackupBridge, p.BackupBridge, p.BackupWorker, marker,
		t, p.BackupBridge, p.BackupBridge, p.BackupWorker, marker,
		t, p.BackupBridge, p.BackupWorker, marker,
		t, p.BackupBridge, marker,
		t, p.BackupBridge, marker,
		t, p.BackupBridge, marker,
		t, p.BackupBridge, marker)
}

func ApplyScopedTable(ctx context.Context, rules string, exec Executor) error {
	if rules == "" {
		return nil
	}
	raw := []byte(rules)
	if _, err := exec(ctx, raw, "nft", "-c", "-f", "-"); err != nil {
		return errors.New("nft scoped policy validation failed")
	}
	if _, err := exec(ctx, raw, "nft", "-f", "-"); err != nil {
		return errors.New("nft scoped policy transaction failed")
	}
	return nil
}

// VerifyScopedTable verifies that tableName exists with the expected rule count
// and marker comment on every rule (for example 8 rules for closed remote fence).
func VerifyScopedTable(ctx context.Context, tableName, marker string, wantRules int, exec Executor) error {
	output, err := exec(ctx, nil, "nft", "-j", "-a", "list", "table", "inet", tableName)
	if err != nil {
		return fmt.Errorf("owned nftables table %s is absent or unreadable", tableName)
	}
	var doc struct {
		Items []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(output, &doc); err != nil {
		return errors.New("owned nftables table output is invalid")
	}
	rules, chains := 0, 0
	for _, entry := range doc.Items {
		if _, ok := entry["chain"]; ok {
			chains++
		}
		if raw, ok := entry["rule"]; ok {
			var r struct {
				Comment string `json:"comment"`
			}
			if err := json.Unmarshal(raw, &r); err != nil || r.Comment != marker {
				return errors.New("owned nftables rule marker changed")
			}
			rules++
		}
	}
	if chains != 3 || rules != wantRules {
		return fmt.Errorf("owned nftables table %s has %d chains and %d rules (want 3 chains, %d rules)", tableName, chains, rules, wantRules)
	}
	return nil
}
