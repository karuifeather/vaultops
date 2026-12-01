// Package networkpolicy renders a deployment-owned, default-deny nftables fence.
package networkpolicy

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"vaultops.local/foundation/internal/networking"
)

const HTTPSPort = 443
const ProxyPort = 8443
const RemoteOriginPort = 8444
const AppPort = 8080
const DBPort = 5432

var safeName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)
var safeInterface = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,15}$`)

type Spec struct {
	Name            string
	Private         netip.Prefix
	LAN             netip.Prefix
	LANAddress      netip.Addr
	LANDevice       string
	HasRemote       bool `json:"hasRemote,omitempty"`
	HasBackupEgress bool `json:"hasBackupEgress,omitempty"`
}

type Policy struct {
	Spec          Spec
	Table         string
	RemoteTable   string
	BackupTable   string
	Front         netip.Prefix
	App           netip.Prefix
	Remote        netip.Prefix
	Origin        netip.Prefix
	Backup        netip.Prefix
	FrontBridge   string
	AppBridge     string
	RemoteBridge  string
	OriginBridge  string
	BackupBridge  string
	ProxyFront    netip.Addr
	ProxyApp      netip.Addr
	VaultApp      netip.Addr
	DBApp         netip.Addr
	OriginApp     netip.Addr
	RemoteGateway netip.Addr
	TunnelRemote  netip.Addr
	ProxyOrigin   netip.Addr
	BackupWorker  netip.Addr
}

func New(spec Spec) (Policy, error) {
	var p Policy
	if !safeName.MatchString(spec.Name) || strings.HasSuffix(spec.Name, "-") ||
		!safeInterface.MatchString(spec.LANDevice) || spec.LANDevice == "lo" ||
		!spec.LANAddress.Is4() || !spec.LAN.IsValid() ||
		spec.LAN.Masked() != spec.LAN || !spec.LAN.Contains(spec.LANAddress) ||
		spec.LAN.Bits() < 8 || spec.LAN.Bits() > 30 ||
		!spec.LANAddress.IsPrivate() || !spec.Private.IsValid() ||
		spec.LAN.Overlaps(spec.Private) {
		return p, errors.New("network policy requires a valid, distinct LAN listener and owned CIDR")
	}
	if _, err := networking.ParseOwnedCIDR(spec.Private.String()); err != nil {
		return p, err
	}
	base := spec.Private.Addr().As4()
	front := netip.PrefixFrom(spec.Private.Addr(), 24)
	base[2]++
	appBits := 24
	if spec.HasRemote || spec.HasBackupEgress {
		appBits = 25
	}
	app := netip.PrefixFrom(netip.AddrFrom4(base), appBits)
	hash := sha256.Sum256([]byte(spec.Name))
	id := fmt.Sprintf("%x", hash[:4])
	p = Policy{
		Spec: spec, Table: "vaultops_" + id,
		Front: front, App: app,
		FrontBridge: "vo" + id + "f", AppBridge: "vo" + id + "a",
		ProxyFront: host(front, 10), ProxyApp: host(app, 10), VaultApp: host(app, 11), DBApp: host(app, 12),
	}
	if spec.HasRemote || spec.HasBackupEgress {
		remBase := base
		remBase[3] = 128
		p.Remote = netip.PrefixFrom(netip.AddrFrom4(remBase), 27)
		origBase := base
		origBase[3] = 160
		p.Origin = netip.PrefixFrom(netip.AddrFrom4(origBase), 27)
		bkpBase := base
		bkpBase[3] = 192
		p.Backup = netip.PrefixFrom(netip.AddrFrom4(bkpBase), 26)
	}
	if spec.HasRemote {
		p.RemoteTable = "vaultops_" + id + "_remote"
		p.RemoteBridge = "vo" + id + "r"
		p.OriginBridge = "vo" + id + "o"
		p.OriginApp = host(app, 13)
		p.RemoteGateway = host(p.Remote, 129)
		p.TunnelRemote = host(p.Remote, 130)
		p.ProxyOrigin = host(p.Origin, 170)
	}
	if spec.HasBackupEgress {
		p.BackupTable = "vaultops_" + id + "_backup"
		p.BackupBridge = "vo" + id + "b"
		p.BackupWorker = host(p.Backup, 202)
	}
	for _, owned := range []string{p.FrontBridge, p.AppBridge, p.RemoteBridge, p.OriginBridge, p.BackupBridge} {
		if owned != "" && spec.LANDevice == owned {
			return Policy{}, errors.New("LAN listener cannot use an owned bridge")
		}
	}
	return p, nil
}

func host(prefix netip.Prefix, number byte) netip.Addr {
	address := prefix.Addr().As4()
	address[3] = number
	return netip.AddrFrom4(address)
}

// Rules is a single nft transaction. Its base chains accept unrelated traffic.
// IPv6 is denied on both owned bridges by the interface-wide terminal rules.
func (p Policy) Rules() string {
	marker := "vaultops:" + p.Spec.Name + ":v1"
	return fmt.Sprintf(`add table inet %s
add chain inet %s forward { type filter hook forward priority -150; policy accept; }
add chain inet %s input { type filter hook input priority 0; policy accept; }
add chain inet %s output { type filter hook output priority 0; policy accept; }
add rule inet %s forward iifname %q oifname %q ip saddr %s ip daddr %s tcp dport %d ct state new,established ct status dnat ct original ip daddr %s ct original proto-dst %d accept comment %q
add rule inet %s forward iifname %q oifname %q ip saddr %s ip daddr %s ct state established,related ct status dnat ct original ip daddr %s ct original proto-dst %d accept comment %q
add rule inet %s forward iifname %q drop comment %q
add rule inet %s forward oifname %q drop comment %q
add rule inet %s forward iifname %q drop comment %q
add rule inet %s forward oifname %q drop comment %q
add rule inet %s input iifname %q ip saddr %s ct state established,related ct status dnat ct original ip daddr %s ct original proto-dst %d accept comment %q
add rule inet %s input iifname %q drop comment %q
add rule inet %s input iifname %q drop comment %q
add rule inet %s output oifname %q ip daddr %s tcp dport %d ct state new,established ct status dnat ct original ip daddr %s ct original proto-dst %d accept comment %q
add rule inet %s output oifname %q drop comment %q
add rule inet %s output oifname %q drop comment %q
`, p.Table,
		p.Table, p.Table, p.Table,
		p.Table, p.Spec.LANDevice, p.FrontBridge, p.Spec.LAN, p.ProxyFront, ProxyPort, p.Spec.LANAddress, HTTPSPort, marker,
		p.Table, p.FrontBridge, p.Spec.LANDevice, p.ProxyFront, p.Spec.LAN, p.Spec.LANAddress, HTTPSPort, marker,
		p.Table, p.FrontBridge, marker,
		p.Table, p.FrontBridge, marker,
		p.Table, p.AppBridge, marker,
		p.Table, p.AppBridge, marker,
		p.Table, p.FrontBridge, p.ProxyFront, p.Spec.LANAddress, HTTPSPort, marker,
		p.Table, p.FrontBridge, marker,
		p.Table, p.AppBridge, marker,
		p.Table, p.FrontBridge, p.ProxyFront, ProxyPort, p.Spec.LANAddress, HTTPSPort, marker,
		p.Table, p.FrontBridge, marker,
		p.Table, p.AppBridge, marker)
}
