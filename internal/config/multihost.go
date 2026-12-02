package config

import (
	"errors"
	"net/netip"
	"regexp"
	"strings"
)

var (
	sshUserPattern    = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	sshFingerprintPat = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/=]{43,64}$`)
	ifacePattern      = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,15}$`)
	domainPattern     = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
)

type Inventory struct {
	Nodes []NodeConfig `json:"nodes,omitempty"`
}

type NodeConfig struct {
	ID               string         `json:"id"`
	Address          string         `json:"address"`
	Local            bool           `json:"local,omitempty"`
	Arch             string         `json:"arch,omitempty"`
	SSH              *NodeSSH       `json:"ssh,omitempty"`
	Agent            *NodeAgent     `json:"agent,omitempty"`
	ReserveCPUCores  int            `json:"reserveCPUCores,omitempty"`
	ReserveMemoryMiB uint64         `json:"reserveMemoryMiB,omitempty"`
	ReserveDiskMiB   uint64         `json:"reserveDiskMiB,omitempty"`
	StorageClass     string         `json:"storageClass,omitempty"`
	WiredNetwork     *bool          `json:"wiredNetwork,omitempty"`
	AlwaysOn         *bool          `json:"alwaysOn,omitempty"`
	FailureDomain    *FailureDomain `json:"failureDomain,omitempty"`
	VLANAddress      string         `json:"vlanAddress,omitempty"`
	VLANInterface    string         `json:"vlanInterface,omitempty"`
}

type NodeSSH struct {
	User               string `json:"user"`
	Port               int    `json:"port,omitempty"`
	KeyFile            string `json:"keyFile"`
	KnownHostsFile     string `json:"knownHostsFile"`
	HostKeyFingerprint string `json:"hostKeyFingerprint"`
}

type NodeAgent struct {
	Endpoint string `json:"endpoint"`
	CAFile   string `json:"caFile"`
	CertFile string `json:"certFile"`
	KeyFile  string `json:"keyFile"`
}

type FailureDomain struct {
	Power   string `json:"power,omitempty"`
	Network string `json:"network,omitempty"`
	Rack    string `json:"rack,omitempty"`
	Site    string `json:"site,omitempty"`
}

type Placement struct {
	Vault      string `json:"vault,omitempty"`
	DB         string `json:"db,omitempty"`
	Proxy      string `json:"proxy,omitempty"`
	Remote     string `json:"remote,omitempty"`
	Backup     string `json:"backup,omitempty"`
	Monitoring string `json:"monitoring,omitempty"`
}

type MultihostNet struct {
	Transport     string `json:"transport,omitempty"`
	OverlayCIDR   string `json:"overlayCIDR,omitempty"`
	ListenPort    int    `json:"listenPort,omitempty"`
	VLANInterface string `json:"vlanInterface,omitempty"`
	VLANCIDR      string `json:"vlanCIDR,omitempty"`
}

func (c Config) IsMultihost() bool {
	return c.Inventory != nil && len(c.Inventory.Nodes) > 0
}

func validateInventory(inv *Inventory) error {
	if inv == nil {
		return nil
	}
	if len(inv.Nodes) == 0 {
		return errors.New("inventory.nodes must not be empty when inventory is specified")
	}
	seenID, seenAddr, localCount := map[string]bool{}, map[string]bool{}, 0
	for _, n := range inv.Nodes {
		if !deploymentName.MatchString(n.ID) || strings.HasSuffix(n.ID, "-") {
			return errors.New("inventory node id must be a lowercase DNS label of at most 40 characters")
		}
		if seenID[n.ID] {
			return errors.New("inventory node ids must be unique")
		}
		seenID[n.ID] = true
		addr, err := parsePrivateIPv4(n.Address)
		if err != nil {
			return errors.New("inventory node address must be a private IPv4 address")
		}
		if seenAddr[addr.String()] {
			return errors.New("inventory node addresses must be unique")
		}
		seenAddr[addr.String()] = true
		if n.Local {
			localCount++
			if localCount > 1 {
				return errors.New("at most one inventory node may be marked local")
			}
		}
		if err := validateNodeDetails(n); err != nil {
			return err
		}
	}
	return nil
}

func validateNodeDetails(n NodeConfig) error {
	if n.Arch != "" && n.Arch != "amd64" && n.Arch != "arm64" {
		return errors.New("inventory node arch must be amd64 or arm64")
	}
	switch n.StorageClass {
	case "", "nvme", "ssd", "hdd", "sdcard", "unknown":
	default:
		return errors.New("inventory node storageClass is invalid")
	}
	if n.ReserveCPUCores < 0 || n.ReserveCPUCores > 256 || n.ReserveMemoryMiB > 4194304 || n.ReserveDiskMiB > 1073741824 {
		return errors.New("inventory node reservations exceed supported bounds")
	}
	if n.VLANAddress != "" {
		if _, err := parsePrivateIPv4(n.VLANAddress); err != nil {
			return errors.New("inventory node vlanAddress must be a private IPv4 address")
		}
	}
	if n.VLANInterface != "" && !ifacePattern.MatchString(n.VLANInterface) {
		return errors.New("inventory node vlanInterface is invalid")
	}
	if n.FailureDomain != nil {
		for _, v := range []string{n.FailureDomain.Power, n.FailureDomain.Network, n.FailureDomain.Rack, n.FailureDomain.Site} {
			if v != "" && !domainPattern.MatchString(v) {
				return errors.New("inventory node failureDomain labels must be alphanumeric identifiers")
			}
		}
	}
	if err := validateNodeAuth(n.SSH, n.Agent); err != nil {
		return err
	}
	return nil
}

func validateNodeAuth(ssh *NodeSSH, agent *NodeAgent) error {
	if ssh != nil {
		if !sshUserPattern.MatchString(ssh.User) {
			return errors.New("inventory node ssh.user is invalid")
		}
		if ssh.Port < 0 || ssh.Port > 65535 {
			return errors.New("inventory node ssh.port is out of range")
		}
		if !validSecretPath(ssh.KeyFile) || !validSecretPath(ssh.KnownHostsFile) {
			return errors.New("inventory node ssh keyFile and knownHostsFile must be canonical absolute paths")
		}
		if !sshFingerprintPat.MatchString(ssh.HostKeyFingerprint) {
			return errors.New("inventory node ssh.hostKeyFingerprint must be a SHA256 fingerprint")
		}
	}
	if agent != nil {
		if !endpointPattern.MatchString(agent.Endpoint) {
			return errors.New("inventory node agent.endpoint must be an HTTPS host URL")
		}
		if !validSecretPath(agent.CAFile) || !validSecretPath(agent.CertFile) || !validSecretPath(agent.KeyFile) {
			return errors.New("inventory node agent TLS paths must be canonical absolute paths")
		}
	}
	return nil
}

func validatePlacement(p *Placement, inv *Inventory, dbEngine string) error {
	if p == nil {
		return nil
	}
	if inv == nil || len(inv.Nodes) == 0 {
		return errors.New("placement requires inventory.nodes")
	}
	nodes := map[string]bool{}
	for _, n := range inv.Nodes {
		nodes[n.ID] = true
	}
	for _, pin := range []string{p.Vault, p.DB, p.Proxy, p.Remote, p.Backup, p.Monitoring} {
		if pin != "" && !nodes[pin] {
			return errors.New("placement references an unknown inventory node id")
		}
	}
	if dbEngine == "sqlite" && p.Vault != "" && p.DB != "" && p.Vault != p.DB {
		return errors.New("sqlite database must be placed on the same node as vault")
	}
	return nil
}

func validateMultihost(m *MultihostNet, inv *Inventory) error {
	if m == nil {
		return nil
	}
	if inv == nil || len(inv.Nodes) < 2 {
		return errors.New("networking.multihost requires at least two inventory nodes")
	}
	switch m.Transport {
	case "", "wireguard":
		if m.VLANCIDR != "" || m.VLANInterface != "" {
			return errors.New("vlan settings require multihost.transport=byo-vlan")
		}
		if m.OverlayCIDR != "" {
			pfx, err := netip.ParsePrefix(m.OverlayCIDR)
			if err != nil || !pfx.Addr().Is4() || pfx.Bits() != 24 || pfx.Masked() != pfx || !pfx.Addr().IsPrivate() {
				return errors.New("multihost.overlayCIDR must be a canonical private IPv4 /24")
			}
		}
		if m.ListenPort < 0 || m.ListenPort > 65535 {
			return errors.New("multihost.listenPort is out of range")
		}
		return nil
	case "byo-vlan":
		if m.OverlayCIDR != "" || m.ListenPort != 0 {
			return errors.New("wireguard overlay settings cannot be combined with byo-vlan")
		}
		pfx, err := netip.ParsePrefix(m.VLANCIDR)
		if err != nil || !pfx.Addr().Is4() || pfx.Bits() < 16 || pfx.Bits() > 29 || pfx.Masked() != pfx || !pfx.Addr().IsPrivate() {
			return errors.New("multihost.vlanCIDR must be a canonical private IPv4 /16-/29")
		}
		if m.VLANInterface != "" && !ifacePattern.MatchString(m.VLANInterface) {
			return errors.New("multihost.vlanInterface is invalid")
		}
		for _, n := range inv.Nodes {
			if n.VLANAddress == "" {
				return errors.New("byo-vlan requires vlanAddress on every inventory node")
			}
			addr, err := parsePrivateIPv4(n.VLANAddress)
			if err != nil || !pfx.Contains(addr) {
				return errors.New("inventory node vlanAddress must fall inside multihost.vlanCIDR")
			}
		}
		return nil
	default:
		return errors.New("networking.multihost.transport must be wireguard or byo-vlan")
	}
}

func parsePrivateIPv4(value string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(value)
	if err != nil || !addr.Is4() || !addr.IsPrivate() || addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() {
		return netip.Addr{}, errors.New("invalid private IPv4 address")
	}
	return addr, nil
}
