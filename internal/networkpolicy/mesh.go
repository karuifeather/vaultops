package networkpolicy

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

const DefaultWireGuardPort = 51820

type MeshFlow struct {
	SourceIP netip.Addr `json:"sourceIP"`
	DestIP   netip.Addr `json:"destIP"`
	Port     int        `json:"port"`
	Proto    string     `json:"proto"` // "tcp"
	Role     string     `json:"role"`
}

type MeshSpec struct {
	Name            string       `json:"name"`
	Transport       string       `json:"transport"` // "wireguard" or "byo-vlan"
	Interface       string       `json:"interface"`
	LocalIP         netip.Addr   `json:"localIP"`
	ListenPort      int          `json:"listenPort,omitempty"`
	PeerLANIPs      []netip.Addr `json:"peerLANIPs,omitempty"`
	AllowedInbound  []MeshFlow   `json:"allowedInbound,omitempty"`
	AllowedOutbound []MeshFlow   `json:"allowedOutbound,omitempty"`
	RemoteEnabled   bool         `json:"remoteEnabled"`
}

func MeshTableName(deploymentName string) string {
	hash := sha256.Sum256([]byte(deploymentName))
	return fmt.Sprintf("vaultops_%x_mesh", hash[:4])
}

func MeshInterfaceName(deploymentName string) string {
	hash := sha256.Sum256([]byte(deploymentName))
	return fmt.Sprintf("vo%xwg", hash[:4])
}

// BuildNodeMeshSpec derives per-node default-deny mesh rules from validated placements.
// Remote origin -> vault flows are omitted unless remoteEnabled is true, ensuring peer routes
// never bypass the fail-closed origin fence.
func BuildNodeMeshSpec(deploymentName, nodeID, transport, iface string, listenPort int, nodeMeshIPs map[string]netip.Addr, nodeLANIPs map[string]netip.Addr, assignments map[string]string, remoteEnabled bool) (MeshSpec, error) {
	localIP, ok := nodeMeshIPs[nodeID]
	if !ok || !localIP.Is4() {
		return MeshSpec{}, fmt.Errorf("missing mesh IPv4 for node %s", nodeID)
	}
	if !safeName.MatchString(deploymentName) || !safeInterface.MatchString(iface) {
		return MeshSpec{}, errors.New("invalid deployment name or mesh interface")
	}
	spec := MeshSpec{
		Name:          deploymentName,
		Transport:     transport,
		Interface:     iface,
		LocalIP:       localIP,
		ListenPort:    listenPort,
		RemoteEnabled: remoteEnabled,
	}
	for peerID, lanIP := range nodeLANIPs {
		if peerID != nodeID && lanIP.Is4() {
			spec.PeerLANIPs = append(spec.PeerLANIPs, lanIP)
		}
	}
	addEdge := func(srcNode, dstNode string, port int, role string) {
		if srcNode == "" || dstNode == "" || srcNode == dstNode {
			return
		}
		srcIP, ok1 := nodeMeshIPs[srcNode]
		dstIP, ok2 := nodeMeshIPs[dstNode]
		if !ok1 || !ok2 {
			return
		}
		flow := MeshFlow{SourceIP: srcIP, DestIP: dstIP, Port: port, Proto: "tcp", Role: role}
		if dstNode == nodeID {
			spec.AllowedInbound = append(spec.AllowedInbound, flow)
		}
		if srcNode == nodeID {
			spec.AllowedOutbound = append(spec.AllowedOutbound, flow)
		}
	}
	addEdge(assignments["proxy"], assignments["vault"], AppPort, "proxy->vault")
	addEdge(assignments["vault"], assignments["db"], DBPort, "vault->db")
	addEdge(assignments["monitoring"], assignments["proxy"], HTTPSPort, "monitoring->proxy")
	if remoteEnabled {
		addEdge(assignments["remote"], assignments["vault"], AppPort, "remote->vault")
	}
	return spec, nil
}

// MeshRules renders an atomic nftables table enforcing default-deny multi-host
// mesh isolation without modifying unrelated host tables or interfaces.
func MeshRules(spec MeshSpec) (string, error) {
	if !safeName.MatchString(spec.Name) || !safeInterface.MatchString(spec.Interface) || !spec.LocalIP.Is4() {
		return "", errors.New("mesh policy requires valid name, interface, and IPv4 address")
	}
	table := MeshTableName(spec.Name)
	marker := "vaultops:" + spec.Name + ":mesh:v1"
	var b strings.Builder
	fmt.Fprintf(&b, `add table inet %s
flush table inet %s
add chain inet %s forward { type filter hook forward priority -150; policy accept; }
add chain inet %s input { type filter hook input priority 0; policy accept; }
add chain inet %s output { type filter hook output priority 0; policy accept; }
add rule inet %s forward iifname %q drop comment %q
add rule inet %s forward oifname %q drop comment %q
`, table, table, table, table, table, table, spec.Interface, marker, table, spec.Interface, marker)

	if spec.Transport == "wireguard" && spec.ListenPort > 0 {
		for _, peer := range spec.PeerLANIPs {
			fmt.Fprintf(&b, "add rule inet %s input ip saddr %s udp dport %d ct state new,established accept comment %q\n",
				table, peer, spec.ListenPort, marker)
		}
		fmt.Fprintf(&b, "add rule inet %s input udp dport %d drop comment %q\n", table, spec.ListenPort, marker)
	}
	for _, f := range spec.AllowedInbound {
		fmt.Fprintf(&b, "add rule inet %s input iifname %q ip saddr %s ip daddr %s %s dport %d ct state new,established accept comment %q\n",
			table, spec.Interface, f.SourceIP, f.DestIP, f.Proto, f.Port, marker)
	}
	fmt.Fprintf(&b, "add rule inet %s input iifname %q ct state established,related accept comment %q\n", table, spec.Interface, marker)
	fmt.Fprintf(&b, "add rule inet %s input iifname %q drop comment %q\n", table, spec.Interface, marker)

	for _, f := range spec.AllowedOutbound {
		fmt.Fprintf(&b, "add rule inet %s output oifname %q ip saddr %s ip daddr %s %s dport %d ct state new,established accept comment %q\n",
			table, spec.Interface, f.SourceIP, f.DestIP, f.Proto, f.Port, marker)
	}
	fmt.Fprintf(&b, "add rule inet %s output oifname %q ct state established,related accept comment %q\n", table, spec.Interface, marker)
	fmt.Fprintf(&b, "add rule inet %s output oifname %q drop comment %q\n", table, spec.Interface, marker)
	return b.String(), nil
}
