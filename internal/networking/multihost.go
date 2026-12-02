package networking

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

type MeshPeer struct {
	NodeID     string     `json:"nodeID"`
	Address    netip.Addr `json:"address"`
	OverlayIP  netip.Addr `json:"overlayIP"`
	PublicKey  string     `json:"publicKey"`
	ListenPort int        `json:"listenPort"`
}

// MergeOccupied combines and deduplicates occupied prefixes across multiple nodes.
func MergeOccupied(perNode [][]netip.Prefix) []netip.Prefix {
	seen := map[netip.Prefix]bool{}
	var out []netip.Prefix
	for _, list := range perNode {
		for _, p := range list {
			m := p.Masked()
			if m.IsValid() && !seen[m] {
				seen[m] = true
				out = append(out, m)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

// ChooseOverlay24 selects a conflict-free private IPv4 /24 for multi-host overlay links.
func ChooseOverlay24(occupied []netip.Prefix, requested string) (netip.Prefix, error) {
	if requested != "" {
		pfx, err := netip.ParsePrefix(requested)
		if err != nil || !pfx.Addr().Is4() || pfx.Bits() != 24 || pfx.Masked() != pfx || !pfx.Addr().IsPrivate() {
			return netip.Prefix{}, errors.New("overlayCIDR must be a canonical private IPv4 /24")
		}
		if conflicts(pfx, occupied) {
			return netip.Prefix{}, errors.New("requested overlayCIDR overlaps a known node or runtime network")
		}
		return pfx, nil
	}
	for second := byte(82); second <= 89; second++ {
		for third := 0; third < 256; third++ {
			candidate := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, second, byte(third), 0}), 24)
			if !conflicts(candidate, occupied) {
				return candidate, nil
			}
		}
	}
	for second := 24; second <= 31; second++ {
		for third := 0; third < 256; third++ {
			candidate := netip.PrefixFrom(netip.AddrFrom4([4]byte{172, byte(second), byte(third), 0}), 24)
			if !conflicts(candidate, occupied) {
				return candidate, nil
			}
		}
	}
	return netip.Prefix{}, errors.New("no conflict-free private /24 available for multi-host overlay")
}

// ValidateBYOVLAN checks that a BYO VLAN subnet does not collide with managed/runtime networks
// and contains every participating node's VLAN address.
func ValidateBYOVLAN(occupied []netip.Prefix, vlanCIDR string, nodeAddrs []netip.Addr) (netip.Prefix, error) {
	pfx, err := netip.ParsePrefix(vlanCIDR)
	if err != nil || !pfx.Addr().Is4() || pfx.Bits() < 16 || pfx.Bits() > 29 || pfx.Masked() != pfx || !pfx.Addr().IsPrivate() {
		return netip.Prefix{}, errors.New("vlanCIDR must be a canonical private IPv4 /16-/29")
	}
	for _, other := range occupied {
		if other.IsValid() && pfx.Overlaps(other) && other != pfx {
			// A node's own interface route for the BYO VLAN equals pfx itself; any partial/different overlap is a conflict.
			return netip.Prefix{}, fmt.Errorf("vlanCIDR %s conflicts with existing network %s", pfx, other)
		}
	}
	seen := map[netip.Addr]bool{}
	for _, addr := range nodeAddrs {
		if !addr.Is4() || !pfx.Contains(addr) || addr == pfx.Addr() {
			return netip.Prefix{}, fmt.Errorf("node VLAN address %s is outside usable range of %s", addr, pfx)
		}
		if seen[addr] {
			return netip.Prefix{}, fmt.Errorf("duplicate node VLAN address %s", addr)
		}
		seen[addr] = true
	}
	return pfx, nil
}

// GenerateWireGuardKeypair creates a Curve25519 keypair encoded in standard WireGuard base64 format.
func GenerateWireGuardKeypair() (privateB64, publicB64 string, err error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv.Bytes()),
		base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()), nil
}

// AssignOverlayIP assigns deterministic host .1..250 addresses inside a /24 overlay prefix.
func AssignOverlayIP(overlay netip.Prefix, index int) (netip.Addr, error) {
	if !overlay.IsValid() || overlay.Bits() != 24 || index < 0 || index >= 250 {
		return netip.Addr{}, errors.New("invalid overlay subnet or node index")
	}
	raw := overlay.Addr().As4()
	raw[3] = byte(index + 1)
	return netip.AddrFrom4(raw), nil
}

// RenderWireGuardConfig emits a wg setconf-compatible config with /32 peer AllowedIPs only.
func RenderWireGuardConfig(localPrivKey string, listenPort int, peers []MeshPeer) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nListenPort = %d\n\n", localPrivKey, listenPort)
	for _, p := range peers {
		fmt.Fprintf(&b, "# node: %s\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\nEndpoint = %s:%d\nPersistentKeepalive = 25\n\n",
			p.NodeID, p.PublicKey, p.OverlayIP, p.Address, p.ListenPort)
	}
	return b.String()
}
