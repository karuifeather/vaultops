package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"

	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/inventory"
	"vaultops.local/foundation/internal/lifecycle"
	"vaultops.local/foundation/internal/networking"
	"vaultops.local/foundation/internal/networkpolicy"
	"vaultops.local/foundation/internal/preflight"
	"vaultops.local/foundation/internal/transport"
)

type multihostPlan struct {
	ConfigDigest [32]byte                        `json:"configDigest"`
	Transport    string                          `json:"transport"`
	OverlayCIDR  string                          `json:"overlayCIDR,omitempty"`
	Placement    inventory.PlacementPlan         `json:"placement"`
	Bundles      map[string]transport.NodeBundle `json:"bundles"`
}

func buildMultihostPlan(ctx context.Context, root, catalogPath string, c config.Config, run preflight.Runner) (multihostPlan, error) {
	var mp multihostPlan
	if root == "" {
		return mp, errors.New("multi-host plan requires --root DIR containing enrolled inventory")
	}
	st, err := inventory.LoadInventory(root)
	if err != nil {
		return mp, err
	}
	var perNodeOccupied [][]netip.Prefix
	for _, cfgNode := range c.Inventory.Nodes {
		rec, _, ok := st.Find(cfgNode.ID)
		if !ok || rec.Status != inventory.StatusEnrolled {
			return mp, fmt.Errorf("node %q must be enrolled before multi-host plan (run 'vaultops node enroll')", cfgNode.ID)
		}
		perNodeOccupied = append(perNodeOccupied, rec.Facts.NetworkCIDRs)
	}
	cat := lifecycle.DefaultCatalog()
	if catalogPath != "" {
		if cat, err = lifecycle.LoadCatalog(catalogPath); err != nil {
			return mp, err
		}
	}
	placement, err := inventory.RecommendPlacement(c, st.Nodes, cat.ComponentArches())
	if err != nil {
		return mp, err
	}
	occupied := networking.MergeOccupied(perNodeOccupied)
	reqPrivate := ""
	if c.Networking.PrivateCIDR != nil {
		reqPrivate = *c.Networking.PrivateCIDR
	}
	private23, err := networking.Choose(occupied, reqPrivate)
	if err != nil {
		return mp, err
	}
	transportKind, meshIface, listenPort, overlayCIDR, meshIPs, lanIPs, wgPriv, wgPeers, err := prepareMultihostMesh(c, st.Nodes, occupied)
	if err != nil {
		return mp, err
	}
	digest, err := c.Digest()
	if err != nil {
		return mp, err
	}
	mp = multihostPlan{
		ConfigDigest: digest,
		Transport:    transportKind,
		OverlayCIDR:  overlayCIDR,
		Placement:    placement,
		Bundles:      make(map[string]transport.NodeBundle),
	}
	if err := populateBundles(ctx, &mp, c, root, cat.Images(), private23, transportKind, meshIface, listenPort, meshIPs, lanIPs, wgPriv, wgPeers, run); err != nil {
		return multihostPlan{}, err
	}
	return mp, nil
}

func prepareMultihostMesh(c config.Config, nodes []inventory.NodeRecord, occupied []netip.Prefix) (
	transportKind, meshIface string, listenPort int, overlayStr string,
	meshIPs, lanIPs map[string]netip.Addr, wgPriv map[string]string, wgPeers []networking.MeshPeer, err error,
) {
	transportKind = "wireguard"
	listenPort = networkpolicy.DefaultWireGuardPort
	meshIface = networkpolicy.MeshInterfaceName(c.Metadata.Name)
	var reqOverlay, vlanCIDR string
	if c.Networking.Multihost != nil {
		if c.Networking.Multihost.Transport != "" {
			transportKind = c.Networking.Multihost.Transport
		}
		if c.Networking.Multihost.ListenPort > 0 {
			listenPort = c.Networking.Multihost.ListenPort
		}
		reqOverlay = c.Networking.Multihost.OverlayCIDR
		vlanCIDR = c.Networking.Multihost.VLANCIDR
		if c.Networking.Multihost.VLANInterface != "" {
			meshIface = c.Networking.Multihost.VLANInterface
		}
	}
	meshIPs = map[string]netip.Addr{}
	lanIPs = map[string]netip.Addr{}
	wgPriv = map[string]string{}
	if transportKind == "byo-vlan" {
		var vlanAddrs []netip.Addr
		for _, n := range c.Inventory.Nodes {
			lanIPs[n.ID] = netip.MustParseAddr(n.Address)
			va := netip.MustParseAddr(n.VLANAddress)
			meshIPs[n.ID] = va
			vlanAddrs = append(vlanAddrs, va)
		}
		if _, verr := networking.ValidateBYOVLAN(occupied, vlanCIDR, vlanAddrs); verr != nil {
			err = verr
		}
		return
	}
	ov, oerr := networking.ChooseOverlay24(occupied, reqOverlay)
	if oerr != nil {
		err = oerr
		return
	}
	overlayStr = ov.String()
	for idx, n := range nodes {
		if n.Status != inventory.StatusEnrolled {
			continue
		}
		lanIP := netip.MustParseAddr(n.Address)
		ovIP, aerr := networking.AssignOverlayIP(ov, idx)
		if aerr != nil {
			err = aerr
			return
		}
		priv, pub, kerr := networking.GenerateWireGuardKeypair()
		if kerr != nil {
			err = kerr
			return
		}
		lanIPs[n.ID] = lanIP
		meshIPs[n.ID] = ovIP
		wgPriv[n.ID] = priv
		wgPeers = append(wgPeers, networking.MeshPeer{
			NodeID: n.ID, Address: lanIP, OverlayIP: ovIP, PublicKey: pub, ListenPort: listenPort,
		})
	}
	return
}

var _ = json.Marshal
