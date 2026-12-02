package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"

	"vaultops.local/foundation/internal/compose"
	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/deployment"
	"vaultops.local/foundation/internal/inventory"
	"vaultops.local/foundation/internal/networking"
	"vaultops.local/foundation/internal/networkpolicy"
	"vaultops.local/foundation/internal/operations"
	"vaultops.local/foundation/internal/preflight"
	"vaultops.local/foundation/internal/transport"
)

func populateBundles(ctx context.Context, mp *multihostPlan, c config.Config, root string, imgs compose.Images, private23 netip.Prefix,
	transportKind, meshIface string, listenPort int, meshIPs, lanIPs map[string]netip.Addr,
	wgPriv map[string]string, wgPeers []networking.MeshPeer, run preflight.Runner,
) error {
	vaultNode := mp.Placement.Assignments[inventory.CompVault]
	proxyNode := mp.Placement.Assignments[inventory.CompProxy]
	dbNode := mp.Placement.Assignments[inventory.CompDB]
	remoteNode := mp.Placement.Assignments[inventory.CompRemote]
	vaultExposed := proxyNode != vaultNode || (c.HasRemoteProvider() && remoteNode != vaultNode)
	dbExposed := c.DatabaseEngine() == "postgres" && dbNode != vaultNode

	lanAddr := netip.MustParseAddr(c.Inventory.Nodes[0].Address)
	if c.Networking.LANAddress != nil {
		lanAddr = netip.MustParseAddr(*c.Networking.LANAddress)
	}
	lanPrefix := netip.PrefixFrom(lanAddr, 24).Masked()
	lanDev := "eth0"
	if lanInfo, lerr := preflight.FindLAN(ctx, run, lanAddr); lerr == nil {
		lanPrefix = lanInfo.Prefix
		lanDev = lanInfo.Interface
	}
	polSpec := networkpolicy.Spec{
		Name:            c.Metadata.Name,
		Private:         private23,
		LAN:             lanPrefix,
		LANAddress:      lanAddr,
		LANDevice:       lanDev,
		HasRemote:       c.HasRemoteProvider(),
		HasBackupEgress: c.Backup != nil && c.Backup.Remote != nil,
	}
	pol, err := networkpolicy.New(polSpec)
	if err != nil {
		return err
	}
	for _, n := range c.Inventory.Nodes {
		comps := mp.Placement.NodeUsage[n.ID].Components
		vaultUp := ""
		if vaultExposed {
			if n.ID == vaultNode {
				vaultUp = "expose"
			} else {
				vaultUp = fmt.Sprintf("%s:%d", meshIPs[vaultNode], networkpolicy.AppPort)
			}
		}
		dbHost := ""
		if dbExposed {
			if n.ID == dbNode {
				dbHost = "expose"
			} else {
				dbHost = meshIPs[dbNode].String()
			}
		}
		nf, err := compose.RenderNodeFiles(compose.NodeRenderOptions{
			DeploymentName: c.Metadata.Name, NodeID: n.ID, Root: root, Policy: pol, Images: imgs,
			Hostname: c.EffectiveHostname(), DatabaseEngine: c.DatabaseEngine(),
			HasRemote: c.HasRemoteProvider(), TunnelCredentials: c.Networking.Remote.CredentialsFile != "",
			Components: comps, BindIP: meshIPs[n.ID], VaultUpstream: vaultUp, DBHost: dbHost,
		})
		if err != nil {
			return err
		}
		meshSpec, err := networkpolicy.BuildNodeMeshSpec(c.Metadata.Name, n.ID, transportKind, meshIface, listenPort, meshIPs, lanIPs, mp.Placement.Assignments, c.Networking.Remote.Enabled)
		if err != nil {
			return err
		}
		meshRules, err := networkpolicy.MeshRules(meshSpec)
		if err != nil {
			return err
		}
		var wgConf, wgIf, wgCIDR string
		if transportKind == "wireguard" {
			var peers []networking.MeshPeer
			for _, p := range wgPeers {
				if p.NodeID != n.ID {
					peers = append(peers, p)
				}
			}
			wgConf = networking.RenderWireGuardConfig(wgPriv[n.ID], listenPort, peers)
			wgIf = meshIface
			wgCIDR = meshIPs[n.ID].String() + "/24"
		}
		b := transport.NodeBundle{
			DeploymentName: c.Metadata.Name, NodeID: n.ID, Root: root, Components: comps,
			ComposeYAML: nf.Compose, Caddyfile: nf.Caddy, OriginCaddyfile: nf.OriginCaddy,
			EnrollmentEnv: nf.Enrollment, MeshRules: meshRules,
			WireGuardConf: wgConf, WireGuardIface: wgIf, WireGuardCIDR: wgCIDR,
		}
		if len(comps) > 0 && nf.Compose != "" {
			b.Policy = polSpec
		}
		b.Digest, err = b.ComputeDigest()
		if err != nil {
			return err
		}
		mp.Bundles[n.ID] = b
	}
	return nil
}

func applyMultihostWith(ctx context.Context, planPath, root string, c config.Config, s streams) error {
	mp, err := readMultihostPlanFile(planPath)
	if err != nil {
		return err
	}
	wantDigest, err := c.Digest()
	if err != nil || mp.ConfigDigest != wantDigest {
		return errors.New("multi-host plan does not match current configuration")
	}
	if err := deployment.PrepareRoot(root); err != nil {
		return err
	}
	unlock, err := deployment.AcquireLock(root)
	if err != nil {
		return err
	}
	defer unlock()
	op, _ := operations.Begin(root, "multihost-apply", "distribute")
	for _, n := range c.Inventory.Nodes {
		bundle, ok := mp.Bundles[n.ID]
		if !ok {
			err := fmt.Errorf("plan missing bundle for node %s", n.ID)
			_ = operations.Finish(root, op, "failed", err)
			return err
		}
		if err := bundle.Validate(); err != nil {
			_ = operations.Finish(root, op, "failed", err)
			return err
		}
		stepProgress(s.out, fmt.Sprintf("Applying explicit plan to node %s (%s)...", n.ID, n.Address))
		if n.Local {
			if err := transport.ApplyNodeBundleLocally(ctx, bundle); err != nil {
				_ = operations.Finish(root, op, "failed", err)
				return err
			}
			continue
		}
		client, err := buildNodeClient(n)
		if err != nil {
			_ = operations.Finish(root, op, "failed", err)
			return err
		}
		if err := client.ApplyBundle(ctx, bundle); err != nil {
			_ = operations.Finish(root, op, "failed", err)
			return err
		}
	}
	_, statErr := os.Lstat(filepath.Join(root, "config.json"))
	if err := writeConfigFile(root, c, statErr == nil); err != nil {
		_ = operations.Finish(root, op, "failed", err)
		return err
	}
	if err := writeMultihostDeploymentRecord(root, c, mp); err != nil {
		_ = operations.Finish(root, op, "failed", err)
		return err
	}
	statePath := filepath.Join(deployment.StateDir(root), "multihost-applied.json")
	raw, _ := json.MarshalIndent(mp.Placement, "", "  ")
	if err := os.WriteFile(statePath, raw, 0600); err != nil {
		_ = operations.Finish(root, op, "failed", err)
		return err
	}
	_ = operations.Finish(root, op, "applied", nil)
	return nil
}

func writeMultihostDeploymentRecord(root string, c config.Config, mp multihostPlan) error {
	imgs, err := compose.QualifiedImages()
	if err != nil {
		return err
	}
	vaultNode := mp.Placement.Assignments[inventory.CompVault]
	pol := mp.Bundles[vaultNode].Policy
	rec, err := buildRecord(c, planRecord{ConfigDigest: mp.ConfigDigest, Policy: pol}, imgs)
	if err != nil {
		return err
	}
	rec.Phase = "applied"
	return deployment.Write(root, rec)
}

func writeMultihostPlanFile(path string, mp multihostPlan) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("plan path must be canonical and absolute")
	}
	data, err := json.Marshal(mp)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func readMultihostPlanFile(path string) (multihostPlan, error) {
	var mp multihostPlan
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return mp, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 2<<20 {
		return mp, errors.New("multi-host plan file is unsafe")
	}
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&mp); err != nil {
		return mp, errors.New("multi-host plan file is invalid")
	}
	return mp, nil
}
