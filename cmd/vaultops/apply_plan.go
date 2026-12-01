package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"

	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/deployment"
	"vaultops.local/foundation/internal/networkpolicy"
	"vaultops.local/foundation/internal/preflight"
	"vaultops.local/foundation/internal/recovery"
)

func freshPlan(ctx context.Context, path, root string, c config.Config, plan planRecord, run preflight.Runner) error {
	digest, err := configDigest(c)
	if err != nil || digest != plan.ConfigDigest || c.Metadata.Name != plan.Policy.Name {
		return errors.New("saved plan is stale: configuration changed")
	}
	facts, err := preflight.InspectHost(ctx, path, run)
	if err != nil {
		return err
	}
	if facts.DockerVersion != plan.DockerVersion || facts.ComposeVersion != plan.ComposeVersion {
		return errors.New("saved plan is stale: runtime changed")
	}
	if c.Networking.LANAddress == nil || *c.Networking.LANAddress != plan.Policy.LANAddress.String() {
		return errors.New("saved plan is stale: LAN listener changed")
	}
	lan, err := preflight.FindLAN(ctx, run, netip.MustParseAddr(*c.Networking.LANAddress))
	if err != nil {
		return err
	}
	if lan.Prefix != plan.Policy.LAN || lan.Interface != plan.Policy.LANDevice {
		return errors.New("saved plan is stale: LAN interface changed")
	}
	if c.Networking.PrivateCIDR != nil && *c.Networking.PrivateCIDR != plan.Policy.Private.String() {
		return errors.New("saved plan is stale: requested private CIDR changed")
	}
	occupied, err := preflight.Networks(ctx, run)
	if err != nil {
		return err
	}
	existing, existingErr := deployment.Read(root)
	if existingErr == nil {
		if existing.Phase != "applied" || existing.Name != plan.Policy.Name || existing.Policy != plan.Policy ||
			existing.ConfigDigest != plan.ConfigDigest {
			return errors.New("saved plan differs from existing deployment")
		}
		policy, err := networkpolicy.New(plan.Policy)
		if err != nil {
			return err
		}
		if err := networkpolicy.VerifyBridges(ctx, policy, networkpolicy.Command(run)); err != nil {
			return err
		}
	}
	front := netip.PrefixFrom(plan.Policy.Private.Addr(), 24)
	app := secondHalf(plan.Policy.Private)
	for _, prefix := range occupied {
		if !prefix.Overlaps(plan.Policy.Private) {
			continue
		}
		if existingErr == nil && (prefix == front || prefix == app || (prefix.Bits() == 32 && (front.Overlaps(prefix) || app.Overlaps(prefix)))) {
			continue
		}
		return errors.New("saved plan is stale: private CIDR now overlaps a known network")
	}
	return nil
}

func secondHalf(prefix netip.Prefix) netip.Prefix {
	address := prefix.Addr().As4()
	address[2]++
	return netip.PrefixFrom(netip.AddrFrom4(address), 24)
}

func validateDataRoot(ctx context.Context, root string, plan planRecord, checkDB recovery.DatabaseChecker) (bool, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return false, err
	}
	fresh := true
	for _, entry := range entries {
		if entry.Name() != "state" {
			fresh = false
			break
		}
	}
	if fresh {
		return false, nil
	}
	if err := recovery.VerifyPromoted(ctx, root, checkDB); err != nil {
		return false, fmt.Errorf("existing data lacks verified promotion: %w", err)
	}
	restored, err := config.Read(filepath.Join(root, "config.json"))
	if err != nil {
		return false, err
	}
	if restored.Metadata.Name != plan.Policy.Name {
		return false, errors.New("restored deployment identity differs from saved plan")
	}
	return true, nil
}
