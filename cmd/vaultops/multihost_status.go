package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/deployment"
	"vaultops.local/foundation/internal/inventory"
	"vaultops.local/foundation/internal/preflight"
	"vaultops.local/foundation/internal/transport"
)

type multihostStatusReport struct {
	Deployment             string                          `json:"deployment"`
	Mode                   string                          `json:"mode"`
	Healthy                bool                            `json:"healthy"`
	Placement              inventory.PlacementPlan         `json:"placement"`
	Nodes                  map[string]transport.NodeHealth `json:"nodes"`
	AggregateMemoryClaimed bool                            `json:"aggregateMemoryClaimed"`
	HardwareHA             string                          `json:"hardwareHA"`
}

func runMultihostPlanOutput(ctx context.Context, root, catalogPath, outPath string, c config.Config, runner preflight.Runner, s streams) int {
	mp, err := buildMultihostPlan(ctx, root, catalogPath, c, runner)
	if err != nil {
		return write(s.err, fmt.Sprintf("multi-host plan blocked: %s", err), 1)
	}
	_ = write(s.out, fmt.Sprintf("Multi-host plan: transport=%s overlay=%s hardwareHA=%s aggregateMemoryClaimed=%v",
		mp.Transport, mp.OverlayCIDR, mp.Placement.HardwareHA, mp.Placement.AggregateMemoryClaimed), 0)
	for _, n := range c.Inventory.Nodes {
		u := mp.Placement.NodeUsage[n.ID]
		_ = write(s.out, fmt.Sprintf("Node %s (%s, %s): components=[%s] RAM=%d/%d MiB",
			n.ID, n.Address, u.Arch, strings.Join(u.Components, ","), u.MemoryUsedMiB, u.MemoryAllocatableMiB), 0)
	}
	for _, w := range mp.Placement.Warnings {
		_ = write(s.out, "WARNING: "+w, 0)
	}
	if outPath != "" {
		if err := writeMultihostPlanFile(outPath, mp); err != nil {
			return write(s.err, fmt.Sprintf("plan file not saved: %s", err), 1)
		}
		_ = write(s.out, "Private multi-host plan saved: "+outPath, 0)
	}
	return write(s.out, "Multi-host plan ready.", 0)
}

func readMultihostApplied(root string) (*inventory.PlacementPlan, bool) {
	raw, err := os.ReadFile(filepath.Join(deployment.StateDir(root), "multihost-applied.json"))
	if err != nil {
		return nil, false
	}
	var p inventory.PlacementPlan
	if json.Unmarshal(raw, &p) != nil {
		return nil, false
	}
	return &p, true
}

func observeMultihostNodes(ctx context.Context, root string, c config.Config) map[string]transport.NodeHealth {
	out := map[string]transport.NodeHealth{}
	for _, n := range c.Inventory.Nodes {
		if n.Local {
			if h, err := transport.ObserveNodeLocally(ctx, n.ID, c.Metadata.Name, root); err == nil {
				out[n.ID] = h
			}
			continue
		}
		if client, err := buildNodeClient(n); err == nil {
			if h, herr := client.Observe(ctx, c.Metadata.Name, root); herr == nil {
				out[n.ID] = h
			} else {
				out[n.ID] = transport.NodeHealth{NodeID: n.ID, Healthy: false, Detail: herr.Error()}
			}
		}
	}
	return out
}

func tryMultihostObservation(ctx context.Context, root string, diagnose, jsonOut bool, s streams) (bool, int) {
	plan, ok := readMultihostApplied(root)
	if !ok {
		return false, 0
	}
	cfgPath := filepath.Join(root, "config.json")
	c, err := config.Read(cfgPath)
	if err != nil || !c.IsMultihost() {
		return false, 0
	}
	nodes := observeMultihostNodes(ctx, root, c)
	healthy := len(nodes) > 0
	for _, h := range nodes {
		if !h.Healthy {
			healthy = false
		}
	}
	rep := multihostStatusReport{
		Deployment: c.Metadata.Name, Mode: "multihost-compose", Healthy: healthy,
		Placement: *plan, Nodes: nodes, AggregateMemoryClaimed: false, HardwareHA: "unsupported",
	}
	if jsonOut {
		enc, _ := json.MarshalIndent(rep, "", "  ")
		code := write(s.out, string(enc), 0)
		if code == 0 && diagnose && !healthy {
			return true, 1
		}
		return true, code
	}
	_ = write(s.out, fmt.Sprintf("Deployment %s (multihost-compose): healthy=%v; hardware HA: unsupported", rep.Deployment, rep.Healthy), 0)
	for id, h := range nodes {
		_ = write(s.out, fmt.Sprintf("node %s: healthy=%v mesh=%v wg=%v diskFree=%dMiB", id, h.Healthy, h.MeshVerified, h.WireGuardUp, h.DiskFreeMiB), 0)
	}
	for _, w := range plan.Warnings {
		_ = write(s.out, "warning: "+w, 0)
	}
	if diagnose && !healthy {
		return true, 1
	}
	return true, 0
}
