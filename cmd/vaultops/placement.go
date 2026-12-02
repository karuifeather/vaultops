package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"strings"

	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/inventory"
	"vaultops.local/foundation/internal/lifecycle"
)

var placementHelp = cmdHelp{
	summary: "Compute and explain capacity-aware multi-host service placement",
	usage:   "usage: vaultops placement recommend --root DIR --config FILE [--catalog FILE] [--json]",
	example: "vaultops placement recommend --root /srv/vaultops/home --config ./vaultops.json",
}

func runPlacementStreams(args []string, s streams) int {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		return write(s.out, placementHelp.summary+"\n\nUsage:\n  "+placementHelp.usage+"\n\nExample:\n  "+placementHelp.example, 0)
	}
	if args[0] != "recommend" {
		return writeUsageError(s.err, "placement", "unknown subcommand: "+args[0], placementHelp.usage)
	}
	fs := flag.NewFlagSet("placement recommend", flag.ContinueOnError)
	root := fs.String("root", "", "deployment root")
	cfgPath := fs.String("config", "", "configuration file")
	catalogPath := fs.String("catalog", "", "optional image catalog JSON")
	jsonOut := fs.Bool("json", false, "output structured JSON")
	if done, code := parseFlags(fs, args[1:], placementHelp, map[string]bool{"root": true, "config": true}, s); done {
		return code
	}
	if !requireFlags(s, "placement recommend", placementHelp.usage, reqFlag{"root", *root}, reqFlag{"config", *cfgPath}) {
		return 2
	}
	c, err := config.Read(*cfgPath)
	if err != nil {
		return write(s.err, "configuration invalid: "+err.Error(), 1)
	}
	cat := lifecycle.DefaultCatalog()
	if *catalogPath != "" {
		loaded, err := lifecycle.LoadCatalog(*catalogPath)
		if err != nil {
			return write(s.err, "catalog invalid: "+err.Error(), 1)
		}
		cat = loaded
	}
	st, err := inventory.LoadInventory(*root)
	if err != nil {
		return write(s.err, "inventory unreadable: "+err.Error(), 1)
	}
	plan, err := inventory.RecommendPlacement(c, st.Nodes, cat.ComponentArches())
	if err != nil {
		return write(s.err, "placement blocked: "+err.Error(), 1)
	}
	if *jsonOut {
		enc, _ := json.MarshalIndent(plan, "", "  ")
		return write(s.out, string(enc), 0)
	}
	for _, comp := range []string{inventory.CompVault, inventory.CompDB, inventory.CompProxy, inventory.CompRemote, inventory.CompBackup, inventory.CompMonitoring} {
		node, ok := plan.Assignments[comp]
		if !ok {
			continue
		}
		_ = write(s.out, fmt.Sprintf("%-10s -> %-16s (%s)", comp, node, strings.Join(plan.Reasons[comp], "; ")), 0)
	}
	for id, u := range plan.NodeUsage {
		_ = write(s.out, fmt.Sprintf("Node %-12s [%s]: components=[%s] RAM=%d/%d MiB Disk=%d/%d MiB",
			id, u.Arch, strings.Join(u.Components, ","), u.MemoryUsedMiB, u.MemoryAllocatableMiB, u.DiskUsedMiB, u.DiskAllocatableMiB), 0)
	}
	for _, w := range plan.Warnings {
		_ = write(s.out, "WARNING: "+w, 0)
	}
	return write(s.out, "aggregateMemoryClaimed=false hardwareHA=unsupported", 0)
}
