package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"strings"
	"time"

	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/inventory"
	"vaultops.local/foundation/internal/operations"
)

var nodeHelp = cmdHelp{
	summary: "Manage multi-host node discovery, enrollment, inspection, drain, and safe removal",
	usage:   "usage: vaultops node <discover|token-create|enroll|list|inspect|drain|remove|revoke> [flags]",
	example: "vaultops node enroll --root /srv/vaultops/home --config ./vaultops.json --id pi",
}

func runNodeStreams(args []string, s streams) int {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		return write(s.out, nodeHelp.summary+"\n\nUsage:\n  "+nodeHelp.usage+"\n\nSubcommands:\n  discover      Probe explicit private IPv4 targets (opt-in; never auto-enrolls)\n  token-create  Create a single-use expiring enrollment token\n  enroll        Verify identity, inspect resources, and enroll a node\n  list          List enrolled nodes, capacity, and failure domains\n  inspect       Refresh live facts for an enrolled node\n  drain         Safely drain eligible workloads from a node\n  remove        Revoke credentials and remove a drained node\n  revoke        Immediately revoke node identity and credentials\n\nExample:\n  "+nodeHelp.example, 0)
	}
	switch args[0] {
	case "discover":
		return runNodeDiscover(args[1:], s)
	case "token-create":
		return runNodeTokenCreate(args[1:], s)
	case "enroll":
		return runNodeEnroll(args[1:], s)
	case "list":
		return runNodeList(args[1:], s)
	case "inspect":
		return runNodeInspect(args[1:], s)
	case "drain":
		return runNodeDrain(args[1:], s)
	case "remove":
		return runNodeRemove(args[1:], s)
	case "revoke":
		return runNodeRevoke(args[1:], s)
	default:
		return writeUsageError(s.err, "node", "unknown subcommand: "+args[0], nodeHelp.usage)
	}
}

func runNodeDiscover(args []string, s streams) int {
	fs := flag.NewFlagSet("node discover", flag.ContinueOnError)
	targets := fs.String("targets", "", "comma-separated private LAN IPv4 addresses")
	port := fs.Int("port", 22, "SSH port to probe")
	jsonOut := fs.Bool("json", false, "output structured JSON")
	if done, code := parseFlags(fs, args, cmdHelp{summary: "Opt-in target reachability and host-key probe", usage: "usage: vaultops node discover --targets IP[,IP...] [--port 22] [--json]"}, map[string]bool{"targets": true}, s); done {
		return code
	}
	if !requireFlags(s, "node discover", "usage: vaultops node discover --targets IP[,IP...]", reqFlag{"targets", *targets}) {
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	results, err := inventory.Discover(ctx, strings.Split(*targets, ","), *port, nil, commandOutput)
	if err != nil {
		return write(s.err, "discover failed: "+err.Error(), 1)
	}
	if *jsonOut {
		enc, _ := json.MarshalIndent(results, "", "  ")
		return write(s.out, string(enc), 0)
	}
	for _, r := range results {
		_ = write(s.out, fmt.Sprintf("%s:%d reachable=%v fingerprint=%s (%s)", r.Address, r.Port, r.Reachable, r.HostKeyFingerprint, r.Note), 0)
	}
	return 0
}

func runNodeTokenCreate(args []string, s streams) int {
	fs := flag.NewFlagSet("node token-create", flag.ContinueOnError)
	root := fs.String("root", "", "deployment root")
	id := fs.String("id", "", "target node ID")
	ttl := fs.Duration("ttl", 15*time.Minute, "token expiration duration (max 24h)")
	jsonOut := fs.Bool("json", false, "output structured JSON")
	if done, code := parseFlags(fs, args, cmdHelp{summary: "Issue a single-use expiring node enrollment token", usage: "usage: vaultops node token-create --root DIR --id ID [--ttl 15m] [--json]"}, map[string]bool{"root": true, "id": true}, s); done {
		return code
	}
	if !requireFlags(s, "node token-create", "usage: vaultops node token-create --root DIR --id ID", reqFlag{"root", *root}, reqFlag{"id", *id}) {
		return 2
	}
	plain, rec, err := inventory.CreateToken(*root, *id, *ttl, time.Now())
	if err != nil {
		return write(s.err, "token-create failed: "+err.Error(), 1)
	}
	_ = operations.AppendAudit(*root, operations.AuditEntry{
		OperationID: rec.ID, Action: "node-token-create", Result: "succeeded", EffectiveState: rec.NodeID,
	})
	if *jsonOut {
		enc, _ := json.MarshalIndent(map[string]any{"tokenID": rec.ID, "nodeID": rec.NodeID, "expiresAt": rec.ExpiresAt, "token": plain}, "", "  ")
		return write(s.out, string(enc), 0)
	}
	return write(s.out, fmt.Sprintf("Enrollment token for %s (expires %s, single-use):\n%s", rec.NodeID, rec.ExpiresAt.Format(time.RFC3339), plain), 0)
}

func runNodeEnroll(args []string, s streams) int {
	fs := flag.NewFlagSet("node enroll", flag.ContinueOnError)
	root := fs.String("root", "", "deployment root")
	cfgPath := fs.String("config", "", "configuration file")
	id := fs.String("id", "", "node ID from configuration")
	token := fs.String("token", "", "single-use enrollment token (for token+agent enrollment)")
	jsonOut := fs.Bool("json", false, "output structured JSON")
	if done, code := parseFlags(fs, args, cmdHelp{summary: "Verify identity, inspect node, and enroll into inventory", usage: "usage: vaultops node enroll --root DIR --config FILE --id ID [--token TOKEN] [--json]"}, map[string]bool{"root": true, "config": true, "id": true}, s); done {
		return code
	}
	if !requireFlags(s, "node enroll", "usage: vaultops node enroll --root DIR --config FILE --id ID", reqFlag{"root", *root}, reqFlag{"config", *cfgPath}, reqFlag{"id", *id}) {
		return 2
	}
	c, err := config.Read(*cfgPath)
	if err != nil {
		return write(s.err, "configuration invalid: "+err.Error(), 1)
	}
	spec, ok := findNodeSpec(c, *id)
	if !ok {
		return write(s.err, fmt.Sprintf("node %q is not defined in configuration inventory.nodes", *id), 1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	facts, authMethod, certSerial, err := inspectAndVerifyNode(ctx, *root, *cfgPath, c.Metadata.Name, spec, *token)
	if err != nil {
		return write(s.err, "node enroll blocked: "+err.Error(), 1)
	}
	rec, err := inventory.EnrollNode(*root, spec, facts, authMethod, certSerial, time.Now())
	if err != nil {
		return write(s.err, "node enroll failed: "+err.Error(), 1)
	}
	_ = operations.AppendAudit(*root, operations.AuditEntry{
		OperationID: rec.ID, Action: "node-enroll", Result: "succeeded", EffectiveState: rec.Status, Detail: rec.Facts.Platform,
	})
	if *jsonOut {
		enc, _ := json.MarshalIndent(rec, "", "  ")
		return write(s.out, string(enc), 0)
	}
	return write(s.out, fmt.Sprintf("Enrolled node %s (%s, %s, allocatable: %d CPUs, %d MiB RAM, %d MiB disk; reserved: %d MiB RAM)",
		rec.ID, rec.Address, rec.Facts.Platform, rec.Capacity.AllocatableCPUs, rec.Capacity.AllocatableMemoryMiB, rec.Capacity.AllocatableDiskMiB, rec.Capacity.ReservedMemoryMiB), 0)
}

func runNodeList(args []string, s streams) int {
	fs := flag.NewFlagSet("node list", flag.ContinueOnError)
	root := fs.String("root", "", "deployment root")
	jsonOut := fs.Bool("json", false, "output structured JSON")
	if done, code := parseFlags(fs, args, cmdHelp{summary: "List enrolled nodes and capacity", usage: "usage: vaultops node list --root DIR [--json]"}, map[string]bool{"root": true}, s); done {
		return code
	}
	if !requireFlags(s, "node list", "usage: vaultops node list --root DIR", reqFlag{"root", *root}) {
		return 2
	}
	st, err := inventory.LoadInventory(*root)
	if err != nil {
		return write(s.err, "inventory unreadable: "+err.Error(), 1)
	}
	if *jsonOut {
		enc, _ := json.MarshalIndent(st, "", "  ")
		return write(s.out, string(enc), 0)
	}
	if len(st.Nodes) == 0 {
		return write(s.out, "No enrolled nodes.", 0)
	}
	for _, n := range st.Nodes {
		_ = write(s.out, fmt.Sprintf("%s\t%s\t%s\t%s\tallocRAM=%dMiB\treservedRAM=%dMiB\tauth=%s",
			n.ID, n.Address, n.Facts.Platform, n.Status, n.Capacity.AllocatableMemoryMiB, n.Capacity.ReservedMemoryMiB, n.AuthMethod), 0)
	}
	return 0
}
