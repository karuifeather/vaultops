package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"time"

	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/inventory"
	"vaultops.local/foundation/internal/lifecycle"
	"vaultops.local/foundation/internal/operations"
	"vaultops.local/foundation/internal/preflight"
	"vaultops.local/foundation/internal/recovery"
	"vaultops.local/foundation/internal/transport"
)

func runNodeInspect(args []string, s streams) int {
	fs := flag.NewFlagSet("node inspect", flag.ContinueOnError)
	root := fs.String("root", "", "deployment root")
	cfgPath := fs.String("config", "", "configuration file")
	id := fs.String("id", "", "node ID")
	jsonOut := fs.Bool("json", false, "output structured JSON")
	if done, code := parseFlags(fs, args, cmdHelp{summary: "Refresh live facts for an enrolled node", usage: "usage: vaultops node inspect --root DIR --config FILE --id ID [--json]"}, map[string]bool{"root": true, "config": true, "id": true}, s); done {
		return code
	}
	if !requireFlags(s, "node inspect", "usage: vaultops node inspect --root DIR --config FILE --id ID", reqFlag{"root", *root}, reqFlag{"config", *cfgPath}, reqFlag{"id", *id}) {
		return 2
	}
	c, err := config.Read(*cfgPath)
	if err != nil {
		return write(s.err, "configuration invalid: "+err.Error(), 1)
	}
	spec, ok := findNodeSpec(c, *id)
	if !ok {
		return write(s.err, "node not defined in config", 1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	facts, authMethod, certSerial, err := inspectAndVerifyNode(ctx, *root, *cfgPath, c.Metadata.Name, spec, "")
	if err != nil {
		return write(s.err, "node inspect failed: "+err.Error(), 1)
	}
	rec, err := inventory.EnrollNode(*root, spec, facts, authMethod, certSerial, time.Now())
	if err != nil {
		return write(s.err, "node update failed: "+err.Error(), 1)
	}
	if *jsonOut {
		enc, _ := json.MarshalIndent(rec, "", "  ")
		return write(s.out, string(enc), 0)
	}
	return write(s.out, fmt.Sprintf("Node %s (%s): %s, Docker %s, Compose %s, WireGuard=%v, existingWorkloads=%d",
		rec.ID, rec.Facts.Platform, rec.Status, rec.Facts.DockerVersion, rec.Facts.ComposeVersion, rec.Facts.WireGuardAvailable, len(rec.Facts.ExistingWorkloads)), 0)
}

func runNodeDrain(args []string, s streams) int {
	fs := flag.NewFlagSet("node drain", flag.ContinueOnError)
	root := fs.String("root", "", "deployment root")
	cfgPath := fs.String("config", "", "configuration file")
	id := fs.String("id", "", "node ID")
	jsonOut := fs.Bool("json", false, "output structured JSON")
	if done, code := parseFlags(fs, args, cmdHelp{summary: "Safely drain eligible workloads from a node", usage: "usage: vaultops node drain --root DIR --config FILE --id ID [--json]"}, map[string]bool{"root": true, "config": true, "id": true}, s); done {
		return code
	}
	if !requireFlags(s, "node drain", "usage: vaultops node drain --root DIR --config FILE --id ID", reqFlag{"root", *root}, reqFlag{"config", *cfgPath}, reqFlag{"id", *id}) {
		return 2
	}
	c, err := config.Read(*cfgPath)
	if err != nil {
		return write(s.err, "configuration invalid: "+err.Error(), 1)
	}
	st, err := inventory.LoadInventory(*root)
	if err != nil {
		return write(s.err, "inventory unreadable: "+err.Error(), 1)
	}
	plan, err := inventory.RecommendPlacement(c, st.Nodes, lifecycle.DefaultCatalog().ComponentArches())
	if err != nil {
		plan = inventory.PlacementPlan{}
	}
	hasBackup := false
	if det, berr := recovery.ObserveDetail(*root); berr == nil && det.EndToEndRestore == "verified" {
		hasBackup = true
	}
	dp, err := inventory.DrainNode(*root, plan, *id, hasBackup, time.Now())
	if err != nil {
		return write(s.err, "drain blocked: "+err.Error(), 1)
	}
	_ = operations.AppendAudit(*root, operations.AuditEntry{OperationID: *id, Action: "node-drain", Result: "succeeded", EffectiveState: inventory.StatusDrained})
	if *jsonOut {
		enc, _ := json.MarshalIndent(dp, "", "  ")
		return write(s.out, string(enc), 0)
	}
	return write(s.out, fmt.Sprintf("Node %s drained safely (backups preserved=%v).", *id, dp.PreserveBackups), 0)
}

func runNodeRemove(args []string, s streams) int {
	fs := flag.NewFlagSet("node remove", flag.ContinueOnError)
	root := fs.String("root", "", "deployment root")
	cfgPath := fs.String("config", "", "configuration file")
	id := fs.String("id", "", "node ID")
	jsonOut := fs.Bool("json", false, "output structured JSON")
	if done, code := parseFlags(fs, args, cmdHelp{summary: "Revoke credentials and remove a drained node", usage: "usage: vaultops node remove --root DIR --config FILE --id ID [--json]"}, map[string]bool{"root": true, "config": true, "id": true}, s); done {
		return code
	}
	if !requireFlags(s, "node remove", "usage: vaultops node remove --root DIR --config FILE --id ID", reqFlag{"root", *root}, reqFlag{"config", *cfgPath}, reqFlag{"id", *id}) {
		return 2
	}
	c, err := config.Read(*cfgPath)
	if err != nil {
		return write(s.err, "configuration invalid: "+err.Error(), 1)
	}
	if spec, ok := findNodeSpec(c, *id); ok && !spec.Local {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if client, cerr := buildNodeClient(spec); cerr == nil {
			_ = client.RemoveOwned(ctx, c.Metadata.Name, *root)
		}
	}
	if err := inventory.RemoveNode(*root, *id, time.Now()); err != nil {
		return write(s.err, "node remove blocked: "+err.Error(), 1)
	}
	_ = operations.AppendAudit(*root, operations.AuditEntry{OperationID: *id, Action: "node-remove", Result: "succeeded", EffectiveState: inventory.StatusRevoked})
	if *jsonOut {
		enc, _ := json.MarshalIndent(map[string]any{"removed": *id, "revoked": true}, "", "  ")
		return write(s.out, string(enc), 0)
	}
	return write(s.out, fmt.Sprintf("Removed and revoked node %s; unrelated workloads and backups preserved.", *id), 0)
}

func runNodeRevoke(args []string, s streams) int {
	fs := flag.NewFlagSet("node revoke", flag.ContinueOnError)
	root := fs.String("root", "", "deployment root")
	id := fs.String("id", "", "node ID")
	reason := fs.String("reason", "operator revocation", "revocation reason")
	if done, code := parseFlags(fs, args, cmdHelp{summary: "Immediately revoke a node identity", usage: "usage: vaultops node revoke --root DIR --id ID [--reason TEXT]"}, map[string]bool{"root": true, "id": true}, s); done {
		return code
	}
	if !requireFlags(s, "node revoke", "usage: vaultops node revoke --root DIR --id ID", reqFlag{"root", *root}, reqFlag{"id", *id}) {
		return 2
	}
	if err := inventory.RevokeNode(*root, *id, *reason, time.Now()); err != nil {
		return write(s.err, "node revoke failed: "+err.Error(), 1)
	}
	_ = operations.AppendAudit(*root, operations.AuditEntry{OperationID: *id, Action: "node-revoke", Result: "succeeded", EffectiveState: inventory.StatusRevoked})
	return write(s.out, fmt.Sprintf("Revoked identity and credentials for node %s.", *id), 0)
}

func findNodeSpec(c config.Config, id string) (config.NodeConfig, bool) {
	if c.Inventory == nil {
		return config.NodeConfig{}, false
	}
	for _, n := range c.Inventory.Nodes {
		if n.ID == id {
			return n, true
		}
	}
	return config.NodeConfig{}, false
}

func inspectAndVerifyNode(ctx context.Context, root, cfgPath, depName string, spec config.NodeConfig, token string) (inventory.HostFacts, string, string, error) {
	if spec.Local {
		facts, err := inventory.InspectLocal(ctx, cfgPath, depName, preflight.Runner(commandOutput))
		return facts, inventory.AuthLocal, "", err
	}
	if spec.Agent != nil {
		var serial string
		if token != "" {
			if err := inventory.ConsumeToken(root, spec.ID, token, time.Now()); err != nil {
				return inventory.HostFacts{}, "", "", err
			}
			addr, err := inventory.ParseNodeAddr(spec.Address)
			if err != nil {
				return inventory.HostFacts{}, "", "", err
			}
			_, _, serial, err = inventory.IssueNodeCert(root, spec.ID, addr, false, time.Now())
			if err != nil {
				return inventory.HostFacts{}, "", "", err
			}
		}
		client, err := transport.NewAgentClient(spec.ID, *spec.Agent)
		if err != nil {
			return inventory.HostFacts{}, "", "", err
		}
		facts, err := client.Inspect(ctx)
		return facts, inventory.AuthTokenAgent, serial, err
	}
	if spec.SSH != nil {
		client, err := transport.NewSSHClient(spec.ID, spec.Address, *spec.SSH, transport.Runner(commandOutput))
		if err != nil {
			return inventory.HostFacts{}, "", "", err
		}
		facts, err := client.Inspect(ctx)
		return facts, inventory.AuthSSH, "", err
	}
	return inventory.HostFacts{}, "", "", fmt.Errorf("node %q has no verified SSH or mTLS agent credentials", spec.ID)
}

func buildNodeClient(spec config.NodeConfig) (transport.NodeClient, error) {
	if spec.Agent != nil {
		return transport.NewAgentClient(spec.ID, *spec.Agent)
	}
	if spec.SSH != nil {
		return transport.NewSSHClient(spec.ID, spec.Address, *spec.SSH, transport.Runner(commandOutput))
	}
	return nil, fmt.Errorf("node %q has no remote transport configured", spec.ID)
}
