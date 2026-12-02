package main

import (
	"context"
	"encoding/json"
	"flag"
	"os"
	"syscall"
	"time"

	"vaultops.local/foundation/internal/inventory"
	"vaultops.local/foundation/internal/preflight"
	"vaultops.local/foundation/internal/transport"
)

func runNodeProbeStreams(args []string, s streams) int {
	fs := flag.NewFlagSet("node-probe", flag.ContinueOnError)
	jsonOut := fs.Bool("json", true, "output JSON facts")
	if done, code := parseFlags(fs, args, cmdHelp{summary: "Emit read-only local host facts", usage: "usage: vaultops node-probe [--json]"}, nil, s); done {
		return code
	}
	_ = jsonOut
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	facts, err := inventory.InspectLocal(ctx, "/tmp", "", preflight.Runner(commandOutput))
	if err != nil {
		return write(s.err, "node-probe failed: "+err.Error(), 1)
	}
	enc, _ := json.Marshal(facts)
	return write(s.out, string(enc), 0)
}

func runNodeApplyStreams(args []string, s streams) int {
	fs := flag.NewFlagSet("node-apply", flag.ContinueOnError)
	bundlePath := fs.String("bundle", "", "staged node bundle JSON file")
	if done, code := parseFlags(fs, args, cmdHelp{summary: "Apply a validated per-host node bundle", usage: "usage: vaultops node-apply --bundle FILE"}, map[string]bool{"bundle": true}, s); done {
		return code
	}
	if !requireFlags(s, "node-apply", "usage: vaultops node-apply --bundle FILE", reqFlag{"bundle", *bundlePath}) {
		return 2
	}
	fd, err := syscall.Open(*bundlePath, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return write(s.err, "cannot open bundle: "+err.Error(), 1)
	}
	f := os.NewFile(uintptr(fd), *bundlePath)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 2<<20 {
		return write(s.err, "bundle file is unsafe or oversized", 1)
	}
	var bundle transport.NodeBundle
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&bundle); err != nil {
		return write(s.err, "bundle JSON is invalid", 1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := transport.ApplyNodeBundleLocally(ctx, bundle); err != nil {
		return write(s.err, "node-apply failed: "+err.Error(), 1)
	}
	return write(s.out, "applied bundle for node "+bundle.NodeID, 0)
}

func runNodeHealthStreams(args []string, s streams) int {
	fs := flag.NewFlagSet("node-health", flag.ContinueOnError)
	name := fs.String("name", "", "deployment name")
	root := fs.String("root", "", "deployment root")
	jsonOut := fs.Bool("json", true, "output JSON health")
	if done, code := parseFlags(fs, args, cmdHelp{summary: "Observe local node services and mesh policy", usage: "usage: vaultops node-health --name NAME --root DIR [--json]"}, map[string]bool{"name": true, "root": true}, s); done {
		return code
	}
	if !requireFlags(s, "node-health", "usage: vaultops node-health --name NAME --root DIR", reqFlag{"name", *name}, reqFlag{"root", *root}) {
		return 2
	}
	_ = jsonOut
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	h, err := transport.ObserveNodeLocally(ctx, "local", *name, *root)
	if err != nil {
		return write(s.err, "node-health failed: "+err.Error(), 1)
	}
	enc, _ := json.Marshal(h)
	return write(s.out, string(enc), 0)
}

func runNodeCleanupStreams(args []string, s streams) int {
	fs := flag.NewFlagSet("node-cleanup", flag.ContinueOnError)
	name := fs.String("name", "", "deployment name")
	root := fs.String("root", "", "deployment root")
	if done, code := parseFlags(fs, args, cmdHelp{summary: "Remove owned containers, bridges, and mesh rules on this node", usage: "usage: vaultops node-cleanup --name NAME --root DIR"}, map[string]bool{"name": true, "root": true}, s); done {
		return code
	}
	if !requireFlags(s, "node-cleanup", "usage: vaultops node-cleanup --name NAME --root DIR", reqFlag{"name", *name}, reqFlag{"root", *root}) {
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := transport.RemoveNodeOwnedLocally(ctx, *name, *root); err != nil {
		return write(s.err, "node-cleanup failed: "+err.Error(), 1)
	}
	return write(s.out, "cleaned owned resources for "+*name, 0)
}
