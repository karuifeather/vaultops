package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vaultops.local/foundation/internal/compose"
	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/deployment"
	"vaultops.local/foundation/internal/networkpolicy"
)

type applyFixture struct {
	p         networkpolicy.Policy
	bridges   map[string]bool
	policy    bool
	starts    int
	stops     int
	failStart bool
	mutations []string
}

func (f *applyFixture) run(_ context.Context, args ...string) ([]byte, error) {
	cmd := strings.Join(args, " ")
	switch cmd {
	case "docker version --format {{.Server.Version}}":
		return []byte("29.9.0"), nil
	case "docker compose version --short":
		return []byte("5.6.0"), nil
	case "ip -j route show table all":
		if len(f.bridges) > 0 {
			return []byte(`[{"dst":"192.168.40.0/24"},{"dst":"10.80.0.1"},{"dst":"10.80.0.255"},{"dst":"10.80.1.1"}]`), nil
		}
		return []byte(`[{"dst":"192.168.40.0/24"}]`), nil
	case "ip -j -6 route show table all":
		return []byte(`[]`), nil
	case "ip -j address show":
		return []byte(`[{"ifname":"eno1","flags":["UP"],"addr_info":[{"local":"192.168.40.10","prefixlen":24}]}]`), nil
	case "ip -j link show":
		return []byte(`[]`), nil
	case "docker network ls -q":
		if len(f.bridges) == 0 {
			return []byte(""), nil
		}
		return []byte("aaaaaaaaaaaa bbbbbbbbbbbb"), nil
	case "docker network ls --format {{.Name}}":
		var names []string
		for name := range f.bridges {
			names = append(names, name)
		}
		return []byte(strings.Join(names, "\n")), nil
	case "docker network inspect aaaaaaaaaaaa bbbbbbbbbbbb":
		return json.Marshal([]any{f.network(f.p.FrontBridge), f.network(f.p.AppBridge)})
	case "docker network inspect " + f.p.FrontBridge:
		return json.Marshal([]any{f.network(f.p.FrontBridge)})
	case "docker network inspect " + f.p.AppBridge:
		return json.Marshal([]any{f.network(f.p.AppBridge)})
	case "docker ps -a --filter network=" + f.p.FrontBridge + " -q",
		"docker ps -a --filter network=" + f.p.AppBridge + " -q":
		return []byte(""), nil
	}
	if len(args) >= 4 && args[0] == "docker" && args[1] == "network" && args[2] == "create" {
		name := args[len(args)-1]
		if name != f.p.FrontBridge && name != f.p.AppBridge {
			return nil, errors.New("unexpected bridge")
		}
		f.bridges[name] = true
		f.mutations = append(f.mutations, "create "+name)
		return []byte(name), nil
	}
	if len(args) == 4 && args[0] == "docker" && args[1] == "network" && args[2] == "rm" {
		delete(f.bridges, args[3])
		f.mutations = append(f.mutations, "remove "+args[3])
		return nil, nil
	}
	if len(args) >= 8 && args[0] == "docker" && args[1] == "compose" {
		switch args[len(args)-1] {
		case compose.ProxyService:
			if strings.Contains(cmd, " up -d ") {
				f.starts++
				if f.failStart {
					return nil, errors.New("injected start failure")
				}
				return nil, nil
			}
		case compose.VaultService:
			if strings.Contains(cmd, " stop ") {
				f.stops++
				return nil, nil
			}
		}
		if strings.HasSuffix(cmd, " ps -q") {
			return []byte(""), nil
		}
	}
	return nil, errors.New("unexpected command: " + cmd)
}

func (f *applyFixture) network(name string) map[string]any {
	front := name == f.p.FrontBridge
	role, subnet := "app", f.p.App.String()
	options := map[string]string{"com.docker.network.bridge.name": name,
		"com.docker.network.bridge.enable_ip_masquerade": "false"}
	if front {
		role, subnet = "front", f.p.Front.String()
	} else {
		options["com.docker.network.bridge.gateway_mode_ipv4"] = "isolated"
	}
	return map[string]any{"Name": name, "Driver": "bridge", "Internal": !front, "EnableIPv6": false,
		"Labels": map[string]string{"vaultops.name": f.p.Spec.Name, "vaultops.policy": f.p.Table,
			"vaultops.role": role}, "Options": options, "Containers": map[string]any{},
		"IPAM": map[string]any{"Config": []any{map[string]string{"Subnet": subnet}}}}
}

func (f *applyFixture) nft(_ context.Context, input []byte, args ...string) ([]byte, error) {
	cmd := strings.Join(args, " ")
	switch cmd {
	case "nft -j list tables":
		items := []any{map[string]any{"metainfo": map[string]any{}}}
		if f.policy {
			items = append(items, map[string]any{"table": map[string]any{"family": "inet", "name": f.p.Table}})
		}
		return json.Marshal(map[string]any{"nftables": items})
	case "nft -c -f -":
		if string(input) != f.p.Rules() {
			return nil, errors.New("wrong rules")
		}
		return nil, nil
	case "nft -f -":
		f.mutations = append(f.mutations, string(input))
		f.policy = strings.HasPrefix(string(input), "add table inet ")
		return nil, nil
	case "nft -j -a list table inet " + f.p.Table:
		if !f.policy {
			return nil, errors.New("missing policy")
		}
		return f.snapshot(), nil
	}
	return nil, errors.New("unexpected nft command")
}

func (f *applyFixture) snapshot() []byte {
	items := []any{map[string]any{"metainfo": map[string]any{}},
		map[string]any{"table": map[string]any{"family": "inet", "name": f.p.Table, "handle": 1}}}
	for _, name := range []string{"forward", "input", "output"} {
		priority := 0
		if name == "forward" {
			priority = -150
		}
		items = append(items, map[string]any{"chain": map[string]any{
			"family": "inet", "table": f.p.Table, "name": name, "type": "filter",
			"hook": name, "prio": priority, "policy": "accept", "handle": 2}})
	}
	for i := 0; i < 12; i++ {
		chain := "forward"
		if i >= 9 {
			chain = "output"
		} else if i >= 6 {
			chain = "input"
		}
		items = append(items, map[string]any{"rule": map[string]any{"family": "inet",
			"table": f.p.Table, "chain": chain, "comment": "vaultops:" + f.p.Spec.Name + ":v1",
			"expr": "expected", "handle": i + 3}})
	}
	data, _ := json.Marshal(map[string]any{"nftables": items})
	return data
}

func setupApply(t *testing.T) (string, string, string, compose.Images, *applyFixture) {
	t.Helper()
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.json")
	content := `{"apiVersion":"vaultops.io/v1alpha1","metadata":{"name":"home"},"deployment":{"runtime":"compose","location":"local"},"networking":{"lanAddress":"192.168.40.10"}}`
	if err := os.WriteFile(configPath, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := config.Read(configPath)
	if err != nil {
		t.Fatal(err)
	}
	f := &applyFixture{bridges: map[string]bool{}}
	plan, policy, _, err := buildPlan(context.Background(), configPath, c, f.run)
	if err != nil {
		t.Fatal(err)
	}
	f.p = policy
	planPath := filepath.Join(dir, "plan.json")
	if err := writePlanFile(planPath, plan); err != nil {
		t.Fatal(err)
	}
	images := compose.Images{Vaultwarden: "vaultwarden/server@sha256:" + strings.Repeat("a", 64),
		Caddy: "caddy@sha256:" + strings.Repeat("b", 64), Restic: "restic/restic@sha256:" + strings.Repeat("c", 64)}
	return configPath, planPath, filepath.Join(dir, "root"), images, f
}

func TestApplyRepeatAndStalePlan(t *testing.T) {
	configPath, planPath, root, images, f := setupApply(t)
	deps := applyDeps{run: f.run, nft: f.nft, boot: func(context.Context, string, string) error { return nil }}
	for i := 0; i < 2; i++ {
		if err := applyWith(context.Background(), configPath, planPath, root, images, deps); err != nil {
			t.Fatal(err)
		}
	}
	if f.starts != 2 || len(f.bridges) != 2 || !f.policy {
		t.Fatalf("repeat apply changed ownership: starts=%d bridges=%d policy=%v", f.starts, len(f.bridges), f.policy)
	}
	if record, err := deployment.Read(root); err != nil || record.Phase != "applied" {
		t.Fatalf("applied state absent: %+v %v", record, err)
	}
	if err := os.WriteFile(configPath, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := applyWith(context.Background(), configPath, planPath, root, images, deps); err == nil {
		t.Fatal("stale configuration applied")
	}
	if f.starts != 2 {
		t.Fatal("stale plan started services")
	}
}

func TestFailedStartRollsBackOnlyCreatedResources(t *testing.T) {
	configPath, planPath, root, images, f := setupApply(t)
	f.failStart = true
	deps := applyDeps{run: f.run, nft: f.nft, boot: func(context.Context, string, string) error { return nil }}
	if err := applyWith(context.Background(), configPath, planPath, root, images, deps); err == nil {
		t.Fatal("failed service start reported success")
	}
	if f.policy || len(f.bridges) != 0 || f.stops != 1 {
		t.Fatalf("rollback failed to stop and remove owned resources: %+v", f)
	}
	record, err := deployment.Read(root)
	if err != nil || record.Phase != "pending" {
		t.Fatalf("interrupted apply not marked pending: %+v %v", record, err)
	}
}

func TestBootUnitOrdersPolicyAndClosesEnrollment(t *testing.T) {
	units, err := bootUnits("/var/lib/vaultops/home", "home", "/usr/local/bin/vaultops", "/usr/bin/docker")
	if err != nil {
		t.Fatal(err)
	}
	stack := units["vaultops-home-stack.service"]
	policy := units["vaultops-home-policy.service"]
	for _, want := range []string{
		"Requires=docker.service vaultops-home-policy.service",
		"After=docker.service vaultops-home-policy.service",
		"ExecStartPre=/usr/local/bin/vaultops policy-restore --root /var/lib/vaultops/home",
		"ExecStartPre=/usr/local/bin/vaultops enroll-close --root /var/lib/vaultops/home --boot",
		"ExecStart=/usr/bin/docker compose",
	} {
		if !strings.Contains(stack, want) {
			t.Errorf("stack boot unit lacks %q", want)
		}
	}
	if !strings.Contains(policy, "ExecStart=/usr/local/bin/vaultops policy-restore") {
		t.Fatal("policy boot unit does not restore owned rules")
	}
}

func TestCaddyGroupReadAndServiceDataSafety(t *testing.T) {
	configPath, planPath, root, images, f := setupApply(t)
	deps := applyDeps{run: f.run, nft: f.nft, boot: func(context.Context, string, string) error { return nil }}
	if err := applyWith(context.Background(), configPath, planPath, root, images, deps); err != nil {
		t.Fatal(err)
	}
	caddyPath := filepath.Join(root, compose.CaddyFile)
	if err := os.Chmod(caddyPath, 0640); err != nil {
		t.Fatal(err)
	}
	if err := applyWith(context.Background(), configPath, planPath, root, images, deps); err != nil {
		t.Fatalf("0640 Caddyfile rejected: %v", err)
	}
	for _, bad := range []os.FileMode{0644, 0660} {
		if err := os.Chmod(caddyPath, bad); err != nil {
			t.Fatal(err)
		}
		if err := applyWith(context.Background(), configPath, planPath, root, images, deps); err == nil {
			t.Errorf("unsafe Caddyfile mode %#o accepted", bad)
		}
	}
	if err := os.Symlink("/tmp", filepath.Join(root, "data", "link")); err != nil {
		t.Fatal(err)
	}
	if err := ensureServiceDataOwnership(root); err == nil {
		t.Fatal("ensureServiceDataOwnership accepted symlink inside data dir")
	}
}
