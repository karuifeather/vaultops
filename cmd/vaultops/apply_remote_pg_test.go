package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vaultops.local/foundation/internal/access"
	"vaultops.local/foundation/internal/compose"
	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/networkpolicy"
	"vaultops.local/foundation/internal/recovery"
)

type remotePostgresFixture struct {
	p          networkpolicy.Policy
	bridges    map[string]bool
	basePolicy bool
	remoteOpen bool
	backupOpen bool
	pgRestored bool
	servicesUp map[string]bool
}

func (f *remotePostgresFixture) run(_ context.Context, args ...string) ([]byte, error) {
	cmd := strings.Join(args, " ")
	switch cmd {
	case "docker version --format {{.Server.Version}}":
		return []byte("29.10.1"), nil
	case "docker compose version --short":
		return []byte("5.8.1"), nil
	case "ip -j route show table all":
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
		return []byte("aaaaaaaaaaaa bbbbbbbbbbbb cccccccccccc dddddddddddd eeeeeeeeeeee"), nil
	case "docker network ls --format {{.Name}}":
		var names []string
		for k := range f.bridges {
			names = append(names, k)
		}
		return []byte(strings.Join(names, "\n")), nil
	}
	if strings.HasPrefix(cmd, "docker network inspect ") {
		if strings.Contains(cmd, "aaaaaaaaaaaa bbbbbbbbbbbb") {
			return json.Marshal([]any{
				f.netObj(f.p.FrontBridge, "front", f.p.Front.String(), false, false),
				f.netObj(f.p.AppBridge, "app", f.p.App.String(), true, false),
				f.netObj(f.p.RemoteBridge, "remote", f.p.Remote.String(), false, true),
				f.netObj(f.p.OriginBridge, "origin", f.p.Origin.String(), false, false),
				f.netObj(f.p.BackupBridge, "backup", f.p.Backup.String(), false, true),
			})
		}
		name := args[len(args)-1]
		switch name {
		case f.p.FrontBridge:
			return json.Marshal([]any{f.netObj(name, "front", f.p.Front.String(), false, false)})
		case f.p.AppBridge:
			return json.Marshal([]any{f.netObj(name, "app", f.p.App.String(), true, false)})
		case f.p.RemoteBridge:
			return json.Marshal([]any{f.netObj(name, "remote", f.p.Remote.String(), false, true)})
		case f.p.OriginBridge:
			return json.Marshal([]any{f.netObj(name, "origin", f.p.Origin.String(), false, false)})
		case f.p.BackupBridge:
			return json.Marshal([]any{f.netObj(name, "backup", f.p.Backup.String(), false, true)})
		}
	}
	if len(args) >= 4 && args[0] == "docker" && args[1] == "network" && args[2] == "create" {
		name := args[len(args)-1]
		f.bridges[name] = true
		return []byte(name), nil
	}
	if strings.Contains(cmd, " up -d ") {
		for _, svc := range []string{"db", "vault", "proxy", "origin"} {
			if strings.Contains(cmd, " "+svc) {
				f.servicesUp[svc] = true
			}
		}
		return nil, nil
	}
	return nil, errors.New("unexpected command: " + cmd)
}

func (f *remotePostgresFixture) netObj(name, role, subnet string, internal, masq bool) map[string]any {
	masqVal := "false"
	if masq {
		masqVal = "true"
	}
	opts := map[string]string{
		"com.docker.network.bridge.name":                 name,
		"com.docker.network.bridge.enable_ip_masquerade": masqVal,
	}
	if internal {
		opts["com.docker.network.bridge.gateway_mode_ipv4"] = "isolated"
	}
	return map[string]any{
		"Name": name, "Driver": "bridge", "Internal": internal, "EnableIPv6": false,
		"Labels":     map[string]string{"vaultops.name": f.p.Spec.Name, "vaultops.policy": f.p.Table, "vaultops.role": role},
		"Options":    opts,
		"Containers": map[string]any{},
		"IPAM":       map[string]any{"Config": []any{map[string]string{"Subnet": subnet}}},
	}
}

func (f *remotePostgresFixture) nft(_ context.Context, input []byte, args ...string) ([]byte, error) {
	cmd := strings.Join(args, " ")
	if cmd == "nft -j list tables" {
		items := []any{map[string]any{"metainfo": map[string]any{}}}
		if f.basePolicy {
			items = append(items, map[string]any{"table": map[string]any{"family": "inet", "name": f.p.Table}})
		}
		return json.Marshal(map[string]any{"nftables": items})
	}
	if cmd == "nft -c -f -" {
		return nil, nil
	}
	if cmd == "nft -f -" {
		txt := string(input)
		if strings.Contains(txt, "add table inet "+f.p.Table+"\n") {
			f.basePolicy = true
		} else if strings.Contains(txt, f.p.RemoteTable) {
			f.remoteOpen = strings.Contains(txt, "tcp dport { 443, 7844, 53 }")
		} else if strings.Contains(txt, f.p.BackupTable) {
			f.backupOpen = strings.Contains(txt, "tcp dport { 443, 53 }")
		}
		return nil, nil
	}
	if cmd == "nft -j -a list table inet "+f.p.Table {
		return syntheticTableJSON(f.p.Table, "vaultops:"+f.p.Spec.Name+":v1", 6, 3, 3), nil
	}
	if cmd == "nft -j -a list table inet "+f.p.RemoteTable {
		rules := 8
		if f.remoteOpen {
			rules = 14
		}
		return syntheticTableJSON(f.p.RemoteTable, "vaultops:"+f.p.Spec.Name+":remote:v1", rules, 0, 0), nil
	}
	if strings.Contains(cmd, "pg_restore") {
		f.pgRestored = true
		return nil, nil
	}
	return nil, errors.New("unexpected nft/exec: " + cmd)
}

func syntheticTableJSON(table, marker string, fwd, in, out int) []byte {
	items := []any{
		map[string]any{"metainfo": map[string]any{"version": "1"}},
		map[string]any{"table": map[string]any{"family": "inet", "name": table, "handle": 1}},
	}
	for _, n := range []string{"forward", "input", "output"} {
		prio := 0
		if n == "forward" {
			prio = -150
		}
		items = append(items, map[string]any{"chain": map[string]any{
			"family": "inet", "table": table, "name": n, "type": "filter", "hook": n, "prio": prio, "policy": "accept", "handle": 2,
		}})
	}
	addRules := func(chain string, count int) {
		for i := 0; i < count; i++ {
			items = append(items, map[string]any{"rule": map[string]any{
				"family": "inet", "table": table, "chain": chain, "comment": marker, "expr": "ok", "handle": i + 10,
			}})
		}
	}
	addRules("forward", fwd)
	addRules("input", in)
	addRules("output", out)
	b, _ := json.Marshal(map[string]any{"nftables": items})
	return b
}

func TestApplyRemotePostgresAndDoctorIntegration(t *testing.T) {
	base := t.TempDir()
	cfCreds := filepath.Join(base, "cf-creds.json")
	r2Env := filepath.Join(base, "r2.env")
	_ = os.WriteFile(cfCreds, []byte(`{"AccountTag":"a","TunnelSecret":"s","TunnelID":"11111111-2222-3333-4444-555555555555"}`), 0600)
	_ = os.WriteFile(r2Env, []byte("AWS_ACCESS_KEY_ID=k\nAWS_SECRET_ACCESS_KEY=s\n"), 0600)

	cfg := config.Config{
		APIVersion: config.Version,
		Metadata:   config.Metadata{Name: "home"},
		Deployment: config.Deployment{Runtime: "compose", Location: "local"},
		Networking: config.Networking{
			LANAddress: strPtr("192.168.40.10"),
			Local:      &config.LocalNet{Hostname: "vault.example.com"},
			Remote: config.Remote{
				Enabled: true, Provider: "cloudflare", Hostname: "vault.example.com",
				TunnelID: "11111111-2222-3333-4444-555555555555", CredentialsFile: cfCreds,
			},
		},
		Database: &config.Database{Engine: "postgres"},
		Backup: &config.Backup{Remote: &config.RemoteBackup{
			Provider: "r2", Endpoint: "https://acct.r2.cloudflarestorage.com",
			Bucket: "vault-bkp", CredentialsFile: r2Env,
		}},
	}
	cfgPath := filepath.Join(base, "vaultops.json")
	rawCfg, _ := json.Marshal(cfg)
	_ = os.WriteFile(cfgPath, rawCfg, 0600)

	spec := networkpolicy.Spec{
		Name: "home", Private: netip.MustParsePrefix("10.80.0.0/23"),
		LAN: netip.MustParsePrefix("192.168.40.0/24"), LANAddress: netip.MustParseAddr("192.168.40.10"),
		LANDevice: "eno1", HasRemote: true, HasBackupEgress: true,
	}
	p, err := networkpolicy.New(spec)
	if err != nil {
		t.Fatal(err)
	}
	f := &remotePostgresFixture{p: p, bridges: map[string]bool{}, servicesUp: map[string]bool{}}
	planPath := filepath.Join(base, "plan.json")
	rec, _, _, err := buildPlan(context.Background(), cfgPath, cfg, f.run)
	if err != nil {
		t.Fatal(err)
	}
	if err := writePlanFile(planPath, rec); err != nil {
		t.Fatal(err)
	}

	root := filepath.Join(base, "root")
	images := compose.Images{
		Vaultwarden: "vaultwarden/server@sha256:" + strings.Repeat("a", 64),
		Caddy:       "caddy@sha256:" + strings.Repeat("b", 64),
		Restic:      "ghcr.io/restic/restic@sha256:" + strings.Repeat("c", 64),
		Postgres:    "postgres@sha256:" + strings.Repeat("d", 64),
		Cloudflared: "cloudflare/cloudflared@sha256:" + strings.Repeat("e", 64),
	}
	deps := applyDeps{run: f.run, nft: f.nft, boot: func(context.Context, string, string) error { return nil }}
	if err := applyWith(context.Background(), cfgPath, planPath, root, images, deps); err != nil {
		t.Fatalf("applyWith failed: %v", err)
	}
	if !f.servicesUp["db"] || !f.servicesUp["vault"] || !f.servicesUp["proxy"] || !f.servicesUp["origin"] || f.remoteOpen || f.backupOpen {
		t.Fatalf("unexpected service/fence state after apply: up=%v remoteOpen=%v backupOpen=%v", f.servicesUp, f.remoteOpen, f.backupOpen)
	}
	if aRec, err := access.Read(root); err != nil || aRec.State != access.StateDisabled {
		t.Fatalf("initial access state not fail-closed disabled: %+v, %v", aRec, err)
	}
	if dbEnv, err := os.ReadFile(filepath.Join(root, "secrets", "db.env")); err != nil || !strings.Contains(string(dbEnv), p.DBApp.String()) {
		t.Fatalf("db.env invalid: %q, %v", dbEnv, err)
	}
	if cfYml, err := os.ReadFile(filepath.Join(root, "cloudflared", "config.yml")); err != nil || !strings.Contains(string(cfYml), p.RemoteGateway.String()) {
		t.Fatalf("cloudflared config invalid: %q, %v", cfYml, err)
	}

	// Verify boot units include db, origin, tunnel stop, and access reconcile --boot.
	units, err := bootUnits(root, "home", "/usr/local/bin/vaultops", "/usr/bin/docker")
	if err != nil {
		t.Fatal(err)
	}
	stackUnit := units["vaultops-home-stack.service"]
	if !strings.Contains(stackUnit, "up -d db vault proxy origin") || !strings.Contains(stackUnit, "access reconcile --root "+root+" --boot") {
		t.Fatalf("unexpected stack boot unit:\n%s", stackUnit)
	}

	// Repeated apply is idempotent.
	if err := applyWith(context.Background(), cfgPath, planPath, root, images, deps); err != nil {
		t.Fatalf("repeated applyWith failed: %v", err)
	}

	// Doctor checks db, origin, remote closed fence, and backup.
	var docOut bytes.Buffer
	obs := obsDeps{
		nft: f.nft,
		observe: func(_ context.Context, _ string, _ netip.Addr, _ string, _ compose.Runner) (compose.Observation, error) {
			return compose.Observation{
				Services: map[string]compose.ServiceState{
					compose.VaultService:  {Name: compose.VaultService, State: "running"},
					compose.ProxyService:  {Name: compose.ProxyService, State: "running"},
					compose.OriginService: {Name: compose.OriginService, State: "running"},
					compose.DBService:     {Name: compose.DBService, State: "running", Health: "healthy"},
				},
				Data: "present", CA: "present", Listener: "verified", HTTPS: "verified", DNS: "verified",
			}, nil
		},
		backup: func(string) (string, error) { return recovery.StatusVerifiedLocalRemote, nil },
	}
	if code := runObservationWith([]string{"--root", root, "--json"}, &docOut, true, obs); code != 0 {
		t.Fatalf("doctor returned %d, out=%s", code, docOut.String())
	}
	if !strings.Contains(docOut.String(), `"databaseEngine": "postgres"`) || !strings.Contains(docOut.String(), `"healthy": true`) {
		t.Fatalf("unexpected doctor JSON:\n%s", docOut.String())
	}
}
