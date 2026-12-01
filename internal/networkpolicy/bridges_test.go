package networkpolicy

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

type fakeBridges struct {
	p       Policy
	present map[string]bool
	stopped map[string]string
	removed []string
}

func (f *fakeBridges) run(_ context.Context, args ...string) ([]byte, error) {
	cmd := strings.Join(args, " ")
	switch cmd {
	case "docker network ls --format {{.Name}}":
		var names []string
		for name := range f.present {
			names = append(names, name)
		}
		return []byte(strings.Join(names, "\n")), nil
	case "ip -j link show":
		return []byte(`[]`), nil
	case "docker network inspect " + f.p.FrontBridge:
		return json.Marshal([]any{f.entry(f.p.FrontBridge, true)})
	case "docker network inspect " + f.p.AppBridge:
		return json.Marshal([]any{f.entry(f.p.AppBridge, false)})
	case "docker ps -a --filter network=" + f.p.FrontBridge + " -q":
		return []byte(f.stopped[f.p.FrontBridge]), nil
	case "docker ps -a --filter network=" + f.p.AppBridge + " -q":
		return []byte(f.stopped[f.p.AppBridge]), nil
	}
	if len(args) >= 4 && args[0] == "docker" && args[1] == "network" && args[2] == "create" {
		name := args[len(args)-1]
		f.present[name] = true
		return []byte(name), nil
	}
	if len(args) == 4 && args[0] == "docker" && args[1] == "network" && args[2] == "rm" {
		delete(f.present, args[3])
		f.removed = append(f.removed, args[3])
		return nil, nil
	}
	return nil, errors.New("unexpected command: " + cmd)
}

func (f *fakeBridges) entry(name string, front bool) map[string]any {
	role, subnet := "app", f.p.App.String()
	opts := map[string]string{"com.docker.network.bridge.name": name,
		"com.docker.network.bridge.enable_ip_masquerade": "false"}
	if front {
		role, subnet = "front", f.p.Front.String()
	} else {
		opts["com.docker.network.bridge.gateway_mode_ipv4"] = "isolated"
	}
	return map[string]any{"Name": name, "Driver": "bridge", "Internal": !front, "EnableIPv6": false,
		"Labels":  map[string]string{"vaultops.name": f.p.Spec.Name, "vaultops.policy": f.p.Table, "vaultops.role": role},
		"Options": opts, "Containers": map[string]any{},
		"IPAM": map[string]any{"Config": []any{map[string]string{"Subnet": subnet}}}}
}

func TestBridgesLifecycleAndStoppedContainerCheck(t *testing.T) {
	p, err := New(fixture())
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeBridges{p: p, present: map[string]bool{}, stopped: map[string]string{}}
	ctx := context.Background()

	created, err := EnsureBridges(ctx, p, fake.run)
	if err != nil || len(created) != 2 {
		t.Fatalf("EnsureBridges = %v, %v", created, err)
	}
	if err := VerifyBridges(ctx, p, fake.run); err != nil {
		t.Fatal(err)
	}
	if err := BridgesEmpty(ctx, p, fake.run); err != nil {
		t.Fatal(err)
	}

	fake.stopped[p.AppBridge] = "deadbeef1234\n"
	if err := BridgesEmpty(ctx, p, fake.run); err == nil {
		t.Fatal("stopped container attached to bridge went undetected")
	}
	if err := RemoveEmptyBridges(ctx, p, created, fake.run); err == nil {
		t.Fatal("removed bridge with stopped container attached")
	}

	delete(fake.stopped, p.AppBridge)
	if err := RemoveEmptyBridges(ctx, p, created, fake.run); err != nil {
		t.Fatal(err)
	}
	if len(fake.present) != 0 || len(fake.removed) != 2 {
		t.Fatalf("expected both created bridges removed, got present=%v removed=%v", fake.present, fake.removed)
	}

	// Host interface conflict and drifted bridge detection.
	conflictRun := func(ctx context.Context, args ...string) ([]byte, error) {
		if strings.Join(args, " ") == "ip -j link show" {
			return json.Marshal([]map[string]string{{"ifname": p.FrontBridge}})
		}
		return fake.run(ctx, args...)
	}
	if _, err := EnsureBridges(ctx, p, conflictRun); err == nil {
		t.Fatal("EnsureBridges ignored existing host interface")
	}

	driftedRun := func(ctx context.Context, args ...string) ([]byte, error) {
		if strings.Join(args, " ") == "docker network inspect "+p.AppBridge {
			entry := fake.entry(p.AppBridge, false)
			entry["EnableIPv6"] = true
			return json.Marshal([]any{entry})
		}
		return fake.run(ctx, args...)
	}
	if err := VerifyBridges(ctx, p, driftedRun); err == nil {
		t.Fatal("VerifyBridges accepted IPv6-enabled bridge")
	}
	if err := RemoveEmptyBridges(ctx, p, []string{"unrelated"}, fake.run); err == nil {
		t.Fatal("RemoveEmptyBridges accepted unowned bridge")
	}

	failCreate := func(ctx context.Context, args ...string) ([]byte, error) {
		if len(args) >= 3 && args[0] == "docker" && args[1] == "network" && args[2] == "create" {
			return nil, errors.New("create failed")
		}
		return fake.run(ctx, args...)
	}
	fake.present = map[string]bool{}
	if _, err := EnsureBridges(ctx, p, failCreate); err == nil {
		t.Fatal("EnsureBridges ignored create failure")
	}
	if _, err := EnsureBridges(ctx, p, func(context.Context, ...string) ([]byte, error) {
		return nil, errors.New("docker down")
	}); err == nil {
		t.Fatal("EnsureBridges ignored docker network ls failure")
	}
}
