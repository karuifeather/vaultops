package networkpolicy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Command runs Docker and host inspection without a shell.
type Command func(context.Context, ...string) ([]byte, error)

type bridge struct {
	Name       string            `json:"Name"`
	Driver     string            `json:"Driver"`
	Internal   bool              `json:"Internal"`
	EnableIPv6 bool              `json:"EnableIPv6"`
	Labels     map[string]string `json:"Labels"`
	Options    map[string]string `json:"Options"`
	Containers map[string]any    `json:"Containers"`
	IPAM       struct {
		Config []struct {
			Subnet string `json:"Subnet"`
		} `json:"Config"`
	} `json:"IPAM"`
}

type bridgeSpec struct {
	name       string
	subnet     string
	gateway    string
	role       string
	internal   bool
	masquerade bool
}

func bridgeSpecs(p Policy) []bridgeSpec {
	specs := []bridgeSpec{
		{name: p.FrontBridge, subnet: p.Front.String(), role: "front", internal: false, masquerade: false},
		{name: p.AppBridge, subnet: p.App.String(), role: "app", internal: true, masquerade: false},
	}
	if p.Spec.HasRemote {
		specs = append(specs,
			bridgeSpec{name: p.RemoteBridge, subnet: p.Remote.String(), gateway: p.RemoteGateway.String(), role: "remote", internal: false, masquerade: true},
			bridgeSpec{name: p.OriginBridge, subnet: p.Origin.String(), gateway: host(p.Origin, 161).String(), role: "origin", internal: false, masquerade: false},
		)
	}
	if p.Spec.HasBackupEgress {
		specs = append(specs,
			bridgeSpec{name: p.BackupBridge, subnet: p.Backup.String(), role: "backup", internal: false, masquerade: true},
		)
	}
	return specs
}

// EnsureBridges creates only named, labeled networks and verifies the effective
// Docker network settings before policy installation or service startup.
func EnsureBridges(ctx context.Context, p Policy, run Command) ([]string, error) {
	created := []string{}
	for _, spec := range bridgeSpecs(p) {
		present, err := networkListed(ctx, spec.name, run)
		if err != nil {
			return created, err
		}
		if !present {
			if err := interfaceAvailable(ctx, spec.name, run); err != nil {
				return created, err
			}
			args := createArgs(p, spec)
			if _, err := run(ctx, args...); err != nil {
				return created, fmt.Errorf("cannot create owned %s bridge: %w", spec.name, err)
			}
			created = append(created, spec.name)
		}
		if _, err := inspectBridge(ctx, p, spec, run); err != nil {
			return created, err
		}
	}
	return created, nil
}

func createArgs(p Policy, spec bridgeSpec) []string {
	masq := "false"
	if spec.masquerade {
		masq = "true"
	}
	args := []string{"docker", "network", "create", "--driver", "bridge", "--subnet", spec.subnet}
	if spec.gateway != "" {
		args = append(args, "--gateway", spec.gateway)
	}
	args = append(args, "--ipv6=false", "--label", "vaultops.name="+p.Spec.Name,
		"--label", "vaultops.policy="+p.Table,
		"--label", "vaultops.role="+spec.role,
		"--opt", "com.docker.network.bridge.name="+spec.name,
		"--opt", "com.docker.network.bridge.enable_ip_masquerade="+masq)
	if spec.internal {
		args = append(args, "--internal", "--opt", "com.docker.network.bridge.gateway_mode_ipv4=isolated")
	}
	return append(args, spec.name)
}

func networkListed(ctx context.Context, name string, run Command) (bool, error) {
	output, err := run(ctx, "docker", "network", "ls", "--format", "{{.Name}}")
	if err != nil {
		return false, errors.New("cannot inspect Docker network ownership")
	}
	for _, candidate := range strings.Fields(string(output)) {
		if candidate == name {
			return true, nil
		}
	}
	return false, nil
}

func interfaceAvailable(ctx context.Context, name string, run Command) error {
	output, err := run(ctx, "ip", "-j", "link", "show")
	if err != nil {
		return errors.New("cannot inspect host interface ownership")
	}
	var links []struct {
		Name string `json:"ifname"`
	}
	if err := json.Unmarshal(output, &links); err != nil {
		return errors.New("host interface inventory is invalid")
	}
	for _, link := range links {
		if link.Name == name {
			return fmt.Errorf("host interface %s already exists without an owned Docker network", name)
		}
	}
	return nil
}

func inspectBridge(ctx context.Context, p Policy, spec bridgeSpec, run Command) (bridge, error) {
	var b bridge
	output, err := run(ctx, "docker", "network", "inspect", spec.name)
	if err != nil {
		return b, fmt.Errorf("cannot inspect owned %s bridge", spec.name)
	}
	var found []bridge
	if err := json.Unmarshal(output, &found); err != nil || len(found) != 1 {
		return b, errors.New("Docker bridge inventory is invalid")
	}
	b = found[0]
	wantMasq := "false"
	if spec.masquerade {
		wantMasq = "true"
	}
	if b.Name != spec.name || b.Driver != "bridge" || b.Internal != spec.internal || b.EnableIPv6 ||
		b.Labels["vaultops.name"] != p.Spec.Name || b.Labels["vaultops.policy"] != p.Table ||
		b.Labels["vaultops.role"] != spec.role ||
		b.Options["com.docker.network.bridge.name"] != spec.name ||
		b.Options["com.docker.network.bridge.enable_ip_masquerade"] != wantMasq ||
		len(b.IPAM.Config) != 1 || b.IPAM.Config[0].Subnet != spec.subnet {
		return b, fmt.Errorf("Docker bridge %s differs from the owned plan", spec.name)
	}
	if spec.internal && b.Options["com.docker.network.bridge.gateway_mode_ipv4"] != "isolated" {
		return b, fmt.Errorf("internal bridge %s lacks isolated gateway mode", spec.name)
	}
	return b, nil
}

// VerifyBridges refuses missing or drifted owned network settings.
func VerifyBridges(ctx context.Context, p Policy, run Command) error {
	for _, spec := range bridgeSpecs(p) {
		if _, err := inspectBridge(ctx, p, spec, run); err != nil {
			return err
		}
	}
	return nil
}

// BridgesEmpty proves that no container remains attached before a policy is
// removed. Stopped containers still count because they can be restarted later.
func BridgesEmpty(ctx context.Context, p Policy, run Command) error {
	for _, spec := range bridgeSpecs(p) {
		if err := bridgeEmpty(ctx, p, spec, run); err != nil {
			return err
		}
	}
	return nil
}

func bridgeEmpty(ctx context.Context, p Policy, spec bridgeSpec, run Command) error {
	b, err := inspectBridge(ctx, p, spec, run)
	if err != nil {
		return err
	}
	if len(b.Containers) != 0 {
		return fmt.Errorf("owned bridge %s still has attached containers", b.Name)
	}
	attached, err := run(ctx, "docker", "ps", "-a", "--filter", "network="+b.Name, "-q")
	if err != nil {
		return fmt.Errorf("cannot verify stopped containers on owned bridge %s", b.Name)
	}
	if strings.TrimSpace(string(attached)) != "" {
		return fmt.Errorf("owned bridge %s still has attached containers", b.Name)
	}
	return nil
}

// RemoveEmptyBridges removes only networks created by the current operation,
// after exact ownership checks and proof that no containers remain attached.
func RemoveEmptyBridges(ctx context.Context, p Policy, created []string, run Command) error {
	specs := bridgeSpecs(p)
	for i := len(created) - 1; i >= 0; i-- {
		name := created[i]
		var matched *bridgeSpec
		for j := range specs {
			if name == specs[j].name {
				matched = &specs[j]
			}
		}
		if matched == nil {
			return errors.New("rollback target is not an owned bridge")
		}
		if err := bridgeEmpty(ctx, p, *matched, run); err != nil {
			return err
		}
		if _, err := run(ctx, "docker", "network", "rm", name); err != nil {
			return fmt.Errorf("cannot remove empty owned bridge %s: %w", name, err)
		}
	}
	return nil
}
