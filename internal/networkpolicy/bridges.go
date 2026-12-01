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

func bridgeNames(p Policy) []string { return []string{p.FrontBridge, p.AppBridge} }

// EnsureBridges creates only named, labeled networks and verifies the effective
// Docker network settings before policy installation or service startup.
func EnsureBridges(ctx context.Context, p Policy, run Command) ([]string, error) {
	created := []string{}
	for index, name := range bridgeNames(p) {
		present, err := networkListed(ctx, name, run)
		if err != nil {
			return created, err
		}
		if !present {
			if err := interfaceAvailable(ctx, name, run); err != nil {
				return created, err
			}
			args := createArgs(p, index)
			if _, err := run(ctx, args...); err != nil {
				return created, fmt.Errorf("cannot create owned %s bridge: %w", name, err)
			}
			created = append(created, name)
		}
		if _, err := inspectBridge(ctx, p, index, run); err != nil {
			return created, err
		}
	}
	return created, nil
}

func createArgs(p Policy, index int) []string {
	name, subnet, role := p.FrontBridge, p.Front.String(), "front"
	if index == 1 {
		name, subnet, role = p.AppBridge, p.App.String(), "app"
	}
	args := []string{"docker", "network", "create", "--driver", "bridge", "--subnet", subnet,
		"--ipv6=false", "--label", "vaultops.name=" + p.Spec.Name,
		"--label", "vaultops.policy=" + p.Table,
		"--label", "vaultops.role=" + role,
		"--opt", "com.docker.network.bridge.name=" + name,
		"--opt", "com.docker.network.bridge.enable_ip_masquerade=false"}
	if index == 1 {
		args = append(args, "--internal", "--opt", "com.docker.network.bridge.gateway_mode_ipv4=isolated")
	}
	return append(args, name)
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

func inspectBridge(ctx context.Context, p Policy, index int, run Command) (bridge, error) {
	name, subnet, role, internal := p.FrontBridge, p.Front.String(), "front", false
	if index == 1 {
		name, subnet, role, internal = p.AppBridge, p.App.String(), "app", true
	}
	var b bridge
	output, err := run(ctx, "docker", "network", "inspect", name)
	if err != nil {
		return b, fmt.Errorf("cannot inspect owned %s bridge", name)
	}
	var found []bridge
	if err := json.Unmarshal(output, &found); err != nil || len(found) != 1 {
		return b, errors.New("Docker bridge inventory is invalid")
	}
	b = found[0]
	if b.Name != name || b.Driver != "bridge" || b.Internal != internal || b.EnableIPv6 ||
		b.Labels["vaultops.name"] != p.Spec.Name || b.Labels["vaultops.policy"] != p.Table ||
		b.Labels["vaultops.role"] != role ||
		b.Options["com.docker.network.bridge.name"] != name ||
		b.Options["com.docker.network.bridge.enable_ip_masquerade"] != "false" ||
		len(b.IPAM.Config) != 1 || b.IPAM.Config[0].Subnet != subnet {
		return b, fmt.Errorf("Docker bridge %s differs from the owned plan", name)
	}
	if internal && b.Options["com.docker.network.bridge.gateway_mode_ipv4"] != "isolated" {
		return b, errors.New("app bridge lacks isolated gateway mode")
	}
	return b, nil
}

// VerifyBridges refuses missing or drifted owned network settings.
func VerifyBridges(ctx context.Context, p Policy, run Command) error {
	for index := range bridgeNames(p) {
		if _, err := inspectBridge(ctx, p, index, run); err != nil {
			return err
		}
	}
	return nil
}

// BridgesEmpty proves that no container remains attached before a policy is
// removed. Stopped containers still count because they can be restarted later.
func BridgesEmpty(ctx context.Context, p Policy, run Command) error {
	for index := range bridgeNames(p) {
		if err := bridgeEmpty(ctx, p, index, run); err != nil {
			return err
		}
	}
	return nil
}

func bridgeEmpty(ctx context.Context, p Policy, index int, run Command) error {
	b, err := inspectBridge(ctx, p, index, run)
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
	for i := len(created) - 1; i >= 0; i-- {
		name := created[i]
		index := -1
		for j, candidate := range bridgeNames(p) {
			if name == candidate {
				index = j
			}
		}
		if index < 0 {
			return errors.New("rollback target is not an owned bridge")
		}
		if err := bridgeEmpty(ctx, p, index, run); err != nil {
			return err
		}
		if _, err := run(ctx, "docker", "network", "rm", name); err != nil {
			return fmt.Errorf("cannot remove empty owned bridge %s: %w", name, err)
		}
	}
	return nil
}
