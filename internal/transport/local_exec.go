package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"vaultops.local/foundation/internal/compose"
	"vaultops.local/foundation/internal/deployment"
	"vaultops.local/foundation/internal/networkpolicy"
	"vaultops.local/foundation/internal/observability"
	"vaultops.local/foundation/internal/preflight"
)

type LocalExecDeps struct {
	Run preflight.Runner
	NFT networkpolicy.Executor
}

func defaultLocalDeps() LocalExecDeps {
	return LocalExecDeps{
		Run: preflight.Runner(DefaultRunner),
		NFT: func(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
			cmd := exec.CommandContext(ctx, args[0], args[1:]...)
			if stdin != nil {
				cmd.Stdin = strings.NewReader(string(stdin))
			}
			return cmd.Output()
		},
	}
}

func ApplyNodeBundleLocally(ctx context.Context, bundle NodeBundle) error {
	return ApplyNodeBundleWith(ctx, bundle, defaultLocalDeps())
}

func ApplyNodeBundleWith(ctx context.Context, bundle NodeBundle, deps LocalExecDeps) error {
	if err := bundle.Validate(); err != nil {
		return err
	}
	if err := deployment.PrepareRoot(bundle.Root); err != nil {
		return err
	}
	if bundle.WireGuardConf != "" && bundle.WireGuardIface != "" {
		wgPath := filepath.Join(deployment.PolicyDir(bundle.Root), bundle.WireGuardIface+".conf")
		if err := writePrivateBytes(wgPath, []byte(bundle.WireGuardConf), 0600); err != nil {
			return err
		}
		if err := applyWireGuard(ctx, bundle.WireGuardIface, bundle.WireGuardCIDR, wgPath, deps.Run); err != nil {
			return err
		}
	}
	if bundle.MeshRules != "" {
		if err := networkpolicy.ApplyScopedTable(ctx, bundle.MeshRules, deps.NFT); err != nil {
			return err
		}
	}
	if bundle.ComposeYAML == "" {
		return nil
	}
	for _, sub := range []string{"data", "caddy-data"} {
		dir := filepath.Join(bundle.Root, sub)
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
		_ = os.Chown(dir, compose.ServiceUID, compose.ServiceGID)
	}
	if err := writePrivateBytes(filepath.Join(bundle.Root, compose.ComposeFile), []byte(bundle.ComposeYAML), 0600); err != nil {
		return err
	}
	if bundle.Caddyfile != "" {
		if err := writePrivateBytes(filepath.Join(bundle.Root, compose.CaddyFile), []byte(bundle.Caddyfile), 0640); err != nil {
			return err
		}
		_ = os.Chown(filepath.Join(bundle.Root, compose.CaddyFile), 0, compose.ServiceGID)
	}
	if bundle.OriginCaddyfile != "" {
		if err := writePrivateBytes(filepath.Join(bundle.Root, compose.OriginCaddyFile), []byte(bundle.OriginCaddyfile), 0640); err != nil {
			return err
		}
		_ = os.Chown(filepath.Join(bundle.Root, compose.OriginCaddyFile), 0, compose.ServiceGID)
	}
	if bundle.EnrollmentEnv != "" {
		if err := writePrivateBytes(filepath.Join(bundle.Root, compose.EnrollmentFile), []byte(bundle.EnrollmentEnv), 0600); err != nil {
			return err
		}
	}
	if bundle.Policy.Name != "" {
		pol, err := networkpolicy.New(bundle.Policy)
		if err != nil {
			return err
		}
		if _, err := networkpolicy.EnsureBridges(ctx, pol, networkpolicy.Command(deps.Run)); err != nil {
			return err
		}
		if err := networkpolicy.Verify(ctx, pol, deployment.PolicyDir(bundle.Root), deps.NFT); err != nil {
			if ierr := networkpolicy.Install(ctx, pol, deployment.PolicyDir(bundle.Root), deps.NFT); ierr != nil {
				return ierr
			}
		}
	}
	if _, err := deps.Run(ctx, "docker", "compose", "--project-directory", bundle.Root,
		"-f", filepath.Join(bundle.Root, compose.ComposeFile), "up", "-d"); err != nil {
		return fmt.Errorf("start node Compose services: %w", err)
	}
	return nil
}

func ObserveNodeLocally(ctx context.Context, nodeID, deploymentName, root string) (NodeHealth, error) {
	return ObserveNodeWith(ctx, nodeID, deploymentName, root, defaultLocalDeps())
}

func ObserveNodeWith(ctx context.Context, nodeID, deploymentName, root string, deps LocalExecDeps) (NodeHealth, error) {
	h := NodeHealth{
		NodeID:     nodeID,
		Services:   map[string]string{},
		ObservedAt: time.Now().UTC(),
	}
	if freeMiB, err := observability.CheckDiskSpace(root, 0); err == nil {
		h.DiskFreeMiB = freeMiB
	}
	composePath := filepath.Join(root, compose.ComposeFile)
	composeOK := true
	if _, err := os.Stat(composePath); err == nil {
		out, err := deps.Run(ctx, "docker", "compose", "--project-directory", root, "-f", composePath, "ps", "-a", "--format", "json")
		if err != nil {
			composeOK = false
			h.Detail = "compose observation failed"
		} else {
			for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
				if line == "" {
					continue
				}
				var item struct {
					Service string `json:"Service"`
					State   string `json:"State"`
				}
				if json.Unmarshal([]byte(line), &item) == nil && item.Service != "" {
					h.Services[item.Service] = item.State
					if item.State != "running" {
						composeOK = false
					}
				}
			}
		}
	}
	meshTable := networkpolicy.MeshTableName(deploymentName)
	if _, err := deps.NFT(ctx, nil, "nft", "-j", "list", "table", "inet", meshTable); err == nil {
		h.MeshVerified = true
	}
	wgIface := networkpolicy.MeshInterfaceName(deploymentName)
	if _, err := deps.Run(ctx, "ip", "link", "show", wgIface); err == nil {
		h.WireGuardUp = true
	}
	h.Healthy = composeOK
	return h, nil
}

func RemoveNodeOwnedLocally(ctx context.Context, deploymentName, root string) error {
	return RemoveNodeOwnedWith(ctx, deploymentName, root, defaultLocalDeps())
}

func RemoveNodeOwnedWith(ctx context.Context, deploymentName, root string, deps LocalExecDeps) error {
	if !safeDNSName.MatchString(deploymentName) || !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return errors.New("invalid deploymentName or root")
	}
	composePath := filepath.Join(root, compose.ComposeFile)
	if _, err := os.Stat(composePath); err == nil {
		if _, err := deps.Run(ctx, "docker", "compose", "--project-directory", root, "-f", composePath, "down", "--remove-orphans"); err != nil {
			return fmt.Errorf("stop node Compose stack: %w", err)
		}
	}
	wgIface := networkpolicy.MeshInterfaceName(deploymentName)
	_, _ = deps.Run(ctx, "ip", "link", "del", wgIface)
	meshTable := networkpolicy.MeshTableName(deploymentName)
	_, _ = deps.NFT(ctx, []byte("delete table inet "+meshTable+"\n"), "nft", "-f", "-")
	return nil
}

func applyWireGuard(ctx context.Context, iface, cidr, confPath string, run preflight.Runner) error {
	if _, err := run(ctx, "ip", "link", "show", iface); err != nil {
		if _, err := run(ctx, "ip", "link", "add", "dev", iface, "type", "wireguard"); err != nil {
			return fmt.Errorf("create wireguard interface %s: %w", iface, err)
		}
	}
	if cidr != "" {
		if _, err := run(ctx, "ip", "address", "replace", cidr, "dev", iface); err != nil {
			return fmt.Errorf("assign address %s on %s: %w", cidr, iface, err)
		}
	}
	if _, err := run(ctx, "wg", "setconf", iface, confPath); err != nil {
		return fmt.Errorf("apply wireguard config on %s: %w", iface, err)
	}
	if _, err := run(ctx, "ip", "link", "set", "up", "dev", iface); err != nil {
		return fmt.Errorf("bring up wireguard interface %s: %w", iface, err)
	}
	return nil
}

func writePrivateBytes(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".nb-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
