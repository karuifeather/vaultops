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

	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/inventory"
)

type Runner func(context.Context, ...string) ([]byte, error)

func DefaultRunner(ctx context.Context, args ...string) ([]byte, error) {
	out, err := exec.CommandContext(ctx, args[0], args[1:]...).Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && len(exitErr.Stderr) > 0 {
			return out, fmt.Errorf("%w: %s", err, strings.TrimSpace(string(exitErr.Stderr)))
		}
	}
	return out, err
}

// SSHClient executes strictly allowlisted operations over pinned SSH host keys.
type SSHClient struct {
	NodeID  string
	Address string
	SSH     config.NodeSSH
	Run     Runner
}

func NewSSHClient(nodeID, address string, sshCfg config.NodeSSH, run Runner) (*SSHClient, error) {
	if _, err := ValidatePrivateHost(address); err != nil {
		return nil, err
	}
	if sshCfg.HostKeyFingerprint == "" || sshCfg.KnownHostsFile == "" || sshCfg.KeyFile == "" {
		return nil, errors.New("ssh client requires keyFile, knownHostsFile, and hostKeyFingerprint")
	}
	if run == nil {
		run = DefaultRunner
	}
	return &SSHClient{NodeID: nodeID, Address: address, SSH: sshCfg, Run: run}, nil
}

func (c *SSHClient) baseSSHArgs() []string {
	port := c.SSH.Port
	if port <= 0 {
		port = 22
	}
	return []string{
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=" + c.SSH.KnownHostsFile,
		"-o", "IdentitiesOnly=yes",
		"-o", "PasswordAuthentication=no",
		"-o", "KbdInteractiveAuthentication=no",
		"-o", "ConnectTimeout=10",
		"-i", c.SSH.KeyFile,
		"-p", fmt.Sprintf("%d", port),
		c.SSH.User + "@" + c.Address,
	}
}

func (c *SSHClient) verifyHostKey(ctx context.Context) error {
	return inventory.VerifySSHHostKey(ctx, c.SSH.KnownHostsFile, c.Address, c.SSH.Port, c.SSH.HostKeyFingerprint, inventory.Runner(c.Run))
}

func (c *SSHClient) Inspect(ctx context.Context) (inventory.HostFacts, error) {
	if err := c.verifyHostKey(ctx); err != nil {
		return inventory.HostFacts{}, err
	}
	args := append([]string{"ssh"}, c.baseSSHArgs()...)
	args = append(args, "vaultops", "node-probe", "--json")
	out, err := c.Run(ctx, args...)
	if err != nil {
		return inventory.HostFacts{}, fmt.Errorf("ssh node inspection failed for %s: %w", c.NodeID, err)
	}
	var facts inventory.HostFacts
	if err := json.Unmarshal(out, &facts); err != nil {
		return inventory.HostFacts{}, errors.New("remote node inspection output is invalid JSON")
	}
	return facts, nil
}

func (c *SSHClient) ApplyBundle(ctx context.Context, bundle NodeBundle) error {
	if err := bundle.Validate(); err != nil {
		return err
	}
	if err := c.verifyHostKey(ctx); err != nil {
		return err
	}
	raw, err := json.Marshal(bundle)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp("", ".vops-bundle-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	_ = tmp.Close()

	port := c.SSH.Port
	if port <= 0 {
		port = 22
	}
	remoteStage := fmt.Sprintf("/tmp/vaultops-bundle-%s.json", bundle.NodeID)
	scpArgs := []string{
		"scp",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=" + c.SSH.KnownHostsFile,
		"-o", "IdentitiesOnly=yes",
		"-o", "PasswordAuthentication=no",
		"-i", c.SSH.KeyFile,
		"-P", fmt.Sprintf("%d", port),
		tmp.Name(),
		fmt.Sprintf("%s@%s:%s", c.SSH.User, c.Address, remoteStage),
	}
	if _, err := c.Run(ctx, scpArgs...); err != nil {
		return fmt.Errorf("scp bundle to %s failed: %w", c.NodeID, err)
	}
	sshArgs := append([]string{"ssh"}, c.baseSSHArgs()...)
	sshArgs = append(sshArgs, "vaultops", "node-apply", "--bundle", remoteStage)
	if _, err := c.Run(ctx, sshArgs...); err != nil {
		return fmt.Errorf("remote node-apply on %s failed: %w", c.NodeID, err)
	}
	return nil
}

func (c *SSHClient) Observe(ctx context.Context, deploymentName, root string) (NodeHealth, error) {
	if !safeDNSName.MatchString(deploymentName) || !filepath.IsAbs(root) || strings.ContainsAny(root, " \t\r\n") {
		return NodeHealth{}, errors.New("invalid deploymentName or root")
	}
	if err := c.verifyHostKey(ctx); err != nil {
		return NodeHealth{}, err
	}
	args := append([]string{"ssh"}, c.baseSSHArgs()...)
	args = append(args, "vaultops", "node-health", "--name", deploymentName, "--root", root, "--json")
	out, err := c.Run(ctx, args...)
	if err != nil {
		return NodeHealth{}, fmt.Errorf("ssh node observation failed for %s: %w", c.NodeID, err)
	}
	var h NodeHealth
	if err := json.Unmarshal(out, &h); err != nil {
		return NodeHealth{}, errors.New("remote node health output is invalid JSON")
	}
	return h, nil
}

func (c *SSHClient) RemoveOwned(ctx context.Context, deploymentName, root string) error {
	if !safeDNSName.MatchString(deploymentName) || !filepath.IsAbs(root) || strings.ContainsAny(root, " \t\r\n") {
		return errors.New("invalid deploymentName or root")
	}
	if err := c.verifyHostKey(ctx); err != nil {
		return err
	}
	args := append([]string{"ssh"}, c.baseSSHArgs()...)
	args = append(args, "vaultops", "node-cleanup", "--name", deploymentName, "--root", root)
	if _, err := c.Run(ctx, args...); err != nil {
		return fmt.Errorf("remote node cleanup on %s failed: %w", c.NodeID, err)
	}
	return nil
}
