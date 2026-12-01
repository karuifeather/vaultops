package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"vaultops.local/foundation/internal/compose"
	"vaultops.local/foundation/internal/config"
)

func commandInput(ctx context.Context, input []byte, args ...string) ([]byte, error) {
	command := exec.CommandContext(ctx, args[0], args[1:]...)
	command.Stdin = bytes.NewReader(input)
	return command.Output()
}

func servicesStopped(ctx context.Context, root string, run compose.Runner) error {
	output, err := run(ctx, "docker", "compose", "--project-directory", root,
		"-f", filepath.Join(root, compose.ComposeFile), "ps", "-q")
	if err != nil {
		return errors.New("cannot prove owned services are stopped")
	}
	if len(bytes.TrimSpace(output)) != 0 {
		return errors.New("owned services remain running")
	}
	return nil
}

func verifyComposeFiles(root string, files compose.Files) error {
	for name, expected := range map[string]string{
		compose.ComposeFile: files.Compose, compose.CaddyFile: files.Caddy,
		compose.OriginCaddyFile: files.OriginCaddy, compose.EnrollmentFile: files.Enrollment,
	} {
		if expected == "" {
			continue
		}
		allowGroup := name == compose.CaddyFile || name == compose.OriginCaddyFile
		data, err := readOwnedFile(filepath.Join(root, name), allowGroup)
		if err != nil || string(data) != expected {
			return fmt.Errorf("owned %s differs from the saved plan", name)
		}
	}
	return nil
}

func writeConfigFile(root string, c config.Config, restored bool) error {
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	content := string(data) + "\n"
	path := filepath.Join(root, "config.json")
	if restored {
		if err := replaceRestoredFile(path, content, "restored configuration is unsafe"); err != nil {
			return err
		}
	} else if err := writeOwnedFile(path, content); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	digest, err := configDigest(c)
	if err != nil {
		return err
	}
	return verifyConfigFile(root, digest)
}

func verifyConfigFile(root string, expected [32]byte) error {
	path := filepath.Join(root, "config.json")
	if _, err := readOwnedFile(path, false); err != nil {
		return errors.New("owned configuration file is unsafe")
	}
	c, err := config.Read(path)
	if err != nil {
		return err
	}
	digest, err := configDigest(c)
	if err != nil || digest != expected {
		return errors.New("owned configuration differs from saved plan")
	}
	return nil
}

func replaceRestoredCaddy(root, content string) error {
	return replaceOwnedFile(filepath.Join(root, compose.CaddyFile), content, "restored Caddyfile is unsafe", true)
}

func replaceRestoredFile(path, content, unsafeMsg string) error {
	return replaceOwnedFile(path, content, unsafeMsg, filepath.Base(path) == compose.CaddyFile)
}

var unitPath = regexp.MustCompile(`^/[a-zA-Z0-9/_.-]+$`)

func bootUnits(root, name, binary, docker string) (map[string]string, error) {
	if !unitPath.MatchString(root) || !unitPath.MatchString(binary) || !unitPath.MatchString(docker) ||
		filepath.Clean(root) != root || filepath.Clean(binary) != binary || filepath.Clean(docker) != docker {
		return nil, errors.New("systemd unit paths contain unsupported characters")
	}
	policyName := "vaultops-" + name + "-policy.service"
	stackName := "vaultops-" + name + "-stack.service"
	hasDB, hasRemote := false, false
	if raw, err := os.ReadFile(filepath.Join(root, compose.ComposeFile)); err == nil {
		hasDB = strings.Contains(string(raw), "\n  "+compose.DBService+":\n")
		hasRemote = strings.Contains(string(raw), "\n  "+compose.TunnelService+":\n")
	}
	startSvcs := "vault proxy"
	stopSvcs := "proxy vault"
	if hasRemote {
		startSvcs = "vault proxy origin"
		stopSvcs = "tunnel origin proxy vault"
	}
	if hasDB {
		startSvcs = "db " + startSvcs
		stopSvcs = stopSvcs + " db"
	}
	policy := fmt.Sprintf(`[Unit]
Description=Restore VaultOps owned network policy for %s
Requires=docker.service
After=docker.service
Before=%s

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=%s policy-restore --root %s

[Install]
WantedBy=multi-user.target
`, name, stackName, binary, root)
	reconcileLine := ""
	if hasRemote {
		reconcileLine = fmt.Sprintf("ExecStartPost=%s access reconcile --root %s --boot\n", binary, root)
	}
	stack := fmt.Sprintf(`[Unit]
Description=Start VaultOps owned services for %s
Requires=docker.service %s
After=docker.service %s

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre=%s policy-restore --root %s
ExecStartPre=%s enroll-close --root %s --boot
ExecStart=%s compose --project-directory %s -f %s up -d %s
%sExecStop=%s compose --project-directory %s -f %s stop %s

[Install]
WantedBy=multi-user.target
`, name, policyName, policyName, binary, root, binary, root,
		docker, root, filepath.Join(root, compose.ComposeFile), startSvcs,
		reconcileLine,
		docker, root, filepath.Join(root, compose.ComposeFile), stopSvcs)
	return map[string]string{policyName: policy, stackName: stack}, nil
}

func installBootUnits(ctx context.Context, root, name string, run compose.Runner) error {
	binary, err := os.Executable()
	if err != nil {
		return err
	}
	binary, err = filepath.EvalSymlinks(binary)
	if err != nil {
		return err
	}
	docker, err := exec.LookPath("docker")
	if err != nil {
		return err
	}
	docker, err = filepath.EvalSymlinks(docker)
	if err != nil {
		return err
	}
	units, err := bootUnits(root, name, binary, docker)
	if err != nil {
		return err
	}
	for name, content := range units {
		path := filepath.Join("/etc/systemd/system", name)
		if err := writeOwnedFile(path, content); err != nil {
			if !errors.Is(err, os.ErrExist) {
				return err
			}
			if err := verifyUnit(path, content); err != nil {
				return errors.New("existing systemd unit differs from owned plan")
			}
		}
	}
	if _, err := run(ctx, "systemctl", "daemon-reload"); err != nil {
		return errors.New("cannot reload systemd units")
	}
	if _, err := run(ctx, "systemctl", "enable", "vaultops-"+name+"-stack.service"); err != nil {
		return errors.New("cannot enable owned stack at boot")
	}
	return nil
}

func verifyUnit(path, expected string) error {
	data, err := readOwnedFile(path, false)
	if err != nil {
		return errors.New("systemd unit is unsafe")
	}
	if string(data) != expected {
		return errors.New("systemd unit content differs")
	}
	return nil
}
