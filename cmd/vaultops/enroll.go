package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"vaultops.local/foundation/internal/compose"
	"vaultops.local/foundation/internal/deployment"
	"vaultops.local/foundation/internal/networkpolicy"
	"vaultops.local/foundation/internal/preflight"
)

type enrollDeps struct {
	run    preflight.Runner
	nft    networkpolicy.Executor
	now    func() time.Time
	binary func() (string, error)
}

func realEnrollDeps() enrollDeps {
	return enrollDeps{
		run: commandOutput,
		nft: nftCommand,
		now: func() time.Time { return time.Now().UTC() },
		binary: func() (string, error) {
			path, err := os.Executable()
			if err != nil {
				return "", err
			}
			return filepath.EvalSymlinks(path)
		},
	}
}

type enrollmentRecord struct {
	Client  string    `json:"client"`
	Expires time.Time `json:"expires"`
}

func enrollmentPath(root string) string {
	return filepath.Join(deployment.StateDir(root), "enrollment.json")
}

func runEnroll(args []string, out io.Writer) int {
	return runEnrollWith(args, out, realEnrollDeps())
}

func runEnrollWith(args []string, out io.Writer, deps enrollDeps) int {
	flags := flag.NewFlagSet("enroll", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	root := flags.String("root", "", "deployment root")
	client := flags.String("client-ip", "", "one allowed LAN client")
	minutes := flags.Int("minutes", 10, "signup window, at most 15 minutes")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *root == "" || *client == "" || *minutes < 1 || *minutes > 15 {
		return write(out, "usage: vaultops enroll --root DIR --client-ip IPv4 [--minutes 1..15]", 2)
	}
	record, err := deployment.Read(*root)
	if err != nil || record.Phase != "applied" {
		return write(out, "enrollment blocked: applied ownership record required", 1)
	}
	unlock, err := deployment.AcquireLock(*root)
	if err != nil {
		return write(out, fmt.Sprintf("enrollment blocked: %s", err), 1)
	}
	defer unlock()
	policy, err := networkpolicy.New(record.Policy)
	if err != nil {
		return write(out, "enrollment blocked: recorded network policy is invalid", 1)
	}
	address, err := netip.ParseAddr(*client)
	if err != nil {
		return write(out, "enrollment blocked: invalid client IP", 1)
	}
	restricted, err := compose.EnrollmentCaddy(policy, address)
	if err != nil {
		return write(out, fmt.Sprintf("enrollment blocked: %s", err), 1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if err := networkpolicy.Verify(ctx, policy, deployment.PolicyDir(*root), deps.nft); err != nil {
		return write(out, "enrollment blocked: network policy is unverified", 1)
	}
	if err := expectPrivate(filepath.Join(*root, compose.EnrollmentFile), "SIGNUPS_ALLOWED=false\n", false); err != nil {
		return write(out, fmt.Sprintf("enrollment blocked: %s", err), 1)
	}
	if err := expectPrivate(filepath.Join(*root, compose.CaddyFile), compose.BaseCaddy(policy), true); err != nil {
		return write(out, fmt.Sprintf("enrollment blocked: %s", err), 1)
	}
	marker := enrollmentPath(*root)
	entry := enrollmentRecord{Client: address.String(), Expires: deps.now().Add(time.Duration(*minutes) * time.Minute)}
	data, _ := json.Marshal(entry)
	if err := writeOwnedFile(marker, string(data)); err != nil {
		return write(out, "enrollment blocked: another enrollment may be active", 1)
	}
	binary, err := deps.binary()
	if err != nil {
		_ = os.Remove(marker)
		return write(out, "enrollment blocked: cannot locate closure command", 1)
	}
	unit := "vaultops-" + record.Name + "-enrollment-" + strconv.FormatInt(deps.now().UnixNano(), 10)
	if _, err := deps.run(ctx, "systemd-run", "--collect", "--unit="+unit,
		"--on-active="+strconv.Itoa(*minutes*60)+"s", binary, "enroll-close", "--root", *root); err != nil {
		_ = os.Remove(marker)
		return write(out, "enrollment blocked: automatic closure timer could not be scheduled", 1)
	}
	if _, err := deps.run(ctx, "systemctl", "is-active", "--quiet", unit+".timer"); err != nil {
		_ = os.Remove(marker)
		return write(out, "enrollment blocked: automatic closure timer is unverified", 1)
	}
	if err := switchEnrollment(ctx, *root, restricted, deps.run); err != nil {
		_ = closeEnrollment(ctx, *root, false, deps)
		return write(out, fmt.Sprintf("enrollment failed and closure attempted: %s", err), 1)
	}
	return write(out, "Registration limited to "+address.String()+" for at most "+strconv.Itoa(*minutes)+" minutes. After enrollment, run vaultops enroll-close --root DIR. No master password is collected.", 0)
}

func switchEnrollment(ctx context.Context, root, restricted string, run preflight.Runner) error {
	if _, err := run(ctx, "docker", "compose", "--project-directory", root,
		"-f", filepath.Join(root, compose.ComposeFile), "stop", compose.VaultService); err != nil {
		return err
	}
	if err := replaceOwnedFile(filepath.Join(root, compose.CaddyFile), restricted, "owned file is unsafe", true); err != nil {
		return err
	}
	if _, err := run(ctx, "docker", "compose", "--project-directory", root,
		"-f", filepath.Join(root, compose.ComposeFile), "up", "-d", "--force-recreate", compose.ProxyService); err != nil {
		return err
	}
	if err := replaceOwnedFile(filepath.Join(root, compose.EnrollmentFile), "SIGNUPS_ALLOWED=true\n", "owned file is unsafe", false); err != nil {
		return err
	}
	_, err := run(ctx, "docker", "compose", "--project-directory", root,
		"-f", filepath.Join(root, compose.ComposeFile), "up", "-d", "--force-recreate", compose.VaultService)
	return err
}

func runEnrollClose(args []string, out io.Writer) int {
	return runEnrollCloseWith(args, out, realEnrollDeps())
}

func runEnrollCloseWith(args []string, out io.Writer, deps enrollDeps) int {
	flags := flag.NewFlagSet("enroll-close", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	root := flags.String("root", "", "deployment root")
	boot := flags.Bool("boot", false, "close before stack startup")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *root == "" {
		return write(out, "usage: vaultops enroll-close --root DIR [--boot]", 2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	unlock, err := deployment.AcquireLock(*root)
	if err != nil {
		return write(out, fmt.Sprintf("enrollment closure failed: %s", err), 1)
	}
	defer unlock()
	if err := closeEnrollment(ctx, *root, *boot, deps); err != nil {
		return write(out, fmt.Sprintf("enrollment closure failed: %s", err), 1)
	}
	return write(out, "Registration closed.", 0)
}

func closeEnrollment(ctx context.Context, root string, boot bool, deps enrollDeps) error {
	record, err := deployment.Read(root)
	if err != nil {
		return err
	}
	policy, err := networkpolicy.New(record.Policy)
	if err != nil {
		return err
	}
	currentEnv, err := readOwnedFile(filepath.Join(root, compose.EnrollmentFile), false)
	if err != nil {
		return err
	}
	currentCaddy, err := readOwnedFile(filepath.Join(root, compose.CaddyFile), true)
	if err != nil {
		return err
	}
	marker, markerErr := readOwnedFile(enrollmentPath(root), false)
	if markerErr != nil && !os.IsNotExist(markerErr) {
		return markerErr
	}
	base := compose.BaseCaddy(policy)
	if markerErr != nil && string(currentEnv) == "SIGNUPS_ALLOWED=false\n" && string(currentCaddy) == base {
		return nil
	}
	if !boot {
		if _, err := deps.run(ctx, "docker", "compose", "--project-directory", root,
			"-f", filepath.Join(root, compose.ComposeFile), "stop", compose.VaultService); err != nil {
			return err
		}
	}
	if err := replaceOwnedFile(filepath.Join(root, compose.EnrollmentFile), "SIGNUPS_ALLOWED=false\n", "owned file is unsafe", false); err != nil {
		return err
	}
	if markerErr == nil {
		var enrollment enrollmentRecord
		if err := json.Unmarshal(marker, &enrollment); err != nil {
			return errors.New("enrollment record is invalid")
		}
		client, err := netip.ParseAddr(enrollment.Client)
		if err != nil {
			return errors.New("enrollment client is invalid")
		}
		restricted, err := compose.EnrollmentCaddy(policy, client)
		if err != nil {
			return err
		}
		if string(currentCaddy) != base && string(currentCaddy) != restricted {
			return errors.New("Caddy configuration drift blocks enrollment closure")
		}
	} else if string(currentCaddy) != base {
		return errors.New("Caddy configuration drift blocks enrollment closure")
	}
	if err := replaceOwnedFile(filepath.Join(root, compose.CaddyFile), base, "owned file is unsafe", true); err != nil {
		return err
	}
	if boot {
		return removeIfExists(enrollmentPath(root))
	}
	if err := networkpolicy.Verify(ctx, policy, deployment.PolicyDir(root), deps.nft); err != nil {
		return err
	}
	if _, err := deps.run(ctx, "docker", "compose", "--project-directory", root,
		"-f", filepath.Join(root, compose.ComposeFile), "up", "-d", "--force-recreate", compose.VaultService, compose.ProxyService); err != nil {
		return err
	}
	return removeIfExists(enrollmentPath(root))
}

func removeIfExists(path string) error {
	err := os.Remove(path)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func expectPrivate(path, expected string, allowGroupRead bool) error {
	data, err := readOwnedFile(path, allowGroupRead)
	if err != nil {
		return err
	}
	if string(data) != expected {
		return errors.New("owned file differs from the closed plan")
	}
	return nil
}
