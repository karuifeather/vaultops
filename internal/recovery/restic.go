package recovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	"vaultops.local/foundation/internal/config"
)

var snapshotIDPattern = regexp.MustCompile(`^[a-f0-9]{8,64}$`)
var imageDigestPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
var mountPathPattern = regexp.MustCompile(`^/[A-Za-z0-9_./-]+$`)

// Restic is the encrypted repository contract used by recovery.
type Restic interface {
	Backup(context.Context, string, string, string, string) (string, error)
	Check(context.Context, string, string) error
	Retain(context.Context, string, string, string) error
	Restore(context.Context, string, string, string, string) error
}

// CommandRestic runs a pinned Restic image with no network and only scoped mounts.
type CommandRestic struct {
	ImageDigest string
	Run         func(context.Context, ...string) ([]byte, error)
}

type tailWriter struct{ data []byte }

func (w *tailWriter) Write(p []byte) (int, error) {
	n := len(p)
	w.data = append(w.data, p...)
	if len(w.data) > 1<<20 {
		w.data = append([]byte(nil), w.data[len(w.data)-(1<<20):]...)
	}
	return n, nil
}

func (r CommandRestic) run(ctx context.Context, repo, password, source, target string, args ...string) ([]byte, error) {
	if !imageDigestPattern.MatchString(r.ImageDigest) {
		return nil, errors.New("qualified Restic image digest is required")
	}
	for _, path := range []string{repo, password, source, target} {
		if path != "" && !mountPathPattern.MatchString(path) {
			return nil, errors.New("Restic mount path contains unsupported characters")
		}
	}
	cache, err := os.MkdirTemp("", "vaultops-restic-")
	if err != nil {
		return nil, errors.New("cannot create private Restic cache")
	}
	defer os.RemoveAll(cache)
	uid := fmt.Sprintf("%d:%d", os.Geteuid(), os.Getegid())
	command := []string{"run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges", "--pids-limit", "128", "--user", uid,
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=64m", "-e", "RESTIC_REPOSITORY=/repository",
		"-e", "RESTIC_PASSWORD_FILE=/secrets/password", "-e", "RESTIC_CACHE_DIR=/cache",
		"--mount", "type=bind,src=" + repo + ",dst=/repository",
		"--mount", "type=bind,src=" + password + ",dst=/secrets/password,readonly",
		"--mount", "type=bind,src=" + cache + ",dst=/cache"}
	if source != "" {
		command = append(command, "--mount", "type=bind,src="+source+",dst=/snapshot,readonly")
	}
	if target != "" {
		command = append(command, "--mount", "type=bind,src="+target+",dst=/restore")
	}
	command = append(command, "ghcr.io/restic/restic@"+r.ImageDigest)
	command = append(command, args...)
	if r.Run != nil {
		out, err := r.Run(ctx, command...)
		if err != nil {
			return nil, errors.New("Restic " + args[0] + " failed")
		}
		return out, nil
	}
	cmd := exec.CommandContext(ctx, "docker", command...)
	var output tailWriter
	cmd.Stdout = &output
	if err := cmd.Run(); err != nil {
		return nil, errors.New("Restic " + args[0] + " failed")
	}
	return output.data, nil
}

func (r CommandRestic) Backup(ctx context.Context, repo, password, source, tag string) (string, error) {
	output, err := r.run(ctx, repo, password, source, "", "backup", "--json", "--tag", tag, "/snapshot")
	if err != nil {
		return "", err
	}
	var id string
	for _, line := range strings.Split(string(output), "\n") {
		var event struct {
			MessageType string `json:"message_type"`
			SnapshotID  string `json:"snapshot_id"`
		}
		if json.Unmarshal([]byte(line), &event) == nil && event.MessageType == "summary" {
			id = event.SnapshotID
		}
	}
	if !snapshotIDPattern.MatchString(id) {
		return "", errors.New("Restic did not report a snapshot id")
	}
	return id, nil
}

func (r CommandRestic) Check(ctx context.Context, repo, password string) error {
	_, err := r.run(ctx, repo, password, "", "", "check", "--read-data")
	return err
}

func (r CommandRestic) Retain(ctx context.Context, repo, password, tag string) error {
	return r.RetainWithPolicy(ctx, repo, password, tag, config.RetentionPolicy{Hourly: 24, Daily: 30, Weekly: 12, Monthly: 12})
}

// RetainWithPolicy applies the configured retention tiers via restic forget.
func (r CommandRestic) RetainWithPolicy(ctx context.Context, repo, password, tag string, policy config.RetentionPolicy) error {
	// Pruning is separate to avoid destroying the sole recoverable point.
	args := append([]string{"forget", "--tag", tag}, RetentionArgs(policy)...)
	_, err := r.run(ctx, repo, password, "", "", args...)
	return err
}

// PolicyRestic is an optional extension of Restic supporting configurable retention tiers.
type PolicyRestic interface {
	RetainWithPolicy(ctx context.Context, repo, password, tag string, policy config.RetentionPolicy) error
}

// RetentionArgs builds deterministic restic forget flags for the given policy.
func RetentionArgs(policy config.RetentionPolicy) []string {
	var args []string
	for _, tier := range []struct {
		flag  string
		count int
	}{
		{"--keep-hourly", policy.Hourly},
		{"--keep-daily", policy.Daily},
		{"--keep-weekly", policy.Weekly},
		{"--keep-monthly", policy.Monthly},
	} {
		if tier.count > 0 {
			args = append(args, tier.flag, strconv.Itoa(tier.count))
		}
	}
	return args
}

func (r CommandRestic) Restore(ctx context.Context, repo, password, id, target string) error {
	if !snapshotIDPattern.MatchString(id) {
		return errors.New("invalid snapshot id")
	}
	_, err := r.run(ctx, repo, password, "", target, "restore", id, "--target", "/restore")
	return err
}
