package recovery

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/networkpolicy"
)

type RemoteTarget struct {
	Provider        string `json:"provider"`
	Endpoint        string `json:"endpoint"`
	Bucket          string `json:"bucket"`
	Prefix          string `json:"prefix,omitempty"`
	CredentialsFile string `json:"credentialsFile"`
	PasswordFile    string `json:"passwordFile,omitempty"`
}

type RemoteRestic interface {
	Copy(ctx context.Context, localRepo, localPassword, remoteRepo, remotePassword, envFile, snapshotID string) error
	CheckRemote(ctx context.Context, remoteRepo, remotePassword, envFile string) error
	RetainRemote(ctx context.Context, remoteRepo, remotePassword, envFile, tag string) error
	RestoreRemote(ctx context.Context, remoteRepo, remotePassword, envFile, id, target string) error
}

var s3RepoPattern = regexp.MustCompile(`^s3:https://[a-zA-Z0-9.-]+(:[0-9]{1,5})?/[a-z0-9][a-z0-9.-]{1,61}[a-z0-9](/[a-zA-Z0-9/_-]+)?$`)

func RemoteRepoURL(t RemoteTarget) (string, error) {
	if (t.Provider != "r2" && t.Provider != "s3") || t.Endpoint == "" || t.Bucket == "" {
		return "", errors.New("remote backup target is incomplete")
	}
	u := strings.TrimRight(t.Endpoint, "/") + "/" + t.Bucket
	if t.Prefix != "" {
		u += "/" + strings.Trim(t.Prefix, "/")
	}
	repo := "s3:" + u
	if !s3RepoPattern.MatchString(repo) {
		return "", errors.New("remote backup repository URL is invalid")
	}
	return repo, nil
}

func validatePrivateFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("remote credential file must be a private regular file")
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) {
		return errors.New("remote credential file must be owned by operator")
	}
	return nil
}

// WithBackupEgress opens the scoped backup egress table for fn and always closes it afterward.
func WithBackupEgress(ctx context.Context, policy networkpolicy.Policy, exec networkpolicy.Executor, fn func() error) (err error) {
	if policy.Spec.HasBackupEgress && exec != nil {
		if err := networkpolicy.ApplyScopedTable(ctx, policy.BackupRules(true), exec); err != nil {
			return err
		}
		defer func() {
			closeCtx := context.Background()
			if closeErr := networkpolicy.ApplyScopedTable(closeCtx, policy.BackupRules(false), exec); closeErr != nil {
				err = errors.Join(err, closeErr)
			}
		}()
	}
	return fn()
}

// CommandRemoteRestic runs a pinned Restic worker against an S3/R2 repository
// with optional scoped BackupBridge isolation and private credential mounts.
type CommandRemoteRestic struct {
	ImageDigest string
	Network     string
	WorkerIP    string
	Run         func(context.Context, ...string) ([]byte, error)
}

func (r CommandRemoteRestic) run(ctx context.Context, localRepo, localPassword, remoteRepo, remotePassword, envFile, target string, args ...string) error {
	if !imageDigestPattern.MatchString(r.ImageDigest) {
		return errors.New("qualified Restic image digest is required")
	}
	if !s3RepoPattern.MatchString(remoteRepo) {
		return errors.New("remote repository URL is invalid")
	}
	if err := validatePrivateFile(envFile); err != nil {
		return err
	}
	if err := validatePrivateFile(remotePassword); err != nil {
		return err
	}
	for _, path := range []string{localRepo, localPassword, remotePassword, envFile, target} {
		if path != "" && !mountPathPattern.MatchString(path) {
			return errors.New("Restic mount path contains unsupported characters")
		}
	}
	cache, err := os.MkdirTemp("", "vaultops-restic-remote-")
	if err != nil {
		return errors.New("cannot create private Restic cache")
	}
	defer os.RemoveAll(cache)
	uid := fmt.Sprintf("%d:%d", os.Geteuid(), os.Getegid())
	command := []string{"run", "--rm", "--read-only", "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges", "--pids-limit", "128", "--user", uid,
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
		"--env-file", envFile,
		"-e", "RESTIC_REPOSITORY=" + remoteRepo,
		"-e", "RESTIC_PASSWORD_FILE=/secrets/remote-password",
		"-e", "RESTIC_CACHE_DIR=/cache",
		"--mount", "type=bind,src=" + remotePassword + ",dst=/secrets/remote-password,readonly",
		"--mount", "type=bind,src=" + cache + ",dst=/cache"}
	if r.Network != "" {
		command = append(command, "--network", r.Network)
		if r.WorkerIP != "" {
			command = append(command, "--ip", r.WorkerIP)
		}
	}
	if localRepo != "" && localPassword != "" {
		command = append(command,
			"-e", "RESTIC_FROM_REPOSITORY=/from-repo",
			"-e", "RESTIC_FROM_PASSWORD_FILE=/secrets/from-password",
			"--mount", "type=bind,src="+localRepo+",dst=/from-repo,readonly",
			"--mount", "type=bind,src="+localPassword+",dst=/secrets/from-password,readonly")
		if info, err := os.Lstat(filepath.Join(localRepo, "locks")); err == nil && info.IsDir() {
			command = append(command, "--mount", "type=bind,src="+filepath.Join(localRepo, "locks")+",dst=/from-repo/locks")
		}
	}
	if target != "" {
		command = append(command, "--mount", "type=bind,src="+target+",dst=/restore")
	}
	command = append(command, "ghcr.io/restic/restic@"+r.ImageDigest)
	command = append(command, args...)
	if r.Run != nil {
		_, err := r.Run(ctx, command...)
		if err != nil {
			return errors.New("Restic remote " + args[0] + " failed")
		}
		return nil
	}
	cmd := exec.CommandContext(ctx, "docker", command...)
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return cmd.Process.Signal(syscall.SIGTERM)
		}
		return nil
	}
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		return errors.New("Restic remote " + args[0] + " failed")
	}
	return nil
}

func (r CommandRemoteRestic) Copy(ctx context.Context, localRepo, localPassword, remoteRepo, remotePassword, envFile, snapshotID string) error {
	if !snapshotIDPattern.MatchString(snapshotID) {
		return errors.New("invalid snapshot id")
	}
	return r.run(ctx, localRepo, localPassword, remoteRepo, remotePassword, envFile, "", "copy", snapshotID)
}

func (r CommandRemoteRestic) CheckRemote(ctx context.Context, remoteRepo, remotePassword, envFile string) error {
	return r.run(ctx, "", "", remoteRepo, remotePassword, envFile, "", "check")
}

func (r CommandRemoteRestic) RetainRemote(ctx context.Context, remoteRepo, remotePassword, envFile, tag string) error {
	return r.RetainRemoteWithPolicy(ctx, remoteRepo, remotePassword, envFile, tag, config.RetentionPolicy{Hourly: 24, Daily: 30, Weekly: 12, Monthly: 12})
}

func (r CommandRemoteRestic) RetainRemoteWithPolicy(ctx context.Context, remoteRepo, remotePassword, envFile, tag string, policy config.RetentionPolicy) error {
	args := append([]string{"forget", "--tag", tag}, RetentionArgs(policy)...)
	return r.run(ctx, "", "", remoteRepo, remotePassword, envFile, "", args...)
}

type PolicyRemoteRestic interface {
	RetainRemoteWithPolicy(ctx context.Context, remoteRepo, remotePassword, envFile, tag string, policy config.RetentionPolicy) error
}

func (r CommandRemoteRestic) RestoreRemote(ctx context.Context, remoteRepo, remotePassword, envFile, id, target string) error {
	if !snapshotIDPattern.MatchString(id) {
		return errors.New("invalid snapshot id")
	}
	return r.run(ctx, "", "", remoteRepo, remotePassword, envFile, target, "restore", id, "--target", "/restore")
}
