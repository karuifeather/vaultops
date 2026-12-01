package compose

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const repairInterval = time.Hour

// Remediate restarts one owned unhealthy service at most once per hour. The
// caller must first verify the active policy and observed service state.
func Remediate(ctx context.Context, root, service string, run Runner) error {
	return remediateAt(ctx, root, service, run, time.Now())
}

func remediateAt(ctx context.Context, root, service string, run Runner, now time.Time) error {
	if service != VaultService && service != ProxyService {
		return errors.New("remediation target is not an owned service")
	}
	if err := validRoot(root); err != nil {
		return err
	}
	path := filepath.Join(root, "state", "remediation.json")
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	if err := syscall.Flock(fd, syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(fd, syscall.LOCK_UN)
	info, err := file.Stat()
	if err != nil {
		return err
	}
	owner, ownerOK := info.Sys().(*syscall.Stat_t)
	if !ownerOK || owner.Uid != uint32(os.Geteuid()) ||
		!info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 1<<16 {
		return errors.New("remediation record is unsafe")
	}
	data, err := io.ReadAll(file)
	if err != nil || (len(data) > 0 && data[len(data)-1] != '\n') {
		return errors.New("remediation record is incomplete")
	}
	last := map[string]time.Time{}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		parts := strings.Split(line, " ")
		if len(parts) != 2 || (parts[0] != VaultService && parts[0] != ProxyService) {
			return errors.New("remediation record is invalid")
		}
		when, err := time.Parse(time.RFC3339Nano, parts[1])
		if err != nil {
			return errors.New("remediation record is invalid")
		}
		last[parts[0]] = when
	}
	if previous := last[service]; !previous.IsZero() && now.Sub(previous) < repairInterval {
		return errors.New("service remediation cooldown is active")
	}
	// Compact to the latest timestamp per owned service and sync before restart
	// so the record stays bounded forever and a crash cannot bypass the cooldown.
	last[service] = now.UTC()
	var buf strings.Builder
	for _, name := range []string{VaultService, ProxyService} {
		if when, ok := last[name]; ok {
			buf.WriteString(name + " " + when.Format(time.RFC3339Nano) + "\n")
		}
	}
	if err := file.Truncate(0); err != nil {
		return err
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if _, err := file.WriteString(buf.String()); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if _, err := run(ctx, "docker", "compose", "--project-directory", root,
		"-f", filepath.Join(root, ComposeFile), "restart", service); err != nil {
		return fmt.Errorf("owned service restart failed: %w", err)
	}
	return nil
}
