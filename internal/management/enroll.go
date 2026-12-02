package management

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"vaultops.local/foundation/internal/compose"
	"vaultops.local/foundation/internal/deployment"
	"vaultops.local/foundation/internal/networkpolicy"
)

// EnrollOpen opens a bounded 1..15 minute signup window for one LAN client IPv4.
func (s *Service) EnrollOpen(ctx context.Context, clientIP string, minutes int, actor string) (EnrollmentStatus, error) {
	if minutes < 1 || minutes > 15 {
		return EnrollmentStatus{}, errors.New("minutes must be between 1 and 15")
	}
	address, err := netip.ParseAddr(clientIP)
	if err != nil || !address.Is4() || !address.IsPrivate() || address.IsLoopback() {
		return EnrollmentStatus{}, errors.New("clientIP must be a private LAN IPv4 address")
	}
	record, err := deployment.Read(s.Root)
	if err != nil || record.Phase != "applied" {
		return EnrollmentStatus{}, errors.New("enrollment blocked: applied deployment required")
	}
	unlock, err := deployment.AcquireLock(s.Root)
	if err != nil {
		return EnrollmentStatus{}, err
	}
	defer unlock()
	policy, err := networkpolicy.New(record.Policy)
	if err != nil {
		return EnrollmentStatus{}, errors.New("enrollment blocked: recorded network policy is invalid")
	}
	hostname := s.hostname(record.Name)
	restricted, err := compose.EnrollmentCaddyWithOptions(policy, address, hostname, policy.Spec.HasRemote)
	if err != nil {
		return EnrollmentStatus{}, fmt.Errorf("enrollment blocked: %w", err)
	}
	if err := networkpolicy.Verify(ctx, policy, deployment.PolicyDir(s.Root), s.Deps.NFT); err != nil {
		return EnrollmentStatus{}, errors.New("enrollment blocked: network policy is unverified")
	}
	if err := expectOwnedContent(filepath.Join(s.Root, compose.EnrollmentFile), "SIGNUPS_ALLOWED=false\n", false); err != nil {
		return EnrollmentStatus{}, fmt.Errorf("enrollment blocked: %w", err)
	}
	if err := expectOwnedContent(filepath.Join(s.Root, compose.CaddyFile), compose.BaseCaddyWithOptions(policy, hostname, policy.Spec.HasRemote), true); err != nil {
		return EnrollmentStatus{}, fmt.Errorf("enrollment blocked: %w", err)
	}
	expires := s.Deps.Now().Add(time.Duration(minutes) * time.Minute)
	marker := filepath.Join(deployment.StateDir(s.Root), "enrollment.json")
	data, _ := json.Marshal(struct {
		Client  string    `json:"client"`
		Expires time.Time `json:"expires"`
	}{Client: address.String(), Expires: expires})
	if err := writePrivateNew(marker, data); err != nil {
		return EnrollmentStatus{}, errors.New("enrollment blocked: another enrollment may already be active")
	}
	binary, err := os.Executable()
	if err == nil {
		binary, err = filepath.EvalSymlinks(binary)
	}
	if err != nil {
		_ = os.Remove(marker)
		return EnrollmentStatus{}, errors.New("enrollment blocked: cannot locate vaultops binary for closure timer")
	}
	unit := "vaultops-" + record.Name + "-enrollment-" + strconv.FormatInt(s.Deps.Now().UnixNano(), 10)
	if _, err := s.Deps.Runner(ctx, "systemd-run", "--collect", "--unit="+unit,
		"--on-active="+strconv.Itoa(minutes*60)+"s", binary, "enroll-close", "--root", s.Root); err != nil {
		_ = os.Remove(marker)
		return EnrollmentStatus{}, errors.New("enrollment blocked: automatic closure timer could not be scheduled (host systemd privileges required)")
	}
	if _, err := s.Deps.Runner(ctx, "systemctl", "is-active", "--quiet", unit+".timer"); err != nil {
		_ = os.Remove(marker)
		return EnrollmentStatus{}, errors.New("enrollment blocked: automatic closure timer is unverified")
	}
	if err := s.switchEnrollment(ctx, restricted, "SIGNUPS_ALLOWED=true\n"); err != nil {
		_ = s.closeEnrollmentLocked(ctx)
		s.appendActorAudit(actor, address.String(), "enroll-open", "failed", "closed", err.Error())
		return EnrollmentStatus{}, fmt.Errorf("enrollment failed and closure attempted: %w", err)
	}
	s.appendActorAudit(actor, address.String(), "enroll-open", "succeeded", "open", fmt.Sprintf("%dm", minutes))
	return EnrollmentStatus{Active: true, ClientIP: address.String(), ExpiresAt: &expires}, nil
}

// EnrollClose closes any active registration window and restores Caddy to closed mode.
func (s *Service) EnrollClose(ctx context.Context, actor string) (EnrollmentStatus, error) {
	unlock, err := deployment.AcquireLock(s.Root)
	if err != nil {
		return EnrollmentStatus{}, err
	}
	defer unlock()
	if err := s.closeEnrollmentLocked(ctx); err != nil {
		s.appendActorAudit(actor, "", "enroll-close", "failed", "", err.Error())
		return EnrollmentStatus{}, err
	}
	s.appendActorAudit(actor, "", "enroll-close", "succeeded", "closed", "")
	return EnrollmentStatus{Active: false}, nil
}

func (s *Service) closeEnrollmentLocked(ctx context.Context) error {
	record, err := deployment.Read(s.Root)
	if err != nil {
		return err
	}
	policy, err := networkpolicy.New(record.Policy)
	if err != nil {
		return err
	}
	base := compose.BaseCaddyWithOptions(policy, s.hostname(record.Name), policy.Spec.HasRemote)
	if err := s.switchEnrollment(ctx, base, "SIGNUPS_ALLOWED=false\n"); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(deployment.StateDir(s.Root), "enrollment.json"))
	return nil
}

func (s *Service) switchEnrollment(ctx context.Context, caddyContent, envContent string) error {
	composePath := filepath.Join(s.Root, compose.ComposeFile)
	if _, err := s.Deps.ComposeRun(ctx, "docker", "compose", "--project-directory", s.Root,
		"-f", composePath, "stop", compose.VaultService); err != nil {
		return err
	}
	if err := replaceOwnedPrivate(filepath.Join(s.Root, compose.CaddyFile), caddyContent, 0640); err != nil {
		return err
	}
	if _, err := s.Deps.ComposeRun(ctx, "docker", "compose", "--project-directory", s.Root,
		"-f", composePath, "up", "-d", "--force-recreate", compose.ProxyService); err != nil {
		return err
	}
	if err := replaceOwnedPrivate(filepath.Join(s.Root, compose.EnrollmentFile), envContent, 0600); err != nil {
		return err
	}
	_, err := s.Deps.ComposeRun(ctx, "docker", "compose", "--project-directory", s.Root,
		"-f", composePath, "up", "-d", "--force-recreate", compose.VaultService)
	return err
}

func expectOwnedContent(path, expected string, allowGroup bool) error {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("owned file is missing or unsafe")
	}
	mask := os.FileMode(0077)
	if allowGroup {
		mask = 0027
	}
	if info.Mode().Perm()&mask != 0 {
		return errors.New("owned file permissions are unsafe")
	}
	raw, err := os.ReadFile(path)
	if err != nil || string(raw) != expected {
		return errors.New("owned file differs from expected state")
	}
	return nil
}

func writePrivateNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		return err
	}
	return f.Sync()
}

func replaceOwnedPrivate(path, content string, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".vaultops-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(content); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
