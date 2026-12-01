package recovery

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/deployment"
)

var (
	unitSafePath   = regexp.MustCompile(`^/[a-zA-Z0-9/_.-]+$`)
	calendarSafety = regexp.MustCompile(`^[a-zA-Z0-9:*_,./ -]{1,64}$`)
)

type ScheduleOptions struct {
	Root         string
	Repository   string
	PasswordFile string
	KitParent    string
	OnCalendar   string
	UnitDir      string
	Binary       string
	Run          func(context.Context, ...string) ([]byte, error)
}

type SimpleScheduleOptions struct {
	Root       string
	OnCalendar string
	UnitDir    string
	Binary     string
	ExtraArgs  string
	Run        func(context.Context, ...string) ([]byte, error)
}

// BackupUnits renders the systemd service and timer units for scheduled backups.
func BackupUnits(name, binary string, opts ScheduleOptions) (serviceName, service, timerName, timer string, err error) {
	onCalendar, err := validateCalendar(opts.OnCalendar, "hourly")
	if err != nil {
		return "", "", "", "", err
	}
	for _, p := range []string{binary, opts.Root, opts.Repository, opts.PasswordFile, opts.KitParent} {
		if !unitSafePath.MatchString(p) || filepath.Clean(p) != p {
			return "", "", "", "", errors.New("systemd backup unit paths contain unsupported characters")
		}
	}
	execLine := fmt.Sprintf("%s backup --root %s --repository %s --password-file %s --kit-parent %s",
		binary, opts.Root, opts.Repository, opts.PasswordFile, opts.KitParent)
	return renderTimerPair(name, "backup", "encrypted backup", execLine, onCalendar)
}

// ScheduleBackup validates an applied deployment and backup paths, installs
// the systemd backup service and timer, reloads systemd, and enables the timer.
func ScheduleBackup(ctx context.Context, opts ScheduleOptions) (string, error) {
	record, err := deployment.Read(opts.Root)
	if err != nil {
		return "", fmt.Errorf("cannot read owned deployment: %w", err)
	}
	if record.Phase != "applied" {
		return "", errors.New("deployment is not applied")
	}
	if err := validateBackupPaths(BackupOptions{
		Root: opts.Root, Repository: opts.Repository,
		PasswordFile: opts.PasswordFile, KitParent: opts.KitParent,
	}); err != nil {
		return "", err
	}
	binary, err := resolveBinary(opts.Binary)
	if err != nil {
		return "", err
	}
	serviceName, service, timerName, timer, err := BackupUnits(record.Name, binary, opts)
	if err != nil {
		return "", err
	}
	return installUnitPair(ctx, opts.UnitDir, serviceName, service, timerName, timer, opts.Run)
}

// ScheduleRestoreVerify installs a weekly (by default) isolated restore-verification timer.
func ScheduleRestoreVerify(ctx context.Context, opts SimpleScheduleOptions) (string, error) {
	return scheduleSimple(ctx, "restore-verify", "weekly", "isolated restore verification", opts)
}

// ScheduleHealth installs a periodic local health-check timer.
func ScheduleHealth(ctx context.Context, opts SimpleScheduleOptions) (string, error) {
	return scheduleSimple(ctx, "health", "*:0/15", "local health check", opts)
}

// ScheduleUpdate installs an unattended patch update timer only when updates.policy is unattended-patch.
func ScheduleUpdate(ctx context.Context, opts ScheduleOptions) (string, error) {
	record, err := deployment.Read(opts.Root)
	if err != nil {
		return "", fmt.Errorf("cannot read owned deployment: %w", err)
	}
	if record.Phase != "applied" {
		return "", errors.New("deployment is not applied")
	}
	cfg, err := config.Read(filepath.Join(opts.Root, "config.json"))
	if err != nil {
		return "", err
	}
	if cfg.EffectiveUpdatePolicy() != config.UpdatePolicyUnattended {
		return "", errors.New("update-schedule requires updates.policy=unattended-patch")
	}
	if !cfg.EffectiveOutbound().Updates {
		return "", errors.New("update-schedule requires networking.outbound.updates=true")
	}
	if err := validateBackupPaths(BackupOptions{
		Root: opts.Root, Repository: opts.Repository,
		PasswordFile: opts.PasswordFile, KitParent: opts.KitParent,
	}); err != nil {
		return "", err
	}
	onCal, err := validateCalendar(opts.OnCalendar, "daily")
	if err != nil {
		return "", err
	}
	binary, err := resolveBinary(opts.Binary)
	if err != nil {
		return "", err
	}
	for _, p := range []string{binary, opts.Root, opts.Repository, opts.PasswordFile, opts.KitParent} {
		if !unitSafePath.MatchString(p) || filepath.Clean(p) != p {
			return "", errors.New("systemd update unit paths contain unsupported characters")
		}
	}
	execLine := fmt.Sprintf("%s update apply --root %s --repository %s --password-file %s --kit-parent %s --unattended",
		binary, opts.Root, opts.Repository, opts.PasswordFile, opts.KitParent)
	svcName, svc, tmrName, tmr, err := renderTimerPair(record.Name, "update", "unattended patch update", execLine, onCal)
	if err != nil {
		return "", err
	}
	return installUnitPair(ctx, opts.UnitDir, svcName, svc, tmrName, tmr, opts.Run)
}

func scheduleSimple(ctx context.Context, kind, defCal, desc string, opts SimpleScheduleOptions) (string, error) {
	record, err := deployment.Read(opts.Root)
	if err != nil {
		return "", fmt.Errorf("cannot read owned deployment: %w", err)
	}
	if record.Phase != "applied" {
		return "", errors.New("deployment is not applied")
	}
	onCal, err := validateCalendar(opts.OnCalendar, defCal)
	if err != nil {
		return "", err
	}
	binary, err := resolveBinary(opts.Binary)
	if err != nil {
		return "", err
	}
	for _, p := range []string{binary, opts.Root} {
		if !unitSafePath.MatchString(p) || filepath.Clean(p) != p {
			return "", errors.New("systemd unit paths contain unsupported characters")
		}
	}
	sub := kind
	if kind == "health" {
		sub = "health-check"
	}
	execLine := fmt.Sprintf("%s %s --root %s", binary, sub, opts.Root)
	if opts.ExtraArgs != "" {
		execLine += " " + opts.ExtraArgs
	}
	svcName, svc, tmrName, tmr, err := renderTimerPair(record.Name, kind, desc, execLine, onCal)
	if err != nil {
		return "", err
	}
	return installUnitPair(ctx, opts.UnitDir, svcName, svc, tmrName, tmr, opts.Run)
}

func validateCalendar(raw, fallback string) (string, error) {
	onCalendar := strings.TrimSpace(raw)
	if onCalendar == "" {
		onCalendar = fallback
	}
	if !calendarSafety.MatchString(onCalendar) {
		return "", errors.New("systemd OnCalendar schedule contains unsupported characters")
	}
	return onCalendar, nil
}

func resolveBinary(binary string) (string, error) {
	if binary != "" {
		return binary, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(exe)
}

func renderTimerPair(name, kind, desc, execLine, onCalendar string) (svcName, svc, tmrName, tmr string, err error) {
	svcName = "vaultops-" + name + "-" + kind + ".service"
	tmrName = "vaultops-" + name + "-" + kind + ".timer"
	svc = fmt.Sprintf(`[Unit]
Description=Run VaultOps %s for %s
Requires=docker.service
After=docker.service

[Service]
Type=oneshot
ExecStart=%s
`, desc, name, execLine)
	tmr = fmt.Sprintf(`[Unit]
Description=Scheduled VaultOps %s for %s

[Timer]
OnCalendar=%s
Persistent=true
RandomizedDelaySec=300
Unit=%s

[Install]
WantedBy=timers.target
`, desc, name, onCalendar, svcName)
	return svcName, svc, tmrName, tmr, nil
}

func installUnitPair(ctx context.Context, unitDir, serviceName, service, timerName, timer string, run func(context.Context, ...string) ([]byte, error)) (string, error) {
	if unitDir == "" {
		unitDir = "/etc/systemd/system"
	}
	for name, content := range map[string]string{serviceName: service, timerName: timer} {
		if err := writePrivateUnit(filepath.Join(unitDir, name), content); err != nil {
			return "", err
		}
	}
	if run == nil {
		run = func(ctx context.Context, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, args[0], args[1:]...).Output()
		}
	}
	if _, err := run(ctx, "systemctl", "daemon-reload"); err != nil {
		return "", errors.New("cannot reload systemd units")
	}
	if _, err := run(ctx, "systemctl", "enable", "--now", timerName); err != nil {
		return "", errors.New("cannot enable scheduled timer")
	}
	return timerName, nil
}

func writePrivateUnit(path, content string) error {
	if _, err := os.Lstat(path); err == nil {
		if _, err := privateRead(path); err != nil {
			return errors.New("existing systemd backup unit is unsafe")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".vaultops-unit-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if err := file.Chmod(0600); err != nil {
		file.Close()
		return err
	}
	if _, err := io.WriteString(file, content); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return errors.New("systemd backup unit is unsafe")
	}
	return nil
}
