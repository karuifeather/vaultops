package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vaultops.local/foundation/internal/compose"
)

func setupEnrollRoot(t *testing.T) (string, *applyFixture, *[]string, enrollDeps) {
	t.Helper()
	root, f := setupObservedRoot(t, "applied")
	var cmds []string
	deps := enrollDeps{
		nft:    f.nft,
		now:    func() time.Time { return time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC) },
		binary: func() (string, error) { return "/usr/local/bin/vaultops", nil },
		run: func(_ context.Context, args ...string) ([]byte, error) {
			cmds = append(cmds, strings.Join(args, " "))
			return nil, nil
		},
	}
	return root, f, &cmds, deps
}

func TestEnrollAndCloseLifecycle(t *testing.T) {
	root, _, cmds, deps := setupEnrollRoot(t)
	var out bytes.Buffer
	if code := runEnrollWith([]string{"--root", root, "--client-ip", "192.168.40.25", "--minutes", "5"}, &out, deps); code != 0 {
		t.Fatalf("enroll failed: code=%d out=%s", code, out.String())
	}
	env, err := os.ReadFile(filepath.Join(root, compose.EnrollmentFile))
	if err != nil || string(env) != "SIGNUPS_ALLOWED=true\n" {
		t.Fatalf("enrollment.env = %q (%v)", env, err)
	}
	caddy, err := os.ReadFile(filepath.Join(root, compose.CaddyFile))
	if err != nil || !strings.Contains(string(caddy), "not remote_ip 192.168.40.25") {
		t.Fatalf("Caddyfile not restricted: %q (%v)", caddy, err)
	}
	if _, err := os.Stat(enrollmentPath(root)); err != nil {
		t.Fatal("enrollment marker missing")
	}

	out.Reset()
	if code := runEnrollCloseWith([]string{"--root", root}, &out, deps); code != 0 {
		t.Fatalf("enroll-close failed: code=%d out=%s", code, out.String())
	}
	env, _ = os.ReadFile(filepath.Join(root, compose.EnrollmentFile))
	if string(env) != "SIGNUPS_ALLOWED=false\n" {
		t.Fatalf("enrollment.env not closed: %q", env)
	}
	caddy, _ = os.ReadFile(filepath.Join(root, compose.CaddyFile))
	if strings.Contains(string(caddy), "registrationDenied") {
		t.Fatalf("Caddyfile still restricted: %q", caddy)
	}
	if _, err := os.Stat(enrollmentPath(root)); !os.IsNotExist(err) {
		t.Fatal("enrollment marker remained after close")
	}

	before := len(*cmds)
	out.Reset()
	if code := runEnrollCloseWith([]string{"--root", root, "--boot"}, &out, deps); code != 0 {
		t.Fatalf("boot enroll-close failed: code=%d out=%s", code, out.String())
	}
	if len(*cmds) != before {
		t.Fatal("idempotent boot close ran unexpected commands")
	}

	out.Reset()
	if code := runEnrollWith([]string{"--root", root, "--client-ip", "192.168.40.25"}, &out, deps); code != 0 {
		t.Fatal(err)
	}
	before = len(*cmds)
	if code := runEnrollCloseWith([]string{"--root", root, "--boot"}, &out, deps); code != 0 {
		t.Fatalf("active boot close failed: code=%d out=%s", code, out.String())
	}
	if len(*cmds) != before {
		t.Fatal("boot close ran docker compose before startup")
	}
	if _, err := os.Stat(enrollmentPath(root)); !os.IsNotExist(err) {
		t.Fatal("boot close left marker behind")
	}
}

func TestEnrollValidationAndFailureSafety(t *testing.T) {
	root, f, _, deps := setupEnrollRoot(t)
	var out bytes.Buffer
	for _, args := range [][]string{
		{"--root", root, "--client-ip", "192.168.40.25", "--minutes", "0"},
		{"--root", root, "--client-ip", "192.168.40.25", "--minutes", "16"},
		{"--root", root},
	} {
		out.Reset()
		if code := runEnrollWith(args, &out, deps); code != 2 {
			t.Errorf("args %v returned %d, want 2", args, code)
		}
	}
	for _, ip := range []string{"8.8.8.8", "192.168.40.10", "not-an-ip"} {
		out.Reset()
		if code := runEnrollWith([]string{"--root", root, "--client-ip", ip}, &out, deps); code != 1 {
			t.Errorf("client-ip %s returned %d, want 1", ip, code)
		}
	}

	f.policy = false
	out.Reset()
	if code := runEnrollWith([]string{"--root", root, "--client-ip", "192.168.40.25"}, &out, deps); code != 1 {
		t.Fatal("enroll succeeded with unverified policy")
	}
	f.policy = true

	deps.run = func(_ context.Context, args ...string) ([]byte, error) {
		if args[0] == "systemd-run" {
			return nil, errors.New("timer failed")
		}
		return nil, nil
	}
	out.Reset()
	if code := runEnrollWith([]string{"--root", root, "--client-ip", "192.168.40.25"}, &out, deps); code != 1 {
		t.Fatal("enroll succeeded without closure timer")
	}
	if _, err := os.Stat(enrollmentPath(root)); !os.IsNotExist(err) {
		t.Fatal("marker left behind after timer failure")
	}

	deps.run = func(_ context.Context, args ...string) ([]byte, error) {
		cmd := strings.Join(args, " ")
		if strings.Contains(cmd, "up -d --force-recreate "+compose.VaultService) &&
			!strings.Contains(cmd, compose.ProxyService) {
			return nil, errors.New("vault recreate failed")
		}
		return nil, nil
	}
	out.Reset()
	if code := runEnrollWith([]string{"--root", root, "--client-ip", "192.168.40.25"}, &out, deps); code != 1 {
		t.Fatal("enroll succeeded when switchEnrollment failed")
	}
	env, _ := os.ReadFile(filepath.Join(root, compose.EnrollmentFile))
	if string(env) != "SIGNUPS_ALLOWED=false\n" {
		t.Fatalf("rollback left SIGNUPS_ALLOWED enabled: %q", env)
	}

	if err := os.WriteFile(filepath.Join(root, compose.CaddyFile), []byte("drifted\n"), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := runEnrollCloseWith([]string{"--root", root}, &out, deps); code != 1 {
		t.Fatal("enroll-close ignored Caddy drift")
	}

	// Verify 0640 Caddyfile is accepted by enroll and 0644 is rejected.
	root2, _, _, deps2 := setupEnrollRoot(t)
	caddy2 := filepath.Join(root2, compose.CaddyFile)
	if err := os.Chmod(caddy2, 0640); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := runEnrollWith([]string{"--root", root2, "--client-ip", "192.168.40.25"}, &out, deps2); code != 0 {
		t.Fatalf("enroll rejected 0640 Caddyfile: code=%d out=%s", code, out.String())
	}
	if err := os.Chmod(caddy2, 0644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := runEnrollCloseWith([]string{"--root", root2}, &out, deps2); code != 1 {
		t.Fatal("enroll-close accepted world-readable Caddyfile")
	}
}
