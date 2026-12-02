package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vaultops.local/foundation/internal/config"
)

func TestCLIUsage(t *testing.T) {
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"--help"}, 0, "VaultOps:"},
		{nil, 2, "VaultOps:"},
		{[]string{"apply"}, 2, "usage:"},
		{[]string{"init"}, 2, "usage:"},
		{[]string{"validate"}, 2, "usage:"},
		{[]string{"plan"}, 2, "usage:"},
		{[]string{"--help", "apply"}, 2, "VaultOps:"},
	} {
		var output bytes.Buffer
		if code := run(tc.args, &output); code != tc.code || !strings.Contains(output.String(), tc.want) {
			t.Errorf("run(%q) returned %d, output %q", tc.args, code, output.String())
		}
	}
}

func TestFailedOutput(t *testing.T) {
	reader, writer := io.Pipe()
	reader.Close()
	defer writer.Close()
	if code := run([]string{"--help"}, writer); code != 1 {
		t.Errorf("writing help to a closed pipe returned %d, want 1", code)
	}
}

func TestInitAndValidateCLI(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vaultops.json")
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"init", "--config", path, "--name", "home"}, 0, "created"},
		{[]string{"validate", "--config", path}, 0, "valid for home"},
		{[]string{"init", "--config", path, "--name", "other"}, 1, "cannot create"},
	} {
		var output bytes.Buffer
		if got := run(tc.args, &output); got != tc.code || !strings.Contains(output.String(), tc.want) {
			t.Errorf("run(%q) = %d, output %q", tc.args, got, output.String())
		}
	}
}

func TestValidationDoesNotEchoUnknownKey(t *testing.T) {
	const canary = "secret-canary-value"
	path := filepath.Join(t.TempDir(), "config.json")
	body := `{"apiVersion":"vaultops.io/v1alpha1","metadata":{"name":"home"},"deployment":{"runtime":"compose","location":"local"},"` + canary + `":true}`
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if code := run([]string{"validate", "--config", path}, &output); code != 1 {
		t.Fatalf("validate returned %d, want 1", code)
	}
	if strings.Contains(output.String(), canary) {
		t.Fatalf("validation echoed untrusted key: %q", output.String())
	}
}

func TestSubcommandHelpVersionAndStreams(t *testing.T) {
	commands := []string{
		"init", "validate", "plan", "apply", "status", "doctor", "access", "audit",
		"node", "placement",
		"enroll", "enroll-close", "policy-restore", "backup", "backup-schedule", "restore", "promote",
	}
	for _, cmd := range commands {
		for _, args := range [][]string{{cmd, "--help"}, {cmd, "-h"}, {"help", cmd}} {
			var out, errBuf bytes.Buffer
			code := runStreams(args, streams{out: &out, err: &errBuf, in: strings.NewReader("")})
			if code != 0 || errBuf.Len() != 0 || !strings.Contains(out.String(), "Usage:") {
				t.Errorf("%v -> code=%d stdout=%q stderr=%q", args, code, out.String(), errBuf.String())
			}
			if cmd != "access" && cmd != "node" && cmd != "placement" && !strings.Contains(out.String(), "Flags:") {
				t.Errorf("%v -> missing Flags: in %q", args, out.String())
			}
		}
	}

	var out, errBuf bytes.Buffer
	if code := runStreams([]string{"--version"}, streams{out: &out, err: &errBuf}); code != 0 || errBuf.Len() != 0 || !strings.Contains(out.String(), "vaultops") {
		t.Fatalf("--version -> code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runStreams([]string{"unknown-cmd"}, streams{out: &out, err: &errBuf}); code != 2 || out.Len() != 0 || !strings.Contains(errBuf.String(), "unknown command") {
		t.Fatalf("unknown-cmd -> code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runStreams([]string{"backup", "--root", "/tmp/x"}, streams{out: &out, err: &errBuf}); code != 2 || out.Len() != 0 || !strings.Contains(errBuf.String(), "missing required flag(s)") {
		t.Fatalf("missing flags -> code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}
}

func TestInitFlagsAndInteractiveGuidedSetup(t *testing.T) {
	dir := t.TempDir()
	flagPath := filepath.Join(dir, "flags.json")
	var out, errBuf bytes.Buffer
	code := runStreams([]string{"init", "--config", flagPath, "--name", "home", "--lan-address", "192.168.1.50", "--private-cidr", "10.80.0.0/23"},
		streams{out: &out, err: &errBuf, in: strings.NewReader("")})
	if code != 0 || errBuf.Len() != 0 || !strings.Contains(out.String(), "vaultops plan --config "+flagPath) {
		t.Fatalf("flag init -> code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	cfg, err := config.Read(flagPath)
	if err != nil || cfg.Networking.LANAddress == nil || *cfg.Networking.LANAddress != "192.168.1.50" {
		t.Fatalf("Read(flagPath) = %+v, %v", cfg, err)
	}

	guidedPath := filepath.Join(dir, "guided.json")
	out.Reset()
	errBuf.Reset()
	input := "myvault\n192.168.1.60\n\n" + guidedPath + "\n"
	code = runStreams([]string{"init", "--interactive"}, streams{out: &out, err: &errBuf, in: strings.NewReader(input)})
	if code != 0 || errBuf.Len() != 0 {
		t.Fatalf("interactive init -> code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	cfg, err = config.Read(guidedPath)
	if err != nil || cfg.Metadata.Name != "myvault" || cfg.Networking.LANAddress == nil || *cfg.Networking.LANAddress != "192.168.1.60" {
		t.Fatalf("Read(guidedPath) = %+v, %v", cfg, err)
	}
}
