package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
