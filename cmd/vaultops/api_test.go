package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"vaultops.local/foundation/internal/api"
)

func TestAPIUserCLIAndServeRefusesNonLoopbackHTTP(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	code := runStreams([]string{"api", "--help"}, streams{out: &out, err: &errBuf, in: strings.NewReader("")})
	if code != 0 || !strings.Contains(out.String(), "user-add") {
		t.Fatalf("api --help failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = runStreams([]string{"api", "user-add", "--root", root, "--username", "alice", "--role", "admin", "--password-stdin", "--generate-token", "--json"},
		streams{out: &out, err: &errBuf, in: strings.NewReader("correct-horse-battery\n")})
	if code != 0 {
		t.Fatalf("api user-add failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	var added struct {
		User  api.UserSummary `json:"user"`
		Token string          `json:"token"`
	}
	if err := json.Unmarshal(out.Bytes(), &added); err != nil {
		t.Fatalf("invalid json: %v (%q)", err, out.String())
	}
	if added.User.Username != "alice" || added.User.Role != "admin" || !strings.HasPrefix(added.Token, "vo_tok_") {
		t.Fatalf("unexpected user-add response: %+v", added)
	}

	out.Reset()
	errBuf.Reset()
	code = runStreams([]string{"api", "user-list", "--root", root, "--json"}, streams{out: &out, err: &errBuf, in: strings.NewReader("")})
	if code != 0 || !strings.Contains(out.String(), `"alice"`) || strings.Contains(out.String(), "passwordHash") {
		t.Fatalf("api user-list failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = runStreams([]string{"api", "user-revoke", "--root", root, "--username", "alice"}, streams{out: &out, err: &errBuf, in: strings.NewReader("")})
	if code != 0 || !strings.Contains(out.String(), "Revoked API user alice") {
		t.Fatalf("api user-revoke failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = runStreams([]string{"api", "serve", "--root", root, "--listen", "0.0.0.0:8443", "--allow-insecure-loopback-http"},
		streams{out: &out, err: &errBuf, in: strings.NewReader("")})
	if code == 0 || !strings.Contains(errBuf.String(), "TLS is required") {
		t.Fatalf("expected non-loopback HTTP bind refusal, got code=%d err=%q", code, errBuf.String())
	}
}
