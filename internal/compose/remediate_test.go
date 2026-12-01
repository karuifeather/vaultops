package compose

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRemediationBoundSurvivesFailure(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, ComposeFile), []byte("services: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "state"), 0700); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	calls := 0
	runner := func(_ context.Context, args ...string) ([]byte, error) {
		calls++
		if args[len(args)-1] != VaultService {
			t.Fatalf("unexpected restart target: %v", args)
		}
		return nil, errors.New("synthetic Docker failure")
	}
	if err := remediateAt(context.Background(), root, VaultService, runner, now); err == nil {
		t.Fatal("synthetic Docker failure was ignored")
	}
	if err := remediateAt(context.Background(), root, VaultService, runner, now.Add(30*time.Minute)); err == nil {
		t.Fatal("repeat remediation was not bounded")
	}
	if calls != 1 {
		t.Fatalf("restart called %d times within cooldown", calls)
	}
	if err := remediateAt(context.Background(), root, VaultService, runner, now.Add(time.Hour)); err == nil {
		t.Fatal("synthetic Docker failure was ignored after cooldown")
	}
	if calls != 2 {
		t.Fatalf("restart called %d times", calls)
	}
	if err := remediateAt(context.Background(), root, "other", runner, now.Add(2*time.Hour)); err == nil {
		t.Fatal("unowned service was accepted")
	}
}

func TestRemediationCompactsRecordAcrossMultipleRestarts(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, ComposeFile), []byte("services: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "state"), 0700); err != nil {
		t.Fatal(err)
	}
	runner := func(context.Context, ...string) ([]byte, error) { return nil, nil }
	base := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 6; i++ {
		ts := base.Add(time.Duration(i) * 2 * time.Hour)
		if err := remediateAt(context.Background(), root, VaultService, runner, ts); err != nil {
			t.Fatal(err)
		}
		if err := remediateAt(context.Background(), root, ProxyService, runner, ts.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(filepath.Join(root, "state", "remediation.json"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected compacted 2-line remediation record, got %d lines: %q", len(lines), string(data))
	}
	if !strings.HasPrefix(lines[0], VaultService+" ") || !strings.HasPrefix(lines[1], ProxyService+" ") {
		t.Fatalf("unexpected compacted record order: %q", lines)
	}
}
