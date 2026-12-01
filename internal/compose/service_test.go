package compose

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStartStopAndMissingObservePaths(t *testing.T) {
	root := t.TempDir()
	if err := Start(context.Background(), root, func(context.Context, ...string) ([]byte, error) { return nil, nil }); err == nil {
		t.Fatal("Start succeeded without compose.yaml")
	}
	if err := os.WriteFile(filepath.Join(root, ComposeFile), []byte("services: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "state"), 0700); err != nil {
		t.Fatal(err)
	}

	var calls []string
	runner := func(_ context.Context, args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		return nil, nil
	}
	if err := Start(context.Background(), root, runner); err != nil {
		t.Fatal(err)
	}
	if err := Stop(context.Background(), root, runner); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 || !strings.Contains(calls[0], "up -d vault proxy") || !strings.Contains(calls[1], "stop proxy vault") {
		t.Fatalf("unexpected compose calls: %v", calls)
	}

	failRunner := func(context.Context, ...string) ([]byte, error) { return nil, errors.New("boom") }
	if err := Start(context.Background(), root, failRunner); err == nil {
		t.Fatal("Start ignored runner error")
	}
	if err := Stop(context.Background(), root, failRunner); err == nil {
		t.Fatal("Stop ignored runner error")
	}
	if err := Remediate(context.Background(), root, VaultService, runner); err != nil {
		t.Fatalf("Remediate failed: %v", err)
	}

	obs, err := Observe(context.Background(), root, netip.MustParseAddr("192.168.7.10"), "home.home.arpa",
		func(context.Context, ...string) ([]byte, error) { return []byte(""), nil })
	if err != nil || obs.Data != "missing" || obs.CA != "missing" || obs.Listener != "unknown" {
		t.Fatalf("unexpected empty observation: %+v (%v)", obs, err)
	}
	if _, err := Observe(context.Background(), "relative", netip.MustParseAddr("192.168.7.10"), "home.home.arpa", runner); err == nil {
		t.Fatal("Observe accepted relative root")
	}
	if _, err := Observe(context.Background(), root, netip.MustParseAddr("192.168.7.10"), "home.home.arpa", failRunner); err == nil {
		t.Fatal("Observe ignored runner failure")
	}
}
