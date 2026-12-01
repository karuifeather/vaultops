package preflight

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestInspectHost(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "config.json")
	run := func(_ context.Context, args ...string) ([]byte, error) {
		switch strings.Join(args, " ") {
		case "docker version --format {{.Server.Version}}":
			return []byte("29.10.1\n"), nil
		case "docker compose version --short":
			return []byte("5.8.1\n"), nil
		default:
			return nil, errors.New("unexpected command")
		}
	}
	facts, err := InspectHost(context.Background(), cfg, run)
	if err != nil {
		t.Fatalf("InspectHost failed: %v", err)
	}
	if facts.DockerVersion != "29.10.1" || facts.ComposeVersion != "5.8.1" || facts.CPUs < 1 || facts.MemoryTotalMiB == 0 {
		t.Fatalf("unexpected facts: %+v", facts)
	}

	emptyRun := func(context.Context, ...string) ([]byte, error) { return []byte("  "), nil }
	if _, err := InspectHost(context.Background(), cfg, emptyRun); err == nil {
		t.Fatal("accepted empty docker version")
	}
	errRun := func(context.Context, ...string) ([]byte, error) { return nil, errors.New("no docker") }
	if _, err := InspectHost(context.Background(), cfg, errRun); err == nil {
		t.Fatal("accepted missing docker")
	}
	if _, err := InspectHost(context.Background(), filepath.Join(cfg, "missing", "config.json"), run); err == nil {
		t.Fatal("accepted missing config directory")
	}
}

func TestParseMemory(t *testing.T) {
	for _, tc := range []struct {
		text          string
		wantTotal     uint64
		wantAvailable uint64
	}{
		{"MemTotal: 4194304 kB\nMemAvailable: 2097152 kB\n", 4096, 2048},
		{"MemTotal: 4096 kB\n", 0, 0},
		{"MemTotal: 1024 kB\nMemAvailable: 2048 kB\n", 0, 0},
		{"MemTotal: nope kB\nMemAvailable: 1024 kB\n", 0, 0},
	} {
		total, available, err := parseMemory([]byte(tc.text))
		if tc.wantTotal == 0 {
			if err == nil {
				t.Errorf("accepted invalid memory information %q", tc.text)
			}
			continue
		}
		if err != nil || total != tc.wantTotal || available != tc.wantAvailable {
			t.Errorf("parseMemory(%q) = %d, %d, %v", tc.text, total, available, err)
		}
	}
}
