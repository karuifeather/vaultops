package networkpolicy

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

type fakeNFT struct {
	p       Policy
	present bool
	drift   bool
	fail    string
	changes []string
}

func (f *fakeNFT) run(_ context.Context, input []byte, args ...string) ([]byte, error) {
	command := strings.Join(args, " ")
	if command == f.fail {
		return nil, errors.New("injected failure")
	}
	switch command {
	case "nft -j list tables":
		items := []any{map[string]any{"metainfo": map[string]any{}}}
		if f.present {
			items = append(items, map[string]any{"table": map[string]any{"family": "inet", "name": f.p.Table}})
		}
		return json.Marshal(map[string]any{"nftables": items})
	case "nft -c -f -":
		if string(input) != f.p.Rules() {
			return nil, errors.New("unexpected policy")
		}
		return nil, nil
	case "nft -f -":
		f.changes = append(f.changes, string(input))
		if strings.HasPrefix(string(input), "add table inet ") {
			f.present = true
		} else if string(input) == "delete table inet "+f.p.Table+"\n" {
			f.present = false
		} else {
			return nil, errors.New("unexpected mutation")
		}
		return nil, nil
	case "nft -j -a list table inet " + f.p.Table:
		if !f.present {
			return nil, errors.New("absent")
		}
		return f.snapshot(), nil
	default:
		return nil, errors.New("unexpected nft command")
	}
}

func (f *fakeNFT) snapshot() []byte {
	items := []any{map[string]any{"metainfo": map[string]any{"version": "1"}},
		map[string]any{"table": map[string]any{"family": "inet", "name": f.p.Table, "handle": 1}}}
	for _, name := range []string{"forward", "input", "output"} {
		priority := 0
		if name == "forward" {
			priority = -150
		}
		items = append(items, map[string]any{"chain": map[string]any{
			"family": "inet", "table": f.p.Table, "name": name, "type": "filter",
			"hook": name, "prio": priority, "policy": "accept", "handle": 2,
		}})
	}
	for i := 0; i < 12; i++ {
		chain := "forward"
		if i >= 9 {
			chain = "output"
		} else if i >= 6 {
			chain = "input"
		}
		expression := "expected"
		if f.drift && i == 0 {
			expression = "changed"
		}
		items = append(items, map[string]any{"rule": map[string]any{
			"family": "inet", "table": f.p.Table, "chain": chain,
			"comment": "vaultops:" + f.p.Spec.Name + ":v1", "expr": expression, "handle": i + 3,
		}})
	}
	data, _ := json.Marshal(map[string]any{"nftables": items})
	return data
}

func TestInstallVerifyDriftAndScopedRollback(t *testing.T) {
	p, err := New(fixture())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	fake := &fakeNFT{p: p}
	ctx := context.Background()
	if err := Install(ctx, p, dir, fake.run); err != nil {
		t.Fatal(err)
	}
	if len(fake.changes) != 1 || !strings.HasPrefix(fake.changes[0], "add table inet "+p.Table) {
		t.Fatalf("unexpected mutations: %q", fake.changes)
	}
	if err := Verify(ctx, p, dir, fake.run); err != nil {
		t.Fatal(err)
	}
	fake.present = false
	if err := Restore(ctx, p, dir, fake.run); err != nil {
		t.Fatal(err)
	}
	if len(fake.changes) != 2 {
		t.Fatalf("boot restoration did not reload only the owned table: %q", fake.changes)
	}
	if err := Verify(ctx, p, dir, fake.run); err != nil {
		t.Fatal(err)
	}
	if err := Install(ctx, p, dir, fake.run); err == nil {
		t.Fatal("install overwrote existing state")
	}
	if err := Rollback(ctx, p, dir, fake.run, nil); err == nil {
		t.Fatal("rollback without workload check succeeded")
	}
	fake.drift = true
	if err := Verify(ctx, p, dir, fake.run); err == nil {
		t.Fatal("changed nft expression went undetected")
	}
	if err := Rollback(ctx, p, dir, fake.run, func(context.Context) error { return nil }); err == nil {
		t.Fatal("rollback removed a drifted table")
	}
	fake.drift = false
	if err := Rollback(ctx, p, dir, fake.run, func(context.Context) error { return errors.New("container remains") }); err == nil {
		t.Fatal("rollback ignored an active workload")
	}
	if err := Rollback(ctx, p, dir, fake.run, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if fake.present || len(fake.changes) != 3 || fake.changes[2] != "delete table inet "+p.Table+"\n" {
		t.Fatalf("rollback touched unexpected resources: %q", fake.changes)
	}
}

func TestFailedInstallRetainsPendingState(t *testing.T) {
	p, err := New(fixture())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	fake := &fakeNFT{p: p, fail: "nft -c -f -"}
	if err := Install(context.Background(), p, dir, fake.run); err == nil {
		t.Fatal("invalid policy installed")
	}
	info, err := os.Stat(statePath(dir, p))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("pending marker missing or unsafe: %v, %v", info, err)
	}
	if err := Verify(context.Background(), p, dir, fake.run); err == nil {
		t.Fatal("pending policy reported verified")
	}
	if len(fake.changes) != 0 {
		t.Fatal("validation failure mutated nftables")
	}

	// Existing table without state is refused; Restore verifies existing table and fails on drift.
	fake2 := &fakeNFT{p: p, present: true}
	dir2 := t.TempDir()
	_ = os.Chmod(dir2, 0700)
	if err := Install(context.Background(), p, dir2, fake2.run); err == nil {
		t.Fatal("Install overwrote existing conflicting table")
	}
	fake3 := &fakeNFT{p: p}
	dir3 := t.TempDir()
	_ = os.Chmod(dir3, 0700)
	if err := Install(context.Background(), p, dir3, fake3.run); err != nil {
		t.Fatal(err)
	}
	if err := Restore(context.Background(), p, dir3, fake3.run); err != nil {
		t.Fatalf("Restore on present matching table failed: %v", err)
	}
	fake3.present = false
	fake3.fail = "nft -c -f -"
	if err := Restore(context.Background(), p, dir3, fake3.run); err == nil {
		t.Fatal("Restore succeeded when validation failed")
	}
	fake3.fail = "nft -f -"
	if err := Restore(context.Background(), p, dir3, fake3.run); err == nil {
		t.Fatal("Restore succeeded when transaction failed")
	}

	// observe rejects missing chains, wrong comment marker, and non-0700 policy dir.
	badObs := func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		if strings.Join(args, " ") == "nft -j -a list table inet "+p.Table {
			return []byte(`{"nftables":[{"table":{"family":"inet","name":"` + p.Table + `"}}]}`), nil
		}
		return fake3.run(context.Background(), nil, args...)
	}
	if err := Verify(context.Background(), p, dir3, badObs); err == nil {
		t.Fatal("Verify accepted incomplete nft table")
	}
	_ = os.Chmod(dir3, 0755)
	if err := Verify(context.Background(), p, dir3, fake3.run); err == nil {
		t.Fatal("Verify accepted loose policy dir permissions")
	}
	_ = os.Chmod(dir3, 0700)

	// Invalid table inventory JSON and wrong chain priority are rejected.
	if err := Install(context.Background(), p, t.TempDir(), func(context.Context, []byte, ...string) ([]byte, error) {
		return []byte("not-json"), nil
	}); err == nil {
		t.Fatal("Install accepted invalid table inventory JSON")
	}
	badPrio := func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		if strings.Join(args, " ") == "nft -j -a list table inet "+p.Table {
			raw := fake3.snapshot()
			return []byte(strings.ReplaceAll(string(raw), `"prio":-150`, `"prio":0`)), nil
		}
		return fake3.run(context.Background(), nil, args...)
	}
	if err := Verify(context.Background(), p, dir3, badPrio); err == nil {
		t.Fatal("Verify accepted wrong forward chain priority")
	}
}
