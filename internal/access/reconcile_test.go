package access

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type runningErrorConnector struct{}

func (runningErrorConnector) Start(context.Context) error { return nil }
func (runningErrorConnector) Stop(context.Context) error  { return nil }
func (runningErrorConnector) Running(context.Context) (bool, error) {
	return false, errors.New("docker unavailable")
}

func TestReconcileBootFailureAndStateValidation(t *testing.T) {
	ctx := context.Background()
	m, fence, conn := newTestManager(t)
	fixedNow := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	m.Now = func() time.Time { return fixedNow }

	// Steady enabled state fails closed if opening fence or starting connector fails on boot.
	if err := Write(m.Root, Record{
		State: StateEnabled, Desired: DesiredEnabled, Provider: "cloudflare", Hostname: "vault.example.com",
		OriginFence: FenceOpen, Connector: ConnectorRunning, ExternalCheck: ExternalVerified, UpdatedAt: fixedNow,
	}); err != nil {
		t.Fatal(err)
	}
	fence.failOpen = true
	rec, err := m.ReconcileBoot(ctx)
	if err == nil || rec.State != StateDegraded || fence.open || conn.running {
		t.Fatalf("ReconcileBoot with fence.OpenRemote failure did not fail closed: rec=%+v err=%v", rec, err)
	}
	fence.failOpen = false

	// Degraded state with DesiredEnabled recovers when fence and connector succeed;
	// Degraded state with DesiredDisabled remains degraded and closed.
	rec, err = m.ReconcileBoot(ctx)
	if err != nil || rec.State != StateEnabled || !fence.open || !conn.running {
		t.Fatalf("ReconcileBoot recovery from degraded failed: rec=%+v err=%v", rec, err)
	}
	if err := Write(m.Root, Record{
		State: StateDegraded, Desired: DesiredDisabled, Provider: "cloudflare", Hostname: "vault.example.com",
		OriginFence: FenceClosed, Connector: ConnectorStopped, ExternalCheck: ExternalUnverified, UpdatedAt: fixedNow,
	}); err != nil {
		t.Fatal(err)
	}
	rec, err = m.ReconcileBoot(ctx)
	if err != nil || rec.State != StateDegraded || fence.open || conn.running {
		t.Fatalf("ReconcileBoot on degraded+disabled state = %+v, %v", rec, err)
	}

	// Steady enabled fails closed if connector fails to start.
	if err := Write(m.Root, Record{
		State: StateEnabled, Desired: DesiredEnabled, Provider: "cloudflare", Hostname: "vault.example.com",
		OriginFence: FenceOpen, Connector: ConnectorRunning, ExternalCheck: ExternalVerified, UpdatedAt: fixedNow,
	}); err != nil {
		t.Fatal(err)
	}
	conn.failStart = true
	rec, err = m.ReconcileBoot(ctx)
	if err == nil || rec.State != StateDegraded || fence.open {
		t.Fatalf("ReconcileBoot with connector.Start failure did not fail closed: rec=%+v err=%v", rec, err)
	}
	conn.failStart = false

	// Steady enabled fails closed if initial CloseRemote fails.
	if err := Write(m.Root, Record{
		State: StateEnabled, Desired: DesiredEnabled, Provider: "cloudflare", Hostname: "vault.example.com",
		OriginFence: FenceOpen, Connector: ConnectorRunning, ExternalCheck: ExternalVerified, UpdatedAt: fixedNow,
	}); err != nil {
		t.Fatal(err)
	}
	fence.failClose = true
	rec, err = m.ReconcileBoot(ctx)
	if err == nil || rec.State != StateDegraded {
		t.Fatalf("ReconcileBoot with fence.CloseRemote failure = %+v, %v", rec, err)
	}
	fence.failClose = false

	// Disable during Lockdown preserves Lockdown and never downgrades to Disabled.
	if _, err := m.Lockdown(ctx); err != nil {
		t.Fatal(err)
	}
	rec, err = m.Disable(ctx)
	if err != nil || rec.State != StateLockdown || rec.Desired != DesiredLockdown {
		t.Fatalf("Disable overrode Lockdown: rec=%+v err=%v", rec, err)
	}
	// Unlock fails closed if fence verification fails.
	fence.failVerifyCl = true
	if rec, err := m.Unlock(ctx, UnlockConfirmation); err == nil || rec.State != StateLockdown {
		t.Fatalf("Unlock succeeded with failing fence verification: rec=%+v err=%v", rec, err)
	}
	fence.failVerifyCl = false
	if _, err := m.Unlock(ctx, UnlockConfirmation); err != nil {
		t.Fatal(err)
	}

	// Running() error marks connector unknown and surfaces error.
	m.Connector = runningErrorConnector{}
	if rec, err := m.Disable(ctx); err == nil || rec.Connector != ConnectorUnknown || rec.State != StateDegraded {
		t.Fatalf("expected ConnectorUnknown on Running error, got rec=%+v err=%v", rec, err)
	}

	// Read rejects unsafe permissions, unknown fields, trailing data, and symlinks.
	p := StatePath(m.Root)
	_ = os.Chmod(p, 0644)
	if _, err := Read(m.Root); err == nil {
		t.Fatal("Read accepted 0644 access.json")
	}
	_ = os.WriteFile(p, []byte(`{"state":"disabled","desired":"disabled","originFence":"closed","connector":"stopped","externalCheck":"unverified","extra":1}`), 0600)
	if _, err := Read(m.Root); err == nil {
		t.Fatal("Read accepted unknown field")
	}
	_ = os.WriteFile(p, []byte(`{"state":"disabled","desired":"disabled","originFence":"closed","connector":"stopped","externalCheck":"unverified"} {}`), 0600)
	if _, err := Read(m.Root); err == nil {
		t.Fatal("Read accepted trailing JSON")
	}
	_ = os.Remove(p)
	_ = os.Symlink(filepath.Join(m.Root, "missing"), p)
	if _, err := Read(m.Root); err == nil {
		t.Fatal("Read followed symlink")
	}
}
