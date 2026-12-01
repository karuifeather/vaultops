package access

import (
	"context"
	"errors"
	"os"
	"testing"

	"vaultops.local/foundation/internal/deployment"
	"vaultops.local/foundation/internal/operations"
)

type fakeFence struct {
	open         bool
	failOpen     bool
	failClose    bool
	failVerifyCl bool
}

func (f *fakeFence) OpenRemote(context.Context) error {
	if f.failOpen {
		return errors.New("nft open failed")
	}
	f.open = true
	return nil
}
func (f *fakeFence) CloseRemote(context.Context) error {
	if f.failClose {
		return errors.New("nft close failed")
	}
	f.open = false
	return nil
}
func (f *fakeFence) VerifyRemoteClosed(context.Context) error {
	if f.failVerifyCl || f.open {
		return errors.New("fence not closed")
	}
	return nil
}
func (f *fakeFence) VerifyRemoteOpen(context.Context) error {
	if !f.open {
		return errors.New("fence not open")
	}
	return nil
}

type fakeConnector struct {
	running   bool
	failStart bool
}

func (c *fakeConnector) Start(context.Context) error {
	if c.failStart {
		return errors.New("tunnel start failed")
	}
	c.running = true
	return nil
}
func (c *fakeConnector) Stop(context.Context) error {
	c.running = false
	return nil
}
func (c *fakeConnector) Running(context.Context) (bool, error) { return c.running, nil }

type fakeProvider struct {
	reconcileErr error
	extState     string
	extErr       error
}

func (p fakeProvider) ReconcileEnable(context.Context) error { return p.reconcileErr }
func (p fakeProvider) VerifyExternal(context.Context, bool) (string, error) {
	return p.extState, p.extErr
}

func newTestManager(t *testing.T) (Manager, *fakeFence, *fakeConnector) {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := deployment.PrepareRoot(root); err != nil {
		t.Fatal(err)
	}
	fence := &fakeFence{}
	conn := &fakeConnector{}
	return Manager{
		Root: root, ConfigEnabled: true, ProviderName: "cloudflare", Hostname: "vault.example.com",
		Fence: fence, Connector: conn, CheckLocal: func(context.Context) error { return nil },
	}, fence, conn
}

func TestEnableDisableLockdownUnlockLifecycle(t *testing.T) {
	ctx := context.Background()
	m, fence, conn := newTestManager(t)
	m.Provider = fakeProvider{extState: ExternalVerified}

	rec, err := m.Enable(ctx)
	if err != nil || rec.State != StateEnabled || !fence.open || !conn.running {
		t.Fatalf("Enable failed: rec=%+v err=%v", rec, err)
	}

	// Provider API outage during Disable must still close origin fence cleanly.
	m.Provider = fakeProvider{extState: ExternalUnverified, extErr: errors.New("cloudflare timeout")}
	rec, err = m.Disable(ctx)
	if err != nil || rec.State != StateDisabled || fence.open || conn.running || rec.ExternalCheck != ExternalUnverified {
		t.Fatalf("Disable under outage failed: rec=%+v err=%v", rec, err)
	}

	// Lockdown overrides enable & boot reconciliation until explicit unlock.
	rec, err = m.Lockdown(ctx)
	if err != nil || rec.State != StateLockdown || fence.open || conn.running {
		t.Fatalf("Lockdown failed: rec=%+v err=%v", rec, err)
	}
	if _, err := m.Enable(ctx); err == nil {
		t.Fatal("Enable succeeded during Lockdown")
	}
	rec, err = m.ReconcileBoot(ctx)
	if err != nil || rec.State != StateLockdown || fence.open || conn.running {
		t.Fatalf("ReconcileBoot undid lockdown: rec=%+v err=%v", rec, err)
	}
	if _, err := m.Unlock(ctx, "wrong"); err == nil {
		t.Fatal("Unlock accepted wrong confirmation")
	}
	rec, err = m.Unlock(ctx, UnlockConfirmation)
	if err != nil || rec.State != StateDisabled || fence.open {
		t.Fatalf("Unlock failed: rec=%+v err=%v", rec, err)
	}

	entries, err := operations.ReadAudit(m.Root, 20)
	if err != nil || len(entries) < 4 {
		t.Fatalf("audit entries = %d, err = %v", len(entries), err)
	}
}

func TestFailClosedOnInterruptedTransitionAndEnableError(t *testing.T) {
	ctx := context.Background()
	m, fence, conn := newTestManager(t)
	m.Provider = fakeProvider{extState: ExternalFailed, extErr: errors.New("dns mismatch")}

	rec, err := m.Enable(ctx)
	if err == nil || rec.State != StateDegraded || fence.open || conn.running {
		t.Fatalf("Enable error did not fail closed: rec=%+v err=%v", rec, err)
	}

	// Simulate reboot during mid-transition Enabling state.
	fence.open = true
	conn.running = true
	if err := Write(m.Root, Record{
		State: StateEnabling, Desired: DesiredEnabled, Provider: "cloudflare", Hostname: "vault.example.com",
		OriginFence: FenceOpen, Connector: ConnectorRunning, ExternalCheck: ExternalUnverified, UpdatedAt: m.now(),
	}); err != nil {
		t.Fatal(err)
	}
	rec, err = m.ReconcileBoot(ctx)
	if err != nil || rec.State != StateDisabled || fence.open || conn.running {
		t.Fatalf("Interrupted Enabling did not fail closed on boot: rec=%+v err=%v", rec, err)
	}

	// Steady enabled survives boot reconciliation, and corrupt access.json fails closed.
	m.Provider = fakeProvider{extState: ExternalVerified}
	if _, err := m.Enable(ctx); err != nil {
		t.Fatal(err)
	}
	rec, err = m.ReconcileBoot(ctx)
	if err != nil || rec.State != StateEnabled || !fence.open || !conn.running {
		t.Fatalf("steady enabled boot reconcile failed: rec=%+v err=%v", rec, err)
	}
	if err := os.WriteFile(StatePath(m.Root), []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	rec, err = m.ReconcileBoot(ctx)
	if err != nil || rec.State != StateDegraded || fence.open || conn.running {
		t.Fatalf("corrupt state did not fail closed: rec=%+v err=%v", rec, err)
	}

	// Verify fence verify-closed failure sets Degraded.
	fence.failVerifyCl = true
	if rec, err := m.Disable(ctx); err == nil || rec.State != StateDegraded {
		t.Fatalf("expected degraded on fence verify failure, got rec=%+v err=%v", rec, err)
	}
	fence.failVerifyCl = false

	// Config disabled blocks Enable.
	m.ConfigEnabled = false
	if _, err := m.Enable(ctx); err == nil {
		t.Fatal("Enable succeeded with ConfigEnabled=false")
	}
	m.ConfigEnabled = true

	// Unlock outside lockdown fails; CheckLocal/Connector/Fence failures fail closed.
	_ = os.Remove(StatePath(m.Root))
	m.CheckLocal = func(context.Context) error { return errors.New("lan down") }
	if rec, err := m.Enable(ctx); err == nil || rec.State != StateDegraded {
		t.Fatalf("Enable with failing CheckLocal did not fail closed: rec=%+v err=%v", rec, err)
	}
	m.CheckLocal = func(context.Context) error { return nil }
	conn.failStart = true
	if rec, err := m.Enable(ctx); err == nil || rec.State != StateDegraded || fence.open {
		t.Fatalf("Enable with failing Connector did not fail closed: rec=%+v err=%v", rec, err)
	}
	conn.failStart = false
	fence.failOpen = true
	if rec, err := m.Enable(ctx); err == nil || rec.State != StateDegraded || conn.running {
		t.Fatalf("Enable with failing Fence.Open did not fail closed: rec=%+v err=%v", rec, err)
	}
	fence.failOpen = false
	if _, err := m.Unlock(ctx, UnlockConfirmation); err == nil {
		t.Fatal("Unlock succeeded outside lockdown")
	}

	// State validation checks.
	for _, mutate := range []func(*Record){
		func(r *Record) { r.State = "bogus" },
		func(r *Record) { r.Desired = "bogus" },
		func(r *Record) { r.OriginFence = "bogus" },
		func(r *Record) { r.Connector = "bogus" },
		func(r *Record) { r.ExternalCheck = "bogus" },
		func(r *Record) { r.State = StateLockdown; r.Desired = DesiredDisabled },
	} {
		r := DefaultRecord("cloudflare", "vault.example.com")
		mutate(&r)
		if err := r.Validate(); err == nil {
			t.Fatalf("accepted invalid access record: %+v", r)
		}
	}
}
