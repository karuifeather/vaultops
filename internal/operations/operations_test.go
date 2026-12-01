package operations

import (
	"errors"
	"os"
	"strings"
	"testing"

	"vaultops.local/foundation/internal/deployment"
)

func TestOperationLifecycleAndAudit(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := deployment.PrepareRoot(root); err != nil {
		t.Fatal(err)
	}

	op, err := Begin(root, "access-enable", "fencing")
	if err != nil {
		t.Fatal(err)
	}
	if op.Status != StatusRunning || op.ID == "" {
		t.Fatalf("unexpected begin operation: %+v", op)
	}
	op, err = Advance(root, op, "connector")
	if err != nil {
		t.Fatal(err)
	}
	if op.Stage != "connector" {
		t.Fatalf("stage = %q, want connector", op.Stage)
	}
	if err := Finish(root, op, "enabled", nil); err != nil {
		t.Fatal(err)
	}
	cur, err := ReadCurrent(root)
	if err != nil || cur.Status != StatusSucceeded {
		t.Fatalf("ReadCurrent = %+v, %v", cur, err)
	}

	// Simulate crashed running operation followed by new Begin.
	op2, err := Begin(root, "access-enable", "verify")
	if err != nil {
		t.Fatal(err)
	}
	op3, err := Begin(root, "access-disable", "fencing")
	if err != nil {
		t.Fatal(err)
	}
	if err := Finish(root, op3, "disabled", errors.New("api unreachable token=canary-secret-123")); err != nil {
		t.Fatal(err)
	}

	entries, err := ReadAudit(root, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("audit entries = %d, want 3", len(entries))
	}
	if entries[1].OperationID != op2.ID || entries[1].Result != StatusFailed {
		t.Fatalf("crashed operation not audited as failed: %+v", entries[1])
	}
	if strings.Contains(entries[2].Detail, "canary-secret-123") {
		t.Fatalf("secret leaked in audit log: %s", entries[2].Detail)
	}
	if !strings.Contains(entries[2].Detail, "[REDACTED]") {
		t.Fatalf("expected redaction marker in %q", entries[2].Detail)
	}

	// Empty root returns nil audit entries; loose permissions or malformed JSONL are rejected.
	emptyRoot := t.TempDir()
	_ = os.Chmod(emptyRoot, 0700)
	_ = deployment.PrepareRoot(emptyRoot)
	if got, err := ReadAudit(emptyRoot, 5); err != nil || len(got) != 0 {
		t.Fatalf("ReadAudit empty = %v, %v", got, err)
	}
	if err := os.Chmod(AuditPath(root), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadAudit(root, 5); err == nil {
		t.Fatal("ReadAudit accepted world-readable audit log")
	}
	if err := AppendAudit(root, AuditEntry{Action: "x"}); err == nil {
		t.Fatal("AppendAudit wrote to world-readable audit log")
	}
	_ = os.Chmod(AuditPath(root), 0600)
	_ = os.WriteFile(AuditPath(root), []byte("{malformed\n"), 0600)
	if _, err := ReadAudit(root, 5); err == nil {
		t.Fatal("ReadAudit accepted malformed JSONL")
	}
}
