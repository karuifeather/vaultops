// Package operations tracks durable operation state and sanitized audit logs.
package operations

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"vaultops.local/foundation/internal/deployment"
)

const (
	StatusRunning   = "running"
	StatusSucceeded = "succeeded"
	StatusFailed    = "failed"
	maxAuditBytes   = 1 << 20
)

type Operation struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	Stage     string    `json:"stage"`
	Status    string    `json:"status"`
	StartedAt time.Time `json:"startedAt"`
	UpdatedAt time.Time `json:"updatedAt"`
	Error     string    `json:"error,omitempty"`
}

type AuditEntry struct {
	Timestamp      time.Time `json:"timestamp"`
	OperationID    string    `json:"operationID"`
	Actor          string    `json:"actor"`
	Action         string    `json:"action"`
	Result         string    `json:"result"`
	DurationMS     int64     `json:"durationMS"`
	EffectiveState string    `json:"effectiveState,omitempty"`
	Detail         string    `json:"detail,omitempty"`
}

var secretHint = regexp.MustCompile(`(?i)(token|password|secret|key|authorization|bearer)[=:\s]+\S+`)

func StatePath(root string) string { return filepath.Join(deployment.StateDir(root), "operation.json") }
func AuditPath(root string) string { return filepath.Join(deployment.StateDir(root), "audit.jsonl") }

// Begin starts a durable operation record. Callers should hold deployment.AcquireLock.
// If a previous operation remained running (crash recovery), it is finalized as interrupted
// and logged before starting the new operation.
func Begin(root, kind, stage string) (Operation, error) {
	if err := deployment.PrepareRoot(root); err != nil {
		return Operation{}, err
	}
	if prev, err := ReadCurrent(root); err == nil && prev.Status == StatusRunning {
		prev.Status = StatusFailed
		prev.Error = "previous operation interrupted before completion"
		prev.UpdatedAt = time.Now().UTC()
		_ = writeAtomic(StatePath(root), prev)
		_ = AppendAudit(root, AuditEntry{
			Timestamp:   prev.UpdatedAt,
			OperationID: prev.ID,
			Actor:       currentActor(),
			Action:      prev.Kind,
			Result:      StatusFailed,
			DurationMS:  prev.UpdatedAt.Sub(prev.StartedAt).Milliseconds(),
			Detail:      prev.Error,
		})
	}
	now := time.Now().UTC()
	op := Operation{
		ID:        newID(now),
		Kind:      kind,
		Stage:     stage,
		Status:    StatusRunning,
		StartedAt: now,
		UpdatedAt: now,
	}
	if err := writeAtomic(StatePath(root), op); err != nil {
		return Operation{}, err
	}
	return op, nil
}

func Advance(root string, op Operation, stage string) (Operation, error) {
	op.Stage = stage
	op.UpdatedAt = time.Now().UTC()
	return op, writeAtomic(StatePath(root), op)
}

func Finish(root string, op Operation, effectiveState string, opErr error) error {
	now := time.Now().UTC()
	op.UpdatedAt = now
	if opErr != nil {
		op.Status = StatusFailed
		op.Error = Sanitize(opErr.Error())
	} else {
		op.Status = StatusSucceeded
		op.Stage = "complete"
		op.Error = ""
	}
	if err := writeAtomic(StatePath(root), op); err != nil {
		return err
	}
	return AppendAudit(root, AuditEntry{
		Timestamp:      now,
		OperationID:    op.ID,
		Actor:          currentActor(),
		Action:         op.Kind,
		Result:         op.Status,
		DurationMS:     now.Sub(op.StartedAt).Milliseconds(),
		EffectiveState: effectiveState,
		Detail:         op.Error,
	})
}

func ReadCurrent(root string) (Operation, error) {
	var op Operation
	data, err := readPrivate(StatePath(root))
	if err != nil {
		return op, err
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&op); err != nil {
		return op, errors.New("operation state is invalid")
	}
	return op, nil
}

func AppendAudit(root string, entry AuditEntry) error {
	if err := deployment.PrepareRoot(root); err != nil {
		return err
	}
	entry.Detail = Sanitize(entry.Detail)
	if entry.Actor == "" {
		entry.Actor = currentActor()
	}
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	}
	path := AuditPath(root)
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			return errors.New("audit log file is unsafe")
		}
		if info.Size() >= maxAuditBytes {
			_ = os.Rename(path, path+".1")
		}
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(line); err != nil {
		return err
	}
	return f.Sync()
}

func ReadAudit(root string, limit int) ([]AuditEntry, error) {
	data, err := readPrivate(AuditPath(root))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var entries []AuditEntry
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var e AuditEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return nil, errors.New("audit log contains malformed entry")
		}
		entries = append(entries, e)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if limit > 0 && len(entries) > limit {
		entries = entries[len(entries)-limit:]
	}
	return entries, nil
}

// Sanitize strips newlines and redacts potential credential substrings before persistence.
func Sanitize(msg string) string {
	msg = strings.NewReplacer("\r", " ", "\n", " ").Replace(strings.TrimSpace(msg))
	msg = secretHint.ReplaceAllString(msg, "$1=[REDACTED]")
	if len(msg) > 512 {
		return msg[:512]
	}
	return msg
}

func newID(now time.Time) string {
	var buf [4]byte
	_, _ = rand.Read(buf[:])
	return fmt.Sprintf("%s-%s", now.UTC().Format("20060102T150405Z"), hex.EncodeToString(buf[:]))
}

func currentActor() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return fmt.Sprintf("uid:%d", os.Geteuid())
}

func writeAtomic(path string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".op-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func readPrivate(path string) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > maxAuditBytes*2 {
		return nil, errors.New("state file is unsafe")
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) {
		return nil, errors.New("state file has wrong owner")
	}
	return io.ReadAll(f)
}
