package observability

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"vaultops.local/foundation/internal/deployment"
)

const (
	SeverityInfo     = "info"
	SeverityWarning  = "warning"
	SeverityCritical = "critical"
	maxEventBytes    = 1 << 20
)

type Event struct {
	Timestamp   time.Time `json:"timestamp"`
	Severity    string    `json:"severity"`
	Category    string    `json:"category"`
	Summary     string    `json:"summary"`
	Detail      string    `json:"detail,omitempty"`
	OperationID string    `json:"operationID,omitempty"`
}

func EventsPath(root string) string {
	return filepath.Join(deployment.StateDir(root), "events.jsonl")
}

func CooldownPath(root string) string {
	return filepath.Join(deployment.StateDir(root), "alert-cooldown.json")
}

// RecordEvent appends a secret-redacted operational event to state/events.jsonl with bounded rotation.
func RecordEvent(root string, ev Event) error {
	if err := deployment.PrepareRoot(root); err != nil {
		return err
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	if ev.Severity == "" {
		ev.Severity = SeverityInfo
	}
	ev.Summary = RedactSingleLine(ev.Summary)
	ev.Detail = RedactSingleLine(ev.Detail)
	path := EventsPath(root)
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			return errors.New("events log file is unsafe")
		}
		if info.Size() >= maxEventBytes {
			_ = os.Rename(path, path+".1")
		}
	}
	line, err := json.Marshal(ev)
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

// ReadEvents reads up to limit most recent local operational events.
func ReadEvents(root string, limit int) ([]Event, error) {
	data, err := readPrivate(EventsPath(root), maxEventBytes*2)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var events []Event
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var ev Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			return nil, errors.New("events log contains malformed entry")
		}
		events = append(events, ev)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if limit > 0 && len(events) > limit {
		events = events[len(events)-limit:]
	}
	return events, nil
}

// AllowNotify enforces per-key notification cooldown and records the timestamp if allowed.
func AllowNotify(root, key string, cooldown time.Duration, now time.Time) bool {
	if cooldown <= 0 || key == "" {
		return true
	}
	state := map[string]time.Time{}
	path := CooldownPath(root)
	if raw, err := readPrivate(path, 64<<10); err == nil {
		_ = json.Unmarshal(raw, &state)
	}
	if last, ok := state[key]; ok && now.Sub(last) < cooldown {
		return false
	}
	state[key] = now.UTC()
	if len(state) > 64 {
		for k, t := range state {
			if now.Sub(t) >= cooldown {
				delete(state, k)
			}
		}
	}
	_ = writeAtomic(path, state)
	return true
}

func readPrivate(path string, maxSize int64) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > maxSize {
		return nil, errors.New("state file is unsafe")
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) {
		return nil, errors.New("state file has wrong owner")
	}
	return io.ReadAll(f)
}

func writeAtomic(path string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".obs-*")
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
