// Package access implements the durable fail-closed remote access state machine.
package access

import (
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
	StateDisabled  = "disabled"
	StateEnabling  = "enabling"
	StateEnabled   = "enabled"
	StateDisabling = "disabling"
	StateDegraded  = "degraded"
	StateLockdown  = "lockdown"

	DesiredDisabled = "disabled"
	DesiredEnabled  = "enabled"
	DesiredLockdown = "lockdown"

	FenceClosed  = "closed"
	FenceOpen    = "open"
	FenceUnknown = "unknown"

	ConnectorStopped = "stopped"
	ConnectorRunning = "running"
	ConnectorUnknown = "unknown"

	ExternalVerified   = "verified"
	ExternalFailed     = "failed"
	ExternalUnverified = "unverified"

	UnlockConfirmation = "unlock-remote-access"
)

type Record struct {
	State         string    `json:"state"`
	Desired       string    `json:"desired"`
	Provider      string    `json:"provider,omitempty"`
	Hostname      string    `json:"hostname,omitempty"`
	OriginFence   string    `json:"originFence"`
	Connector     string    `json:"connector"`
	ExternalCheck string    `json:"externalCheck"`
	OperationID   string    `json:"operationID,omitempty"`
	UpdatedAt     time.Time `json:"updatedAt"`
	Reason        string    `json:"reason,omitempty"`
}

func DefaultRecord(provider, hostname string) Record {
	return Record{
		State:         StateDisabled,
		Desired:       DesiredDisabled,
		Provider:      provider,
		Hostname:      hostname,
		OriginFence:   FenceClosed,
		Connector:     ConnectorStopped,
		ExternalCheck: ExternalUnverified,
		UpdatedAt:     time.Now().UTC(),
	}
}

func (r Record) Validate() error {
	switch r.State {
	case StateDisabled, StateEnabling, StateEnabled, StateDisabling, StateDegraded, StateLockdown:
	default:
		return errors.New("access state is invalid")
	}
	switch r.Desired {
	case DesiredDisabled, DesiredEnabled, DesiredLockdown:
	default:
		return errors.New("access desired state is invalid")
	}
	switch r.OriginFence {
	case FenceClosed, FenceOpen, FenceUnknown:
	default:
		return errors.New("origin fence state is invalid")
	}
	switch r.Connector {
	case ConnectorStopped, ConnectorRunning, ConnectorUnknown:
	default:
		return errors.New("connector state is invalid")
	}
	switch r.ExternalCheck {
	case ExternalVerified, ExternalFailed, ExternalUnverified:
	default:
		return errors.New("external check state is invalid")
	}
	if r.State == StateLockdown && r.Desired != DesiredLockdown {
		return errors.New("lockdown state requires lockdown desired intent")
	}
	return nil
}

func StatePath(root string) string {
	return filepath.Join(deployment.StateDir(root), "access.json")
}

func Read(root string) (Record, error) {
	var r Record
	fd, err := syscall.Open(StatePath(root), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return r, err
	}
	f := os.NewFile(uintptr(fd), StatePath(root))
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 1<<20 {
		return r, errors.New("access state file is unsafe")
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) {
		return r, errors.New("access state file has wrong owner")
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return r, err
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return r, errors.New("access state file is invalid")
	}
	if _, err := dec.Token(); err != io.EOF {
		return r, errors.New("access state file has trailing data")
	}
	return r, r.Validate()
}

func Write(root string, r Record) error {
	if err := r.Validate(); err != nil {
		return err
	}
	if err := deployment.PrepareRoot(root); err != nil {
		return err
	}
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(deployment.StateDir(root), ".access-*")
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
	if err := os.Rename(tmp.Name(), StatePath(root)); err != nil {
		return err
	}
	dir, err := os.Open(deployment.StateDir(root))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func EnsureInitialized(root, provider, hostname string) (Record, error) {
	rec, err := Read(root)
	if err == nil {
		return rec, nil
	}
	if !os.IsNotExist(err) {
		return rec, err
	}
	rec = DefaultRecord(provider, hostname)
	return rec, Write(root, rec)
}
