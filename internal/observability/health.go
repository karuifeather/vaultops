package observability

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

type CertStatus struct {
	State      string     `json:"state"`
	ExpiresAt  *time.Time `json:"expiresAt,omitempty"`
	RemainingH int64      `json:"remainingHours,omitempty"`
}

// CheckDiskSpace checks available space on path's filesystem against minFreeMiB.
func CheckDiskSpace(path string, minFreeMiB uint64) (uint64, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return 0, errors.New("cannot inspect filesystem capacity")
	}
	freeMiB := stat.Bavail * uint64(stat.Bsize) / (1 << 20)
	if minFreeMiB > 0 && freeMiB < minFreeMiB {
		return freeMiB, fmt.Errorf("low disk space: %d MiB free, require at least %d MiB", freeMiB, minFreeMiB)
	}
	return freeMiB, nil
}

// CheckLocalCA inspects Caddy's local root CA certificate for presence and upcoming expiration.
func CheckLocalCA(root string, warnBefore time.Duration, now time.Time) (CertStatus, error) {
	caPath := filepath.Join(root, "caddy-data", "caddy", "pki", "authorities", "local", "root.crt")
	raw, err := os.ReadFile(caPath)
	if err != nil {
		if os.IsNotExist(err) {
			return CertStatus{State: "missing"}, errors.New("local CA certificate missing")
		}
		return CertStatus{State: "unknown"}, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return CertStatus{State: "invalid"}, errors.New("local CA certificate PEM is invalid")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return CertStatus{State: "invalid"}, errors.New("local CA certificate is malformed")
	}
	exp := cert.NotAfter.UTC()
	rem := exp.Sub(now.UTC())
	status := CertStatus{State: "valid", ExpiresAt: &exp, RemainingH: int64(rem.Hours())}
	if !now.UTC().Before(exp) {
		status.State = "expired"
		return status, errors.New("local CA certificate has expired")
	}
	if warnBefore > 0 && rem < warnBefore {
		status.State = "expiring-soon"
		return status, fmt.Errorf("local CA certificate expires in %d hours", status.RemainingH)
	}
	return status, nil
}
