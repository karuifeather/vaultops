package management

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"vaultops.local/foundation/internal/compose"
	"vaultops.local/foundation/internal/deployment"
)

// EnrollmentStatus summarizes whether a timed signup window is currently open.
type EnrollmentStatus struct {
	Active    bool       `json:"active"`
	ClientIP  string     `json:"clientIP,omitempty"`
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
}

// ClientSetupInfo provides non-secret connection details for guiding users to Bitwarden.
type ClientSetupInfo struct {
	Deployment     string           `json:"deployment"`
	Deployed       bool             `json:"deployed"`
	Hostname       string           `json:"hostname"`
	VaultURL       string           `json:"vaultURL"`
	LANAddress     string           `json:"lanAddress,omitempty"`
	RemoteEnabled  bool             `json:"remoteEnabled"`
	RemoteHostname string           `json:"remoteHostname,omitempty"`
	CAPresent      bool             `json:"caPresent"`
	CASHA256       string           `json:"caSHA256,omitempty"`
	CAExpiresAt    *time.Time       `json:"caExpiresAt,omitempty"`
	Enrollment     EnrollmentStatus `json:"enrollment"`
}

// ClientSetup reads safe deployment metadata, public CA fingerprint, and enrollment status.
func (s *Service) ClientSetup() ClientSetupInfo {
	info := ClientSetupInfo{
		Deployment: "vaultops",
		Hostname:   "home.home.arpa",
		VaultURL:   "https://home.home.arpa",
	}
	if cfg, err := s.readConfig(); err == nil {
		if cfg.Metadata.Name != "" {
			info.Deployment = cfg.Metadata.Name
		}
		info.Hostname = cfg.EffectiveHostname()
		info.VaultURL = "https://" + info.Hostname
		if cfg.Networking.LANAddress != nil {
			info.LANAddress = *cfg.Networking.LANAddress
		}
		info.RemoteEnabled = cfg.Networking.Remote.Enabled
		info.RemoteHostname = cfg.Networking.Remote.Hostname
	}
	if rec, err := deployment.Read(s.Root); err == nil {
		info.Deployed = rec.Phase == "applied"
		info.Deployment = rec.Name
		if info.LANAddress == "" && rec.Policy.LANAddress.IsValid() {
			info.LANAddress = rec.Policy.LANAddress.String()
		}
		if info.Hostname == "home.home.arpa" && rec.Name != "" {
			info.Hostname = compose.Hostname(rec.Name)
			info.VaultURL = "https://" + info.Hostname
		}
	}
	if _, cert, err := s.ReadLocalCACert(); err == nil && cert != nil {
		info.CAPresent = true
		sum := sha256.Sum256(cert.Raw)
		info.CASHA256 = formatFingerprint(sum[:])
		exp := cert.NotAfter.UTC()
		info.CAExpiresAt = &exp
	}
	info.Enrollment = s.readEnrollmentStatus()
	return info
}

// ReadLocalCACert reads only Caddy's public root CA certificate (never private keys).
func (s *Service) ReadLocalCACert() ([]byte, *x509.Certificate, error) {
	caPath := filepath.Join(s.Root, "caddy-data", "caddy", "pki", "authorities", "local", "root.crt")
	fd, err := syscall.Open(caPath, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), caPath)
	defer f.Close()
	stat, err := f.Stat()
	if err != nil || !stat.Mode().IsRegular() || stat.Size() > 64*1024 {
		return nil, nil, errors.New("local CA certificate file is missing or unsafe")
	}
	raw, err := os.ReadFile(caPath)
	if err != nil {
		return nil, nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, nil, errors.New("local CA file is not a valid PEM X.509 certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, errors.New("local CA certificate cannot be parsed")
	}
	return raw, cert, nil
}

func (s *Service) readEnrollmentStatus() EnrollmentStatus {
	path := filepath.Join(deployment.StateDir(s.Root), "enrollment.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		return EnrollmentStatus{}
	}
	var rec struct {
		Client  string    `json:"client"`
		Expires time.Time `json:"expires"`
	}
	if json.Unmarshal(raw, &rec) != nil || rec.Client == "" {
		return EnrollmentStatus{}
	}
	if s.Deps.Now().After(rec.Expires) {
		return EnrollmentStatus{}
	}
	exp := rec.Expires.UTC()
	return EnrollmentStatus{Active: true, ClientIP: rec.Client, ExpiresAt: &exp}
}

func formatFingerprint(sum []byte) string {
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}
