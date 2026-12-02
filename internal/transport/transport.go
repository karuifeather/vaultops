// Package transport implements hardened SSH and scoped mTLS agent clients
// for multi-host node inspection, bundle application, and safe removal.
package transport

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"vaultops.local/foundation/internal/inventory"
	"vaultops.local/foundation/internal/networkpolicy"
)

var safeDNSName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)

type NodeBundle struct {
	DeploymentName  string             `json:"deploymentName"`
	NodeID          string             `json:"nodeID"`
	Root            string             `json:"root"`
	Components      []string           `json:"components"`
	ComposeYAML     string             `json:"composeYAML,omitempty"`
	Caddyfile       string             `json:"caddyfile,omitempty"`
	OriginCaddyfile string             `json:"originCaddyfile,omitempty"`
	EnrollmentEnv   string             `json:"enrollmentEnv,omitempty"`
	MeshRules       string             `json:"meshRules,omitempty"`
	WireGuardConf   string             `json:"wireguardConf,omitempty"`
	WireGuardIface  string             `json:"wireguardIface,omitempty"`
	WireGuardCIDR   string             `json:"wireguardCIDR,omitempty"`
	Policy          networkpolicy.Spec `json:"policy"`
	Digest          [32]byte           `json:"digest"`
}

type NodeHealth struct {
	NodeID             string            `json:"nodeID"`
	Healthy            bool              `json:"healthy"`
	DiskFreeMiB        uint64            `json:"diskFreeMiB"`
	MemoryAvailableMiB uint64            `json:"memoryAvailableMiB"`
	Services           map[string]string `json:"services,omitempty"`
	MeshVerified       bool              `json:"meshVerified"`
	WireGuardUp        bool              `json:"wireguardUp"`
	ObservedAt         time.Time         `json:"observedAt"`
	Detail             string            `json:"detail,omitempty"`
}

type NodeClient interface {
	Inspect(ctx context.Context) (inventory.HostFacts, error)
	ApplyBundle(ctx context.Context, bundle NodeBundle) error
	Observe(ctx context.Context, deploymentName, root string) (NodeHealth, error)
	RemoveOwned(ctx context.Context, deploymentName, root string) error
}

func (b *NodeBundle) ComputeDigest() ([32]byte, error) {
	copyB := *b
	copyB.Digest = [32]byte{}
	raw, err := json.Marshal(copyB)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(raw), nil
}

func (b NodeBundle) Validate() error {
	if !safeDNSName.MatchString(b.DeploymentName) || strings.HasSuffix(b.DeploymentName, "-") {
		return errors.New("bundle deploymentName is invalid")
	}
	if !safeDNSName.MatchString(b.NodeID) || strings.HasSuffix(b.NodeID, "-") {
		return errors.New("bundle nodeID is invalid")
	}
	if !filepath.IsAbs(b.Root) || filepath.Clean(b.Root) != b.Root || b.Root == "/" || strings.ContainsAny(b.Root, "\x00\r\n") {
		return errors.New("bundle root must be a canonical absolute directory")
	}
	if b.Policy.Name != "" {
		if _, err := networkpolicy.New(b.Policy); err != nil {
			return err
		}
	}
	want, err := b.ComputeDigest()
	if err != nil {
		return err
	}
	if b.Digest != want {
		return errors.New("bundle digest mismatch")
	}
	return nil
}

func ValidatePrivateHost(addr string) (netip.Addr, error) {
	parsed, err := netip.ParseAddr(addr)
	if err != nil || !parsed.Is4() || !parsed.IsPrivate() || parsed.IsLoopback() {
		return netip.Addr{}, errors.New("node address must be a private IPv4")
	}
	return parsed, nil
}
