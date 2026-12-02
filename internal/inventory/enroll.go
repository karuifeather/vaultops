package inventory

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"vaultops.local/foundation/internal/config"
)

// VerifySSHHostKey enforces pinned known_hosts and SHA-256 fingerprint verification.
func VerifySSHHostKey(ctx context.Context, knownHostsPath, address string, port int, expectedFingerprint string, run Runner) error {
	if err := ensureNoSymlinkFile(knownHostsPath); err != nil {
		return fmt.Errorf("unsafe ssh known_hosts file: %w", err)
	}
	if expectedFingerprint == "" {
		return errors.New("ssh hostKeyFingerprint is required; refusing unverified host key")
	}
	target := address
	if port > 0 && port != 22 {
		target = fmt.Sprintf("[%s]:%d", address, port)
	}
	entry, err := run(ctx, "ssh-keygen", "-F", target, "-f", knownHostsPath)
	if err != nil || len(strings.TrimSpace(string(entry))) == 0 {
		return fmt.Errorf("unknown SSH host key for %s in %s", target, knownHostsPath)
	}
	tmp, err := os.CreateTemp("", ".vops-kh-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(entry); err != nil {
		_ = tmp.Close()
		return err
	}
	_ = tmp.Close()
	fpOut, err := run(ctx, "ssh-keygen", "-lf", tmp.Name())
	if err != nil {
		return errors.New("cannot verify pinned SSH host key fingerprint")
	}
	for _, line := range strings.Split(string(fpOut), "\n") {
		for _, field := range strings.Fields(line) {
			if field == expectedFingerprint {
				return nil
			}
		}
	}
	return fmt.Errorf("SSH host key fingerprint mismatch for %s", target)
}

// EnrollNode records an inspected, capacity-validated node into state/inventory.json.
func EnrollNode(root string, spec config.NodeConfig, facts HostFacts, authMethod, certSerial string, now time.Time) (NodeRecord, error) {
	if spec.ID == "" || spec.Address == "" {
		return NodeRecord{}, errors.New("node id and address are required")
	}
	revoked, err := IsRevoked(root, spec.ID, certSerial)
	if err != nil {
		return NodeRecord{}, err
	}
	if revoked {
		return NodeRecord{}, fmt.Errorf("node %q or its credential is revoked", spec.ID)
	}
	cap, err := ComputeCapacity(facts, spec)
	if err != nil {
		return NodeRecord{}, err
	}
	st, err := LoadInventory(root)
	if err != nil {
		return NodeRecord{}, err
	}
	rec := NodeRecord{
		ID:              spec.ID,
		Address:         spec.Address,
		Local:           spec.Local,
		Status:          StatusEnrolled,
		AuthMethod:      authMethod,
		AgentCertSerial: certSerial,
		EnrolledAt:      now.UTC(),
		LastInspectedAt: now.UTC(),
		Facts:           facts,
		Capacity:        cap,
		VLANAddress:     spec.VLANAddress,
		VLANInterface:   spec.VLANInterface,
		StorageClass:    spec.StorageClass,
		WiredNetwork:    spec.WiredNetwork,
		AlwaysOn:        spec.AlwaysOn,
		FailureDomain:   spec.FailureDomain,
	}
	if spec.SSH != nil {
		rec.HostKeyFingerprint = spec.SSH.HostKeyFingerprint
	}
	if spec.Agent != nil {
		rec.AgentEndpoint = spec.Agent.Endpoint
	}
	if existing, idx, ok := st.Find(spec.ID); ok {
		rec.EnrolledAt = existing.EnrolledAt
		rec.OverlayIP = existing.OverlayIP
		rec.WireGuardPublicKey = existing.WireGuardPublicKey
		st.Nodes[idx] = rec
	} else {
		st.Nodes = append(st.Nodes, rec)
	}
	if err := SaveInventory(root, st); err != nil {
		return NodeRecord{}, err
	}
	return rec, nil
}

// ParseNodeAddr parses a node's LAN IPv4 address for SAN binding.
func ParseNodeAddr(addr string) (netip.Addr, error) {
	parsed, err := netip.ParseAddr(addr)
	if err != nil || !parsed.Is4() {
		return netip.Addr{}, errors.New("invalid IPv4 node address")
	}
	return parsed, nil
}
