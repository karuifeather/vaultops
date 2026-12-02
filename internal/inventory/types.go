// Package inventory manages opt-in node discovery, trusted enrollment,
// capacity reservations, failure domains, placement, and safe node removal.
package inventory

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/deployment"
)

const (
	StatusEnrolled    = "enrolled"
	StatusDraining    = "draining"
	StatusDrained     = "drained"
	StatusRevoked     = "revoked"
	StatusUnreachable = "unreachable"

	AuthLocal      = "local"
	AuthSSH        = "ssh"
	AuthTokenAgent = "token+agent"

	inventoryFile = "inventory.json"
	maxStateBytes = 2 << 20
)

type HostFacts struct {
	Platform           string         `json:"platform"`
	Arch               string         `json:"arch"`
	OS                 string         `json:"os"`
	Kernel             string         `json:"kernel"`
	CPUs               int            `json:"cpus"`
	MemoryTotalMiB     uint64         `json:"memoryTotalMiB"`
	MemoryAvailableMiB uint64         `json:"memoryAvailableMiB"`
	DiskFreeMiB        uint64         `json:"diskFreeMiB"`
	DockerVersion      string         `json:"dockerVersion"`
	ComposeVersion     string         `json:"composeVersion"`
	WireGuardAvailable bool           `json:"wireguardAvailable"`
	NetworkCIDRs       []netip.Prefix `json:"networkCIDRs,omitempty"`
	ExistingWorkloads  []string       `json:"existingWorkloads,omitempty"`
}

type Capacity struct {
	AllocatableCPUs      int    `json:"allocatableCPUs"`
	AllocatableMemoryMiB uint64 `json:"allocatableMemoryMiB"`
	AllocatableDiskMiB   uint64 `json:"allocatableDiskMiB"`
	ReservedCPUs         int    `json:"reservedCPUs"`
	ReservedMemoryMiB    uint64 `json:"reservedMemoryMiB"`
	ReservedDiskMiB      uint64 `json:"reservedDiskMiB"`
}

type NodeRecord struct {
	ID                 string                `json:"id"`
	Address            string                `json:"address"`
	Local              bool                  `json:"local,omitempty"`
	Status             string                `json:"status"`
	AuthMethod         string                `json:"authMethod"`
	HostKeyFingerprint string                `json:"hostKeyFingerprint,omitempty"`
	AgentCertSerial    string                `json:"agentCertSerial,omitempty"`
	AgentEndpoint      string                `json:"agentEndpoint,omitempty"`
	EnrolledAt         time.Time             `json:"enrolledAt"`
	LastInspectedAt    time.Time             `json:"lastInspectedAt"`
	Facts              HostFacts             `json:"facts"`
	Capacity           Capacity              `json:"capacity"`
	OverlayIP          string                `json:"overlayIP,omitempty"`
	WireGuardPublicKey string                `json:"wireguardPublicKey,omitempty"`
	VLANAddress        string                `json:"vlanAddress,omitempty"`
	VLANInterface      string                `json:"vlanInterface,omitempty"`
	StorageClass       string                `json:"storageClass,omitempty"`
	WiredNetwork       *bool                 `json:"wiredNetwork,omitempty"`
	AlwaysOn           *bool                 `json:"alwaysOn,omitempty"`
	FailureDomain      *config.FailureDomain `json:"failureDomain,omitempty"`
}

type InventoryState struct {
	Nodes []NodeRecord `json:"nodes"`
}

type DiscoveryResult struct {
	Address            string `json:"address"`
	Port               int    `json:"port"`
	Reachable          bool   `json:"reachable"`
	HostKeyFingerprint string `json:"hostKeyFingerprint,omitempty"`
	Note               string `json:"note"`
}

func InventoryPath(root string) string {
	return filepath.Join(deployment.StateDir(root), inventoryFile)
}

func LoadInventory(root string) (InventoryState, error) {
	var st InventoryState
	data, err := readPrivateFile(InventoryPath(root))
	if os.IsNotExist(err) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return st, errors.New("inventory state is invalid")
	}
	return st, nil
}

func SaveInventory(root string, st InventoryState) error {
	if err := deployment.PrepareRoot(root); err != nil {
		return err
	}
	return writePrivateJSON(InventoryPath(root), st)
}

func (s InventoryState) Find(id string) (NodeRecord, int, bool) {
	for i, n := range s.Nodes {
		if n.ID == id {
			return n, i, true
		}
	}
	return NodeRecord{}, -1, false
}

func writePrivateJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".inv-*")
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

func readPrivateFile(path string) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > maxStateBytes {
		return nil, errors.New("inventory state file is unsafe")
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) {
		return nil, errors.New("inventory state file has wrong owner")
	}
	return io.ReadAll(f)
}
