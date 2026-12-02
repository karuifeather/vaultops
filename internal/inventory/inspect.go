package inventory

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/preflight"
)

type Runner func(context.Context, ...string) ([]byte, error)
type TCPProber func(ctx context.Context, addr string) error

func DefaultTCPProbe(ctx context.Context, addr string) error {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return conn.Close()
}

// Discover performs opt-in probing of explicitly listed private IPv4 targets.
// Discovery never trusts host keys or enrolls nodes automatically.
func Discover(ctx context.Context, targets []string, port int, probe TCPProber, run Runner) ([]DiscoveryResult, error) {
	if len(targets) == 0 {
		return nil, errors.New("opt-in discovery requires explicit target IPv4 addresses")
	}
	if len(targets) > 32 {
		return nil, errors.New("discovery target list exceeds maximum of 32 addresses")
	}
	if port <= 0 || port > 65535 {
		port = 22
	}
	if probe == nil {
		probe = DefaultTCPProbe
	}
	results := make([]DiscoveryResult, 0, len(targets))
	for _, raw := range targets {
		addr, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil || !addr.Is4() || !addr.IsPrivate() || addr.IsLoopback() {
			return nil, fmt.Errorf("discovery target %q must be a private LAN IPv4 address", raw)
		}
		res := DiscoveryResult{Address: addr.String(), Port: port}
		pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		err = probe(pctx, net.JoinHostPort(addr.String(), fmt.Sprintf("%d", port)))
		cancel()
		if err != nil {
			res.Note = "unreachable"
			results = append(results, res)
			continue
		}
		res.Reachable = true
		res.Note = "reachable; explicit approval and host-key verification required before enrollment"
		if run != nil {
			if fp, fpErr := scanSSHFingerprint(ctx, addr.String(), port, run); fpErr == nil {
				res.HostKeyFingerprint = fp
			}
		}
		results = append(results, res)
	}
	return results, nil
}

func scanSSHFingerprint(ctx context.Context, addr string, port int, run Runner) (string, error) {
	out, err := run(ctx, "ssh-keyscan", "-T", "2", "-p", fmt.Sprintf("%d", port), addr)
	if err != nil || len(strings.TrimSpace(string(out))) == 0 {
		return "", errors.New("ssh host key scan unavailable")
	}
	tmp, err := os.CreateTemp("", ".vops-scan-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(out); err != nil {
		_ = tmp.Close()
		return "", err
	}
	_ = tmp.Close()
	fpOut, err := run(ctx, "ssh-keygen", "-lf", tmp.Name())
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(fpOut), "\n") {
		for _, field := range strings.Fields(line) {
			if strings.HasPrefix(field, "SHA256:") {
				return field, nil
			}
		}
	}
	return "", errors.New("no SHA256 fingerprint parsed")
}

// InspectLocal gathers live capacity, runtime, network, and workload facts on the current host.
func InspectLocal(ctx context.Context, probePath string, deploymentName string, run preflight.Runner) (HostFacts, error) {
	var facts HostFacts
	host, err := preflight.InspectHost(ctx, probePath, run)
	if err != nil {
		return facts, err
	}
	cidrs, err := preflight.Networks(ctx, run)
	if err != nil {
		return facts, err
	}
	facts = HostFacts{
		Platform:           host.Platform,
		Arch:               runtime.GOARCH,
		OS:                 readOSPrettyName(),
		Kernel:             readKernelRelease(),
		CPUs:               host.CPUs,
		MemoryTotalMiB:     host.MemoryTotalMiB,
		MemoryAvailableMiB: host.MemoryAvailableMiB,
		DiskFreeMiB:        host.ConfigDiskFreeMiB,
		DockerVersion:      host.DockerVersion,
		ComposeVersion:     host.ComposeVersion,
		WireGuardAvailable: hasWireGuardKernel(ctx, run),
		NetworkCIDRs:       cidrs,
		ExistingWorkloads:  listNonVaultOpsContainers(ctx, deploymentName, run),
	}
	return facts, nil
}

// ComputeCapacity validates node OS/arch support and applies operator reservations.
func ComputeCapacity(facts HostFacts, spec config.NodeConfig) (Capacity, error) {
	if !strings.HasPrefix(facts.Platform, "linux/") || (facts.Arch != "amd64" && facts.Arch != "arm64") {
		return Capacity{}, fmt.Errorf("node %q platform %q (%s) is unsupported; only linux amd64/arm64 are supported", spec.ID, facts.Platform, facts.Arch)
	}
	if spec.Arch != "" && spec.Arch != facts.Arch {
		return Capacity{}, fmt.Errorf("node %q observed architecture %s does not match configured %s", spec.ID, facts.Arch, spec.Arch)
	}
	allocCPU := facts.CPUs - spec.ReserveCPUCores
	if allocCPU < 0 {
		allocCPU = 0
	}
	var allocMem uint64
	if facts.MemoryAvailableMiB > spec.ReserveMemoryMiB {
		allocMem = facts.MemoryAvailableMiB - spec.ReserveMemoryMiB
	}
	var allocDisk uint64
	if facts.DiskFreeMiB > spec.ReserveDiskMiB {
		allocDisk = facts.DiskFreeMiB - spec.ReserveDiskMiB
	}
	return Capacity{
		AllocatableCPUs:      allocCPU,
		AllocatableMemoryMiB: allocMem,
		AllocatableDiskMiB:   allocDisk,
		ReservedCPUs:         spec.ReserveCPUCores,
		ReservedMemoryMiB:    spec.ReserveMemoryMiB,
		ReservedDiskMiB:      spec.ReserveDiskMiB,
	}, nil
}

func readOSPrettyName() string {
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return "linux"
	}
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		if after, ok := strings.CutPrefix(sc.Text(), "PRETTY_NAME="); ok {
			return strings.Trim(after, `"`)
		}
	}
	return "linux"
}

func readKernelRelease() string {
	data, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(data))
}

func hasWireGuardKernel(ctx context.Context, run preflight.Runner) bool {
	if _, err := os.Stat("/sys/module/wireguard"); err == nil {
		return true
	}
	if run == nil {
		return false
	}
	_, err := run(ctx, "ip", "link", "help", "wireguard")
	return err == nil
}

func listNonVaultOpsContainers(ctx context.Context, deploymentName string, run preflight.Runner) []string {
	if run == nil {
		return nil
	}
	out, err := run(ctx, "docker", "ps", "-a", "--format", "{{.Names}}")
	if err != nil {
		return nil
	}
	prefix := deploymentName + "-"
	var others []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		name := strings.TrimSpace(line)
		if name == "" || (deploymentName != "" && strings.HasPrefix(name, prefix)) {
			continue
		}
		if len(others) < 64 {
			others = append(others, filepath.Base(name))
		}
	}
	return others
}
