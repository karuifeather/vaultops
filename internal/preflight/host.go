package preflight

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

// HostFacts describes observations, not deployment suitability.
type HostFacts struct {
	Platform           string
	CPUs               int
	MemoryTotalMiB     uint64
	MemoryAvailableMiB uint64
	ConfigDiskFreeMiB  uint64
	DockerVersion      string
	ComposeVersion     string
}

func InspectHost(ctx context.Context, configPath string, run Runner) (HostFacts, error) {
	var facts HostFacts
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		return facts, errors.New("only Linux AMD64 and ARM64 hosts are supported")
	}
	facts.Platform = runtime.GOOS + "/" + runtime.GOARCH
	facts.CPUs = runtime.NumCPU()
	meminfo, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return facts, errors.New("cannot read host memory information")
	}
	facts.MemoryTotalMiB, facts.MemoryAvailableMiB, err = parseMemory(meminfo)
	if err != nil {
		return facts, err
	}
	var disk syscall.Statfs_t
	if err := syscall.Statfs(filepath.Dir(configPath), &disk); err != nil {
		return facts, errors.New("cannot inspect configuration filesystem capacity")
	}
	facts.ConfigDiskFreeMiB = disk.Bavail * uint64(disk.Bsize) / (1 << 20)
	for _, check := range []struct {
		args []string
		set  *string
	}{
		{[]string{"docker", "version", "--format", "{{.Server.Version}}"}, &facts.DockerVersion},
		{[]string{"docker", "compose", "version", "--short"}, &facts.ComposeVersion},
	} {
		output, err := run(ctx, check.args...)
		if err != nil {
			return facts, errors.New("Docker Engine and Compose must be locally available")
		}
		*check.set = strings.TrimSpace(string(output))
		if *check.set == "" {
			return facts, errors.New("Docker runtime version could not be determined")
		}
	}
	return facts, nil
}

func parseMemory(data []byte) (uint64, uint64, error) {
	var total, available uint64
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 3 || fields[2] != "kB" {
			continue
		}
		if fields[0] != "MemTotal:" && fields[0] != "MemAvailable:" {
			continue
		}
		value, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return 0, 0, errors.New("host memory information is invalid")
		}
		if fields[0] == "MemTotal:" {
			total = value / 1024
		} else {
			available = value / 1024
		}
	}
	if err := scanner.Err(); err != nil {
		return 0, 0, fmt.Errorf("reading host memory information: %w", err)
	}
	if total == 0 || available == 0 || available > total {
		return 0, 0, errors.New("host memory information is incomplete")
	}
	return total, available, nil
}
