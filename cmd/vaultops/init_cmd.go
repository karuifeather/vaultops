package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"

	"vaultops.local/foundation/internal/config"
)

var initHelp = cmdHelp{
	summary: "Create a new private local deployment configuration",
	usage:   "usage: vaultops init --config FILE --name NAME [--lan-address IPv4] [--private-cidr CIDR] | vaultops init --interactive [--config FILE]",
	example: "vaultops init --config ./vaultops.json --name home --lan-address 192.168.1.50",
}

var validateHelp = cmdHelp{
	summary: "Validate a deployment configuration file without modifying host state",
	usage:   "usage: vaultops validate --config FILE",
	example: "vaultops validate --config ./vaultops.json",
}

func runInit(args []string, s streams) int {
	flags := flag.NewFlagSet("init", flag.ContinueOnError)
	path := flags.String("config", "", "configuration file path (required unless --interactive)")
	name := flags.String("name", "", "deployment name, lowercase DNS label (required unless --interactive)")
	lanAddr := flags.String("lan-address", "", "private LAN IPv4 address for HTTPS listener")
	privateCIDR := flags.String("private-cidr", "", "private /23 container CIDR override")
	interactive := flags.Bool("interactive", false, "run guided interactive setup")
	if done, code := parseFlags(flags, args, initHelp, nil, s); done {
		return code
	}
	if *interactive {
		cfgPath, depName, lan, cidr, err := promptInit(*path, *name, *lanAddr, *privateCIDR, s)
		if err != nil {
			return write(s.err, fmt.Sprintf("init failed: %s", err), 1)
		}
		return finishInit(cfgPath, depName, lan, cidr, s)
	}
	if !requireFlags(s, "init", initHelp.usage, reqFlag{"config", *path}, reqFlag{"name", *name}) {
		return 2
	}
	return finishInit(*path, *name, *lanAddr, *privateCIDR, s)
}

func finishInit(path, name, lanAddr, privateCIDR string, s streams) int {
	if err := config.WriteInitialWithOptions(path, name, lanAddr, privateCIDR); err != nil {
		return write(s.err, fmt.Sprintf("init failed: %s", err), 1)
	}
	if code := write(s.out, fmt.Sprintf("Configuration created at %s. Deployment has not been applied.", path), 0); code != 0 {
		return code
	}
	if lanAddr == "" {
		return write(s.out, fmt.Sprintf("Next: set networking.lanAddress in %s (or use --lan-address on init), then run:\n  vaultops validate --config %s\n  vaultops plan --config %s --out /tmp/vaultops-plan.json", path, path, path), 0)
	}
	return write(s.out, fmt.Sprintf("Next: preview host checks and firewall policy:\n  vaultops plan --config %s --out /tmp/vaultops-plan.json", path), 0)
}

func promptInit(defPath, defName, defLAN, defCIDR string, s streams) (string, string, string, string, error) {
	reader := bufio.NewReader(s.in)
	if defPath == "" {
		defPath = "./vaultops.json"
	}
	if defName == "" {
		defName = "home"
	}
	name, err := promptLine(reader, s.out, "Deployment name", defName)
	if err != nil {
		return "", "", "", "", err
	}
	if candidates := detectPrivateIPv4s(); len(candidates) > 0 {
		_, _ = fmt.Fprintf(s.out, "Detected private LAN IPv4 candidates: %s\n", strings.Join(candidates, ", "))
	}
	lan, err := promptLine(reader, s.out, "LAN IPv4 address (optional, Enter to leave unset)", defLAN)
	if err != nil {
		return "", "", "", "", err
	}
	cidr, err := promptLine(reader, s.out, "Private /23 container CIDR (optional, Enter for auto)", defCIDR)
	if err != nil {
		return "", "", "", "", err
	}
	path, err := promptLine(reader, s.out, "Configuration file path", defPath)
	if err != nil {
		return "", "", "", "", err
	}
	return path, name, lan, cidr, nil
}

func promptLine(reader *bufio.Reader, out io.Writer, label, def string) (string, error) {
	if def != "" {
		if _, err := fmt.Fprintf(out, "%s [%s]: ", label, def); err != nil {
			return "", err
		}
	} else {
		if _, err := fmt.Fprintf(out, "%s: ", label); err != nil {
			return "", err
		}
	}
	line, err := reader.ReadString('\n')
	if err != nil && err != io.EOF {
		return "", err
	}
	value := strings.TrimSpace(line)
	if value == "" {
		if err == io.EOF && def == "" && line == "" {
			return "", nil
		}
		return def, nil
	}
	return value, nil
}

func detectPrivateIPv4s() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var found []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, raw := range addrs {
			ipNet, ok := raw.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP.To4())
			if !ok || !addr.Is4() || !addr.IsPrivate() || addr.IsLoopback() {
				continue
			}
			found = append(found, fmt.Sprintf("%s (%s)", addr, iface.Name))
		}
	}
	return found
}

func runValidate(args []string, s streams) int {
	flags := flag.NewFlagSet("validate", flag.ContinueOnError)
	path := flags.String("config", "", "configuration file")
	if done, code := parseFlags(flags, args, validateHelp, map[string]bool{"config": true}, s); done {
		return code
	}
	if *path == "" {
		return writeUsageError(s.err, "validate", "missing required flag(s): --config", validateHelp.usage)
	}
	c, err := config.Read(*path)
	if err != nil {
		return write(s.err, fmt.Sprintf("configuration invalid: %s", err), 1)
	}
	if code := write(s.out, fmt.Sprintf("Configuration valid for %s. Deployment has not been applied.", c.Metadata.Name), 0); code != 0 {
		return code
	}
	if c.Networking.LANAddress == nil {
		return write(s.out, fmt.Sprintf("Note: networking.lanAddress is unset; set a private LAN IPv4 in %s before running plan.", *path), 0)
	}
	return write(s.out, fmt.Sprintf("Next: vaultops plan --config %s --out /tmp/vaultops-plan.json", *path), 0)
}
