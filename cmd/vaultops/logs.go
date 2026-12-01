package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"vaultops.local/foundation/internal/compose"
	"vaultops.local/foundation/internal/deployment"
	"vaultops.local/foundation/internal/observability"
)

var logsHelp = cmdHelp{
	summary: "Display secret-redacted logs for owned Compose services",
	usage:   "usage: vaultops logs --root DIR [--service all|vault|proxy|db|origin|tunnel] [--tail 200]",
	example: "vaultops logs --root /srv/vaultops/home --service vault --tail 100",
}

func runLogsStreams(args []string, s streams) int {
	return runLogsWith(args, s, compose.CommandOutput)
}

func runLogsWith(args []string, s streams, runner compose.Runner) int {
	flags := flag.NewFlagSet("logs", flag.ContinueOnError)
	root := flags.String("root", "", "deployment root")
	service := flags.String("service", "all", "service filter (all|vault|proxy|db|origin|tunnel)")
	tail := flags.Int("tail", 200, "number of trailing lines per service")
	if done, code := parseFlags(flags, args, logsHelp, map[string]bool{"root": true}, s); done {
		return code
	}
	if !requireFlags(s, "logs", logsHelp.usage, reqFlag{"root", *root}) {
		return 2
	}
	if *tail < 1 || *tail > 5000 {
		return writeUsageError(s.err, "logs", "--tail must be between 1 and 5000", logsHelp.usage)
	}
	switch *service {
	case "all", compose.VaultService, compose.ProxyService, compose.DBService, compose.OriginService, compose.TunnelService:
	default:
		return writeUsageError(s.err, "logs", "unsupported service name", logsHelp.usage)
	}
	if _, err := deployment.Read(*root); err != nil {
		return write(s.err, fmt.Sprintf("logs unavailable: %s", err), 1)
	}
	composePath := filepath.Join(*root, compose.ComposeFile)
	if info, err := os.Lstat(composePath); err != nil || !info.Mode().IsRegular() {
		return write(s.err, "logs unavailable: Compose file missing or unsafe", 1)
	}
	cmdArgs := []string{"docker", "compose", "--project-directory", *root, "-f", composePath,
		"logs", "--no-color", "--tail", fmt.Sprintf("%d", *tail)}
	if *service != "all" {
		cmdArgs = append(cmdArgs, *service)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := runner(ctx, cmdArgs...)
	if err != nil {
		return write(s.err, fmt.Sprintf("logs failed: %s", observability.RedactSingleLine(err.Error())), 1)
	}
	sanitized := strings.TrimRight(observability.RedactLines(string(out)), "\n")
	if sanitized == "" {
		return write(s.out, "No log lines returned.", 0)
	}
	return write(s.out, sanitized, 0)
}
