package main

import (
	"context"
	"flag"
	"strings"
	"time"

	"vaultops.local/foundation/internal/compose"
	"vaultops.local/foundation/internal/management"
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
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	svc := management.NewService(*root, "", management.Deps{ComposeRun: runner})
	lines, err := svc.ServiceLogs(ctx, *service, *tail)
	if err != nil {
		return write(s.err, err.Error(), 1)
	}
	if len(lines) == 0 {
		return write(s.out, "No log lines returned.", 0)
	}
	return write(s.out, strings.Join(lines, "\n"), 0)
}
