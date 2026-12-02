package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"vaultops.local/foundation/internal/api"
	"vaultops.local/foundation/internal/management"
	"vaultops.local/foundation/internal/operations"
)

var apiHelp = cmdHelp{
	summary: "Run the optional authenticated management API / local dashboard and manage API users",
	usage:   "usage: vaultops api <serve|user-add|user-list|user-revoke> --root DIR [options]",
	example: "vaultops api serve --root /srv/vaultops/home --listen 127.0.0.1:8443 --allow-insecure-loopback-http --ui-dir ./dashboard/dist",
}

func runAPIStreams(args []string, s streams) int {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		code := 0
		out := s.out
		if len(args) == 0 {
			code = 2
			out = s.err
		}
		return write(out, apiHelp.summary+"\n\nUsage:\n  "+apiHelp.usage+"\n\nSubcommands:\n  serve        Start the optional management API and static dashboard server\n  user-add     Create or update an authenticated API operator account\n  user-list    List API operator accounts (without credential hashes)\n  user-revoke  Disable an API account and clear its bearer tokens\n\nExample:\n  "+apiHelp.example, code)
	}
	switch args[0] {
	case "serve":
		return runAPIServe(args[1:], s)
	case "user-add":
		return runAPIUserAdd(args[1:], s)
	case "user-list":
		return runAPIUserList(args[1:], s)
	case "user-revoke":
		return runAPIUserRevoke(args[1:], s)
	default:
		return writeUsageError(s.err, "api", "unknown api subcommand: "+args[0], apiHelp.usage)
	}
}

func runAPIServe(args []string, s streams) int {
	fs := flag.NewFlagSet("api serve", flag.ContinueOnError)
	root := fs.String("root", "", "deployment root")
	cfgPath := fs.String("config", "", "optional configuration file override")
	listen := fs.String("listen", "127.0.0.1:8443", "private/loopback listen address")
	cert := fs.String("tls-cert", "", "TLS server certificate PEM")
	key := fs.String("tls-key", "", "TLS server private key PEM")
	allowHTTP := fs.Bool("allow-insecure-loopback-http", false, "allow HTTP only on loopback (127.0.0.1/localhost)")
	uiDir := fs.String("ui-dir", "", "optional built dashboard directory")
	if done, code := parseFlags(fs, args, cmdHelp{
		summary: "Start the optional authenticated management API server",
		usage:   "usage: vaultops api serve --root DIR [--listen 127.0.0.1:8443] [--tls-cert CERT --tls-key KEY | --allow-insecure-loopback-http] [--ui-dir DIR]",
	}, map[string]bool{"root": true}, s); done {
		return code
	}
	if !requireFlags(s, "api serve", apiHelp.usage, reqFlag{"root", *root}) {
		return 2
	}
	resolvedUI := *uiDir
	if resolvedUI != "" {
		abs, err := filepath.Abs(resolvedUI)
		if err != nil {
			return write(s.err, "invalid --ui-dir path", 1)
		}
		resolvedUI = abs
	}
	svc := management.NewService(*root, *cfgPath, management.Deps{
		NFT: nftCommand,
	})
	srv, tlsCfg, err := api.NewServer(api.Config{
		ListenAddr: *listen,
		CertFile:   *cert,
		KeyFile:    *key,
		UIDir:      resolvedUI,
		AllowHTTP:  *allowHTTP,
	}, svc)
	if err != nil {
		return write(s.err, "api server refused: "+err.Error(), 1)
	}
	scheme := "https"
	if tlsCfg == nil {
		scheme = "http"
	}
	_ = write(s.out, fmt.Sprintf("VaultOps management API listening on %s://%s (root=%s, ui=%q)", scheme, *listen, *root, resolvedUI), 0)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := srv.ListenAndServe(ctx, tlsCfg); err != nil {
		return write(s.err, "api server failed: "+err.Error(), 1)
	}
	return 0
}

func runAPIUserAdd(args []string, s streams) int {
	fs := flag.NewFlagSet("api user-add", flag.ContinueOnError)
	root := fs.String("root", "", "deployment root")
	username := fs.String("username", "", "operator username")
	role := fs.String("role", api.RoleOperator, "RBAC role (viewer|operator|admin)")
	pwStdin := fs.Bool("password-stdin", false, "read password from stdin (min 12 chars)")
	genToken := fs.Bool("generate-token", false, "also generate an API bearer token")
	jsonOut := fs.Bool("json", false, "output JSON")
	if done, code := parseFlags(fs, args, cmdHelp{
		summary: "Create or update an authenticated API user",
		usage:   "usage: vaultops api user-add --root DIR --username NAME [--role viewer|operator|admin] [--password-stdin] [--generate-token] [--json]",
	}, map[string]bool{"root": true, "username": true}, s); done {
		return code
	}
	if !requireFlags(s, "api user-add", apiHelp.usage, reqFlag{"root", *root}, reqFlag{"username", *username}) {
		return 2
	}
	password, generatedPW, err := readOrGeneratePassword(*pwStdin, s.in)
	if err != nil {
		return write(s.err, "api user-add failed: "+err.Error(), 1)
	}
	now := time.Now().UTC()
	summary, err := api.UpsertUser(*root, *username, *role, password, now)
	if err != nil {
		return write(s.err, "api user-add failed: "+err.Error(), 1)
	}
	var token string
	if *genToken {
		token, err = api.IssueUserToken(*root, *username, now)
		if err != nil {
			return write(s.err, "api token issue failed: "+err.Error(), 1)
		}
	}
	_ = operations.AppendAudit(*root, operations.AuditEntry{
		OperationID:    summary.Username,
		Action:         "api-user-add",
		Result:         "succeeded",
		EffectiveState: summary.Role,
	})
	if *jsonOut {
		payload := map[string]any{"user": summary}
		if generatedPW {
			payload["generatedPassword"] = password
		}
		if token != "" {
			payload["token"] = token
		}
		raw, _ := json.MarshalIndent(payload, "", "  ")
		return write(s.out, string(raw), 0)
	}
	_ = write(s.out, fmt.Sprintf("API user %s configured (role=%s).", summary.Username, summary.Role), 0)
	if generatedPW {
		_ = write(s.out, "Generated password (shown once): "+password, 0)
	}
	if token != "" {
		_ = write(s.out, "Generated bearer token (shown once): "+token, 0)
	}
	return 0
}

func runAPIUserList(args []string, s streams) int {
	fs := flag.NewFlagSet("api user-list", flag.ContinueOnError)
	root := fs.String("root", "", "deployment root")
	jsonOut := fs.Bool("json", false, "output JSON")
	if done, code := parseFlags(fs, args, cmdHelp{
		summary: "List configured API operator accounts",
		usage:   "usage: vaultops api user-list --root DIR [--json]",
	}, map[string]bool{"root": true}, s); done {
		return code
	}
	if !requireFlags(s, "api user-list", apiHelp.usage, reqFlag{"root", *root}) {
		return 2
	}
	users, err := api.ListUsers(*root)
	if err != nil {
		return write(s.err, "api user-list failed: "+err.Error(), 1)
	}
	if *jsonOut {
		raw, _ := json.MarshalIndent(users, "", "  ")
		return write(s.out, string(raw), 0)
	}
	if len(users) == 0 {
		return write(s.out, "No API users configured.", 0)
	}
	for _, u := range users {
		_ = write(s.out, fmt.Sprintf("%s role=%s tokens=%d disabled=%v", u.Username, u.Role, u.TokenCount, u.Disabled), 0)
	}
	return 0
}

func runAPIUserRevoke(args []string, s streams) int {
	fs := flag.NewFlagSet("api user-revoke", flag.ContinueOnError)
	root := fs.String("root", "", "deployment root")
	username := fs.String("username", "", "operator username")
	if done, code := parseFlags(fs, args, cmdHelp{
		summary: "Disable an API operator account and clear its tokens",
		usage:   "usage: vaultops api user-revoke --root DIR --username NAME",
	}, map[string]bool{"root": true, "username": true}, s); done {
		return code
	}
	if !requireFlags(s, "api user-revoke", apiHelp.usage, reqFlag{"root", *root}, reqFlag{"username", *username}) {
		return 2
	}
	if err := api.RevokeUser(*root, *username, time.Now().UTC()); err != nil {
		return write(s.err, "api user-revoke failed: "+err.Error(), 1)
	}
	_ = operations.AppendAudit(*root, operations.AuditEntry{
		OperationID:    *username,
		Action:         "api-user-revoke",
		Result:         "succeeded",
		EffectiveState: "disabled",
	})
	return write(s.out, fmt.Sprintf("Revoked API user %s and cleared active bearer tokens.", *username), 0)
}

func readOrGeneratePassword(fromStdin bool, in io.Reader) (string, bool, error) {
	if fromStdin {
		reader := bufio.NewReader(io.LimitReader(in, 4096))
		line, err := reader.ReadString('\n')
		if err != nil && err.Error() != "EOF" {
			return "", false, err
		}
		pw := strings.TrimRight(line, "\r\n")
		if len(pw) < 12 {
			return "", false, fmt.Errorf("password from stdin must be at least 12 characters")
		}
		return pw, false, nil
	}
	buf := make([]byte, 18)
	if _, err := rand.Read(buf); err != nil {
		return "", false, err
	}
	return base64.RawURLEncoding.EncodeToString(buf), true, nil
}
