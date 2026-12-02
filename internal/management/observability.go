package management

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"vaultops.local/foundation/internal/compose"
	"vaultops.local/foundation/internal/deployment"
	"vaultops.local/foundation/internal/observability"
	"vaultops.local/foundation/internal/operations"
)

// Events returns recent secret-redacted operational events for the deployment.
func (s *Service) Events(limit int) ([]observability.Event, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	return observability.ReadEvents(s.Root, limit)
}

// Audit returns recent audited lifecycle and access control entries.
func (s *Service) Audit(limit int) ([]operations.AuditEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	return operations.ReadAudit(s.Root, limit)
}

// Operation returns the current durable operation record if present.
func (s *Service) Operation() (*operations.Operation, error) {
	op, err := operations.ReadCurrent(s.Root)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &op, nil
}

// ServiceLogs returns secret-redacted trailing Compose log lines for an allowlisted service.
func (s *Service) ServiceLogs(ctx context.Context, service string, tail int) ([]string, error) {
	if service == "" {
		service = "all"
	}
	switch service {
	case "all", compose.VaultService, compose.ProxyService, compose.DBService, compose.OriginService, compose.TunnelService:
	default:
		return nil, errors.New("unsupported service name")
	}
	if tail < 1 || tail > 5000 {
		tail = 200
	}
	if _, err := deployment.Read(s.Root); err != nil {
		return nil, fmt.Errorf("logs unavailable: %w", err)
	}
	composePath := filepath.Join(s.Root, compose.ComposeFile)
	if info, err := os.Lstat(composePath); err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("logs unavailable: Compose file missing or unsafe")
	}
	cmdArgs := []string{"docker", "compose", "--project-directory", s.Root, "-f", composePath,
		"logs", "--no-color", "--tail", fmt.Sprintf("%d", tail)}
	if service != "all" {
		cmdArgs = append(cmdArgs, service)
	}
	out, err := s.Deps.ComposeRun(ctx, cmdArgs...)
	if err != nil {
		return nil, fmt.Errorf("logs failed: %s", observability.RedactSingleLine(err.Error()))
	}
	sanitized := strings.TrimRight(observability.RedactLines(string(out)), "\n")
	if sanitized == "" {
		return []string{}, nil
	}
	return strings.Split(sanitized, "\n"), nil
}
