package management

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/inventory"
	"vaultops.local/foundation/internal/lifecycle"
	"vaultops.local/foundation/internal/transport"
)

// TokenIssued describes a freshly generated single-use node enrollment token.
type TokenIssued struct {
	TokenID   string    `json:"tokenID"`
	NodeID    string    `json:"nodeID"`
	ExpiresAt time.Time `json:"expiresAt"`
	Token     string    `json:"token"`
}

// ListNodes reads the recorded multi-host node inventory and capacity records.
func (s *Service) ListNodes() (inventory.InventoryState, error) {
	return inventory.LoadInventory(s.Root)
}

// DiscoverNodes performs opt-in TCP reachability and SSH host-key discovery on explicit private IPv4 targets.
func (s *Service) DiscoverNodes(ctx context.Context, targets []string, port int) ([]inventory.DiscoveryResult, error) {
	if len(targets) == 0 {
		return nil, errors.New("opt-in discovery requires explicit target IPv4 addresses")
	}
	return s.Deps.Discover(ctx, targets, port, nil, s.Deps.Runner)
}

// RecommendPlacement computes and explains capacity-aware placement for the deployment configuration.
func (s *Service) RecommendPlacement(catalogPath string) (inventory.PlacementPlan, error) {
	c, err := s.readConfig()
	if err != nil {
		return inventory.PlacementPlan{}, fmt.Errorf("configuration invalid: %w", err)
	}
	cat := lifecycle.DefaultCatalog()
	if catalogPath != "" {
		loaded, err := lifecycle.LoadCatalog(catalogPath)
		if err != nil {
			return inventory.PlacementPlan{}, fmt.Errorf("catalog invalid: %w", err)
		}
		cat = loaded
	}
	st, err := inventory.LoadInventory(s.Root)
	if err != nil {
		return inventory.PlacementPlan{}, fmt.Errorf("inventory unreadable: %w", err)
	}
	return inventory.RecommendPlacement(c, st.Nodes, cat.ComponentArches())
}

// DrainNode validates capacity/backup safety and marks eligible workloads on a node as drained.
func (s *Service) DrainNode(ctx context.Context, nodeID, actor string) (inventory.DrainPlan, error) {
	if strings.TrimSpace(nodeID) == "" {
		return inventory.DrainPlan{}, errors.New("nodeID is required")
	}
	c, err := s.readConfig()
	if err != nil {
		return inventory.DrainPlan{}, fmt.Errorf("configuration invalid: %w", err)
	}
	st, err := inventory.LoadInventory(s.Root)
	if err != nil {
		return inventory.DrainPlan{}, fmt.Errorf("inventory unreadable: %w", err)
	}
	plan, err := inventory.RecommendPlacement(c, st.Nodes, lifecycle.DefaultCatalog().ComponentArches())
	if err != nil {
		plan = inventory.PlacementPlan{}
	}
	hasBackup := false
	if det, berr := s.observeBackupDetail(); berr == nil && det.EndToEndRestore == "verified" {
		hasBackup = true
	}
	dp, err := inventory.DrainNode(s.Root, plan, nodeID, hasBackup, s.Deps.Now())
	if err != nil {
		s.appendActorAudit(actor, nodeID, "node-drain", "failed", "", err.Error())
		return inventory.DrainPlan{}, err
	}
	s.appendActorAudit(actor, nodeID, "node-drain", "succeeded", inventory.StatusDrained, "")
	return dp, nil
}

// CreateToken issues a single-use expiring enrollment token for an explicit node ID.
func (s *Service) CreateToken(nodeID string, ttl time.Duration, actor string) (TokenIssued, error) {
	if strings.TrimSpace(nodeID) == "" {
		return TokenIssued{}, errors.New("nodeID is required")
	}
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	plain, rec, err := inventory.CreateToken(s.Root, nodeID, ttl, s.Deps.Now())
	if err != nil {
		s.appendActorAudit(actor, nodeID, "node-token-create", "failed", "", err.Error())
		return TokenIssued{}, err
	}
	s.appendActorAudit(actor, rec.ID, "node-token-create", "succeeded", rec.NodeID, "")
	return TokenIssued{TokenID: rec.ID, NodeID: rec.NodeID, ExpiresAt: rec.ExpiresAt, Token: plain}, nil
}

func buildNodeClient(spec config.NodeConfig, runner func(context.Context, ...string) ([]byte, error)) (transport.NodeClient, error) {
	if spec.Agent != nil {
		return transport.NewAgentClient(spec.ID, *spec.Agent)
	}
	if spec.SSH != nil {
		return transport.NewSSHClient(spec.ID, spec.Address, *spec.SSH, transport.Runner(runner))
	}
	return nil, fmt.Errorf("node %q has no remote transport configured", spec.ID)
}
