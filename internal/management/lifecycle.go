package management

import (
	"context"
	"errors"
	"fmt"

	"vaultops.local/foundation/internal/lifecycle"
)

// UpdateApplyRequest specifies inputs for planning or applying a pinned component update.
type UpdateApplyRequest struct {
	CatalogPath  string `json:"catalogPath,omitempty"`
	Repository   string `json:"repository,omitempty"`
	PasswordFile string `json:"passwordFile,omitempty"`
	KitParent    string `json:"kitParent,omitempty"`
	PreUpdateKit string `json:"preUpdateKit,omitempty"`
	Unattended   bool   `json:"unattended,omitempty"`
}

// UpdatePlan inspects component compatibility and previews update changes without mutating state.
func (s *Service) UpdatePlan(ctx context.Context, catalogPath string, unattended bool) (lifecycle.UpdatePlan, error) {
	res, err := s.Deps.UpdateApply(ctx, lifecycle.UpdateOptions{
		Root:        s.Root,
		CatalogPath: catalogPath,
		Apply:       false,
		Unattended:  unattended,
	}, lifecycle.UpdateDeps{NFT: s.Deps.NFT, Run: s.Deps.ComposeRun})
	if err != nil {
		return lifecycle.UpdatePlan{}, fmt.Errorf("update plan failed: %w", err)
	}
	return res.Plan, nil
}

// UpdateApply creates/verifies a pre-update recovery point, validates the candidate in isolation, and applies.
func (s *Service) UpdateApply(ctx context.Context, req UpdateApplyRequest, actor string) (lifecycle.UpdateResult, error) {
	if req.PreUpdateKit == "" && (req.Repository == "" || req.PasswordFile == "" || req.KitParent == "") {
		return lifecycle.UpdateResult{}, errors.New("either preUpdateKit or repository, passwordFile, and kitParent are required")
	}
	res, err := s.Deps.UpdateApply(ctx, lifecycle.UpdateOptions{
		Root:         s.Root,
		CatalogPath:  req.CatalogPath,
		Repository:   req.Repository,
		PasswordFile: req.PasswordFile,
		KitParent:    req.KitParent,
		PreUpdateKit: req.PreUpdateKit,
		Apply:        true,
		Unattended:   req.Unattended,
	}, lifecycle.UpdateDeps{NFT: s.Deps.NFT, Run: s.Deps.ComposeRun})
	if err != nil {
		s.appendActorAudit(actor, "", "update-apply", "failed", "", err.Error())
		return lifecycle.UpdateResult{}, fmt.Errorf("update apply failed: %w", err)
	}
	state := "up-to-date"
	if res.Applied {
		state = "applied"
	}
	s.appendActorAudit(actor, "", "update-apply", "succeeded", state, res.RecoveryPlan.PreUpdateKitPath)
	return res, nil
}
