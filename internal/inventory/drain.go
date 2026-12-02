package inventory

import (
	"errors"
	"fmt"
	"slices"
	"time"
)

type DrainPlan struct {
	NodeID             string   `json:"nodeID"`
	AssignedComponents []string `json:"assignedComponents,omitempty"`
	Safe               bool     `json:"safe"`
	Blockers           []string `json:"blockers,omitempty"`
	PreserveBackups    bool     `json:"preserveBackups"`
}

// PlanDrain checks whether a node can be safely drained and removed without
// causing vault unavailability, data loss, or losing the sole backup target.
func PlanDrain(st InventoryState, plan PlacementPlan, nodeID string, hasVerifiedBackup bool) (DrainPlan, error) {
	rec, _, ok := st.Find(nodeID)
	if !ok {
		return DrainPlan{}, fmt.Errorf("node %q is not in inventory", nodeID)
	}
	dp := DrainPlan{NodeID: nodeID, PreserveBackups: true}
	if usage, hasUsage := plan.NodeUsage[nodeID]; hasUsage {
		dp.AssignedComponents = append([]string(nil), usage.Components...)
	}
	otherEnrolled := 0
	for _, n := range st.Nodes {
		if n.ID != nodeID && n.Status == StatusEnrolled {
			otherEnrolled++
		}
	}
	if slices.Contains(dp.AssignedComponents, CompVault) || slices.Contains(dp.AssignedComponents, CompDB) {
		if otherEnrolled == 0 {
			dp.Blockers = append(dp.Blockers, "node hosts active vault/db with no other enrolled node to migrate to")
		} else if !hasVerifiedBackup {
			dp.Blockers = append(dp.Blockers, "node hosts active vault/db without a verified pre-drain recovery point")
		} else {
			dp.Blockers = append(dp.Blockers, "node still hosts active vault/db; migrate and promote onto target node before draining")
		}
	}
	if slices.Contains(dp.AssignedComponents, CompBackup) && otherEnrolled > 0 && !hasVerifiedBackup {
		dp.Blockers = append(dp.Blockers, "node hosts backup target without a verified alternate backup copy")
	}
	if rec.Status == StatusRevoked {
		dp.Blockers = nil
	}
	dp.Safe = len(dp.Blockers) == 0
	return dp, nil
}

// DrainNode transitions an eligible node to drained status after safety verification.
func DrainNode(root string, plan PlacementPlan, nodeID string, hasVerifiedBackup bool, now time.Time) (DrainPlan, error) {
	st, err := LoadInventory(root)
	if err != nil {
		return DrainPlan{}, err
	}
	dp, err := PlanDrain(st, plan, nodeID, hasVerifiedBackup)
	if err != nil {
		return dp, err
	}
	if !dp.Safe {
		return dp, fmt.Errorf("unsafe drain blocked for %s: %s", nodeID, dp.Blockers[0])
	}
	_, idx, ok := st.Find(nodeID)
	if !ok {
		return dp, errors.New("node missing from inventory")
	}
	st.Nodes[idx].Status = StatusDrained
	st.Nodes[idx].LastInspectedAt = now.UTC()
	if err := SaveInventory(root, st); err != nil {
		return dp, err
	}
	return dp, nil
}

// RemoveNode revokes node credentials and removes the drained node from active inventory.
func RemoveNode(root, nodeID string, now time.Time) error {
	st, err := LoadInventory(root)
	if err != nil {
		return err
	}
	rec, idx, ok := st.Find(nodeID)
	if !ok {
		return fmt.Errorf("node %q is not in inventory", nodeID)
	}
	if rec.Status != StatusDrained && rec.Status != StatusRevoked {
		return fmt.Errorf("unsafe removal blocked: node %q is %s; drain node first", nodeID, rec.Status)
	}
	if err := RevokeNode(root, nodeID, "node removed from cluster", now); err != nil {
		return err
	}
	st, err = LoadInventory(root)
	if err != nil {
		return err
	}
	_, idx, ok = st.Find(nodeID)
	if !ok {
		return nil
	}
	st.Nodes = append(st.Nodes[:idx], st.Nodes[idx+1:]...)
	return SaveInventory(root, st)
}
