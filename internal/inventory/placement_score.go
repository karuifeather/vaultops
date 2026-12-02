package inventory

import (
	"fmt"

	"vaultops.local/foundation/internal/config"
)

func scoreNode(w WorkloadSpec, n NodeRecord, hasVault bool, vaultNode NodeRecord, usage NodeResourceUsage) (int, []string) {
	score := 0
	reasons := []string{fmt.Sprintf("fits single-node capacity (%d/%d MiB free after reservation)", n.Capacity.AllocatableMemoryMiB-usage.MemoryUsedMiB, n.Capacity.AllocatableMemoryMiB)}
	if w.Component == CompVault || w.Component == CompDB || w.Component == CompProxy {
		if n.Local {
			score += 30
			reasons = append(reasons, "local coordinator node preferred for core data/ingress")
		}
		if n.StorageClass == "nvme" || n.StorageClass == "ssd" {
			score += 20
			reasons = append(reasons, "SSD/NVMe storage suited for stateful data")
		} else if n.StorageClass == "sdcard" {
			score -= 25
		}
		if n.WiredNetwork == nil || *n.WiredNetwork {
			score += 10
		} else {
			score -= 20
		}
		if n.AlwaysOn == nil || *n.AlwaysOn {
			score += 10
		} else {
			score -= 20
		}
	}
	if (w.Component == CompBackup || w.Component == CompMonitoring) && hasVault && n.ID != vaultNode.ID {
		score += 40
		reasons = append(reasons, fmt.Sprintf("separates %s from vault node %s for failure isolation", w.Component, vaultNode.ID))
		if !sameFailureDomain(n.FailureDomain, vaultNode.FailureDomain) {
			score += 20
			reasons = append(reasons, "independent failure domain from vault node")
		}
	}
	if n.Capacity.AllocatableMemoryMiB >= 2048 {
		score += 5
	}
	return score, reasons
}

func sameFailureDomain(a, b *config.FailureDomain) bool {
	if a == nil || b == nil {
		return false
	}
	return (a.Power != "" && a.Power == b.Power) || (a.Network != "" && a.Network == b.Network) || (a.Site != "" && a.Site == b.Site)
}

func collectFailureDomainWarnings(assignments map[string]string, nodes map[string]NodeRecord) []string {
	var warnings []string
	vID, bID := assignments[CompVault], assignments[CompBackup]
	vNode, hasV := nodes[vID]
	bNode, hasB := nodes[bID]
	if hasV && hasB {
		if vID == bID && len(nodes) > 1 {
			warnings = append(warnings, fmt.Sprintf("vault and backup both assigned to %s; single-host failure impacts local backup copy", vID))
		} else if vID != bID && vNode.FailureDomain != nil && bNode.FailureDomain != nil {
			if vNode.FailureDomain.Power != "" && vNode.FailureDomain.Power == bNode.FailureDomain.Power {
				warnings = append(warnings, fmt.Sprintf("shared power failure domain %q between %s and %s", vNode.FailureDomain.Power, vID, bID))
			}
			if vNode.FailureDomain.Network != "" && vNode.FailureDomain.Network == bNode.FailureDomain.Network {
				warnings = append(warnings, fmt.Sprintf("shared network failure domain %q between %s and %s", vNode.FailureDomain.Network, vID, bID))
			}
			if vNode.FailureDomain.Site != "" && vNode.FailureDomain.Site == bNode.FailureDomain.Site {
				warnings = append(warnings, fmt.Sprintf("shared site failure domain %q between %s and %s", vNode.FailureDomain.Site, vID, bID))
			}
		}
	}
	for _, comp := range []string{CompVault, CompDB} {
		n, ok := nodes[assignments[comp]]
		if !ok {
			continue
		}
		if n.StorageClass == "sdcard" {
			warnings = append(warnings, fmt.Sprintf("stateful component %s placed on sdcard storage (%s); prefer SSD/NVMe", comp, n.ID))
		}
		if n.WiredNetwork != nil && !*n.WiredNetwork {
			warnings = append(warnings, fmt.Sprintf("stateful component %s placed on non-wired node %s", comp, n.ID))
		}
		if n.AlwaysOn != nil && !*n.AlwaysOn {
			warnings = append(warnings, fmt.Sprintf("stateful component %s placed on sleep-capable node %s", comp, n.ID))
		}
	}
	return warnings
}
