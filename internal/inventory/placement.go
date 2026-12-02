package inventory

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"vaultops.local/foundation/internal/config"
)

const (
	CompVault      = "vault"
	CompDB         = "db"
	CompProxy      = "proxy"
	CompRemote     = "remote"
	CompBackup     = "backup"
	CompMonitoring = "monitoring"
)

type WorkloadSpec struct {
	Component       string   `json:"component"`
	MemoryMiB       uint64   `json:"memoryMiB"`
	DiskMiB         uint64   `json:"diskMiB"`
	CPUs            int      `json:"cpus"`
	SupportedArches []string `json:"supportedArches"`
	Stateful        bool     `json:"stateful"`
}

type NodeResourceUsage struct {
	NodeID               string   `json:"nodeID"`
	Arch                 string   `json:"arch"`
	Components           []string `json:"components"`
	MemoryUsedMiB        uint64   `json:"memoryUsedMiB"`
	MemoryAllocatableMiB uint64   `json:"memoryAllocatableMiB"`
	DiskUsedMiB          uint64   `json:"diskUsedMiB"`
	DiskAllocatableMiB   uint64   `json:"diskAllocatableMiB"`
	CPUsRequired         int      `json:"cpusRequired"`
	CPUsAllocatable      int      `json:"cpusAllocatable"`
}

type PlacementPlan struct {
	Assignments            map[string]string            `json:"assignments"`
	NodeUsage              map[string]NodeResourceUsage `json:"nodeUsage"`
	Reasons                map[string][]string          `json:"reasons"`
	Warnings               []string                     `json:"warnings,omitempty"`
	AggregateMemoryClaimed bool                         `json:"aggregateMemoryClaimed"`
	HardwareHA             string                       `json:"hardwareHA"`
}

// DefaultWorkloads builds component resource requirements and supported architectures.
func DefaultWorkloads(c config.Config, archCatalog map[string][]string) []WorkloadSpec {
	arches := func(comp string) []string {
		if archCatalog != nil && len(archCatalog[comp]) > 0 {
			return archCatalog[comp]
		}
		return []string{"amd64", "arm64"}
	}
	list := []WorkloadSpec{
		{Component: CompVault, MemoryMiB: 512, DiskMiB: 512, CPUs: 1, SupportedArches: arches(CompVault), Stateful: true},
	}
	if c.DatabaseEngine() == "postgres" {
		list = append(list, WorkloadSpec{Component: CompDB, MemoryMiB: 512, DiskMiB: 1024, CPUs: 1, SupportedArches: arches(CompDB), Stateful: true})
	} else {
		list = append(list, WorkloadSpec{Component: CompDB, MemoryMiB: 0, DiskMiB: 256, CPUs: 1, SupportedArches: arches(CompVault), Stateful: true})
	}
	list = append(list,
		WorkloadSpec{Component: CompProxy, MemoryMiB: 256, DiskMiB: 128, CPUs: 1, SupportedArches: arches(CompProxy)},
		WorkloadSpec{Component: CompBackup, MemoryMiB: 256, DiskMiB: 1024, CPUs: 1, SupportedArches: arches(CompBackup), Stateful: true},
		WorkloadSpec{Component: CompMonitoring, MemoryMiB: 128, DiskMiB: 64, CPUs: 1, SupportedArches: arches(CompMonitoring)},
	)
	if c.HasRemoteProvider() {
		list = append(list, WorkloadSpec{Component: CompRemote, MemoryMiB: 256, DiskMiB: 64, CPUs: 1, SupportedArches: arches(CompRemote)})
	}
	return list
}

// RecommendPlacement filters hard constraints per node (never aggregating RAM)
// and ranks feasible nodes for resilience and explainability.
func RecommendPlacement(c config.Config, nodes []NodeRecord, archCatalog map[string][]string) (PlacementPlan, error) {
	plan := PlacementPlan{
		Assignments:            make(map[string]string),
		NodeUsage:              make(map[string]NodeResourceUsage),
		Reasons:                make(map[string][]string),
		AggregateMemoryClaimed: false,
		HardwareHA:             "unsupported",
	}
	var eligible []NodeRecord
	nodeByID := make(map[string]NodeRecord)
	for _, n := range nodes {
		if n.Status != StatusEnrolled {
			continue
		}
		eligible = append(eligible, n)
		nodeByID[n.ID] = n
		plan.NodeUsage[n.ID] = NodeResourceUsage{
			NodeID:               n.ID,
			Arch:                 n.Facts.Arch,
			MemoryAllocatableMiB: n.Capacity.AllocatableMemoryMiB,
			DiskAllocatableMiB:   n.Capacity.AllocatableDiskMiB,
			CPUsAllocatable:      n.Capacity.AllocatableCPUs,
		}
	}
	if len(eligible) == 0 {
		return plan, errors.New("no enrolled healthy nodes available for placement")
	}
	workloads := DefaultWorkloads(c, archCatalog)
	pins := placementPins(c.Placement)
	isSQLite := c.DatabaseEngine() != "postgres"

	// Place vault first so SQLite colocation and failure-domain separation have an anchor.
	for _, w := range workloads {
		if isSQLite && w.Component == CompDB {
			vaultNode := plan.Assignments[CompVault]
			if pin := pins[CompDB]; pin != "" && pin != vaultNode {
				return plan, errors.New("sqlite database must co-locate on the same node as vault")
			}
			if err := checkFit(nodeByID[vaultNode], plan.NodeUsage[vaultNode], w); err != nil {
				return plan, err
			}
			assignComponent(&plan, vaultNode, w, []string{"co-located with vault for local SQLite file consistency"})
			continue
		}
		if pin := pins[w.Component]; pin != "" {
			n, ok := nodeByID[pin]
			if !ok {
				return plan, fmt.Errorf("pinned node %q for %s is not enrolled", pin, w.Component)
			}
			if err := checkFit(n, plan.NodeUsage[pin], w); err != nil {
				return plan, fmt.Errorf("manual pin %s -> %s rejected: %w", w.Component, pin, err)
			}
			assignComponent(&plan, pin, w, []string{"operator-pinned placement validated against architecture and capacity"})
			continue
		}
		chosen, reasons, err := pickBestNode(w, eligible, plan, nodeByID)
		if err != nil {
			return plan, err
		}
		assignComponent(&plan, chosen.ID, w, reasons)
	}
	plan.Warnings = collectFailureDomainWarnings(plan.Assignments, nodeByID)
	return plan, nil
}

func placementPins(p *config.Placement) map[string]string {
	out := map[string]string{}
	if p == nil {
		return out
	}
	out[CompVault] = p.Vault
	out[CompDB] = p.DB
	out[CompProxy] = p.Proxy
	out[CompRemote] = p.Remote
	out[CompBackup] = p.Backup
	out[CompMonitoring] = p.Monitoring
	return out
}

func checkFit(n NodeRecord, usage NodeResourceUsage, w WorkloadSpec) error {
	if !slices.Contains(w.SupportedArches, n.Facts.Arch) {
		return fmt.Errorf("image for %s does not support node %s architecture %s (supported: %s)",
			w.Component, n.ID, n.Facts.Arch, strings.Join(w.SupportedArches, ","))
	}
	if usage.MemoryUsedMiB+w.MemoryMiB > n.Capacity.AllocatableMemoryMiB {
		return fmt.Errorf("node %s lacks memory for %s: need %d MiB + %d MiB used > %d MiB allocatable",
			n.ID, w.Component, w.MemoryMiB, usage.MemoryUsedMiB, n.Capacity.AllocatableMemoryMiB)
	}
	if usage.DiskUsedMiB+w.DiskMiB > n.Capacity.AllocatableDiskMiB {
		return fmt.Errorf("node %s lacks disk for %s: need %d MiB + %d MiB used > %d MiB allocatable",
			n.ID, w.Component, w.DiskMiB, usage.DiskUsedMiB, n.Capacity.AllocatableDiskMiB)
	}
	if n.Capacity.AllocatableCPUs < w.CPUs {
		return fmt.Errorf("node %s lacks CPUs for %s: need %d > %d allocatable",
			n.ID, w.Component, w.CPUs, n.Capacity.AllocatableCPUs)
	}
	return nil
}

func assignComponent(plan *PlacementPlan, nodeID string, w WorkloadSpec, reasons []string) {
	plan.Assignments[w.Component] = nodeID
	u := plan.NodeUsage[nodeID]
	u.Components = append(u.Components, w.Component)
	u.MemoryUsedMiB += w.MemoryMiB
	u.DiskUsedMiB += w.DiskMiB
	if w.CPUs > u.CPUsRequired {
		u.CPUsRequired = w.CPUs
	}
	plan.NodeUsage[nodeID] = u
	plan.Reasons[w.Component] = reasons
}

func pickBestNode(w WorkloadSpec, eligible []NodeRecord, plan PlacementPlan, nodeByID map[string]NodeRecord) (NodeRecord, []string, error) {
	type scored struct {
		node    NodeRecord
		score   int
		reasons []string
	}
	var candidates []scored
	var failures []string
	vaultNodeID := plan.Assignments[CompVault]
	vaultNode, hasVault := nodeByID[vaultNodeID]

	for _, n := range eligible {
		if err := checkFit(n, plan.NodeUsage[n.ID], w); err != nil {
			failures = append(failures, err.Error())
			continue
		}
		score, reasons := scoreNode(w, n, hasVault, vaultNode, plan.NodeUsage[n.ID])
		candidates = append(candidates, scored{node: n, score: score, reasons: reasons})
	}
	if len(candidates) == 0 {
		return NodeRecord{}, nil, fmt.Errorf("no single node can host %s (%s)", w.Component, strings.Join(failures, "; "))
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].score != candidates[j].score {
			return candidates[i].score > candidates[j].score
		}
		return candidates[i].node.ID < candidates[j].node.ID
	})
	return candidates[0].node, candidates[0].reasons, nil
}
