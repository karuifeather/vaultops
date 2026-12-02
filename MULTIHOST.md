# Multi-Host Deployment & Heterogeneous Hardware Guide

VaultOps supports incremental expansion across mixed Linux `amd64` and `arm64` hosts (for example, an `amd64` laptop alongside an `arm64` Raspberry Pi) using explicit per-host Docker Compose plans, capacity reservations, failure-domain warnings, and private encrypted inter-node links.

**Explicit boundaries:**
- Multi-host Compose **does not aggregate memory across hosts** (`aggregateMemoryClaimed: false`) and **does not provide automatic hardware HA** (`hardwareHA: unsupported`).
- Every workload must fit a single node's allocatable resources after operator-defined reservations (`reserveCPUCores`, `reserveMemoryMiB`, `reserveDiskMiB`).
- SQLite databases must co-locate on the same node as `vault`; network filesystem placement for SQLite is rejected.

## 1. Opt-In Discovery & Trusted Enrollment

Host discovery never grants trust or enrolls nodes automatically:

```sh
# Optional opt-in reachability and SSH host-key fingerprint check on explicit targets:
vaultops node discover --targets 192.168.1.102

# Pin the verified host key in known_hosts and set ssh.hostKeyFingerprint in vaultops.json, then enroll:
vaultops node enroll --root /srv/vaultops/home --config ./vaultops.json --id laptop
vaultops node enroll --root /srv/vaultops/home --config ./vaultops.json --id pi
```

For token-based agent enrollment without root SSH access, create a single-use expiring token (`vaultops node token-create --root /srv/vaultops/home --id pi --ttl 15m`) and pair `vaultops-agent` with mutual TLS certificates signed by the local cluster CA (`state/agent-ca/`).

## 2. Capacity-Aware Placement & Failure Domains

```sh
vaultops placement recommend --root /srv/vaultops/home --config ./vaultops.json
```

The planner:
1. Filters hard constraints: `enrolled` state, image architecture compatibility (`amd64`/`arm64`), single-node CPU/RAM/disk fit after reservations, SQLite colocation with `vault`, and validated manual pins (`placement.*`).
2. Ranks feasible nodes to separate `backup` and `monitoring` onto independent nodes and failure domains (`failureDomain.power`, `network`, `rack`, `site`) when available.
3. Flags shared power/network/site risks, `sdcard` storage on stateful services, and wireless/non-always-on nodes.

## 3. Private Multi-Host Networking

- **WireGuard overlay (`networking.multihost.transport: "wireguard"`):** Allocates a conflict-free `/24` overlay across all nodes' observed routes/interfaces/Docker subnets, generates Curve25519 keypairs, restricts `AllowedIPs` to `/32` per peer with LAN-only endpoints (no internet control plane), and installs default-deny `vaultops_<id>_mesh` `nftables` rules. When remote access is disabled or locked down, overlay traffic to `origin` / `vault` remains blocked.
- **Bring-your-own VLAN (`networking.multihost.transport: "byo-vlan"`):** Validates pre-existing operator VLAN subnets and addresses without modifying switch/router configuration, and installs scoped `nftables` allowlists.

## 4. Plan, Apply, Drain & Safe Removal

```sh
vaultops plan --config ./vaultops.json --root /srv/vaultops/home --out /tmp/mh-plan.json
sudo vaultops apply --config ./vaultops.json --plan /tmp/mh-plan.json --root /srv/vaultops/home
vaultops status --root /srv/vaultops/home

# Safe drain and removal (refused if node hosts active vault/db or unverified sole backup):
vaultops node drain --root /srv/vaultops/home --config ./vaultops.json --id pi
vaultops node remove --root /srv/vaultops/home --config ./vaultops.json --id pi
```

Removing a node revokes its credentials (`state/revoked.json`), removes only VaultOps-owned containers/mesh rules on that host, and preserves unrelated workloads and external backup repositories.
