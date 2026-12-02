import { useCallback, useEffect, useState, type FormEvent } from "react";
import { apiClient, ApiError } from "../api/client";
import { StatusBadge } from "../components/StatusBadge";
import type { DiscoveryResult, InventoryNode, PlacementPlan, Role } from "../types/api";

interface Props {
  role: Role;
}

export function NodesPage({ role }: Props) {
  const [nodes, setNodes] = useState<InventoryNode[]>([]);
  const [placement, setPlacement] = useState<PlacementPlan | null>(null);
  const [targets, setTargets] = useState("");
  const [discovery, setDiscovery] = useState<DiscoveryResult[]>([]);
  const [tokenOut, setTokenOut] = useState("");
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    try {
      const inv = await apiClient.getNodes();
      setNodes(inv.nodes ?? []);
      setError("");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load node inventory");
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const canOperate = role === "operator" || role === "admin";
  const isAdmin = role === "admin";

  async function handleRecommend() {
    setError("");
    try {
      setPlacement(await apiClient.recommendPlacement());
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Placement recommendation failed");
    }
  }

  async function handleDiscover(e: FormEvent) {
    e.preventDefault();
    setError("");
    const list = targets
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    try {
      const res = await apiClient.discoverNodes(list);
      setDiscovery(res.results ?? []);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Discovery failed");
    }
  }

  async function handleDrain(nodeID: string) {
    setError("");
    setMessage("");
    try {
      const res = await apiClient.drainNode(nodeID);
      setMessage(`Node ${res.nodeID} drained (backups preserved=${String(res.preserveBackups)}).`);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Drain blocked");
    }
  }

  async function handleToken(nodeID: string) {
    setError("");
    setTokenOut("");
    try {
      const res = await apiClient.createNodeToken(nodeID, 15);
      setTokenOut(`Single-use token for ${res.nodeID} (expires ${res.expiresAt}): ${res.token}`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Token creation failed");
    }
  }

  return (
    <div className="stack">
      <div className="row-between">
        <h2>Multi-Host Inventory &amp; Placement</h2>
        <div className="row-gap">
          <button type="button" className="btn" onClick={() => void load()}>
            Refresh
          </button>
          <button type="button" className="btn btn-primary" onClick={() => void handleRecommend()}>
            Recommend Placement
          </button>
        </div>
      </div>

      {message && <p className="alert alert-info">{message}</p>}
      {tokenOut && <p className="alert alert-info">{tokenOut}</p>}
      {error && (
        <p role="alert" className="alert alert-danger">
          {error}
        </p>
      )}

      <article className="card">
        <h3>Enrolled Nodes</h3>
        {nodes.length === 0 ? (
          <p className="muted">
            No multi-host inventory nodes enrolled yet (single-host Compose mode).
          </p>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>ID</th>
                <th>Address</th>
                <th>Arch</th>
                <th>Status</th>
                <th>Allocatable RAM</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {nodes.map((n) => (
                <tr key={n.id}>
                  <td>{n.id}</td>
                  <td>{n.address}</td>
                  <td>{n.facts?.arch || "unknown"}</td>
                  <td>
                    <StatusBadge value={n.status} />
                  </td>
                  <td>{n.capacity ? `${n.capacity.allocatableMemoryMiB} MiB` : "-"}</td>
                  <td className="row-gap">
                    {canOperate && (
                      <button type="button" className="btn" onClick={() => void handleDrain(n.id)}>
                        Drain
                      </button>
                    )}
                    {isAdmin && (
                      <button type="button" className="btn" onClick={() => void handleToken(n.id)}>
                        Issue Token
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </article>

      {placement && (
        <article className="card">
          <h3>Placement Plan</h3>
          <p className="muted">
            Aggregate Memory Claimed: {String(placement.aggregateMemoryClaimed)} | Hardware HA:{" "}
            <StatusBadge value={placement.hardwareHA} />
          </p>
          <dl className="kv">
            {Object.entries(placement.assignments).map(([comp, node]) => (
              <div key={comp} className="kv-pair">
                <dt>{comp}</dt>
                <dd>{node}</dd>
              </div>
            ))}
          </dl>
        </article>
      )}

      {canOperate && (
        <article className="card">
          <h3>Opt-In Target Discovery</h3>
          <form onSubmit={handleDiscover} className="row-gap">
            <input
              type="text"
              aria-label="Private IPv4 targets"
              placeholder="192.168.1.101, 192.168.1.102"
              value={targets}
              onChange={(e) => setTargets(e.target.value)}
              required
            />
            <button type="submit" className="btn">
              Probe Targets
            </button>
          </form>
          {discovery.length > 0 && (
            <table className="table top-gap">
              <thead>
                <tr>
                  <th>Address</th>
                  <th>Reachable</th>
                  <th>Host Key Fingerprint</th>
                </tr>
              </thead>
              <tbody>
                {discovery.map((d) => (
                  <tr key={d.address}>
                    <td>
                      {d.address}:{d.port}
                    </td>
                    <td>{String(d.reachable)}</td>
                    <td>{d.hostKeyFingerprint || d.note || "-"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </article>
      )}
    </div>
  );
}
