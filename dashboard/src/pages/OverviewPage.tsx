import { useState } from "react";
import { apiClient, ApiError } from "../api/client";
import { StatusBadge } from "../components/StatusBadge";
import type { Role, StatusReport } from "../types/api";

interface Props {
  status: StatusReport | null;
  role: Role;
  onRefresh: () => Promise<void>;
}

export function OverviewPage({ status, role, onRefresh }: Props) {
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");

  if (!status) {
    return <p className="muted">Loading deployment status...</p>;
  }

  const canOperate = role === "operator" || role === "admin";

  async function handleRepair() {
    setBusy(true);
    setNotice("");
    setError("");
    try {
      const res = await apiClient.repairService();
      setNotice(res.message);
      await onRefresh();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Repair request failed");
    } finally {
      setBusy(false);
    }
  }

  const services = Object.values(status.services ?? {});

  return (
    <div className="stack">
      <div className="row-between">
        <h2>Deployment Overview</h2>
        <div className="row-gap">
          <button type="button" className="btn" onClick={() => void onRefresh()}>
            Refresh
          </button>
          {canOperate && !status.healthy && (
            <button type="button" className="btn btn-warn" onClick={handleRepair} disabled={busy}>
              {busy ? "Repairing..." : "Attempt bounded repair"}
            </button>
          )}
        </div>
      </div>

      {notice && <p className="alert alert-info">{notice}</p>}
      {error && (
        <p role="alert" className="alert alert-danger">
          {error}
        </p>
      )}
      {status.issues && status.issues.length > 0 && (
        <div className="alert alert-danger" role="status">
          <strong>Diagnostics:</strong>
          <ul>
            {status.issues.map((issue) => (
              <li key={issue}>{issue}</li>
            ))}
          </ul>
        </div>
      )}

      <div className="grid-cards">
        <article className="card">
          <h3>Core State</h3>
          <dl className="kv">
            <dt>Deployment</dt>
            <dd>{status.deployment}</dd>
            <dt>Mode</dt>
            <dd>{status.mode}</dd>
            <dt>Phase</dt>
            <dd>
              <StatusBadge value={status.phase} />
            </dd>
            <dt>Overall Health</dt>
            <dd>
              <StatusBadge value={status.healthy ? "healthy" : "degraded"} />
            </dd>
            <dt>Database</dt>
            <dd>{status.databaseEngine}</dd>
            <dt>Hardware HA</dt>
            <dd>
              <StatusBadge value={status.hardwareHA} />
            </dd>
          </dl>
        </article>

        <article className="card">
          <h3>Network &amp; TLS</h3>
          <dl className="kv">
            <dt>Firewall Policy</dt>
            <dd>
              <StatusBadge value={status.policy} />
            </dd>
            <dt>LAN Listener</dt>
            <dd>
              <StatusBadge value={status.lanListener} />
            </dd>
            <dt>HTTPS</dt>
            <dd>
              <StatusBadge value={status.https} />
            </dd>
            <dt>DNS</dt>
            <dd>
              <StatusBadge value={status.dns} />
            </dd>
            <dt>Local CA</dt>
            <dd>
              <StatusBadge value={status.localCAStatus?.state ?? status.localCA} />
            </dd>
            <dt>Disk Free</dt>
            <dd>{status.diskFreeMiB !== undefined ? `${status.diskFreeMiB} MiB` : "unknown"}</dd>
          </dl>
        </article>

        <article className="card">
          <h3>Protection &amp; Last Operation</h3>
          <dl className="kv">
            <dt>Backup</dt>
            <dd>{status.backup ?? "unknown"}</dd>
            <dt>Clean-Host Restore</dt>
            <dd>
              <StatusBadge value={status.endToEndRestore} />
            </dd>
            <dt>Measured RPO</dt>
            <dd>
              {status.measuredRPOSeconds !== undefined ? `${status.measuredRPOSeconds}s` : "n/a"}
            </dd>
            <dt>Operation</dt>
            <dd>
              {status.currentOperation ? (
                <span>
                  {status.currentOperation.kind} (
                  <StatusBadge value={status.currentOperation.status} />)
                </span>
              ) : (
                "none recorded"
              )}
            </dd>
          </dl>
        </article>
      </div>

      {services.length > 0 && (
        <section className="card">
          <h3>Owned Services</h3>
          <table className="table">
            <thead>
              <tr>
                <th>Service</th>
                <th>State</th>
                <th>Health</th>
              </tr>
            </thead>
            <tbody>
              {services.map((svc) => (
                <tr key={svc.Service}>
                  <td>{svc.Service}</td>
                  <td>
                    <StatusBadge value={svc.State} />
                  </td>
                  <td>
                    <StatusBadge value={svc.Health || "n/a"} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
    </div>
  );
}
