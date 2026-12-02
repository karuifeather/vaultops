import { useCallback, useEffect, useState, type FormEvent } from "react";
import { apiClient, ApiError } from "../api/client";
import { StatusBadge } from "../components/StatusBadge";
import type { AuditEntry, EventRecord, Role, UpdatePlan } from "../types/api";

interface Props {
  role: Role;
}

export function OperationsPage({ role }: Props) {
  const [events, setEvents] = useState<EventRecord[]>([]);
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [service, setService] = useState("all");
  const [logs, setLogs] = useState<string[]>([]);
  const [plan, setPlan] = useState<UpdatePlan | null>(null);
  const [preKit, setPreKit] = useState("");
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  const loadFeeds = useCallback(async () => {
    try {
      const [ev, au] = await Promise.all([apiClient.getEvents(25), apiClient.getAudit(25)]);
      setEvents(ev.events ?? []);
      setAudit(au.entries ?? []);
      setError("");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load activity feeds");
    }
  }, []);

  useEffect(() => {
    void loadFeeds();
  }, [loadFeeds]);

  async function handlePlanUpdate() {
    setError("");
    try {
      setPlan(await apiClient.planUpdate());
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Update plan failed");
    }
  }

  async function handleApplyUpdate(e: FormEvent) {
    e.preventDefault();
    setError("");
    setMessage("");
    try {
      const res = await apiClient.applyUpdate({ preUpdateKit: preKit.trim() });
      setMessage(res.applied ? "Update applied and verified." : "Deployment already up to date.");
      await loadFeeds();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Update apply failed");
    }
  }

  async function handleLoadLogs() {
    setError("");
    try {
      const res = await apiClient.getLogs(service, 100);
      setLogs(res.lines ?? []);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Log retrieval failed");
    }
  }

  const canOperate = role === "operator" || role === "admin";

  return (
    <div className="stack">
      <div className="row-between">
        <h2>Updates, Logs &amp; Audit</h2>
        <button type="button" className="btn" onClick={() => void loadFeeds()}>
          Refresh Feeds
        </button>
      </div>

      {message && <p className="alert alert-info">{message}</p>}
      {error && (
        <p role="alert" className="alert alert-danger">
          {error}
        </p>
      )}

      <article className="card">
        <div className="row-between">
          <h3>Pinned Updates</h3>
          <button type="button" className="btn" onClick={() => void handlePlanUpdate()}>
            Preview Update Plan
          </button>
        </div>
        {plan && (
          <dl className="kv top-gap">
            <dt>Policy</dt>
            <dd>{plan.policy}</dd>
            <dt>Updates Available</dt>
            <dd>{String(plan.hasUpdates)}</dd>
            <dt>Major / Schema Change</dt>
            <dd>{String(plan.majorOrSchemaChange)}</dd>
          </dl>
        )}
        {canOperate && (
          <form onSubmit={handleApplyUpdate} className="row-gap top-gap">
            <input
              type="text"
              aria-label="Verified pre-update recovery kit path"
              placeholder="Verified pre-update kit directory"
              value={preKit}
              onChange={(e) => setPreKit(e.target.value)}
              required
            />
            <button type="submit" className="btn btn-primary">
              Apply Pinned Update
            </button>
          </form>
        )}
      </article>

      <article className="card">
        <div className="row-between">
          <h3>Sanitized Service Logs</h3>
          <div className="row-gap">
            <select
              aria-label="Service filter"
              value={service}
              onChange={(e) => setService(e.target.value)}
            >
              <option value="all">all</option>
              <option value="vault">vault</option>
              <option value="proxy">proxy</option>
              <option value="db">db</option>
              <option value="origin">origin</option>
              <option value="tunnel">tunnel</option>
            </select>
            <button type="button" className="btn" onClick={() => void handleLoadLogs()}>
              Load Tail
            </button>
          </div>
        </div>
        <pre className="log-box">{logs.length > 0 ? logs.join("\n") : "No logs loaded."}</pre>
      </article>

      <article className="card">
        <h3>Audit Trail</h3>
        <table className="table">
          <thead>
            <tr>
              <th>Time</th>
              <th>Actor</th>
              <th>Action</th>
              <th>Result</th>
              <th>State</th>
            </tr>
          </thead>
          <tbody>
            {audit.map((a, idx) => (
              <tr key={`${a.timestamp}-${idx}`}>
                <td>{a.timestamp}</td>
                <td>{a.actor}</td>
                <td>{a.action}</td>
                <td>
                  <StatusBadge value={a.result} />
                </td>
                <td>{a.effectiveState || "-"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </article>

      <article className="card">
        <h3>Operational Events</h3>
        <table className="table">
          <thead>
            <tr>
              <th>Time</th>
              <th>Severity</th>
              <th>Category</th>
              <th>Summary</th>
            </tr>
          </thead>
          <tbody>
            {events.map((ev, idx) => (
              <tr key={`${ev.timestamp}-${idx}`}>
                <td>{ev.timestamp}</td>
                <td>
                  <StatusBadge value={ev.severity} />
                </td>
                <td>{ev.category}</td>
                <td>{ev.summary}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </article>
    </div>
  );
}
