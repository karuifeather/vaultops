import { useCallback, useEffect, useState, type FormEvent } from "react";
import { apiClient, ApiError } from "../api/client";
import { StatusBadge } from "../components/StatusBadge";
import type { BackupStatusReport, KitSummary, Role } from "../types/api";

interface Props {
  role: Role;
  onChanged: () => Promise<void>;
}

export function RecoveryPage({ role, onChanged }: Props) {
  const [status, setStatus] = useState<BackupStatusReport | null>(null);
  const [repository, setRepository] = useState("");
  const [passwordFile, setPasswordFile] = useState("");
  const [kitParent, setKitParent] = useState("");
  const [inspectPath, setInspectPath] = useState("");
  const [kitSummary, setKitSummary] = useState<KitSummary | null>(null);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      setStatus(await apiClient.getBackupStatus());
      setError("");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load backup status");
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const canOperate = role === "operator" || role === "admin";

  async function handleRunBackup(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const res = await apiClient.runBackup({ repository, passwordFile, kitParent });
      setMessage(`Snapshot ${res.snapshotID} created; kit: ${res.kitPath}`);
      await load();
      await onChanged();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Backup failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleRestoreVerify() {
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const res = await apiClient.runRestoreVerify({});
      setMessage(
        `Isolated restore verified (${res.snapshotID}, engine=${res.databaseEngine}, rpo=${res.snapshotAgeSeconds}s, rto=${res.durationMS}ms).`,
      );
      await load();
      await onChanged();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Restore verification failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleInspectKit(e: FormEvent) {
    e.preventDefault();
    setError("");
    try {
      setKitSummary(await apiClient.inspectKit(inspectPath.trim()));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Kit inspection failed");
    }
  }

  return (
    <div className="stack">
      <div className="row-between">
        <h2>Backup &amp; Recovery Verification</h2>
        <div className="row-gap">
          <button type="button" className="btn" onClick={() => void load()}>
            Refresh
          </button>
          {canOperate && (
            <button
              type="button"
              className="btn btn-primary"
              disabled={busy}
              onClick={() => void handleRestoreVerify()}
            >
              Run Isolated Restore Verify
            </button>
          )}
        </div>
      </div>

      {message && <p className="alert alert-info">{message}</p>}
      {error && (
        <p role="alert" className="alert alert-danger">
          {error}
        </p>
      )}

      {status && (
        <article className="card">
          <dl className="kv">
            <dt>Snapshot Status</dt>
            <dd>{status.snapshotStatus}</dd>
            <dt>Latest Snapshot</dt>
            <dd>{status.snapshotID || "none"}</dd>
            <dt>End-to-End Restore</dt>
            <dd>
              <StatusBadge value={status.endToEndRestore} />
            </dd>
            <dt>Measured RPO / RTO</dt>
            <dd>
              {status.restoreVerifiedAt
                ? `${status.measuredRPOSeconds ?? 0}s / ${status.lastRestoreDurationMS ?? 0}ms`
                : "not verified"}
            </dd>
          </dl>
        </article>
      )}

      {canOperate && (
        <article className="card">
          <h3>Create Encrypted Backup &amp; Recovery Kit</h3>
          <form onSubmit={handleRunBackup} className="stack">
            <label className="field">
              <span>Restic Repository Path</span>
              <input value={repository} onChange={(e) => setRepository(e.target.value)} required />
            </label>
            <label className="field">
              <span>Restic Password File Path</span>
              <input
                value={passwordFile}
                onChange={(e) => setPasswordFile(e.target.value)}
                required
              />
            </label>
            <label className="field">
              <span>Recovery Kit Parent Directory</span>
              <input value={kitParent} onChange={(e) => setKitParent(e.target.value)} required />
            </label>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              Run Encrypted Backup
            </button>
          </form>
        </article>
      )}

      <article className="card">
        <h3>Inspect Offline Recovery Kit</h3>
        <form onSubmit={handleInspectKit} className="row-gap">
          <input
            type="text"
            aria-label="Recovery kit directory"
            placeholder="/mnt/backup/kits/home-..."
            value={inspectPath}
            onChange={(e) => setInspectPath(e.target.value)}
            required
          />
          <button type="submit" className="btn">
            Inspect Kit
          </button>
        </form>
        {kitSummary && (
          <dl className="kv top-gap">
            <dt>Deployment</dt>
            <dd>{kitSummary.name}</dd>
            <dt>Snapshot</dt>
            <dd>{kitSummary.snapshotID}</dd>
            <dt>Engine / Files</dt>
            <dd>
              {kitSummary.databaseEngine} ({kitSummary.fileCount} files)
            </dd>
          </dl>
        )}
      </article>
    </div>
  );
}
