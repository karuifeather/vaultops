import { useCallback, useEffect, useState, type FormEvent } from "react";
import { apiClient, ApiError } from "../api/client";
import { StatusBadge } from "../components/StatusBadge";
import type { AccessRecord, Role } from "../types/api";

interface Props {
  role: Role;
  onChanged: () => Promise<void>;
}

const UNLOCK_PHRASE = "unlock-vaultops-remote-access";

export function AccessPage({ role, onChanged }: Props) {
  const [record, setRecord] = useState<AccessRecord | null>(null);
  const [confirmText, setConfirmText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    try {
      setRecord(await apiClient.getAccess());
      setError("");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Unable to load remote access state");
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const canOperate = role === "operator" || role === "admin";
  const isAdmin = role === "admin";

  async function runAction(fn: () => Promise<AccessRecord>) {
    setBusy(true);
    setError("");
    try {
      setRecord(await fn());
      await onChanged();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Access transition failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleUnlock(e: FormEvent) {
    e.preventDefault();
    await runAction(() => apiClient.unlockAccess(confirmText.trim()));
    setConfirmText("");
  }

  return (
    <div className="stack">
      <div className="row-between">
        <h2>Remote Access &amp; Origin Fence</h2>
        <button type="button" className="btn" onClick={() => void load()}>
          Refresh
        </button>
      </div>

      {error && (
        <p role="alert" className="alert alert-danger">
          {error}
        </p>
      )}

      {record && (
        <article className="card">
          <dl className="kv">
            <dt>Effective State</dt>
            <dd>
              <StatusBadge value={record.state} />
            </dd>
            <dt>Desired State</dt>
            <dd>
              <StatusBadge value={record.desired} />
            </dd>
            <dt>Origin Fence</dt>
            <dd>
              <StatusBadge value={record.originFence} />
            </dd>
            <dt>Connector</dt>
            <dd>
              <StatusBadge value={record.connector} />
            </dd>
            <dt>External Check</dt>
            <dd>
              <StatusBadge value={record.externalCheck} />
            </dd>
            <dt>Provider / Hostname</dt>
            <dd>
              {record.provider || "none"} / {record.hostname || "n/a"}
            </dd>
          </dl>
          {record.reason && <p className="muted">Reason: {record.reason}</p>}

          {canOperate && (
            <div className="row-gap top-gap">
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy || record.state === "lockdown"}
                onClick={() => void runAction(() => apiClient.enableAccess())}
              >
                Enable Remote
              </button>
              <button
                type="button"
                className="btn"
                disabled={busy}
                onClick={() => void runAction(() => apiClient.disableAccess())}
              >
                Disable Remote
              </button>
              <button
                type="button"
                className="btn btn-danger"
                disabled={busy}
                onClick={() => void runAction(() => apiClient.lockdownAccess())}
              >
                Emergency Lockdown
              </button>
            </div>
          )}
        </article>
      )}

      {record?.state === "lockdown" && isAdmin && (
        <article className="card">
          <h3>Clear Emergency Lockdown (Admin Only)</h3>
          <p className="muted">
            Type <code>{UNLOCK_PHRASE}</code> to transition from lockdown back to disabled.
          </p>
          <form onSubmit={handleUnlock} className="row-gap">
            <input
              type="text"
              aria-label="Unlock confirmation phrase"
              value={confirmText}
              onChange={(e) => setConfirmText(e.target.value)}
              placeholder={UNLOCK_PHRASE}
              required
            />
            <button
              type="submit"
              className="btn btn-warn"
              disabled={busy || confirmText.trim() !== UNLOCK_PHRASE}
            >
              Unlock to Disabled
            </button>
          </form>
        </article>
      )}
    </div>
  );
}
