import { useCallback, useEffect, useState } from "react";
import { apiClient, ApiError, setCsrfToken } from "./api/client";
import { LoginView } from "./components/LoginView";
import { StatusBadge } from "./components/StatusBadge";
import { AccessPage } from "./pages/AccessPage";
import { ConnectPage } from "./pages/ConnectPage";
import { NodesPage } from "./pages/NodesPage";
import { OperationsPage } from "./pages/OperationsPage";
import { OverviewPage } from "./pages/OverviewPage";
import { RecoveryPage } from "./pages/RecoveryPage";
import type { SessionInfo, StatusReport } from "./types/api";

type Tab = "overview" | "connect" | "access" | "recovery" | "operations" | "nodes";

export function App() {
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [checking, setChecking] = useState(true);
  const [tab, setTab] = useState<Tab>("overview");
  const [status, setStatus] = useState<StatusReport | null>(null);
  const [error, setError] = useState("");

  const refreshStatus = useCallback(async () => {
    try {
      setStatus(await apiClient.getStatus(true));
      setError("");
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setSession(null);
        setCsrfToken("");
        return;
      }
      setError(err instanceof ApiError ? err.message : "Failed to load status");
    }
  }, []);

  useEffect(() => {
    let active = true;
    async function init() {
      try {
        const sess = await apiClient.getSession();
        if (!active) return;
        setCsrfToken(sess.csrfToken ?? "");
        setSession(sess);
        await refreshStatus();
      } catch {
        if (active) setSession(null);
      } finally {
        if (active) setChecking(false);
      }
    }
    void init();
    return () => {
      active = false;
    };
  }, [refreshStatus]);

  async function handleLoginSuccess(sess: SessionInfo) {
    setSession(sess);
    await refreshStatus();
  }

  async function handleLogout() {
    try {
      await apiClient.logout();
    } finally {
      setSession(null);
      setStatus(null);
    }
  }

  if (checking) {
    return (
      <main className="login-shell">
        <p className="muted">Checking operator session...</p>
      </main>
    );
  }

  if (!session) {
    return <LoginView onSuccess={(sess) => void handleLoginSuccess(sess)} />;
  }

  return (
    <div className="app-shell">
      <header className="topbar">
        <div>
          <strong>VaultOps Console</strong>{" "}
          <span className="muted">{status?.deployment ?? "local deployment"}</span>
        </div>
        <div className="row-gap">
          <span className="muted">
            {session.username} (<StatusBadge value={session.role} />)
          </span>
          <button type="button" className="btn" onClick={() => void handleLogout()}>
            Sign out
          </button>
        </div>
      </header>

      <nav className="tabs" aria-label="Dashboard sections">
        {(
          [
            ["overview", "Overview"],
            ["connect", "Bitwarden Setup"],
            ["access", "Remote Access"],
            ["recovery", "Backup & Restore"],
            ["operations", "Updates & Audit"],
            ["nodes", "Nodes & Placement"],
          ] as const
        ).map(([key, label]) => (
          <button
            key={key}
            type="button"
            className={`tab ${tab === key ? "tab-active" : ""}`}
            onClick={() => setTab(key)}
          >
            {label}
          </button>
        ))}
      </nav>

      <main className="main-content">
        {error && (
          <p role="alert" className="alert alert-danger">
            {error}
          </p>
        )}
        {tab === "overview" && (
          <OverviewPage status={status} role={session.role} onRefresh={refreshStatus} />
        )}
        {tab === "connect" && <ConnectPage role={session.role} />}
        {tab === "access" && <AccessPage role={session.role} onChanged={refreshStatus} />}
        {tab === "recovery" && <RecoveryPage role={session.role} onChanged={refreshStatus} />}
        {tab === "operations" && <OperationsPage role={session.role} />}
        {tab === "nodes" && <NodesPage role={session.role} />}
      </main>
    </div>
  );
}

export default App;
