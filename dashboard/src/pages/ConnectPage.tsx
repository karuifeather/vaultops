import { useCallback, useEffect, useState, type FormEvent } from "react";
import { apiClient, ApiError } from "../api/client";
import { CertTrustGuide } from "../components/CertTrustGuide";
import { DnsGuide } from "../components/DnsGuide";
import { StatusBadge } from "../components/StatusBadge";
import type { ClientSetupInfo, Role } from "../types/api";

interface Props {
  role: Role;
}

export function ConnectPage({ role }: Props) {
  const [info, setInfo] = useState<ClientSetupInfo | null>(null);
  const [clientIP, setClientIP] = useState("");
  const [minutes, setMinutes] = useState(10);
  const [busy, setBusy] = useState(false);
  const [copiedURL, setCopiedURL] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    try {
      setInfo(await apiClient.getClientSetup());
      setError("");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load Bitwarden client setup");
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const canOperate = role === "operator" || role === "admin";

  async function handleOpenSignup(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const st = await apiClient.openEnrollment(clientIP.trim(), minutes);
      setMessage(
        `Signup window opened for ${st.clientIP} until ${st.expiresAt ?? "expiry"}. Create your account in Bitwarden, then close registration.`,
      );
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to open signup window");
    } finally {
      setBusy(false);
    }
  }

  async function handleCloseSignup() {
    setBusy(true);
    setError("");
    setMessage("");
    try {
      await apiClient.closeEnrollment();
      setMessage("Bitwarden registration closed.");
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to close signup window");
    } finally {
      setBusy(false);
    }
  }

  async function copyURL(url: string) {
    try {
      await navigator.clipboard.writeText(url);
      setCopiedURL(true);
    } catch {
      setCopiedURL(false);
    }
  }

  if (!info) {
    return <p className="muted">Loading Bitwarden connection guide...</p>;
  }

  const enrollCmd = `sudo vaultops enroll --root /srv/vaultops/${info.deployment} --client-ip ${clientIP.trim() || "<CLIENT_LAN_IP>"} --minutes ${minutes}`;

  return (
    <div className="stack">
      <div className="row-between">
        <div>
          <h2>Connect &amp; Access Bitwarden</h2>
          <p className="muted">
            VaultOps manages the server; you create and unlock your passwords directly in Bitwarden.
          </p>
        </div>
        <div className="row-gap">
          <button type="button" className="btn" onClick={() => void load()}>
            Refresh
          </button>
          {info.deployed && (
            <a
              className="btn btn-primary"
              href={info.vaultURL}
              target="_blank"
              rel="noopener noreferrer"
            >
              Open Bitwarden Web Vault
            </a>
          )}
        </div>
      </div>

      {!info.deployed && (
        <p className="alert alert-info">
          No applied Vaultwarden stack detected on this root yet. Run <code>vaultops init</code>,{" "}
          <code>vaultops plan</code>, and <code>sudo vaultops apply</code> on the host first, then
          follow Steps 1–4 below.
        </p>
      )}
      {message && <p className="alert alert-info">{message}</p>}
      {error && (
        <p role="alert" className="alert alert-danger">
          {error}
        </p>
      )}

      <article className="card">
        <h3>Step 1: Resolve Your Local Vault Hostname</h3>
        <DnsGuide hostname={info.hostname} lanAddress={info.lanAddress} />
      </article>

      <article className="card">
        <h3>Step 2: Trust Your Private HTTPS Certificate</h3>
        <CertTrustGuide
          deployment={info.deployment}
          caPresent={info.caPresent}
          caSHA256={info.caSHA256}
          caExpiresAt={info.caExpiresAt}
        />
      </article>

      <article className="card">
        <div className="row-between">
          <h3>Step 3: Create Your Bitwarden Account</h3>
          <StatusBadge value={info.enrollment.active ? "open" : "closed"} />
        </div>
        <p className="muted">
          Public signups are disabled by default. Open a temporary 1–15 minute window for one LAN
          device, create your account directly at <code>{info.vaultURL}</code>, then close it
          immediately. VaultOps never asks for your master password.
        </p>
        {info.enrollment.active && (
          <p className="alert alert-info">
            Signup open for <code>{info.enrollment.clientIP}</code> until{" "}
            {info.enrollment.expiresAt}.
          </p>
        )}
        {canOperate && (
          <div className="stack top-gap">
            <form onSubmit={handleOpenSignup} className="row-gap">
              <input
                type="text"
                aria-label="Client LAN IPv4"
                placeholder="192.168.1.20"
                value={clientIP}
                onChange={(e) => setClientIP(e.target.value)}
                required
              />
              <input
                type="number"
                aria-label="Signup window minutes"
                min={1}
                max={15}
                value={minutes}
                onChange={(e) => setMinutes(Number(e.target.value))}
                required
              />
              <button type="submit" className="btn btn-primary" disabled={busy || !info.deployed}>
                Open Signup Window
              </button>
              {info.enrollment.active && (
                <button
                  type="button"
                  className="btn btn-danger"
                  disabled={busy}
                  onClick={() => void handleCloseSignup()}
                >
                  Close Signup Now
                </button>
              )}
            </form>
            <p className="muted">
              If the API process runs without host systemd/Docker privileges, run:{" "}
              <code>{enrollCmd}</code>
            </p>
          </div>
        )}
      </article>

      <article className="card">
        <h3>Step 4: Connect Bitwarden Apps &amp; CLI</h3>
        <div className="row-gap">
          <span>
            Self-hosted Server URL: <code>{info.vaultURL}</code>
          </span>
          <button type="button" className="btn" onClick={() => void copyURL(info.vaultURL)}>
            {copiedURL ? "Copied" : "Copy URL"}
          </button>
        </div>
        <ol className="guide-list top-gap">
          <li>
            <strong>Desktop / Browser Extension / Mobile:</strong> On the Bitwarden sign-in screen,
            choose <strong>Accessing: Self-hosted</strong> and paste <code>{info.vaultURL}</code>.
          </li>
          <li>
            <strong>Bitwarden CLI:</strong> Run <code>bw config server {info.vaultURL}</code> after
            logging out.
          </li>
          <li>
            <strong>Verify offline LAN readiness:</strong> Confirm sync from two LAN devices, then
            test with internet disconnected before relying on it.
          </li>
        </ol>
      </article>
    </div>
  );
}
