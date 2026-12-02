import { useState, type FormEvent } from "react";
import { apiClient, ApiError } from "../api/client";
import type { SessionInfo } from "../types/api";

interface Props {
  onSuccess: (session: SessionInfo) => void;
}

export function LoginView({ onSuccess }: Props) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      const sess = await apiClient.login(username.trim(), password);
      setPassword("");
      onSuccess(sess);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Sign-in failed");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="login-shell">
      <section className="card login-card" aria-labelledby="login-heading">
        <h1 id="login-heading">VaultOps Local Console</h1>
        <p className="muted">
          Authenticate with an operator account created via <code>vaultops api user-add</code>.
          Credentials are verified server-side and never stored in browser storage.
        </p>
        <form onSubmit={handleSubmit} className="stack">
          <label className="field">
            <span>Username</span>
            <input
              type="text"
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              required
            />
          </label>
          <label className="field">
            <span>Password</span>
            <input
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
          </label>
          {error && (
            <p role="alert" className="alert alert-danger">
              {error}
            </p>
          )}
          <button type="submit" className="btn btn-primary" disabled={submitting}>
            {submitting ? "Signing in..." : "Sign in"}
          </button>
        </form>
      </section>
    </main>
  );
}
