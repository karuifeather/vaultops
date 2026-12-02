import { useState } from "react";

interface Props {
  deployment: string;
  caPresent: boolean;
  caSHA256?: string;
  caExpiresAt?: string;
}

type OsTab = "linux" | "macos" | "windows" | "ios" | "android" | "firefox";

export function CertTrustGuide({ deployment, caPresent, caSHA256, caExpiresAt }: Props) {
  const [osTab, setOsTab] = useState<OsTab>("linux");
  const filename = `${deployment || "vaultops"}-root-ca.crt`;

  return (
    <div className="stack">
      <div className="row-between">
        <div>
          <p className="muted">
            Vaultwarden uses Caddy&apos;s private internal CA. Install this public root certificate
            on each device before opening Bitwarden (never bypass browser certificate warnings).
          </p>
          {caPresent ? (
            <p className="muted">
              <strong>SHA-256:</strong> <code>{caSHA256}</code>
              {caExpiresAt ? ` | Expires: ${caExpiresAt}` : ""}
            </p>
          ) : (
            <p className="alert alert-danger">
              Root CA certificate not found yet. Deploy and start the stack with{" "}
              <code>vaultops apply</code> first so Caddy generates{" "}
              <code>caddy-data/.../local/root.crt</code>.
            </p>
          )}
        </div>
        {caPresent && (
          <a className="btn btn-primary" href="/api/v1/client-setup/ca.crt" download={filename}>
            Download {filename}
          </a>
        )}
      </div>

      <div className="row-gap" role="tablist" aria-label="Operating system certificate trust">
        {(
          [
            ["linux", "Linux"],
            ["macos", "macOS"],
            ["windows", "Windows"],
            ["ios", "iOS / iPadOS"],
            ["android", "Android"],
            ["firefox", "Firefox"],
          ] as const
        ).map(([key, label]) => (
          <button
            key={key}
            type="button"
            className={`tab ${osTab === key ? "tab-active" : ""}`}
            onClick={() => setOsTab(key)}
          >
            {label}
          </button>
        ))}
      </div>

      {osTab === "linux" && (
        <pre className="log-box">
          {`sudo cp ~/Downloads/${filename} /usr/local/share/ca-certificates/\nsudo update-ca-certificates`}
        </pre>
      )}
      {osTab === "macos" && (
        <pre className="log-box">
          {`sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ~/Downloads/${filename}`}
        </pre>
      )}
      {osTab === "windows" && (
        <pre className="log-box">
          {`certutil -addstore -f "ROOT" %USERPROFILE%\\Downloads\\${filename}`}
        </pre>
      )}
      {osTab === "ios" && (
        <ol className="guide-list">
          <li>
            Download <code>{filename}</code> in Safari &rarr; Settings &rarr; Profile Downloaded
            &rarr; Install.
          </li>
          <li>
            Go to Settings &rarr; General &rarr; About &rarr; Certificate Trust Settings and enable
            full trust for this root certificate.
          </li>
        </ol>
      )}
      {osTab === "android" && (
        <ol className="guide-list">
          <li>
            Open Settings &rarr; Security &amp; privacy &rarr; More security settings &rarr;
            Encryption &amp; credentials &rarr; Install a certificate &rarr; CA certificate.
          </li>
          <li>
            Select <code>{filename}</code> and confirm.
          </li>
        </ol>
      )}
      {osTab === "firefox" && (
        <ol className="guide-list">
          <li>
            Open <code>about:settings#privacy</code> &rarr; Certificates &rarr; View Certificates
            &rarr; Authorities &rarr; Import <code>{filename}</code> (or enable{" "}
            <code>security.enterprise_roots.enabled</code> in <code>about:config</code>).
          </li>
        </ol>
      )}
    </div>
  );
}
