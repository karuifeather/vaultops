import { useState } from "react";

interface Props {
  hostname: string;
  lanAddress?: string;
}

type DnsMode = "hosts" | "router" | "pihole";

export function DnsGuide({ hostname, lanAddress }: Props) {
  const [mode, setMode] = useState<DnsMode>("router");
  const [copied, setCopied] = useState("");
  const ip = lanAddress || "<YOUR_SERVER_LAN_IP>";
  const hostsLine = `${ip} ${hostname}`;
  const linuxCmd = `echo "${hostsLine}" | sudo tee -a /etc/hosts`;
  const dnsmasqLine = `address=/${hostname}/${ip}`;

  async function copy(label: string, text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(label);
    } catch {
      setCopied("");
    }
  }

  return (
    <div className="stack">
      <p className="muted">
        Your vault runs at <code>https://{hostname}</code> so HTTPS certificates and Bitwarden apps
        work cleanly. Pick the option that matches your home network—no standalone DNS server is
        required to start:
      </p>

      <div className="row-gap" role="tablist" aria-label="Local DNS options">
        {(
          [
            ["router", "1. Home Router (Best for All Devices)"],
            ["hosts", "2. This Computer Only (/etc/hosts)"],
            ["pihole", "3. Pi-hole / AdGuard / dnsmasq"],
          ] as const
        ).map(([key, label]) => (
          <button
            key={key}
            type="button"
            className={`tab ${mode === key ? "tab-active" : ""}`}
            onClick={() => setMode(key)}
          >
            {label}
          </button>
        ))}
      </div>

      {mode === "router" && (
        <div className="stack">
          <ol className="guide-list">
            <li>Open your router admin page and find local DNS / Host Overrides / Custom DNS.</li>
            <li>
              Add a static host record mapping <code>{hostname}</code> to <code>{ip}</code>.
            </li>
            <li>
              On phones or browsers with <strong>DNS-over-HTTPS</strong> or{" "}
              <strong>Private DNS</strong> enabled, allow local LAN DNS or disable strict external
              DNS while on Wi-Fi so <code>{hostname}</code> resolves locally even without internet.
            </li>
          </ol>
          <p className="muted">
            Record to enter: <code>{hostsLine}</code>{" "}
            <button type="button" className="btn" onClick={() => void copy("router", hostsLine)}>
              {copied === "router" ? "Copied" : "Copy mapping"}
            </button>
          </p>
        </div>
      )}

      {mode === "hosts" && (
        <div className="stack">
          <p className="muted">
            Fastest if you do not have router DNS override and only need desktop/laptop access for
            now (mobile phones cannot edit hosts files):
          </p>
          <div>
            <strong>Linux / macOS:</strong>
            <div className="row-gap top-gap">
              <code>{linuxCmd}</code>
              <button type="button" className="btn" onClick={() => void copy("linux", linuxCmd)}>
                {copied === "linux" ? "Copied" : "Copy"}
              </button>
            </div>
          </div>
          <div>
            <strong>
              Windows (Administrator Notepad on C:\Windows\System32\drivers\etc\hosts):
            </strong>
            <div className="row-gap top-gap">
              <code>{hostsLine}</code>
              <button type="button" className="btn" onClick={() => void copy("win", hostsLine)}>
                {copied === "win" ? "Copied" : "Copy"}
              </button>
            </div>
          </div>
        </div>
      )}

      {mode === "pihole" && (
        <div className="stack">
          <ol className="guide-list">
            <li>
              <strong>Pi-hole:</strong> Local DNS &rarr; DNS Records &rarr; Domain{" "}
              <code>{hostname}</code>, IP <code>{ip}</code>.
            </li>
            <li>
              <strong>AdGuard Home:</strong> Filters &rarr; DNS rewrites &rarr;{" "}
              <code>{hostname}</code> &rarr; <code>{ip}</code>.
            </li>
            <li>
              <strong>dnsmasq:</strong> Add <code>{dnsmasqLine}</code>{" "}
              <button
                type="button"
                className="btn"
                onClick={() => void copy("dnsmasq", dnsmasqLine)}
              >
                {copied === "dnsmasq" ? "Copied" : "Copy"}
              </button>
            </li>
          </ol>
        </div>
      )}
    </div>
  );
}
