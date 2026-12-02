interface Props {
  value?: string;
}

function toneFor(raw: string): string {
  const v = raw.toLowerCase();
  if (
    v === "verified" ||
    v === "healthy" ||
    v === "running" ||
    v === "present" ||
    v === "valid" ||
    v === "applied" ||
    v === "closed" ||
    v === "disabled" ||
    v === "stopped" ||
    v === "succeeded" ||
    v === "enrolled"
  ) {
    return "badge-ok";
  }
  if (
    v === "lockdown" ||
    v === "degraded" ||
    v === "failed" ||
    v === "expired" ||
    v === "revoked"
  ) {
    return "badge-danger";
  }
  if (v === "unverified" || v === "expiring-soon" || v === "enabling" || v === "disabling") {
    return "badge-warn";
  }
  return "badge-muted";
}

export function StatusBadge({ value }: Props) {
  const label = value && value.trim() !== "" ? value : "unknown";
  return <span className={`badge ${toneFor(label)}`}>{label}</span>;
}
