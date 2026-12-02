import type {
  AccessRecord,
  AuditEntry,
  BackupResult,
  BackupStatusReport,
  ClientSetupInfo,
  DiscoveryResult,
  DrainPlan,
  EnrollmentStatus,
  EventRecord,
  InventoryState,
  KitSummary,
  PlacementPlan,
  RestoreVerifyResult,
  SessionInfo,
  StatusReport,
  TokenIssued,
  UpdatePlan,
  UpdateResult,
} from "../types/api";

let csrfToken = "";

export function setCsrfToken(token: string): void {
  csrfToken = token;
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  const method = (init.method ?? "GET").toUpperCase();
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (method !== "GET" && method !== "HEAD" && csrfToken) {
    headers.set("X-CSRF-Token", csrfToken);
  }
  const resp = await fetch(path, {
    ...init,
    method,
    headers,
    credentials: "same-origin",
  });
  const text = await resp.text();
  const data = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  if (!resp.ok) {
    const msg = typeof data.error === "string" ? data.error : `Request failed (${resp.status})`;
    throw new ApiError(resp.status, msg);
  }
  return data as T;
}

export const apiClient = {
  getSession: () => request<SessionInfo>("/api/v1/auth/session"),
  login: async (username: string, password: string): Promise<SessionInfo> => {
    const sess = await request<SessionInfo>("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    });
    setCsrfToken(sess.csrfToken ?? "");
    return sess;
  },
  logout: async (): Promise<void> => {
    await request("/api/v1/auth/logout", { method: "POST" });
    setCsrfToken("");
  },
  getStatus: (doctor = false) =>
    request<StatusReport>(doctor ? "/api/v1/doctor" : "/api/v1/status"),
  repairService: () => request<{ message: string }>("/api/v1/doctor", { method: "POST" }),
  getAccess: () => request<AccessRecord>("/api/v1/access"),
  enableAccess: () => request<AccessRecord>("/api/v1/access/enable", { method: "POST" }),
  disableAccess: () => request<AccessRecord>("/api/v1/access/disable", { method: "POST" }),
  lockdownAccess: () => request<AccessRecord>("/api/v1/access/lockdown", { method: "POST" }),
  unlockAccess: (confirm: string) =>
    request<AccessRecord>("/api/v1/access/unlock", {
      method: "POST",
      body: JSON.stringify({ confirm }),
    }),
  getBackupStatus: () => request<BackupStatusReport>("/api/v1/backup/status"),
  runBackup: (body: {
    repository: string;
    passwordFile: string;
    kitParent: string;
    pauseSeconds?: number;
  }) => request<BackupResult>("/api/v1/backup/run", { method: "POST", body: JSON.stringify(body) }),
  runRestoreVerify: (body: { kitPath?: string; repository?: string }) =>
    request<RestoreVerifyResult>("/api/v1/backup/restore-verify", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  inspectKit: (kitPath: string) =>
    request<KitSummary>("/api/v1/backup/kit-inspect", {
      method: "POST",
      body: JSON.stringify({ kitPath }),
    }),
  planUpdate: (catalogPath?: string) =>
    request<UpdatePlan>("/api/v1/updates/plan", {
      method: "POST",
      body: JSON.stringify(catalogPath ? { catalogPath } : {}),
    }),
  applyUpdate: (body: {
    catalogPath?: string;
    repository?: string;
    passwordFile?: string;
    kitParent?: string;
    preUpdateKit?: string;
  }) =>
    request<UpdateResult>("/api/v1/updates/apply", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  getEvents: (limit = 30) =>
    request<{ events: EventRecord[] | null }>(`/api/v1/events?limit=${limit}`),
  getAudit: (limit = 30) =>
    request<{ entries: AuditEntry[] | null }>(`/api/v1/audit?limit=${limit}`),
  getLogs: (service: string, tail = 100) =>
    request<{ service: string; lines: string[] }>(
      `/api/v1/logs?service=${encodeURIComponent(service)}&tail=${tail}`,
    ),
  getNodes: () => request<InventoryState>("/api/v1/nodes"),
  discoverNodes: (targets: string[], port = 22) =>
    request<{ results: DiscoveryResult[] }>("/api/v1/nodes/discover", {
      method: "POST",
      body: JSON.stringify({ targets, port }),
    }),
  drainNode: (nodeID: string) =>
    request<DrainPlan>("/api/v1/nodes/drain", {
      method: "POST",
      body: JSON.stringify({ nodeID }),
    }),
  createNodeToken: (nodeID: string, ttlMinutes = 15) =>
    request<TokenIssued>("/api/v1/nodes/token", {
      method: "POST",
      body: JSON.stringify({ nodeID, ttlMinutes }),
    }),
  recommendPlacement: () => request<PlacementPlan>("/api/v1/placement/recommend"),
  getClientSetup: () => request<ClientSetupInfo>("/api/v1/client-setup"),
  openEnrollment: (clientIP: string, minutes = 10) =>
    request<EnrollmentStatus>("/api/v1/enroll/open", {
      method: "POST",
      body: JSON.stringify({ clientIP, minutes }),
    }),
  closeEnrollment: () => request<EnrollmentStatus>("/api/v1/enroll/close", { method: "POST" }),
};
