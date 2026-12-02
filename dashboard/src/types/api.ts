export type Role = "viewer" | "operator" | "admin";

export interface SessionInfo {
  username: string;
  role: Role;
  csrfToken?: string;
  expiresAt?: string;
}

export interface ServiceState {
  Service: string;
  State: string;
  Health: string;
}

export interface AccessRecord {
  state: string;
  desired: string;
  provider?: string;
  hostname?: string;
  originFence: string;
  connector: string;
  externalCheck: string;
  operationID?: string;
  reason?: string;
  updatedAt: string;
}

export interface CertStatus {
  state: string;
  expiresAt?: string;
  remainingHours?: number;
}

export interface OperationRecord {
  id: string;
  kind: string;
  stage: string;
  status: string;
  startedAt: string;
  updatedAt: string;
  error?: string;
}

export interface NodeHealth {
  nodeID: string;
  healthy: boolean;
  meshVerified?: boolean;
  wireGuardUp?: boolean;
  diskFreeMiB?: number;
  detail?: string;
}

export interface PlacementNodeUsage {
  arch: string;
  components: string[];
  memoryUsedMiB: number;
  memoryAllocatableMiB: number;
  diskUsedMiB: number;
  diskAllocatableMiB: number;
}

export interface PlacementPlan {
  assignments: Record<string, string>;
  reasons?: Record<string, string[]>;
  nodeUsage?: Record<string, PlacementNodeUsage>;
  warnings?: string[];
  aggregateMemoryClaimed: boolean;
  hardwareHA: string;
}

export interface StatusReport {
  deployment: string;
  mode: string;
  phase: string;
  databaseEngine: string;
  healthy: boolean;
  services?: Record<string, ServiceState>;
  policy?: string;
  remote?: AccessRecord;
  lanListener?: string;
  https?: string;
  dns?: string;
  storage?: string;
  localCA?: string;
  localCAStatus?: CertStatus;
  diskFreeMiB?: number;
  backup?: string;
  endToEndRestore?: string;
  measuredRPOSeconds?: number;
  lastRestoreDurationMS?: number;
  currentOperation?: OperationRecord;
  placement?: PlacementPlan;
  nodes?: Record<string, NodeHealth>;
  aggregateMemoryClaimed: boolean;
  hardwareHA: string;
  issues?: string[];
}

export interface BackupStatusReport {
  snapshotStatus: string;
  snapshotID?: string;
  kitPath?: string;
  checkedAt?: string;
  endToEndRestore: string;
  restoreVerifiedAt?: string;
  lastRestoreDurationMS?: number;
  measuredRPOSeconds?: number;
}

export interface BackupResult {
  snapshotID: string;
  kitPath: string;
  remoteStatus: string;
}

export interface RestoreVerifyResult {
  snapshotID: string;
  databaseEngine: string;
  snapshotAgeSeconds: number;
  durationMS: number;
}

export interface KitSummary {
  name: string;
  snapshotID: string;
  databaseEngine: string;
  repository: string;
  fileCount: number;
  ageSeconds: number;
}

export interface UpdatePlan {
  deployment: string;
  policy: string;
  hasUpdates: boolean;
  majorOrSchemaChange: boolean;
  unattendedAllowed: boolean;
  changes?: string[];
  warnings?: string[];
}

export interface UpdateResult {
  applied: boolean;
  plan: UpdatePlan;
  recoveryPlan?: { preUpdateKitPath?: string };
}

export interface EventRecord {
  timestamp: string;
  severity: string;
  category: string;
  summary: string;
  detail?: string;
}

export interface AuditEntry {
  timestamp: string;
  operationID: string;
  actor: string;
  action: string;
  result: string;
  durationMS: number;
  effectiveState?: string;
  detail?: string;
}

export interface InventoryNode {
  id: string;
  address: string;
  status: string;
  authMethod: string;
  facts?: {
    arch?: string;
    platform?: string;
    dockerVersion?: string;
    composeVersion?: string;
    wireGuardAvailable?: boolean;
  };
  capacity?: {
    allocatableCPUs: number;
    allocatableMemoryMiB: number;
    allocatableDiskMiB: number;
    reservedMemoryMiB: number;
  };
  failureDomain?: {
    power?: string;
    network?: string;
    site?: string;
  };
}

export interface InventoryState {
  nodes: InventoryNode[];
}

export interface DiscoveryResult {
  address: string;
  port: number;
  reachable: boolean;
  hostKeyFingerprint?: string;
  note?: string;
}

export interface DrainPlan {
  nodeID: string;
  preserveBackups: boolean;
  drainedComponents?: string[];
}

export interface TokenIssued {
  tokenID: string;
  nodeID: string;
  expiresAt: string;
  token: string;
}

export interface EnrollmentStatus {
  active: boolean;
  clientIP?: string;
  expiresAt?: string;
}

export interface ClientSetupInfo {
  deployment: string;
  deployed: boolean;
  hostname: string;
  vaultURL: string;
  lanAddress?: string;
  remoteEnabled: boolean;
  remoteHostname?: string;
  caPresent: boolean;
  caSHA256?: string;
  caExpiresAt?: string;
  enrollment: EnrollmentStatus;
}
