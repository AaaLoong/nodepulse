import { apiFetch, apiFetchRaw, withIdempotency } from "./api-client";
import type {
  AccessAnalyticsSnapshot,
  AccessApplicationsResponse,
  AccessDetailsResponse,
  AdminSessionItem,
  AuditLogsResponse,
  AuthStatusResponse,
  BackupRecord,
  BackupRestorePreview,
  BackupVerifyReport,
  CertStatusResponse,
  ClientSummary,
  CoresResponse,
  DiagnosticsResponse,
  OverviewResponse,
  RevealedClientSecrets,
  RevealedUserSecrets,
  RuleTemplateConfig,
  RuleTemplatesResponse,
  RuleValidationReport,
  SettingsResponse,
  StatsStorageResponse,
  StatsSummaryResponse,
  SubscriptionPreviewResponse,
  UserItem,
  WebhookConfigView,
  WebhookDeliveryRecord,
  XrayInstalledVersion,
  XrayReleasesResponse,
  XrayTaskItem,
} from "@/types/api";

export const authApi = {
  status: () => apiFetch<AuthStatusResponse>("/auth/status"),
  statusRaw: () => apiFetchRaw<AuthStatusResponse>("/auth/status"),
  login: (username: string, password: string) =>
    apiFetch<AuthStatusResponse>("/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    }),
  logout: () => apiFetch("/auth/logout", { method: "POST" }),
  activityRaw: () =>
    apiFetchRaw<AuthStatusResponse>("/auth/activity", {
      method: "POST",
      body: "{}",
    }),
  reauthenticateRaw: (payload: {
    password: string;
    action: string;
    object_id: string;
    request_hash: string;
    idempotency_key: string;
  }) =>
    apiFetchRaw<{ reauth_token?: string; message?: string; error?: string; code?: string }>(
      "/auth/reauthenticate",
      {
        method: "POST",
        body: JSON.stringify(payload),
      }
    ),
  changePassword: (current_password: string, new_password: string) =>
    apiFetch<AuthStatusResponse>("/auth/password", {
      method: "POST",
      body: JSON.stringify({ current_password, new_password }),
    }),
  listSessions: () => apiFetch<{ sessions: AdminSessionItem[] }>("/auth/sessions"),
  revokeSession: (id: string) =>
    apiFetch(`/auth/sessions/${encodeURIComponent(id)}`, { method: "DELETE" }),
  revokeOtherSessions: () =>
    apiFetch<{ revoked: number }>("/auth/sessions/revoke-others", { method: "POST" }),
};

export const overviewApi = {
  get: () => apiFetch<OverviewResponse>("/overview"),
};

export const inboundsApi = {
  generateRealityKeys: () =>
    apiFetch<{ private_key: string; public_key: string; short_id: string }>(
      "/inbounds/generate-reality-keys",
      { method: "POST" }
    ),
  create: (payload: Record<string, unknown>) =>
    apiFetch<{ id: number; message?: string }>("/inbounds", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  update: (id: number, payload: Record<string, unknown>) =>
    apiFetch<{ id: number; message?: string }>(`/inbounds/${id}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  remove: (id: number) =>
    apiFetch<{ id: number; message?: string }>(`/inbounds/${id}`, {
      method: "DELETE",
    }),
  revealSecrets: (id: number, reauthToken: string) =>
    apiFetch<{ settings?: Record<string, unknown>; private_key?: string; stats_secret?: string }>(
      `/inbounds/${id}/reveal-secrets`,
      {
        method: "POST",
        headers: { "X-Reauth-Token": reauthToken },
        body: "{}",
      }
    ),
};

export const usersApi = {
  list: () => apiFetch<{ users: UserItem[] }>("/users"),
  create: (payload: Record<string, unknown>) =>
    apiFetch<{ id: number; message?: string }>("/users", {
      method: "POST",
      headers: withIdempotency("create-user"),
      body: JSON.stringify(payload),
    }),
  update: (id: number, payload: Record<string, unknown>) =>
    apiFetch<{ id: number; message?: string }>(`/users/${id}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  remove: (id: number) =>
    apiFetch<{ message?: string }>(`/users/${id}`, {
      method: "DELETE",
      headers: withIdempotency("del-user"),
    }),
  resetTraffic: (id: number) =>
    apiFetch<{ message?: string }>(`/users/${id}/reset-traffic`, {
      method: "POST",
      headers: withIdempotency("reset-traffic"),
      body: "{}",
    }),
  rotateToken: (id: number, version: number) =>
    apiFetch<{ message?: string }>(`/users/${id}/rotate-token`, {
      method: "POST",
      headers: withIdempotency("rot-user-tok"),
      body: JSON.stringify({ version }),
    }),
  rotateCredentials: (id: number, version: number) =>
    apiFetch<{ message?: string }>(`/users/${id}/rotate-credentials`, {
      method: "POST",
      headers: withIdempotency("rot-user-cred"),
      body: JSON.stringify({ protocol: "both", version }),
    }),
  revealSecrets: (id: number, reauthToken: string) =>
    apiFetch<RevealedUserSecrets>(`/users/${id}/reveal-secrets`, {
      method: "POST",
      headers: { "X-Reauth-Token": reauthToken },
      body: "{}",
    }),
  previewSubscription: (id: number, format: string, reauthToken?: string) =>
    apiFetch<SubscriptionPreviewResponse>(
      `/subscriptions/preview/${id}?format=${encodeURIComponent(format)}`,
      {
        headers: reauthToken ? { "X-Reauth-Token": reauthToken } : undefined,
      }
    ),
};

export const clientsApi = {
  listForUser: (userId: number) =>
    apiFetch<{ clients: ClientSummary[] }>(`/users/${userId}/clients?limit=100`),
  create: (userId: number, payload: Record<string, unknown>) =>
    apiFetch<{ id: number; client?: ClientSummary }>(`/users/${userId}/clients`, {
      method: "POST",
      headers: withIdempotency("create-cli"),
      body: JSON.stringify(payload),
    }),
  patch: (clientId: number, payload: Record<string, unknown>) =>
    apiFetch<{ id: number; version: number; client?: ClientSummary }>(`/clients/${clientId}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  setInbounds: (clientId: number, version: number, inboundIds: number[]) =>
    apiFetch(`/clients/${clientId}/inbounds`, {
      method: "PUT",
      body: JSON.stringify({ version, inbound_ids: inboundIds }),
    }),
  rotateCredentials: (clientId: number, version: number) =>
    apiFetch<{ cred_version?: number }>(`/clients/${clientId}/rotate-credentials`, {
      method: "POST",
      headers: withIdempotency("rot-cli-cred"),
      body: JSON.stringify({ version }),
    }),
  rotateToken: (clientId: number, version: number) =>
    apiFetch(`/clients/${clientId}/rotate-token`, {
      method: "POST",
      headers: withIdempotency("rot-cli-tok"),
      body: JSON.stringify({ version }),
    }),
  remove: (clientId: number) =>
    apiFetch(`/clients/${clientId}`, {
      method: "DELETE",
      headers: withIdempotency("del-cli"),
    }),
  revealSecrets: (clientId: number, reauthToken: string) =>
    apiFetch<RevealedClientSecrets>(`/clients/${clientId}/reveal-secrets`, {
      method: "POST",
      headers: { "X-Reauth-Token": reauthToken },
      body: "{}",
    }),
  previewSubscription: (clientId: number, format: string, reauthToken?: string) =>
    apiFetch<SubscriptionPreviewResponse>(
      `/subscriptions/clients/${clientId}/preview?format=${encodeURIComponent(format)}`,
      {
        headers: reauthToken ? { "X-Reauth-Token": reauthToken } : undefined,
      }
    ),
};

export const rulesApi = {
  get: () => apiFetch<RuleTemplatesResponse>("/rules/templates"),
  preview: (name: string, config: RuleTemplateConfig) =>
    apiFetch<{ report: RuleValidationReport; sample_head: string[]; sample_tail: string[] }>(
      "/rules/templates/preview",
      {
        method: "POST",
        body: JSON.stringify({ name, config }),
      }
    ),
  save: (name: string, note: string, config: RuleTemplateConfig) =>
    apiFetch<{ version: number; report: RuleValidationReport }>("/rules/templates", {
      method: "POST",
      body: JSON.stringify({ name, note, config }),
    }),
  rollback: (version: number) =>
    apiFetch(`/rules/templates/${encodeURIComponent(String(version))}/rollback`, {
      method: "POST",
      body: "{}",
    }),
  resetDefault: () =>
    apiFetch<{ version: number }>("/rules/templates/reset-default", {
      method: "POST",
      body: "{}",
    }),
};

export const statsApi = {
  summary: (query: string) => apiFetch<StatsSummaryResponse>(`/stats/summary?${query}`),
  storage: () => apiFetch<StatsStorageResponse>("/stats/storage"),
  accessDetails: (query: string) => apiFetch<AccessDetailsResponse>(`/stats/access-details?${query}`),
  cleanupAccessDetails: () =>
    apiFetch<{ report?: { deleted_rows?: number } }>("/stats/access-details/cleanup", {
      method: "POST",
      body: "{}",
    }),
  manualPurge: (
    payload: Record<string, unknown>,
    idemKey: string,
    reauthToken: string
  ) =>
    apiFetch<{ deleted_daily_rows?: number; deleted_monthly_rows?: number }>(
      "/stats/aggregates/manual-purge",
      {
        method: "POST",
        headers: { "Idempotency-Key": idemKey, "X-Reauth-Token": reauthToken },
        body: JSON.stringify(payload),
      }
    ),
};

export const accessAnalyticsApi = {
  snapshot: (query: string, signal?: AbortSignal) =>
    apiFetch<AccessAnalyticsSnapshot>(`/stats/access-analytics?${query}`, { signal }),
  applications: (query: string, signal?: AbortSignal) =>
    apiFetch<AccessApplicationsResponse>(`/stats/access-analytics/applications?${query}`, {
      signal,
    }),
};

export const coresApi = {
  get: () => apiFetch<CoresResponse>("/cores"),
  restart: (service: string) =>
    apiFetch<{ message?: string }>(`/cores/${encodeURIComponent(service)}/restart`, {
      method: "POST",
    }),
  apply: () => apiFetch<{ message?: string }>("/cores/apply", { method: "POST" }),
  diagnostics: () => apiFetch<DiagnosticsResponse>("/ops/diagnostics"),
  certStatus: () => apiFetch<CertStatusResponse>("/ops/cert/status"),
  certCheck: (tlsConnectAddr?: string) =>
    apiFetch<{ check?: { overall_ok?: boolean; error_message?: string } }>("/ops/cert/check", {
      method: "POST",
      body: JSON.stringify(
        tlsConnectAddr ? { tls_connect_addr: tlsConnectAddr, skip_tls_probe: false } : { skip_tls_probe: false }
      ),
    }),
  xrayReleases: (query: string) =>
    apiFetch<XrayReleasesResponse>(`/ops/xray/releases?${query}`),
  xrayVersions: () =>
    apiFetch<{ versions: XrayInstalledVersion[] }>("/ops/xray/versions"),
  xrayTasks: () => apiFetch<{ tasks: XrayTaskItem[] }>("/ops/xray/tasks"),
  xrayTask: (taskId: string) =>
    apiFetch<{ task?: XrayTaskItem }>(`/ops/xray/tasks/${encodeURIComponent(taskId)}`),
  xrayCancelTask: (taskId: string) =>
    apiFetch(`/ops/xray/tasks/${encodeURIComponent(taskId)}/cancel`, {
      method: "POST",
      body: "{}",
    }),
  xrayDeploy: (payload: { tag: string; idempotency_key: string }, idemKey: string, reauthToken: string) =>
    apiFetch<{ task_id?: string }>("/ops/xray/deploy", {
      method: "POST",
      headers: { "Idempotency-Key": idemKey, "X-Reauth-Token": reauthToken },
      body: JSON.stringify(payload),
    }),
  xrayRollbackRaw: (
    payload: {
      target_tag: string;
      use_saved_config: boolean;
      saved_config_version: number | null;
      idempotency_key: string;
    },
    idemKey: string,
    reauthToken: string
  ) =>
    apiFetchRaw<{
      ok?: boolean;
      code?: string;
      error?: string;
      message?: string;
      task_id?: string;
      has_saved_config?: boolean;
      available_saved_config_version?: number;
      diff?: unknown;
    }>("/ops/xray/rollback", {
      method: "POST",
      headers: { "Idempotency-Key": idemKey, "X-Reauth-Token": reauthToken },
      body: JSON.stringify(payload),
    }),
};

export const backupsApi = {
  list: () => apiFetch<{ backups: BackupRecord[] }>("/backups"),
  createManual: (include_stats: boolean, note: string) =>
    apiFetch<{ backup?: BackupRecord }>("/backups/manual", {
      method: "POST",
      body: JSON.stringify({ include_stats, note }),
    }),
  importPackage: (rawText: string) =>
    apiFetch<{ backup?: BackupRecord }>("/backups/import", {
      method: "POST",
      body: rawText,
    }),
  verifyRaw: (id: string) =>
    apiFetchRaw<{ report?: BackupVerifyReport }>(`/backups/${encodeURIComponent(id)}/verify`, {
      method: "POST",
      body: "{}",
    }),
  previewRestore: (id: string) =>
    apiFetch<{ preview_id?: string; preview?: BackupRestorePreview }>(
      `/backups/${encodeURIComponent(id)}/preview-restore`,
      {
        method: "POST",
        body: "{}",
      }
    ),
  restore: (
    id: string,
    payload: Record<string, unknown>,
    idemKey: string,
    reauthToken: string
  ) =>
    apiFetch<{
      message?: string;
      operation_id?: string;
      operation_status?: string;
      sessions_invalidated?: boolean;
    }>(`/backups/${encodeURIComponent(id)}/restore`, {
      method: "POST",
      headers: { "Idempotency-Key": idemKey, "X-Reauth-Token": reauthToken },
      body: JSON.stringify(payload),
    }),
  remove: (id: string) =>
    apiFetch(`/backups/${encodeURIComponent(id)}`, { method: "DELETE" }),
};

export const auditApi = {
  getWebhook: () =>
    apiFetch<{ webhook: WebhookConfigView | null; deliveries: WebhookDeliveryRecord[] }>(
      "/alerts/webhooks"
    ),
  saveWebhook: (payload: Record<string, unknown>) =>
    apiFetch("/alerts/webhooks", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  testWebhook: (message: string) =>
    apiFetch<{ outcome?: { delivered?: boolean; http_status?: number; status?: string; error?: string } }>(
      "/alerts/webhooks/test",
      {
        method: "POST",
        body: JSON.stringify({ message }),
      }
    ),
  listLogs: (query: string) => apiFetch<AuditLogsResponse>(`/audit-logs?${query}`),
};

export const logsApi = {
  get: (service: string, lines: number | string) =>
    apiFetch<{ lines: string[] }>(
      `/logs?service=${encodeURIComponent(service)}&lines=${encodeURIComponent(String(lines))}`
    ),
};

export const settingsApi = {
  get: () => apiFetch<SettingsResponse>("/settings"),
  saveRegionLabel: (region_label: string) =>
    apiFetch("/settings", {
      method: "PUT",
      body: JSON.stringify({ region_label }),
    }),
};
