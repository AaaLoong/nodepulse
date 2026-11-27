import {
  ApiError,
  apiFetch,
  apiFetchRaw,
  apiUrl,
  getApiSessionGeneration,
  type ApiRawResult,
} from "@/services/api-client";
import { coresApi } from "@/services/endpoints";
import type {
  AlertItem,
  CertCheckHistoryItem,
  CertInfoSummary,
  CertStatusResponse,
  CoresResponse,
  DiagnosticsCheck,
  DiagnosticsResponse,
  XrayInstalledVersion,
  XrayReleaseItem,
  XrayReleasesResponse,
  XrayTaskItem,
} from "@/types/api";

export interface CollectorSourceHealth {
  source: string;
  last_started_at?: number;
  last_finished_at?: number;
  last_success_at?: number;
  consecutive_failures?: number;
  last_error?: string;
  degraded?: boolean;
  in_flight_skipped?: number;
  latency_ms?: number;
  status?: string;
  gap_since?: number;
  error_code?: string;
  core_generation?: string;
}

export interface CoresResponseDetailed extends Omit<CoresResponse, "collector"> {
  collector: {
    interval_secs: number;
    degraded: boolean;
    sources?: CollectorSourceHealth[];
  };
}

export interface CoreDiagItemDetailed {
  name: string;
  service: string;
  binary_path: string;
  binary_exists: boolean;
  binary_executable: boolean;
  version: string;
  active: boolean;
  state_text: string;
  pid: number;
  config_path: string;
  config_exists: boolean;
  config_mode_ok: boolean;
  config_mode_octal?: string | null;
  api_addr: string;
  api_reachable: boolean;
}

export interface DiagCheckItemDetailed extends Omit<DiagnosticsCheck, "detail"> {
  detail?: unknown;
}

export interface DiagnosticsReportDetailed {
  generated_at?: string;
  overall_status: string;
  dry_run?: boolean;
  schema_version?: number;
  cores?: CoreDiagItemDetailed[];
  checks: DiagCheckItemDetailed[];
  config_sync?: Record<string, unknown>;
  collector?: Record<string, unknown>;
  database?: {
    path?: string;
    integrity_ok?: boolean;
    integrity_detail?: string;
    schema_version?: number;
    table_counts?: Record<string, number>;
  };
}

export interface DiagnosticsResponseDetailed extends Omit<DiagnosticsResponse, "diagnostics"> {
  ok?: boolean;
  diagnostics: DiagnosticsReportDetailed;
}

export interface CertInfoDetailed extends CertInfoSummary {
  san?: string[];
}

export interface CertEndpointDetailed {
  ok: boolean;
  loaded_fingerprint?: string;
  matches_disk: boolean;
  detail: string;
}

export interface CertCheckRecordDetailed extends CertCheckHistoryItem {
  id?: number;
  cert_path?: string;
  key_path?: string;
  subject?: string;
  san?: string[];
  not_after?: string;
  domain_expected?: string;
  permission_detail?: string;
  hook_path?: string;
  hook_detail?: string;
  disk_fingerprint?: string;
  public_key_matched?: boolean;
  nginx_tls_ok?: boolean;
  nginx_loaded_fingerprint?: string;
  hy2_quic_ok?: boolean;
  hy2_loaded_fingerprint?: string;
  hy2_quic_detail?: string;
  stale_loaded_cert?: boolean;
  hook_exists?: boolean;
  hook_executable?: boolean;
  last_renewal_at?: number;
  last_renewal_exit_code?: number | null;
  last_renewal_ok?: boolean | null;
}

export interface CertRenewalRunRecord {
  id: number;
  hook_path: string;
  source: string;
  executed_at: number;
  exit_code: number;
  ok: boolean;
  cert_fingerprint: string;
  nginx_fingerprint: string;
  hy2_fingerprint: string;
  detail: string;
}

export interface CertStatusDetailed
  extends Omit<CertStatusResponse, "disk_cert" | "hook" | "endpoints" | "history"> {
  ok?: boolean;
  warn_days_threshold?: number;
  critical_days_threshold?: number;
  check_interval_secs?: number;
  stale?: boolean;
  disk_cert: CertInfoDetailed | null;
  disk_fingerprint?: string;
  public_key_matched?: boolean;
  hook?: {
    path: string;
    exists?: boolean;
    executable?: boolean;
    ok: boolean;
    detail: string;
  };
  endpoints?: {
    nginx_tls?: CertEndpointDetailed;
    hy2_quic?: CertEndpointDetailed;
  };
  latest_renewal?: CertRenewalRunRecord | null;
  renewal_history?: CertRenewalRunRecord[];
  latest_check?: CertCheckRecordDetailed | null;
  history: CertCheckRecordDetailed[];
  active_alerts?: AlertItem[];
}

export interface CertCheckRunResponse {
  ok?: boolean;
  check?: CertCheckRecordDetailed;
  active_alerts?: AlertItem[];
}

export interface XrayReleaseDetailed extends XrayReleaseItem {
  release_id?: number;
  html_url?: string;
  cached_at?: number;
}

export interface XrayReleasesResponseDetailed extends Omit<XrayReleasesResponse, "platform" | "releases"> {
  repo?: string;
  cached_at?: number;
  platform?: {
    os?: string;
    arch?: string;
    platform_key: string;
    expected_asset_name: string | null;
    expected_dgst_name?: string | null;
    supported?: boolean;
    unsupported_reason?: string | null;
  };
  releases: XrayReleaseDetailed[];
}

export interface XrayInstalledVersionDetailed extends XrayInstalledVersion {
  asset_name?: string;
  version_output?: string;
  verified_at?: number;
  config_version?: number;
  installed_at?: number;
  binary_exists?: boolean;
  has_saved_config?: boolean;
}

export interface XrayTaskDetailed extends XrayTaskItem {
  platform?: string;
  cancel_requested?: boolean;
  use_saved_config?: boolean;
  expected_sha256?: string;
  actual_sha256?: string;
  stage_timings?: Record<string, unknown>;
  health_check?: Record<string, unknown>;
  actor?: string;
  updated_at?: number;
  finished_at?: number;
}

export interface XrayTaskSingleResponse {
  ok?: boolean;
  task?: XrayTaskDetailed;
  operation_id?: string;
  operation_status?: string;
  cancellable?: boolean;
}

export interface XrayDeployResponse {
  ok?: boolean;
  accepted?: boolean;
  deduplicated?: boolean;
  idempotent_replay?: boolean;
  task_id?: string;
  operation_id?: string;
  operation_status?: string;
  task?: XrayTaskDetailed;
}

export interface XrayRollbackResponseData {
  ok?: boolean;
  accepted?: boolean;
  deduplicated?: boolean;
  idempotent_replay?: boolean;
  code?: string;
  error?: string;
  message?: string;
  task_id?: string;
  target_tag?: string;
  has_saved_config?: boolean;
  available_saved_config_version?: number;
  diff?: unknown;
}

export const coresFeatureApi = {
  getCores: () => apiFetch<CoresResponseDetailed>("/cores"),
  restartCore: (service: string) => coresApi.restart(service),
  applyConfigs: () => coresApi.apply(),
  getDiagnostics: () => apiFetch<DiagnosticsResponseDetailed>("/ops/diagnostics"),
  getCertStatus: () => apiFetch<CertStatusDetailed>("/ops/cert/status"),
  runCertCheck: (tlsConnectAddr?: string) =>
    apiFetch<CertCheckRunResponse>("/ops/cert/check", {
      method: "POST",
      body: JSON.stringify(
        tlsConnectAddr
          ? { tls_connect_addr: tlsConnectAddr, skip_tls_probe: false }
          : { skip_tls_probe: false }
      ),
    }),
  listXrayReleases: (query: string) =>
    apiFetch<XrayReleasesResponseDetailed>(`/ops/xray/releases?${query}`),
  listXrayVersions: () =>
    apiFetch<{
      current_version?: string;
      offline_rollback_ready_count?: number;
      versions: XrayInstalledVersionDetailed[];
    }>("/ops/xray/versions"),
  listXrayTasks: () => apiFetch<{ tasks: XrayTaskDetailed[] }>("/ops/xray/tasks"),
  getXrayTask: (taskId: string) =>
    apiFetch<XrayTaskSingleResponse>(`/ops/xray/tasks/${encodeURIComponent(taskId)}`),
  cancelXrayTask: (taskId: string) => coresApi.xrayCancelTask(taskId),
  deployXray: (
    payload: { tag: string; idempotency_key: string },
    idemKey: string,
    reauthToken: string
  ) =>
    apiFetch<XrayDeployResponse>("/ops/xray/deploy", {
      method: "POST",
      headers: { "Idempotency-Key": idemKey, "X-Reauth-Token": reauthToken },
      body: JSON.stringify(payload),
    }),
  rollbackXrayRaw: (
    payload: {
      target_tag: string;
      use_saved_config: boolean;
      saved_config_version: number | null;
      idempotency_key: string;
    },
    idemKey: string,
    reauthToken: string
  ): Promise<ApiRawResult<XrayRollbackResponseData>> =>
    apiFetchRaw<XrayRollbackResponseData>("/ops/xray/rollback", {
      method: "POST",
      headers: { "Idempotency-Key": idemKey, "X-Reauth-Token": reauthToken },
      body: JSON.stringify(payload),
    }),
};

export async function downloadDiagnosticsBundle(
  onUnauthorized?: (reason: string) => void
): Promise<string> {
  const reqGen = getApiSessionGeneration();
  const res = await fetch(apiUrl("/ops/diagnostics/bundle"), {
    credentials: "same-origin",
  });

  if (res.status === 401) {
    const msg = "登录状态已失效，请重新登录";
    if (reqGen === getApiSessionGeneration()) {
      onUnauthorized?.(msg);
    }
    throw new ApiError(401, { code: "UNAUTHORIZED", message: msg }, msg);
  }

  if (!res.ok) {
    const text = await res.text();
    let data: Record<string, unknown> = {};
    try {
      data = text ? (JSON.parse(text) as Record<string, unknown>) : {};
    } catch {
      data = { error: text };
    }
    throw new ApiError(
      res.status,
      data,
      String(data.error || data.message || `导出脱敏诊断包失败 (${res.status})`)
    );
  }

  const disposition = res.headers.get("content-disposition") || "";
  const match = disposition.match(/filename="?([^";\r\n]+)"?/i);
  const filename = match?.[1] || `nodepulse-diagnostics-${Date.now()}.json`;
  const blob = await res.blob();
  if (reqGen !== getApiSessionGeneration()) {
    throw new Error("会话已变更，已取消下载");
  }
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  return filename;
}
