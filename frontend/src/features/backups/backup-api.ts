import { apiFetch, apiFetchRaw, withIdempotency } from "@/services/api-client";
import { backupsApi } from "@/services/endpoints";
import type { BackupRecord, BackupRestorePreview, BackupVerifyReport } from "@/types/api";

export const MAX_BACKUP_IMPORT_BYTES = 64 * 1024 * 1024; // 64 MiB

export type RestoreScope = "full" | "config_only";

export interface BackupVerifyReportFull extends BackupVerifyReport {
  backup_id?: string;
  actual_file_sha256?: string;
  expected_file_sha256?: string;
  format_version?: number;
  format_version_ok?: boolean;
  sqlite_sha256_ok?: boolean;
  include_stats?: boolean;
}

export interface UserDiffSummary {
  name: string;
  changes: string[];
}

export interface ClientDiffSummary {
  client_id: number;
  user_id: number;
  name: string;
  protocol: string;
  changes: string[];
}

export interface BackupRestorePreviewFull extends BackupRestorePreview {
  backup_id?: string;
  backup_sha256?: string;
  scope?: string;
  base_revision?: number;
  expires_at?: number;
  valid?: boolean;
  format_version?: number;
  schema_version?: number;
  migrated_from_schema?: number;
  include_stats?: boolean;
  current_counts?: Record<string, number>;
  backup_counts?: Record<string, number>;
  users_added?: string[];
  users_removed?: string[];
  users_modified?: UserDiffSummary[];
  clients_added?: string[];
  clients_removed?: string[];
  clients_modified?: ClientDiffSummary[];
  grants_changed_clients?: string[];
  tombstones_in_backup?: number;
  admin_auth_changed?: boolean;
  inbounds_added?: string[];
  inbounds_removed?: string[];
  inbounds_modified?: string[];
  current_active_rule_template?: string;
  backup_active_rule_template?: string;
  target_paths?: Record<string, string>;
}

export interface RestoreAcceptedResponse {
  ok?: boolean;
  accepted?: boolean;
  operation_id?: string;
  operation_status?: string;
  status?: string;
  backup_id?: string;
  preview_id?: string;
  scope?: string;
  message?: string;
  sessions_invalidated?: boolean;
  idempotent_replay?: boolean;
}

export interface OperationRecord {
  id: string;
  kind: string;
  status: string;
  phase: string;
  actor: string;
  request_id: string;
  idempotency_key: string;
  desired_revision: number;
  applied_revision: number;
  target_summary: string;
  result_json: string;
  error_code: string;
  error_message: string;
  created_at: number;
  updated_at: number;
  finished_at: number;
  version: number;
}

export interface ParsedRestoreOperationResult {
  ok?: boolean;
  status?: string;
  sessions_invalidated?: boolean;
  rolled_back?: boolean;
  db_rolled_back?: boolean;
  files_rolled_back?: boolean;
  cores_verified?: boolean;
  trigger_error?: string;
  rollback_errors?: string[];
  error?: string;
}

export function isSupportedBackupFilename(name: string): boolean {
  const lower = name.trim().toLowerCase();
  return lower.endsWith(".npbak.json") || lower.endsWith(".json");
}

export function formatOperationPhase(status: string, phase: string): string {
  switch (status) {
    case "queued":
      return "已受理，等待维护屏障...";
    case "validating":
      return "正在校验预览绑定与备份快照...";
    case "applying":
      if (phase === "db_committed") return "数据库快照已切换，准备重渲内核配置...";
      if (phase === "applying_cores") return "正在重渲并重启代理内核，进行健康核验...";
      return "正在执行原子恢复...";
    case "verifying":
      return "核验通过，正在安全吊销旧管理员会话...";
    case "succeeded":
      return "恢复成功，旧会话已吊销";
    case "rolled_back":
      return "恢复失败，已自动回滚至恢复前状态";
    case "degraded":
      return "恢复及回滚出现异常，系统处于受限状态";
    case "failed":
      return "恢复在提交前失败（原业务数据完好未动）";
    default:
      return phase ? `处理中 (${status} / ${phase})` : `处理中 (${status})`;
  }
}

export const backupFeatureApi = {
  list: () => backupsApi.list(),

  createManual: (includeStats: boolean, note: string) =>
    apiFetch<{ ok?: boolean; backup?: BackupRecord }>("/backups/manual", {
      method: "POST",
      headers: withIdempotency("bak-manual"),
      body: JSON.stringify({ include_stats: includeStats, note }),
    }),

  importPackage: (rawText: string) => backupsApi.importPackage(rawText),

  verifyRaw: (id: string) =>
    apiFetchRaw<{ ok?: boolean; report?: BackupVerifyReportFull; error?: string; message?: string }>(
      `/backups/${encodeURIComponent(id)}/verify`,
      {
        method: "POST",
        body: "{}",
      }
    ),

  previewRestore: (id: string, scope: RestoreScope = "full") =>
    apiFetch<{
      ok?: boolean;
      preview_id?: string;
      scope?: string;
      base_revision?: number;
      backup_sha256?: string;
      expires_at?: number;
      preview?: BackupRestorePreviewFull;
    }>(`/backups/${encodeURIComponent(id)}/preview-restore`, {
      method: "POST",
      body: JSON.stringify({ scope }),
    }),

  restore: (
    id: string,
    payload: { preview_id: string; confirm: true },
    idemKey: string,
    reauthToken: string
  ) =>
    backupsApi.restore(id, payload, idemKey, reauthToken) as Promise<RestoreAcceptedResponse>,

  getOperation: (operationId: string) =>
    apiFetch<{ operation?: OperationRecord }>(`/operations/${encodeURIComponent(operationId)}`),

  remove: (id: string) => backupsApi.remove(id),
};
