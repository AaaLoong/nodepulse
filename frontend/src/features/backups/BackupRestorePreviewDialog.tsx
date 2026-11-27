import { useEffect, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { ChevronDown, ChevronRight, Copy, RefreshCw } from "lucide-react";
import { useAuthSession } from "@/hooks/useAuthSession";
import { useMemorySecrets } from "@/hooks/useMemorySecrets";
import { useReauth } from "@/hooks/useReauth";
import { useRequestGuard } from "@/hooks/useRequestGuard";
import { copyText, notifyError, notifySuccess } from "@/lib/clipboard";
import { newIdemKey } from "@/lib/crypto";
import { fmtBytes, fmtDateTime } from "@/lib/format";
import { ApiError } from "@/services/api-client";
import type { BackupRecord } from "@/types/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { InfoBanner } from "@/components/shared/InfoBanner";
import {
  backupFeatureApi,
  formatOperationPhase,
  type BackupRestorePreviewFull,
  type ParsedRestoreOperationResult,
  type RestoreScope,
} from "./backup-api";

const POLL_INTERVAL_MS = 650;
const MAX_POLL_ATTEMPTS = 200;

export function BackupRestorePreviewDialog({
  backup,
  preview,
  cachedPreviewId,
  loadingPreview = false,
  onSwitchScope,
  onRefreshPreview,
  onClose,
}: {
  backup: BackupRecord | null;
  preview: BackupRestorePreviewFull | null;
  cachedPreviewId?: string;
  loadingPreview?: boolean;
  onSwitchScope: (scope: RestoreScope) => void;
  onRefreshPreview: (scope: RestoreScope) => void;
  onClose: () => void;
}) {
  const queryClient = useQueryClient();
  const { getSessionEpoch, forceToLogin } = useAuthSession();
  const { clearAllSecrets, clearBackupPreviewId } = useMemorySecrets();
  const { requestReauthToken } = useReauth();

  const activePreviewId = preview?.preview_id || cachedPreviewId || "";
  const activeScope: RestoreScope = preview?.scope === "config_only" ? "config_only" : "full";
  const guard = useRequestGuard(`${backup?.id || ""}:${activePreviewId}`);

  const [confirmChecked, setConfirmChecked] = useState(false);
  const [showRawJson, setShowRawJson] = useState(false);
  const [restoring, setRestoring] = useState(false);
  const [opProgress, setOpProgress] = useState<{
    id: string;
    status: string;
    phase: string;
    message: string;
  } | null>(null);
  const [terminalError, setTerminalError] = useState<{
    tone: "err" | "warn";
    title: string;
    detail: string;
    result?: ParsedRestoreOperationResult | null;
  } | null>(null);

  const pollTimerRef = useRef<number | null>(null);

  const clearPollTimer = () => {
    if (pollTimerRef.current !== null) {
      window.clearTimeout(pollTimerRef.current);
      pollTimerRef.current = null;
    }
  };

  useEffect(() => {
    clearPollTimer();
    setConfirmChecked(false);
    setShowRawJson(false);
    setRestoring(false);
    setOpProgress(null);
    setTerminalError(null);
    return () => {
      clearPollTimer();
    };
  }, [backup?.id, activePreviewId]);

  const completeSessionInvalidation = (startEpoch: number, message: string) => {
    if (backup) clearBackupPreviewId(backup.id);
    clearAllSecrets();
    onClose();
    notifySuccess(message);
    void queryClient.invalidateQueries();
    window.setTimeout(() => {
      if (getSessionEpoch() === startEpoch) {
        forceToLogin("备份恢复完成，旧管理员会话已安全吊销，请重新登录");
      }
    }, 350);
  };

  const pollRestoreOperation = async (
    opId: string,
    backupId: string,
    startEpoch: number,
    ticket: ReturnType<typeof guard.begin>,
    attempt: number
  ) => {
    if (!guard.isValid(ticket)) return;
    try {
      const res = await backupFeatureApi.getOperation(opId);
      if (!guard.isValid(ticket)) return;
      const op = res.operation;
      if (!op) {
        setRestoring(false);
        setTerminalError({
          tone: "err",
          title: "恢复任务状态未知",
          detail: `未找到后台恢复任务 ${opId}，请刷新列表或查看系统日志确认。`,
        });
        return;
      }

      let parsedResult: ParsedRestoreOperationResult | null = null;
      if (op.result_json) {
        try {
          parsedResult = JSON.parse(op.result_json) as ParsedRestoreOperationResult;
        } catch {
          parsedResult = null;
        }
      }

      setOpProgress({
        id: op.id,
        status: op.status,
        phase: op.phase,
        message: formatOperationPhase(op.status, op.phase),
      });

      if (op.status === "succeeded" || parsedResult?.sessions_invalidated === true) {
        setRestoring(false);
        completeSessionInvalidation(startEpoch, "备份原子恢复已完成，旧会话已安全吊销");
        return;
      }

      if (op.status === "rolled_back" || op.status === "degraded" || op.status === "failed") {
        setRestoring(false);
        if (op.error_code === "PREVIEW_STALE" || op.error_code === "PREVIEW_REQUIRED") {
          clearBackupPreviewId(backupId);
        }
        const detail =
          op.error_message ||
          parsedResult?.trigger_error ||
          parsedResult?.error ||
          "恢复未能完成，请查看日志了解详情";
        setTerminalError({
          tone: op.status === "degraded" ? "err" : "warn",
          title:
            op.status === "rolled_back"
              ? "恢复失败并已自动回滚（业务数据与当前会话均保持完好）"
              : op.status === "degraded"
                ? "恢复与回滚出现异常（系统处于降级受限状态）"
                : "恢复在提交前失败（原业务数据未变更）",
          detail,
          result: parsedResult,
        });
        notifyError(detail);
        void queryClient.invalidateQueries({ queryKey: ["backups"] });
        return;
      }

      if (attempt >= MAX_POLL_ATTEMPTS) {
        setRestoring(false);
        setTerminalError({
          tone: "warn",
          title: "恢复后台任务仍在执行中",
          detail: `任务 ${op.id} 耗时较长，请稍后刷新页面或重新登录后核查最终状态。`,
        });
        return;
      }

      pollTimerRef.current = window.setTimeout(() => {
        void pollRestoreOperation(opId, backupId, startEpoch, ticket, attempt + 1);
      }, POLL_INTERVAL_MS);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        // Backend revokes all admin sessions on successful restore completion; api-client already triggers forceToLogin.
        clearPollTimer();
        return;
      }
      if (!guard.isValid(ticket)) return;
      if (attempt < 5) {
        pollTimerRef.current = window.setTimeout(() => {
          void pollRestoreOperation(opId, backupId, startEpoch, ticket, attempt + 1);
        }, POLL_INTERVAL_MS * 2);
        return;
      }
      setRestoring(false);
      notifyError(err);
      setTerminalError({
        tone: "err",
        title: "查询恢复任务进度失败",
        detail: err instanceof Error ? err.message : "请刷新页面确认当前状态",
      });
    }
  };

  const handleRestore = async () => {
    if (!backup || !activePreviewId || !confirmChecked || restoring || loadingPreview) return;
    const ticket = guard.begin();
    const startEpoch = getSessionEpoch();
    const idem = newIdemKey("restore");
    const body: { preview_id: string; confirm: true } = {
      preview_id: activePreviewId,
      confirm: true,
    };

    const reauthToken = await requestReauthToken({
      title: "执行单事务原子恢复",
      detail: `确认使用备份「${backup.filename}」执行恢复吗？恢复将在维护屏障内覆盖当前配置并重渲应用双内核，完成后将强制吊销所有旧管理员会话。`,
      action: "restore_backup",
      objectId: backup.id,
      requestBody: body,
      idempotencyKey: idem,
    });
    if (!reauthToken || !guard.isValid(ticket) || getSessionEpoch() !== startEpoch) return;

    setRestoring(true);
    setTerminalError(null);
    setOpProgress({
      id: "",
      status: "submitting",
      phase: "submitting",
      message: "正在提交恢复事务请求...",
    });

    try {
      const res = await backupFeatureApi.restore(backup.id, body, idem, reauthToken);
      if (!guard.isValid(ticket) || getSessionEpoch() !== startEpoch) return;

      if (res.sessions_invalidated === true) {
        setRestoring(false);
        completeSessionInvalidation(startEpoch, res.message || "备份原子恢复已执行完成");
        return;
      }

      if (res.operation_id) {
        setOpProgress({
          id: res.operation_id,
          status: res.operation_status || res.status || "queued",
          phase: "preparing",
          message: formatOperationPhase(res.operation_status || res.status || "queued", "preparing"),
        });
        pollTimerRef.current = window.setTimeout(() => {
          void pollRestoreOperation(res.operation_id!, backup.id, startEpoch, ticket, 1);
        }, POLL_INTERVAL_MS);
        return;
      }

      setRestoring(false);
      clearBackupPreviewId(backup.id);
      notifySuccess(res.message || "备份恢复请求已受理");
      void queryClient.invalidateQueries();
      onClose();
    } catch (err) {
      if (!guard.isValid(ticket) || getSessionEpoch() !== startEpoch) return;
      setRestoring(false);
      setOpProgress(null);
      if (
        err instanceof ApiError &&
        (err.code === "PREVIEW_STALE" || err.code === "PREVIEW_REQUIRED")
      ) {
        clearBackupPreviewId(backup.id);
        setTerminalError({
          tone: "warn",
          title: "恢复预览已失效或过期",
          detail: `${err.message} 请点击下方「刷新差异预览」重新生成有效预览。`,
        });
      }
      notifyError(err);
    }
  };

  const open = !!backup && (!!preview || !!cachedPreviewId);

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => !o && !restoring && !loadingPreview && onClose()}
    >
      <DialogContent
        size="lg"
        onEscapeKeyDown={(e) => {
          if (restoring || loadingPreview) e.preventDefault();
        }}
        onPointerDownOutside={(e) => {
          if (restoring || loadingPreview) e.preventDefault();
        }}
      >
        <DialogHeader>
          <DialogTitle>恢复差异预览与确认</DialogTitle>
          <DialogDescription className="font-mono text-xs">
            目标备份：{backup?.filename} ({backup?.id})
          </DialogDescription>
        </DialogHeader>

        <DialogBody className="space-y-3 text-xs">
          <InfoBanner tone="warn">
            单事务原子恢复将先校验预览绑定与目标环境，提交后重渲应用双内核配置；恢复成功后当前及全部历史管理会话将被强制吊销，需重新登录。
          </InfoBanner>

          {preview ? (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-secondary/20 px-3 py-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-muted-foreground">恢复范围：</span>
                  <Button
                    type="button"
                    size="xs"
                    variant={activeScope === "full" ? "default" : "secondary"}
                    disabled={restoring || loadingPreview}
                    onClick={() => activeScope !== "full" && onSwitchScope("full")}
                  >
                    完整恢复 (full)
                  </Button>
                  <Button
                    type="button"
                    size="xs"
                    variant={activeScope === "config_only" ? "default" : "secondary"}
                    disabled={restoring || loadingPreview}
                    onClick={() => activeScope !== "config_only" && onSwitchScope("config_only")}
                  >
                    仅配置恢复 (保留永久统计)
                  </Button>
                </div>
                <Button
                  type="button"
                  size="xs"
                  variant="ghost"
                  disabled={restoring || loadingPreview}
                  onClick={() => onRefreshPreview(activeScope)}
                >
                  <RefreshCw className={`h-3 w-3 ${loadingPreview ? "animate-spin" : ""}`} />
                  重新预览
                </Button>
              </div>

              <div className="grid gap-2 rounded-lg border border-border bg-secondary/10 p-3 sm:grid-cols-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-muted-foreground">Preview ID</span>
                  <span className="inline-flex items-center gap-1 font-mono text-[11px] text-foreground">
                    {activePreviewId}
                    <Button
                      type="button"
                      size="icon-sm"
                      variant="ghost"
                      aria-label="复制 Preview ID"
                      onClick={() => void copyText(activePreviewId, "已复制 Preview ID")}
                    >
                      <Copy className="h-3 w-3" />
                    </Button>
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-muted-foreground">基准配置修订 / 过期时间</span>
                  <span className="font-mono text-foreground">
                    rev {preview.base_revision ?? "--"} ·{" "}
                    {preview.expires_at ? fmtDateTime(preview.expires_at) : "--"}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-muted-foreground">包版本 / Schema</span>
                  <span className="font-mono text-foreground">
                    fmt v{preview.format_version ?? backup?.format_version ?? "--"} / DB V
                    {preview.schema_version ?? backup?.schema_version ?? "--"}
                    {preview.migrated_from_schema &&
                    preview.schema_version &&
                    preview.migrated_from_schema !== preview.schema_version
                      ? ` (从 V${preview.migrated_from_schema} 迁移)`
                      : ""}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-muted-foreground">分流模板变化</span>
                  <span className="font-mono text-foreground">
                    {preview.current_active_rule_template || "--"} →{" "}
                    {preview.backup_active_rule_template || "--"}
                  </span>
                </div>
              </div>

              {preview.admin_auth_changed && (
                <InfoBanner tone="warn">
                  注意：备份包中的管理员认证凭据与当前实例不一致，恢复后需使用备份中的管理员密码重新登录！
                </InfoBanner>
              )}

              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1.5 rounded-lg border border-border bg-secondary/20 p-3">
                  <div className="font-medium text-foreground">配额与流量对比</div>
                  <div className="flex justify-between gap-2">
                    <span className="text-muted-foreground">总配额 (当前 → 备份)</span>
                    <span className="font-mono tabular-nums">
                      {fmtBytes(preview.current_total_quota_bytes)} →{" "}
                      {fmtBytes(preview.backup_total_quota_bytes)}
                    </span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-muted-foreground">已用流量 (当前 → 备份)</span>
                    <span className="font-mono tabular-nums">
                      {fmtBytes(preview.current_total_used_bytes)} →{" "}
                      {fmtBytes(preview.backup_total_used_bytes)}
                    </span>
                  </div>
                  {typeof preview.tombstones_in_backup === "number" && (
                    <div className="flex justify-between gap-2">
                      <span className="text-muted-foreground">备份内历史删除墓碑</span>
                      <span className="font-mono tabular-nums">{preview.tombstones_in_backup}</span>
                    </div>
                  )}
                </div>

                <div className="space-y-1.5 rounded-lg border border-border bg-secondary/20 p-3">
                  <div className="font-medium text-foreground">实体变更统计（增 / 删 / 改）</div>
                  <div className="flex justify-between gap-2">
                    <span className="text-muted-foreground">订阅用户</span>
                    <span className="font-mono tabular-nums">
                      +{(preview.users_added || []).length} / -{(preview.users_removed || []).length}{" "}
                      / ~{(preview.users_modified || []).length}
                    </span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-muted-foreground">独立客户端</span>
                    <span className="font-mono tabular-nums">
                      +{(preview.clients_added || []).length} / -
                      {(preview.clients_removed || []).length} / ~
                      {(preview.clients_modified || []).length}
                    </span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-muted-foreground">入站配置</span>
                    <span className="font-mono tabular-nums">
                      +{(preview.inbounds_added || []).length} / -
                      {(preview.inbounds_removed || []).length} / ~
                      {(preview.inbounds_modified || []).length}
                    </span>
                  </div>
                </div>
              </div>

              {(preview.warnings || []).length > 0 && (
                <div className="space-y-1 rounded-lg border border-[var(--status-warn-border)] bg-[var(--status-warn-bg)] p-3 text-[var(--status-warn)]">
                  <div className="font-medium">恢复风险提示：</div>
                  {preview.warnings!.map((w, idx) => (
                    <div key={idx}>• {w}</div>
                  ))}
                </div>
              )}

              <div className="rounded-lg border border-border bg-secondary/10">
                <div className="flex items-center justify-between px-3 py-2">
                  <button
                    type="button"
                    onClick={() => setShowRawJson((v) => !v)}
                    className="inline-flex cursor-pointer items-center gap-1.5 font-medium text-foreground hover:opacity-80"
                  >
                    {showRawJson ? (
                      <ChevronDown className="h-3.5 w-3.5" />
                    ) : (
                      <ChevronRight className="h-3.5 w-3.5" />
                    )}
                    完整差异预览 JSON 明细
                  </button>
                  <Button
                    type="button"
                    size="xs"
                    variant="ghost"
                    onClick={() =>
                      void copyText(JSON.stringify(preview, null, 2), "已复制差异预览 JSON")
                    }
                  >
                    <Copy className="h-3 w-3" />
                    复制 JSON
                  </Button>
                </div>
                {showRawJson && (
                  <pre className="max-h-56 overflow-auto border-t border-border bg-card p-3 font-mono text-[11px] leading-relaxed text-foreground">
                    {JSON.stringify(preview, null, 2)}
                  </pre>
                )}
              </div>
            </>
          ) : (
            <div className="space-y-3 rounded-lg border border-border bg-secondary/20 p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="font-medium text-foreground">使用本会话已缓存的恢复预览</div>
                  <div className="mt-0.5 font-mono text-[11px] text-muted-foreground">
                    Preview ID: {activePreviewId}
                  </div>
                </div>
                <Button
                  type="button"
                  size="sm"
                  variant="secondary"
                  disabled={restoring || loadingPreview}
                  onClick={() => onRefreshPreview("full")}
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${loadingPreview ? "animate-spin" : ""}`} />
                  重新获取完整差异预览
                </Button>
              </div>
              <p className="text-muted-foreground">
                如果在生成该预览之后修改过入站、用户或分流配置，服务端会拒绝旧 Preview
                ID，可点击右侧按钮刷新最新差异预览。
              </p>
            </div>
          )}

          {opProgress && (
            <InfoBanner tone="info">
              <div className="flex items-center gap-2">
                <RefreshCw className="h-3.5 w-3.5 shrink-0 animate-spin" />
                <div>
                  <div className="font-medium">{opProgress.message}</div>
                  {opProgress.id && (
                    <div className="font-mono text-[11px] opacity-80">
                      任务 ID：{opProgress.id} · 状态：{opProgress.status} / {opProgress.phase}
                    </div>
                  )}
                </div>
              </div>
            </InfoBanner>
          )}

          {terminalError && (
            <InfoBanner tone={terminalError.tone}>
              <div className="space-y-1">
                <div className="font-medium">{terminalError.title}</div>
                <div className="break-all">{terminalError.detail}</div>
                {terminalError.result && (
                  <div className="flex flex-wrap gap-1.5 pt-1">
                    {terminalError.result.db_rolled_back !== undefined && (
                      <Badge variant={terminalError.result.db_rolled_back ? "ok" : "err"}>
                        DB 回滚：{terminalError.result.db_rolled_back ? "成功" : "失败"}
                      </Badge>
                    )}
                    {terminalError.result.files_rolled_back !== undefined && (
                      <Badge variant={terminalError.result.files_rolled_back ? "ok" : "err"}>
                        配置回滚：{terminalError.result.files_rolled_back ? "成功" : "失败"}
                      </Badge>
                    )}
                    {terminalError.result.cores_verified !== undefined && (
                      <Badge variant={terminalError.result.cores_verified ? "ok" : "err"}>
                        内核核验：{terminalError.result.cores_verified ? "通过" : "失败"}
                      </Badge>
                    )}
                  </div>
                )}
              </div>
            </InfoBanner>
          )}

          {!restoring && activePreviewId && (
            <label className="flex cursor-pointer items-start gap-2 rounded-lg border border-[var(--status-warn-border)] bg-[var(--status-warn-bg)]/50 p-3 text-xs text-foreground">
              <input
                type="checkbox"
                checked={confirmChecked}
                onChange={(e) => setConfirmChecked(e.target.checked)}
                className="mt-0.5 h-3.5 w-3.5 shrink-0 rounded border-border accent-foreground"
              />
              <span>
                我已核对以上差异信息，确认使用此备份执行单事务原子恢复（接下来将验证管理员密码）。
              </span>
            </label>
          )}
        </DialogBody>

        <DialogFooter>
          <Button
            variant="secondary"
            onClick={onClose}
            disabled={restoring || loadingPreview}
          >
            {restoring ? "正在恢复..." : "取消"}
          </Button>
          <Button
            variant="destructive"
            onClick={() => void handleRestore()}
            disabled={restoring || loadingPreview || !confirmChecked || !activePreviewId}
          >
            {restoring ? "正在执行原子恢复..." : "确认执行原子恢复"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
