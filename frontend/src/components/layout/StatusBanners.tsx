import { AlertTriangle } from "lucide-react";
import { useAuthSession } from "@/hooks/useAuthSession";
import { notificationText } from "@/lib/notifications";
import { Button } from "@/components/ui/button";
import type { AlertItem, ConfigSyncSummary } from "@/types/api";

export function StatusBanners({
  configSync,
  alerts,
  retryingSync,
  onRetryApply,
}: {
  configSync?: ConfigSyncSummary;
  alerts?: AlertItem[];
  retryingSync: boolean;
  onRetryApply: () => void;
}) {
  const { authenticated, deadlines, remaining } = useAuthSession();

  const showSessionWarn =
    authenticated && deadlines.effectiveExpiresAt > 0 && remaining.effRem > 0 && remaining.effRem <= 60;
  const sessionReason =
    remaining.idleRem <= remaining.absRem ? "空闲 15 分钟超时" : "登录绝对 8 小时到期";

  let syncText = "";
  let syncErr = false;
  if (configSync && configSync.pending) {
    syncErr = configSync.status === "failed" || configSync.status === "degraded";
    const errPart = configSync.last_error ? `；${notificationText(configSync.last_error, "err")}` : "";
    const alertPart =
      Array.isArray(alerts) && alerts.length > 0
        ? `｜同时存在 ${alerts.length} 条告警：${notificationText(alerts[0].message, "warn")}`
        : "";
    syncText = `配置待同步：目标版本 ${configSync.target_version} / 已生效版本 ${configSync.applied_version}（${notificationText(configSync.status, "warn")}）${errPart}${alertPart}`;
  } else if (Array.isArray(alerts) && alerts.length > 0) {
    syncErr = true;
    syncText = `告警（${alerts.length}）：${notificationText(alerts[0].message, "warn")}`;
  }

  return (
    <div className="space-y-2.5">
      {showSessionWarn && (
        <div
          id="sessionWarnBanner"
          role="alert"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[var(--status-err-border)] bg-[var(--status-err-bg)] px-3.5 py-2.5 text-xs font-medium text-[var(--status-err)]"
        >
          <span className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>
              会话将在 {remaining.effRem} 秒后退出（{sessionReason}）；提示本身不自动续期。
            </span>
          </span>
        </div>
      )}

      {syncText && (
        <div
          id="syncBanner"
          role="alert"
          className={
            syncErr
              ? "flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[var(--status-err-border)] bg-[var(--status-err-bg)] px-3.5 py-2.5 text-xs font-medium text-[var(--status-err)]"
              : "flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[var(--status-warn-border)] bg-[var(--status-warn-bg)] px-3.5 py-2.5 text-xs font-medium text-[var(--status-warn)]"
          }
        >
          <span id="syncBannerText" className="min-w-0 flex-1">
            {syncText}
          </span>
          <Button
            id="syncRetryBtn"
            size="sm"
            variant="secondary"
            disabled={retryingSync}
            onClick={onRetryApply}
          >
            {retryingSync ? "应用中..." : "立即重试应用"}
          </Button>
        </div>
      )}
    </div>
  );
}
