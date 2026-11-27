import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowDownCircle, RefreshCw, RotateCcw, Search, XCircle } from "lucide-react";
import { useAuthSession } from "@/hooks/useAuthSession";
import { useDocumentVisible, useOnlineStatus } from "@/hooks/useMediaQuery";
import { useReauth } from "@/hooks/useReauth";
import { useRequestGuard } from "@/hooks/useRequestGuard";
import { notifyError, notifyInfo, notifySuccess, notifyWarn } from "@/lib/clipboard";
import { newIdemKey } from "@/lib/crypto";
import { fmtBytes, fmtDateTime } from "@/lib/format";
import { notificationText } from "@/lib/notifications";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { ApiError } from "@/services/api-client";
import { ConfirmDialog } from "@/components/shared/ConfirmDialog";
import { EmptyState, ErrorState, TableLoadingSkeleton } from "@/components/shared/EmptyState";
import { InfoBanner } from "@/components/shared/InfoBanner";
import { coresFeatureApi, type XrayTaskDetailed } from "./api";

type ReleaseChannel = "all" | "stable" | "prerelease";

const TERMINAL_STATUSES = new Set([
  "succeeded",
  "failed",
  "cancelled",
  "rolled_back",
  "degraded",
]);
const CANCELLABLE_STATUSES = new Set(["queued", "downloading", "verifying", "validating"]);
const STAGE_ORDER = [
  { key: "queued", label: "排队" },
  { key: "downloading", label: "下载" },
  { key: "verifying", label: "校验" },
  { key: "validating", label: "配置预检" },
  { key: "switching", label: "切换二进制" },
  { key: "restarting", label: "重启服务" },
  { key: "health_checking", label: "健康检查" },
];

function taskBadgeVariant(status: string): "ok" | "err" | "warn" | "info" | "neutral" {
  if (status === "succeeded") return "ok";
  if (status === "failed" || status === "degraded") return "err";
  if (status === "rolled_back" || status === "rolling_back") return "warn";
  if (status === "cancelled") return "neutral";
  return "info";
}

function buildReleasesQueryString(
  page: number,
  channel: ReleaseChannel,
  searchQuery: string,
  forceRefresh = false
): string {
  const p = new URLSearchParams();
  p.set("page", String(page));
  p.set("per_page", "15");
  p.set("channel", channel);
  if (searchQuery.trim()) p.set("q", searchQuery.trim());
  if (forceRefresh) p.set("refresh", "1");
  return p.toString();
}

export function XrayUpgradeTab() {
  const queryClient = useQueryClient();
  const { authenticated, sessionEpoch } = useAuthSession();
  const visible = useDocumentVisible();
  const online = useOnlineStatus();
  const { requestReauthToken } = useReauth();
  const guard = useRequestGuard(sessionEpoch);

  const [page, setPage] = useState(1);
  const [channel, setChannel] = useState<ReleaseChannel>("all");
  const [searchInput, setSearchInput] = useState("");
  const [committedSearch, setCommittedSearch] = useState("");
  const [forceRefreshing, setForceRefreshing] = useState(false);

  const [activeTaskId, setActiveTaskId] = useState<string>("");
  const [actionBusy, setActionBusy] = useState(false);
  const [pendingDeploy, setPendingDeploy] = useState<{ tag: string; isCurrent: boolean } | null>(
    null
  );
  const [pendingRollbackTag, setPendingRollbackTag] = useState<string | null>(null);
  const [rollbackConflict, setRollbackConflict] = useState<{
    targetTag: string;
    errorMessage: string;
    hasSavedConfig: boolean;
    savedConfigVersion: number | null;
    diff: unknown;
    useSavedConfig: boolean;
  } | null>(null);

  const lastTrackedStatusRef = useRef<Map<string, string>>(new Map());

  useEffect(() => {
    setActiveTaskId("");
    setPendingDeploy(null);
    setPendingRollbackTag(null);
    setRollbackConflict(null);
    lastTrackedStatusRef.current.clear();
  }, [authenticated, sessionEpoch]);

  const releasesQueryKey = useMemo(
    () => ["xray-releases", sessionEpoch, page, channel, committedSearch] as const,
    [sessionEpoch, page, channel, committedSearch]
  );

  const releasesQuery = useQuery({
    queryKey: releasesQueryKey,
    enabled: authenticated,
    staleTime: 5000,
    queryFn: () =>
      coresFeatureApi.listXrayReleases(buildReleasesQueryString(page, channel, committedSearch)),
  });

  const versionsQuery = useQuery({
    queryKey: ["xray-versions", sessionEpoch],
    enabled: authenticated,
    queryFn: coresFeatureApi.listXrayVersions,
  });

  const tasksQuery = useQuery({
    queryKey: ["xray-tasks", sessionEpoch],
    enabled: authenticated,
    queryFn: coresFeatureApi.listXrayTasks,
  });

  const tasks = tasksQuery.data?.tasks || [];
  const runningTaskFromList = useMemo(
    () => tasks.find((t) => !TERMINAL_STATUSES.has(t.status)),
    [tasks]
  );

  useEffect(() => {
    if (!activeTaskId && runningTaskFromList) {
      if (!lastTrackedStatusRef.current.has(runningTaskFromList.task_id)) {
        lastTrackedStatusRef.current.set(runningTaskFromList.task_id, runningTaskFromList.status);
      }
      setActiveTaskId(runningTaskFromList.task_id);
    }
  }, [activeTaskId, runningTaskFromList]);

  const activeTaskQuery = useQuery({
    queryKey: ["xray-task", sessionEpoch, activeTaskId],
    enabled: authenticated && !!activeTaskId,
    refetchIntervalInBackground: false,
    refetchInterval: (query) => {
      if (!authenticated || !visible || !online) return false;
      if (query.state.error instanceof ApiError && query.state.error.status === 404) return false;
      const st = query.state.data?.task?.status;
      return !st || !TERMINAL_STATUSES.has(st) ? 1500 : false;
    },
    queryFn: () => coresFeatureApi.getXrayTask(activeTaskId),
  });

  const monitoredTask: XrayTaskDetailed | undefined =
    activeTaskQuery.data?.task ||
    tasks.find((t) => t.task_id === activeTaskId) ||
    runningTaskFromList;

  useEffect(() => {
    const task = activeTaskQuery.data?.task;
    if (!task) return;
    const prev = lastTrackedStatusRef.current.get(task.task_id);
    lastTrackedStatusRef.current.set(task.task_id, task.status);

    if (prev && prev !== task.status && TERMINAL_STATUSES.has(task.status)) {
      if (task.status === "succeeded") {
        notifySuccess(`Xray 任务 ${task.target_tag} 已成功完成`);
      } else {
        notifyError(
          task.error_message || `Xray 任务已结束（状态：${task.status}）`
        );
      }
      void queryClient.invalidateQueries({ queryKey: ["xray-versions"] });
      void queryClient.invalidateQueries({ queryKey: ["xray-tasks"] });
      void queryClient.invalidateQueries({ queryKey: ["xray-releases"] });
      void queryClient.invalidateQueries({ queryKey: ["cores"] });
      void queryClient.invalidateQueries({ queryKey: ["overview"] });
    }
  }, [activeTaskQuery.data?.task, queryClient]);

  const refreshAll = () => {
    void releasesQuery.refetch();
    void versionsQuery.refetch();
    void tasksQuery.refetch();
    if (activeTaskId) void activeTaskQuery.refetch();
  };

  const handleForceRefreshReleases = async () => {
    const ticket = guard.begin();
    const nextQuery = searchInput.trim();
    setForceRefreshing(true);
    try {
      const fresh = await coresFeatureApi.listXrayReleases(
        buildReleasesQueryString(1, channel, nextQuery, true)
      );
      if (!guard.isValid(ticket)) return;
      setCommittedSearch(nextQuery);
      setPage(1);
      queryClient.setQueryData(
        ["xray-releases", sessionEpoch, 1, channel, nextQuery],
        fresh
      );
      if (fresh.rate_limited || fresh.github_error) {
        notifyWarn(
          fresh.github_error || "官方仓库接口受限，已保留缓存结果"
        );
      } else {
        notifySuccess("已从官方仓库刷新版本列表");
      }
    } catch (err) {
      if (guard.isValid(ticket)) {
        notifyError(err);
      }
    } finally {
      if (guard.isValid(ticket)) {
        setForceRefreshing(false);
      }
    }
  };

  const handleSearchSubmit = (e: FormEvent) => {
    e.preventDefault();
    setCommittedSearch(searchInput.trim());
    setPage(1);
  };

  const executeDeploy = async (tag: string) => {
    const ticket = guard.begin();
    const idem = newIdemKey("xray-deploy");
    const body = { tag, idempotency_key: idem };
    const reauthToken = await requestReauthToken({
      title: `部署 Xray 官方版本 — ${tag}`,
      detail: "替换并重启代理内核属于敏感运维操作，需要管理员密码再认证（本次验证绑定请求摘要与幂等键）。",
      action: "xray_deploy",
      objectId: tag,
      requestBody: body,
      idempotencyKey: idem,
    });
    if (!reauthToken || !guard.isValid(ticket)) return;

    setActionBusy(true);
    try {
      const res = await coresFeatureApi.deployXray(body, idem, reauthToken);
      if (!guard.isValid(ticket)) return;
      if (res.deduplicated) {
        notifyInfo("已合并至进行中的同版本升级任务");
      } else {
        notifySuccess("已提交 Xray 升级部署任务");
      }
      if (res.task_id) {
        lastTrackedStatusRef.current.set(res.task_id, res.task?.status || "queued");
        setActiveTaskId(res.task_id);
      }
      void queryClient.invalidateQueries({ queryKey: ["xray-tasks"] });
    } catch (err) {
      if (guard.isValid(ticket)) {
        notifyError(err);
      }
    } finally {
      if (guard.isValid(ticket)) {
        setActionBusy(false);
      }
    }
  };

  const executeRollback = async (
    targetTag: string,
    useSavedConfig = false,
    savedConfigVersion: number | null = null
  ) => {
    const ticket = guard.begin();
    const idem = newIdemKey("xray-rollback");
    const body = {
      target_tag: targetTag,
      use_saved_config: useSavedConfig,
      saved_config_version: savedConfigVersion,
      idempotency_key: idem,
    };
    const reauthToken = await requestReauthToken({
      title: `离线回滚 Xray — ${targetTag}`,
      detail: useSavedConfig
        ? `确认回滚到 ${targetTag} 并采用历史已验证配置快照（后端仍会严格按当前用户状态重核权限）？`
        : `确认离线回滚代理内核至本地已验证版本 ${targetTag}？（优先沿用当前生效配置）`,
      action: "xray_rollback",
      objectId: targetTag,
      requestBody: body,
      idempotencyKey: idem,
    });
    if (!reauthToken || !guard.isValid(ticket)) return;

    setActionBusy(true);
    try {
      const res = await coresFeatureApi.rollbackXrayRaw(body, idem, reauthToken);
      if (!guard.isValid(ticket)) return;
      if (res.status === 409 && res.data.code === "ROLLBACK_CONFIG_INCOMPATIBLE") {
        setRollbackConflict({
          targetTag,
          errorMessage:
            res.data.error || res.data.message || "目标旧版 Xray 不兼容当前生效配置",
          hasSavedConfig: Boolean(res.data.has_saved_config),
          savedConfigVersion: res.data.available_saved_config_version ?? null,
          diff: res.data.diff,
          useSavedConfig: false,
        });
        return;
      }
      if (!res.ok) {
        notifyError(res.data.message || res.data.error || `回滚失败 (${res.status})`);
        return;
      }
      setRollbackConflict(null);
      if (res.data.deduplicated) {
        notifyInfo("已合并至进行中的同目标回滚任务");
      } else {
        notifySuccess("已提交 Xray 离线回滚任务");
      }
      if (res.data.task_id) {
        lastTrackedStatusRef.current.set(res.data.task_id, "queued");
        setActiveTaskId(res.data.task_id);
      }
      void queryClient.invalidateQueries({ queryKey: ["xray-tasks"] });
    } catch (err) {
      if (guard.isValid(ticket)) {
        notifyError(err);
      }
    } finally {
      if (guard.isValid(ticket)) {
        setActionBusy(false);
      }
    }
  };

  const handleCancelTask = async (taskId: string) => {
    const ticket = guard.begin();
    setActionBusy(true);
    try {
      await coresFeatureApi.cancelXrayTask(taskId);
      if (!guard.isValid(ticket)) return;
      notifySuccess("已发出取消信号，任务将在切换前安全检查点终止");
      void queryClient.invalidateQueries({ queryKey: ["xray-task", sessionEpoch, taskId] });
      void queryClient.invalidateQueries({ queryKey: ["xray-tasks"] });
    } catch (err) {
      if (guard.isValid(ticket)) {
        notifyError(err);
      }
    } finally {
      if (guard.isValid(ticket)) {
        setActionBusy(false);
      }
    }
  };

  const relData = releasesQuery.data;
  const installed = versionsQuery.data?.versions || [];
  const currentVersion = relData?.current_version || versionsQuery.data?.current_version || "--";
  const isCancellable =
    Boolean(monitoredTask) &&
    (activeTaskQuery.data?.cancellable ?? CANCELLABLE_STATUSES.has(monitoredTask?.status || ""));

  return (
    <div className="space-y-4">
      <InfoBanner
        tone="info"
        action={
          <div className="flex flex-wrap items-center gap-2">
            <Button
              size="sm"
              variant="secondary"
              onClick={() => void handleForceRefreshReleases()}
              disabled={forceRefreshing || releasesQuery.isFetching}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${forceRefreshing ? "animate-spin" : ""}`} />
              {forceRefreshing ? "强刷中..." : "强制刷新 Releases"}
            </Button>
            <Button size="sm" variant="secondary" onClick={refreshAll}>
              <RefreshCw className="h-3.5 w-3.5" />
              刷新状态
            </Button>
          </div>
        }
      >
        官方上游：{relData?.repo || "XTLS/Xray-core"} · 后台异步下载 / SHA-256 校验 / 安全解压 / 配置预检 /
        串行原子切换 / 失败自动保护回滚（绝不创建业务备份包）。
      </InfoBanner>

      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <span>
            当前运行版本：<strong className="font-mono text-foreground">{currentVersion}</strong>
          </span>
          {relData?.platform ? (
            <span>
              宿主机：<span className="font-mono text-foreground">{relData.platform.platform_key}</span> ·
              期望资产：
              <span className="font-mono text-foreground">
                {relData.platform.expected_asset_name || "未支持"}
              </span>
            </span>
          ) : null}
          {relData?.from_cache ? (
            <span>
              缓存命中{relData.cached_at ? ` (${fmtDateTime(relData.cached_at)})` : ""}
            </span>
          ) : null}
        </div>
        {activeTaskId && !visible ? (
          <span className="text-[11px] text-muted-foreground">页面后台不可见，轮询已暂停</span>
        ) : null}
      </div>

      {relData?.platform && relData.platform.supported === false && (
        <InfoBanner tone="err">
          当前平台不支持官方版本一键部署：
          {relData.platform.unsupported_reason || relData.platform.platform_key}
        </InfoBanner>
      )}

      {/* Live task tracker */}
      {monitoredTask && (
        <Card>
          <CardHeader>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <CardTitle>
                  {monitoredTask.kind === "rollback" ? "离线回滚任务" : "官方升级任务"} ·{" "}
                  <span className="font-mono">{monitoredTask.target_tag}</span>
                </CardTitle>
                <Badge variant={taskBadgeVariant(monitoredTask.status)}>
                  {monitoredTask.status}
                </Badge>
                {monitoredTask.cancel_requested && !TERMINAL_STATUSES.has(monitoredTask.status) ? (
                  <Badge variant="warn">已请求取消</Badge>
                ) : null}
              </div>
              {isCancellable && (
                <Button
                  size="sm"
                  variant="destructive"
                  disabled={actionBusy || Boolean(monitoredTask.cancel_requested)}
                  onClick={() => void handleCancelTask(monitoredTask.task_id)}
                >
                  <XCircle className="h-3.5 w-3.5" />
                  {monitoredTask.cancel_requested ? "正在取消..." : "取消任务"}
                </Button>
              )}
            </div>
            <CardDescription className="font-mono text-xs">
              任务 ID: {monitoredTask.task_id} · {monitoredTask.from_version || "?"} →{" "}
              {monitoredTask.target_tag}
              {monitoredTask.asset_name ? ` · 资产: ${monitoredTask.asset_name}` : ""}
              {monitoredTask.platform ? ` · 平台: ${monitoredTask.platform}` : ""}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {activeTaskQuery.error && (
              <InfoBanner
                tone="err"
                action={
                  <Button size="xs" variant="secondary" onClick={() => void activeTaskQuery.refetch()}>
                    重试查询
                  </Button>
                }
              >
                任务状态轮询异常：{notificationText(activeTaskQuery.error, "err")}
              </InfoBanner>
            )}

            <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-7">
              {STAGE_ORDER.map((st, idx) => {
                const isCurrent = monitoredTask.status === st.key;
                const currentIdx = STAGE_ORDER.findIndex((s) => s.key === monitoredTask.status);
                const timings = monitoredTask.stage_timings || {};
                const recordedDone = Object.prototype.hasOwnProperty.call(timings, `${st.key}_ms`);
                const isErrState =
                  monitoredTask.status === "failed" ||
                  monitoredTask.status === "degraded" ||
                  monitoredTask.status === "cancelled" ||
                  monitoredTask.status === "rolled_back" ||
                  monitoredTask.status === "rolling_back";
                const done =
                  monitoredTask.status === "succeeded" ||
                  (currentIdx >= 0 ? idx < currentIdx : recordedDone);
                const firstUnfinishedIdx = STAGE_ORDER.findIndex(
                  (s) => !Object.prototype.hasOwnProperty.call(timings, `${s.key}_ms`)
                );
                const failedStage =
                  isErrState &&
                  !done &&
                  idx === (firstUnfinishedIdx >= 0 ? firstUnfinishedIdx : STAGE_ORDER.length - 1);
                return (
                  <div
                    key={st.key}
                    className={`rounded-md border px-2 py-1.5 text-center text-[11px] ${
                      isCurrent
                        ? "border-[var(--status-info-border)] bg-[var(--status-info-bg)] font-semibold text-[var(--status-info)]"
                        : done
                          ? "border-[var(--status-ok-border)] bg-[var(--status-ok-bg)] text-[var(--status-ok)]"
                          : failedStage
                            ? "border-[var(--status-err-border)] bg-[var(--status-err-bg)] text-[var(--status-err)]"
                            : "border-border bg-secondary/20 text-muted-foreground"
                    }`}
                  >
                    {st.label}
                  </div>
                );
              })}
            </div>

            {monitoredTask.status === "rolling_back" && (
              <InfoBanner tone="warn">
                新版本健康检查未通过，正在执行自动保护回滚至上一已验证版本...
              </InfoBanner>
            )}
            {monitoredTask.error_message && (
              <InfoBanner tone="err">{monitoredTask.error_message}</InfoBanner>
            )}
            {monitoredTask.rollback_result && (
              <InfoBanner tone="warn">自动保护回滚结果：{monitoredTask.rollback_result}</InfoBanner>
            )}
          </CardContent>
        </Card>
      )}

      {/* Remote releases */}
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle>Xray 官方 Releases（OPS-03）</CardTitle>
              <CardDescription>仅对平台安装包与 SHA-256 校验匹配的发布提供一键升级。</CardDescription>
            </div>
          </div>
        </CardHeader>
        <CardContent className="space-y-3">
          <form onSubmit={handleSearchSubmit} className="flex flex-wrap items-end gap-2">
            <div className="flex flex-col gap-1">
              <label htmlFor="xray-channel-select" className="text-[11px] text-muted-foreground">
                发布通道
              </label>
              <select
                id="xray-channel-select"
                value={channel}
                onChange={(e) => {
                  setChannel(e.target.value as ReleaseChannel);
                  setPage(1);
                }}
                className="h-8 rounded-md border border-border bg-card px-2.5 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                <option value="all">全部版本 (All)</option>
                <option value="stable">仅正式版 (Stable)</option>
                <option value="prerelease">仅预发布 (Pre-release)</option>
              </select>
            </div>

            <div className="flex min-w-[200px] flex-1 flex-col gap-1 sm:max-w-xs">
              <label htmlFor="xray-search-input" className="text-[11px] text-muted-foreground">
                关键字 / Tag 搜索
              </label>
              <Input
                id="xray-search-input"
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                placeholder="例如 v26."
                className="font-mono"
              />
            </div>

            <Button type="submit" size="sm" variant="secondary" disabled={releasesQuery.isFetching}>
              <Search className="h-3.5 w-3.5" />
              查询
            </Button>
            {(searchInput || committedSearch) && (
              <Button
                type="button"
                size="sm"
                variant="ghost"
                onClick={() => {
                  setSearchInput("");
                  setCommittedSearch("");
                  setPage(1);
                }}
              >
                清除
              </Button>
            )}
          </form>

          {(relData?.stale || relData?.rate_limited || relData?.github_error) && (
            <InfoBanner
              tone={relData.github_error && relData.releases.length === 0 ? "err" : "warn"}
            >
              {relData.rate_limited
                ? `官方仓库接口触发限流（预计恢复：${
                    relData.retry_after_at ? fmtDateTime(relData.retry_after_at) : "稍后"
                  }），当前展示本地缓存。`
                : "官方仓库请求异常，当前展示本地缓存数据。"}
              {relData.github_error ? ` 详情：${relData.github_error}` : ""}
            </InfoBanner>
          )}

          {releasesQuery.isLoading ? (
            <TableLoadingSkeleton rows={5} />
          ) : releasesQuery.error ? (
            <ErrorState
              error={releasesQuery.error}
              onRetry={() => void releasesQuery.refetch()}
            />
          ) : !relData || relData.releases.length === 0 ? (
            <EmptyState title="未找到匹配的官方 Release" />
          ) : (
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Tag / 名称</TableHead>
                    <TableHead>通道</TableHead>
                    <TableHead>发布时间</TableHead>
                    <TableHead>匹配资产</TableHead>
                    <TableHead>状态</TableHead>
                    <TableHead className="text-right">操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {relData.releases.map((rel) => {
                    const isCur =
                      Boolean(relData.current_version) &&
                      rel.tag.toLowerCase() === String(relData.current_version).toLowerCase();
                    return (
                      <TableRow key={rel.tag}>
                        <TableCell>
                          <div className="font-mono text-xs font-medium text-foreground">
                            {rel.tag}
                          </div>
                          {rel.name && rel.name !== rel.tag ? (
                            <div className="max-w-[220px] truncate text-[11px] text-muted-foreground">
                              {rel.name}
                            </div>
                          ) : null}
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          <Badge variant={rel.prerelease ? "warn" : "ok"}>
                            {rel.prerelease ? "Pre-release" : "Stable"}
                          </Badge>
                        </TableCell>
                        <TableCell className="whitespace-nowrap font-mono text-xs text-muted-foreground">
                          {rel.published_at ? rel.published_at.slice(0, 10) : "--"}
                        </TableCell>
                        <TableCell className="text-xs">
                          {rel.matched_asset ? (
                            <span className="font-mono text-[11px] text-muted-foreground">
                              {rel.matched_asset.asset_name} ({fmtBytes(rel.matched_asset.size)})
                            </span>
                          ) : (
                            <span className="text-muted-foreground">无匹配资产</span>
                          )}
                        </TableCell>
                        <TableCell className="text-xs">
                          {isCur ? (
                            <Badge variant="info">当前运行</Badge>
                          ) : rel.deployable ? (
                            <Badge variant="ok">可部署</Badge>
                          ) : (
                            <div className="space-y-0.5">
                              <Badge variant="neutral">不可部署</Badge>
                              {rel.undeployable_reason ? (
                                <div className="max-w-[200px] text-[11px] text-muted-foreground">
                                  {rel.undeployable_reason}
                                </div>
                              ) : null}
                            </div>
                          )}
                        </TableCell>
                        <TableCell className="whitespace-nowrap text-right">
                          {rel.deployable ? (
                            <Button
                              size="xs"
                              variant={isCur ? "secondary" : "default"}
                              disabled={actionBusy}
                              onClick={() =>
                                setPendingDeploy({ tag: rel.tag, isCurrent: Boolean(isCur) })
                              }
                            >
                              <ArrowDownCircle className="h-3 w-3" />
                              {isCur ? "重新部署" : "升级部署"}
                            </Button>
                          ) : (
                            <span className="text-xs text-muted-foreground">--</span>
                          )}
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </div>
          )}

          <div className="flex items-center justify-between text-xs text-muted-foreground">
            <span>第 {relData?.page || page} 页</span>
            <div className="flex items-center gap-2">
              <Button
                size="sm"
                variant="secondary"
                disabled={page <= 1 || releasesQuery.isFetching}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
              >
                上一页
              </Button>
              <Button
                size="sm"
                variant="secondary"
                disabled={!relData?.has_next_page || releasesQuery.isFetching}
                onClick={() => setPage((p) => p + 1)}
              >
                下一页
              </Button>
            </div>
          </div>
        </CardContent>
      </Card>

      <div className="grid gap-4 lg:grid-cols-2">
        {/* Installed local cache / offline rollback */}
        <Card>
          <CardHeader>
            <CardTitle>本地已验证版本（断网离线回滚 OPS-05）</CardTitle>
            <CardDescription>仅展示通过校验并缓存到本地的版本；断网环境下可直接执行秒级回滚。</CardDescription>
          </CardHeader>
          <CardContent>
            {versionsQuery.isLoading ? (
              <TableLoadingSkeleton rows={3} />
            ) : versionsQuery.error ? (
              <ErrorState
                error={versionsQuery.error}
                onRetry={() => void versionsQuery.refetch()}
              />
            ) : installed.length === 0 ? (
              <EmptyState title="暂无本地已验证版本记录" />
            ) : (
              <div className="overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>版本标签</TableHead>
                      <TableHead>SHA-256</TableHead>
                      <TableHead>状态</TableHead>
                      <TableHead className="text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {installed.map((v) => (
                      <TableRow key={v.tag}>
                        <TableCell className="text-xs font-medium">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-mono">{v.tag}</span>
                            {v.is_current && <Badge variant="ok">当前运行</Badge>}
                          </div>
                          {v.has_saved_config ? (
                            <div className="text-[11px] text-muted-foreground">
                              含历史快照 v{v.config_version ?? 0}
                            </div>
                          ) : null}
                        </TableCell>
                        <TableCell
                          className="font-mono text-[11px] text-muted-foreground"
                          title={v.sha256}
                        >
                          {v.sha256 ? `${v.sha256.slice(0, 14)}...` : "--"}
                        </TableCell>
                        <TableCell className="text-xs">
                          {v.offline_rollback_ready ? (
                            <Badge variant="info">可离线回滚</Badge>
                          ) : (
                            <Badge variant="neutral">{v.status || "不可用"}</Badge>
                          )}
                        </TableCell>
                        <TableCell className="whitespace-nowrap text-right">
                          {!v.is_current && v.offline_rollback_ready ? (
                            <Button
                              size="xs"
                              variant="secondary"
                              disabled={actionBusy}
                              onClick={() => setPendingRollbackTag(v.tag)}
                            >
                              <RotateCcw className="h-3 w-3" />
                              断网回滚
                            </Button>
                          ) : (
                            <span className="text-xs text-muted-foreground">--</span>
                          )}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}
          </CardContent>
        </Card>

        {/* Historical tasks */}
        <Card>
          <CardHeader>
            <CardTitle>近期升级 / 回滚任务记录</CardTitle>
            <CardDescription>点击“跟踪”可查看任务进度条及健康检查 / 错误详情。</CardDescription>
          </CardHeader>
          <CardContent>
            {tasksQuery.isLoading ? (
              <TableLoadingSkeleton rows={3} />
            ) : tasksQuery.error ? (
              <ErrorState error={tasksQuery.error} onRetry={() => void tasksQuery.refetch()} />
            ) : tasks.length === 0 ? (
              <EmptyState title="暂无任务记录" />
            ) : (
              <div className="overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>类型 / 目标</TableHead>
                      <TableHead>状态</TableHead>
                      <TableHead>时间</TableHead>
                      <TableHead className="text-right">查看</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {tasks.slice(0, 15).map((t) => (
                      <TableRow key={t.task_id}>
                        <TableCell className="text-xs">
                          <div>
                            <span className="font-medium">
                              {t.kind === "rollback" ? "回滚" : "升级"}
                            </span>{" "}
                            <span className="font-mono">
                              {t.from_version || "?"} → {t.target_tag}
                            </span>
                          </div>
                          <div className="font-mono text-[11px] text-muted-foreground">
                            {t.task_id}
                          </div>
                        </TableCell>
                        <TableCell>
                          <Badge variant={taskBadgeVariant(t.status)}>{t.status}</Badge>
                        </TableCell>
                        <TableCell className="whitespace-nowrap text-xs text-muted-foreground tabular-nums">
                          {fmtDateTime(t.created_at)}
                        </TableCell>
                        <TableCell className="text-right">
                          <Button
                            size="xs"
                            variant={activeTaskId === t.task_id ? "secondary" : "ghost"}
                            onClick={() => setActiveTaskId(t.task_id)}
                          >
                            跟踪
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Confirm official deploy */}
      <ConfirmDialog
        open={Boolean(pendingDeploy)}
        title={`${pendingDeploy?.isCurrent ? "重新部署" : "升级部署"} Xray — ${
          pendingDeploy?.tag || ""
        }`}
        description={`确认从官方 XTLS/Xray-core 后台部署版本 ${
          pendingDeploy?.tag || ""
        } 吗？\n切换过程仅重启 Xray（不影响 Hysteria2），健康检查失败将自动保护回滚，接下来需要进行管理员密码再认证。`}
        confirmLabel="继续并验证密码"
        destructive
        loading={actionBusy}
        onConfirm={() => {
          const target = pendingDeploy?.tag;
          setPendingDeploy(null);
          if (target) void executeDeploy(target);
        }}
        onCancel={() => setPendingDeploy(null)}
      />

      {/* Confirm offline rollback */}
      <ConfirmDialog
        open={Boolean(pendingRollbackTag)}
        title={`离线回滚 Xray — ${pendingRollbackTag || ""}`}
        description={`确认离线回滚代理内核至本地已验证版本 ${
          pendingRollbackTag || ""
        } 吗？\n该操作无需外网且优先沿用当前生效配置；若目标版本与当前配置不兼容，将会展示脱敏差异供您进一步确认。`}
        confirmLabel="继续并验证密码"
        destructive
        loading={actionBusy}
        onConfirm={() => {
          const tag = pendingRollbackTag;
          setPendingRollbackTag(null);
          if (tag) void executeRollback(tag, false, null);
        }}
        onCancel={() => setPendingRollbackTag(null)}
      />

      {/* Rollback 409 diff dialog */}
      <Dialog open={!!rollbackConflict} onOpenChange={(o) => !o && setRollbackConflict(null)}>
        <DialogContent size="lg">
          <DialogHeader>
            <DialogTitle>回滚配置兼容性差异确认 — {rollbackConflict?.targetTag}</DialogTitle>
            <DialogDescription>
              目标版本与当前生效配置文件存在不兼容差异，无法直接沿用当前配置。
            </DialogDescription>
          </DialogHeader>
          <DialogBody className="space-y-3">
            {rollbackConflict?.errorMessage ? (
              <InfoBanner tone="err">{rollbackConflict.errorMessage}</InfoBanner>
            ) : null}
            {rollbackConflict?.hasSavedConfig ? (
              <InfoBanner tone="warn">
                若确认采用该版本对应的历史已验证配置快照（v
                {rollbackConflict.savedConfigVersion ?? 0}
                ），后端仍会严格按当前数据库的用户禁用、到期、配额、入站授权及轮换后凭据重新过滤，绝不放行已撤销用户。
              </InfoBanner>
            ) : null}
            <pre className="max-h-72 overflow-auto rounded-lg border border-border bg-secondary/40 p-3 font-mono text-[11px] leading-relaxed text-foreground">
              {JSON.stringify(rollbackConflict?.diff ?? {}, null, 2)}
            </pre>
            {rollbackConflict?.hasSavedConfig ? (
              <label className="flex cursor-pointer items-center gap-2 text-xs text-foreground select-none">
                <input
                  type="checkbox"
                  checked={rollbackConflict.useSavedConfig}
                  onChange={(e) =>
                    setRollbackConflict((prev) =>
                      prev ? { ...prev, useSavedConfig: e.target.checked } : prev
                    )
                  }
                  className="h-3.5 w-3.5 rounded border-border accent-foreground"
                />
                <span>
                  我已阅读上述脱敏差异，明确确认采用历史配置快照（版本 v
                  {rollbackConflict.savedConfigVersion ?? 0}）并重核当前用户权限
                </span>
              </label>
            ) : (
              <InfoBanner tone="err">
                该本地版本未保留可用的历史配置快照，无法执行带快照回滚，请调整当前配置后再试。
              </InfoBanner>
            )}
          </DialogBody>
          <DialogFooter>
            <Button variant="secondary" onClick={() => setRollbackConflict(null)}>
              取消
            </Button>
            {rollbackConflict?.hasSavedConfig && (
              <Button
                variant="destructive"
                disabled={actionBusy || !rollbackConflict.useSavedConfig}
                onClick={() =>
                  rollbackConflict &&
                  void executeRollback(
                    rollbackConflict.targetTag,
                    true,
                    rollbackConflict.savedConfigVersion
                  )
                }
              >
                确认使用历史快照回滚
              </Button>
            )}
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
