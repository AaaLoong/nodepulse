import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, Download, RefreshCw, RotateCcw, Stethoscope } from "lucide-react";
import { useAuthSession } from "@/hooks/useAuthSession";
import { useRequestGuard } from "@/hooks/useRequestGuard";
import { notifyError, notifySuccess } from "@/lib/clipboard";
import { fmtDateTime } from "@/lib/format";
import { notificationText } from "@/lib/notifications";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { ConfirmDialog } from "@/components/shared/ConfirmDialog";
import { EmptyState, ErrorState, TableLoadingSkeleton } from "@/components/shared/EmptyState";
import { InfoBanner } from "@/components/shared/InfoBanner";
import {
  coresFeatureApi,
  downloadDiagnosticsBundle,
  type CoresResponseDetailed,
  type DiagCheckItemDetailed,
} from "./api";

const CHECK_LABELS: Record<string, string> = {
  xray_binary: "Xray 二进制文件",
  xray_config_permissions: "Xray 配置权限",
  xray_stats_endpoint: "Xray 统计端点",
  "hysteria-server_binary": "Hysteria2 二进制文件",
  "hysteria-server_config_permissions": "Hysteria2 配置权限",
  "hysteria-server_stats_endpoint": "Hysteria2 统计端点",
  data_dir_permissions: "数据目录权限",
  db_file_permissions: "数据库文件权限",
  tls_certificate: "TLS 证书与私钥匹配",
  sqlite_integrity: "SQLite 完整性校验",
  listen_conflicts: "监听端口冲突检查",
  config_sync: "配置同步状态",
  collector_health: "指标采集器健康",
};

function getOverallDiagMeta(status: string | undefined): {
  variant: "ok" | "warn" | "err" | "neutral";
  label: string;
} {
  const s = (status || "").toLowerCase();
  if (s === "healthy" || s === "ok" || s === "pass") {
    return { variant: "ok", label: "健康 (healthy)" };
  }
  if (s === "degraded" || s === "warn" || s === "warning") {
    return { variant: "warn", label: `存在告警 (${status})` };
  }
  if (s === "unhealthy" || s === "fail" || s === "error") {
    return { variant: "err", label: `存在异常 (${status})` };
  }
  return { variant: "neutral", label: status || "未知" };
}

function getCheckStatusMeta(c: DiagCheckItemDetailed): {
  variant: "ok" | "warn" | "err" | "neutral";
  label: string;
} {
  const s = (c.status || "").toLowerCase();
  if (s === "pass" || s === "ok" || (!s && c.ok === true)) {
    return { variant: "ok", label: "通过" };
  }
  if (s === "warn" || s === "warning") {
    return { variant: "warn", label: "警告" };
  }
  if (s === "skipped") {
    return { variant: "neutral", label: "已跳过" };
  }
  if (s === "fail" || s === "error" || c.ok === false) {
    return { variant: "err", label: "失败" };
  }
  return { variant: "neutral", label: c.status || "未知" };
}

function formatDiagDetail(detail: unknown): string {
  if (detail === null || detail === undefined || detail === "") return "";
  if (typeof detail === "string") return detail;
  try {
    return JSON.stringify(detail);
  } catch {
    return String(detail);
  }
}

export function CoresStatusTab({
  data,
  isLoading,
  error,
  onRetry,
}: {
  data?: CoresResponseDetailed;
  isLoading: boolean;
  error: unknown;
  onRetry: () => void;
}) {
  const queryClient = useQueryClient();
  const { authenticated, sessionEpoch, forceToLogin } = useAuthSession();
  const guard = useRequestGuard(sessionEpoch);

  const [pendingRestartSvc, setPendingRestartSvc] = useState<{
    service: string;
    name: string;
  } | null>(null);
  const [restartingSvc, setRestartingSvc] = useState<string | null>(null);
  const [applying, setApplying] = useState(false);
  const [bundleLoading, setBundleLoading] = useState(false);
  const [diagRefreshing, setDiagRefreshing] = useState(false);

  useEffect(() => {
    setPendingRestartSvc(null);
  }, [authenticated, sessionEpoch]);

  const diagnosticsQuery = useQuery({
    queryKey: ["diagnostics", sessionEpoch],
    enabled: authenticated,
    queryFn: coresFeatureApi.getDiagnostics,
  });

  const handleConfirmRestart = async () => {
    if (!pendingRestartSvc) return;
    const { service } = pendingRestartSvc;
    const ticket = guard.begin();
    setRestartingSvc(service);
    try {
      const res = await coresFeatureApi.restartCore(service);
      if (!guard.isValid(ticket)) return;
      notifySuccess(res.message || `${service} 已重启并完成健康检查`);
      setPendingRestartSvc(null);
    } catch (err) {
      if (guard.isValid(ticket)) {
        notifyError(err);
      }
    } finally {
      if (guard.isValid(ticket)) {
        setRestartingSvc(null);
        void queryClient.invalidateQueries({ queryKey: ["cores"] });
        void queryClient.invalidateQueries({ queryKey: ["overview"] });
        void queryClient.invalidateQueries({ queryKey: ["diagnostics"] });
      }
    }
  };

  const handleApply = async () => {
    const ticket = guard.begin();
    setApplying(true);
    try {
      const res = await coresFeatureApi.applyConfigs();
      if (!guard.isValid(ticket)) return;
      notifySuccess(res.message || "全量配置已验证并同步生效");
    } catch (err) {
      if (guard.isValid(ticket)) {
        notifyError(err);
      }
    } finally {
      if (guard.isValid(ticket)) {
        setApplying(false);
        void queryClient.invalidateQueries({ queryKey: ["cores"] });
        void queryClient.invalidateQueries({ queryKey: ["overview"] });
        void queryClient.invalidateQueries({ queryKey: ["diagnostics"] });
      }
    }
  };

  const handleRefreshDiagnostics = async () => {
    const ticket = guard.begin();
    setDiagRefreshing(true);
    try {
      const res = await diagnosticsQuery.refetch();
      if (!guard.isValid(ticket)) return;
      if (res.error) {
        notifyError(res.error);
      } else {
        notifySuccess("健康诊断已刷新");
      }
    } catch (err) {
      if (guard.isValid(ticket)) {
        notifyError(err);
      }
    } finally {
      if (guard.isValid(ticket)) {
        setDiagRefreshing(false);
      }
    }
  };

  const handleDownloadBundle = async () => {
    const ticket = guard.begin();
    setBundleLoading(true);
    try {
      const filename = await downloadDiagnosticsBundle((msg) => forceToLogin(msg));
      if (!guard.isValid(ticket)) return;
      notifySuccess(`已下载脱敏诊断包（${filename}）`);
    } catch (err) {
      if (guard.isValid(ticket)) {
        notifyError(err);
      }
    } finally {
      if (guard.isValid(ticket)) {
        setBundleLoading(false);
      }
    }
  };

  if (isLoading && !data) {
    return <TableLoadingSkeleton rows={4} />;
  }
  if (error && !data) {
    return <ErrorState error={error} onRetry={onRetry} />;
  }
  if (!data) {
    return <EmptyState title="暂无内核状态数据" />;
  }

  const diagReport = diagnosticsQuery.data?.diagnostics;
  const overallDiagMeta = getOverallDiagMeta(diagReport?.overall_status);
  const syncStatus = data.config_sync?.status || "synced";
  const syncFailed = syncStatus === "failed" || syncStatus === "rolled_back";
  const collectorSources = data.collector?.sources || [];

  return (
    <div className="space-y-4">
      {Boolean(error) && (
        <InfoBanner
          tone="err"
          action={
            <Button size="xs" variant="secondary" onClick={onRetry}>
              重试
            </Button>
          }
        >
          内核状态刷新失败：{notificationText(error, "err")}
        </InfoBanner>
      )}

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="text-xs text-muted-foreground">
          NodePulse 构建{" "}
          <span className="font-mono text-foreground">v{data.build?.version || "--"}</span> (
          <span className="font-mono">
            {data.build?.git_sha?.slice(0, 7) || "--"}
            {data.build?.git_dirty ? "-dirty" : ""}
          </span>
          ) · 数据库 Schema <span className="font-mono text-foreground">v{data.schema_version}</span>
          {data.build?.profile ? ` · ${data.build.profile}` : ""}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="sm"
            variant="secondary"
            onClick={() => void handleRefreshDiagnostics()}
            disabled={diagRefreshing || diagnosticsQuery.isFetching}
          >
            <Stethoscope className="h-3.5 w-3.5" />
            {diagRefreshing || diagnosticsQuery.isFetching ? "自检中..." : "刷新健康诊断"}
          </Button>
          <Button
            size="sm"
            variant="secondary"
            onClick={() => void handleDownloadBundle()}
            disabled={bundleLoading}
          >
            <Download className="h-3.5 w-3.5" />
            {bundleLoading ? "打包中..." : "下载脱敏诊断包"}
          </Button>
          <Button size="sm" onClick={() => void handleApply()} disabled={applying}>
            <RefreshCw className={`h-3.5 w-3.5 ${applying ? "animate-spin" : ""}`} />
            {applying ? "应用中..." : "验证并应用配置"}
          </Button>
        </div>
      </div>

      {data.config_sync?.last_error ? (
        <InfoBanner tone="err">
          最近一次配置下发失败：{data.config_sync.last_error}
        </InfoBanner>
      ) : null}
      {data.collector?.degraded ? (
        <InfoBanner tone="warn">
          指标采集器处于降级运行状态（采集周期 {data.collector.interval_secs || 3} 秒），请检查统计接口或系统服务状态。
        </InfoBanner>
      ) : null}

      {/* Dual core cards */}
      {(data.cores || []).length === 0 ? (
        <EmptyState title="未返回双内核状态记录" />
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {(data.cores || []).map((core) => (
            <Card key={core.service}>
              <CardHeader>
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <CardTitle>{core.name}</CardTitle>
                    <Badge variant={core.active ? "ok" : "err"}>
                      {core.active ? "运行中" : core.state_text || "已停止"}
                    </Badge>
                  </div>
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={restartingSvc === core.service}
                    onClick={() => setPendingRestartSvc({ service: core.service, name: core.name })}
                  >
                    <RotateCcw
                      className={`h-3.5 w-3.5 ${restartingSvc === core.service ? "animate-spin" : ""}`}
                    />
                    {restartingSvc === core.service ? "重启中..." : "重启"}
                  </Button>
                </div>
                <CardDescription className="font-mono text-xs">
                  systemd: {core.service}.service · 状态: {core.state_text || "--"}
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-2 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-muted-foreground">内核版本</span>
                  <span className="break-all text-right font-mono text-foreground">
                    {core.version || "--"}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-muted-foreground">进程 PID</span>
                  <span className="font-mono text-foreground tabular-nums">
                    {core.pid && core.pid > 0 ? core.pid : "--"}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-muted-foreground">统计接口可达性</span>
                  <Badge variant={core.api_reachable ? "ok" : "err"}>
                    {core.api_reachable ? "可达" : "不可达"}
                  </Badge>
                </div>
                <div className="flex items-start justify-between gap-3">
                  <span className="shrink-0 text-muted-foreground">配置文件路径</span>
                  <span className="break-all text-right font-mono text-[11px] text-muted-foreground">
                    {core.config_path || "--"}
                  </span>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}

      {/* Config sync, collector & cert snapshot */}
      <div className="grid gap-4 md:grid-cols-2">
        <Card>
          <CardHeader>
            <div className="flex items-center justify-between gap-2">
              <CardTitle>配置版本与采集状态</CardTitle>
              <Badge variant={syncFailed ? "err" : data.config_sync.pending ? "warn" : "ok"}>
                {data.config_sync.pending ? "有待同步变更" : syncStatus}
              </Badge>
            </div>
          </CardHeader>
          <CardContent className="space-y-2 text-xs">
            <div className="flex justify-between gap-2">
              <span className="text-muted-foreground">配置版本 (目标 / 已生效)</span>
              <span className="font-mono text-foreground tabular-nums">
                v{data.config_sync.target_version ?? 0} / v{data.config_sync.applied_version ?? 0}
              </span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-muted-foreground">修订号 (期望 / 已生效)</span>
              <span className="font-mono text-muted-foreground tabular-nums">
                r{data.config_sync.desired_revision ?? 0} / r{data.config_sync.applied_revision ?? 0}
              </span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-muted-foreground">最近生效时间</span>
              <span className="tabular-nums">{fmtDateTime(data.config_sync.last_applied_at)}</span>
            </div>
            <div className="flex items-start justify-between gap-3">
              <span className="shrink-0 text-muted-foreground">最近应用错误</span>
              <span
                className={`break-all text-right font-mono text-[11px] ${
                  data.config_sync.last_error ? "text-[var(--status-err)]" : "text-muted-foreground"
                }`}
              >
                {data.config_sync.last_error || "无"}
              </span>
            </div>
            <div className="flex items-center justify-between gap-2 border-t border-border pt-2">
              <span className="text-muted-foreground">采集周期与运行状态</span>
              <div className="flex items-center gap-2">
                <span className="font-mono tabular-nums">
                  {data.collector?.interval_secs || 3} 秒
                </span>
                <Badge variant={data.collector?.degraded ? "err" : "ok"}>
                  {data.collector?.degraded ? "采集异常" : "正常"}
                </Badge>
              </div>
            </div>
            {collectorSources.length > 0 && (
              <div className="space-y-1 pt-1">
                {collectorSources.map((src) => (
                  <div
                    key={src.source}
                    className="flex flex-wrap items-center justify-between gap-2 rounded border border-border bg-secondary/20 px-2.5 py-1.5 text-[11px]"
                  >
                    <span className="font-mono text-foreground">{src.source}</span>
                    <div className="flex items-center gap-2">
                      {src.last_error ? (
                        <span className="max-w-[200px] truncate text-[var(--status-err)]" title={src.last_error}>
                          {src.last_error}
                        </span>
                      ) : null}
                      <Badge variant={src.degraded || src.status === "stale" ? "warn" : "ok"}>
                        {src.status || (src.degraded ? "异常" : "正常")}
                      </Badge>
                    </div>
                  </div>
                ))}
              </div>
            )}
            <div className="flex items-center justify-between gap-2 border-t border-border pt-2">
              <span className="text-muted-foreground">构建与 Schema</span>
              <span className="text-right font-mono text-[11px] text-muted-foreground">
                v{data.build?.version || "--"} ({data.build?.git_sha?.slice(0, 7) || "--"}) · Schema v
                {data.schema_version}
              </span>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>TLS 证书概览</CardTitle>
            <CardDescription>磁盘证书文件快速摘要，完整握手巡检请见“证书生命周期与 TLS 巡检”。</CardDescription>
          </CardHeader>
          <CardContent className="space-y-2 text-xs">
            {data.cert ? (
              <>
                <div className="flex justify-between gap-3">
                  <span className="text-muted-foreground">主体域名</span>
                  <span className="truncate font-mono text-foreground">{data.cert.subject || "--"}</span>
                </div>
                <div className="flex items-start justify-between gap-3">
                  <span className="shrink-0 text-muted-foreground">证书路径</span>
                  <span className="break-all text-right font-mono text-[11px] text-muted-foreground">
                    {data.cert.path || "--"}
                  </span>
                </div>
                <div className="flex justify-between gap-3">
                  <span className="text-muted-foreground">剩余有效期</span>
                  <Badge
                    variant={
                      data.cert.days_remaining > 14
                        ? "ok"
                        : data.cert.days_remaining > 3
                          ? "warn"
                          : "err"
                    }
                  >
                    {data.cert.days_remaining < 0
                      ? `已过期 (${data.cert.days_remaining} 天)`
                      : `${data.cert.days_remaining} 天`}
                  </Badge>
                </div>
                <div className="flex justify-between gap-3">
                  <span className="text-muted-foreground">到期时间</span>
                  <span className="font-mono text-muted-foreground">{data.cert.not_after || "--"}</span>
                </div>
              </>
            ) : (
              <div className="rounded-md border border-dashed border-border bg-secondary/20 p-3 text-muted-foreground">
                未检测到本地磁盘证书文件，请前往“证书生命周期与 TLS 巡检”页签检查路径与端点状态。
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      {/* OPS-01 Diagnostics Table */}
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="flex items-center gap-2">
                <Activity className="h-4 w-4 text-muted-foreground" />
                <CardTitle>核心运行诊断巡检（OPS-01）</CardTitle>
              </div>
              {diagReport?.generated_at ? (
                <CardDescription className="mt-1 font-mono text-[11px]">
                  生成时间：{diagReport.generated_at}
                  {diagReport.database?.integrity_detail
                    ? ` · SQLite: ${diagReport.database.integrity_detail}`
                    : ""}
                </CardDescription>
              ) : null}
            </div>
            {diagReport ? (
              <Badge variant={overallDiagMeta.variant}>{overallDiagMeta.label}</Badge>
            ) : diagnosticsQuery.isLoading ? (
              <Badge variant="neutral">加载中</Badge>
            ) : (
              <Badge variant="err">获取失败</Badge>
            )}
          </div>
        </CardHeader>
        <CardContent className="space-y-3">
          {diagReport?.dry_run ? (
            <InfoBanner tone="info">
              当前处于 dry-run 验证模式，部分宿主机二进制或实时端点探测已按后端规则标记为跳过。
            </InfoBanner>
          ) : null}

          {diagnosticsQuery.isLoading && !diagReport ? (
            <TableLoadingSkeleton rows={5} />
          ) : diagnosticsQuery.error && !diagReport ? (
            <ErrorState
              error={diagnosticsQuery.error}
              onRetry={() => void diagnosticsQuery.refetch()}
            />
          ) : !diagReport || (diagReport.checks || []).length === 0 ? (
            <EmptyState title="暂无 OPS 诊断巡检项" />
          ) : (
            <>
              {diagnosticsQuery.error && (
                <InfoBanner tone="err">
                  诊断刷新失败：{notificationText(diagnosticsQuery.error, "err")}
                </InfoBanner>
              )}
              <div className="overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>检查项</TableHead>
                      <TableHead>状态</TableHead>
                      <TableHead>摘要与详情</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {diagReport.checks.map((c, idx) => {
                      const keyName = c.name || c.id || `check_${idx + 1}`;
                      const statusMeta = getCheckStatusMeta(c);
                      const detailStr = formatDiagDetail(c.detail);
                      return (
                        <TableRow key={keyName}>
                          <TableCell className="whitespace-nowrap text-xs">
                            <div className="font-medium text-foreground">
                              {CHECK_LABELS[keyName] || keyName}
                            </div>
                            <div className="font-mono text-[11px] text-muted-foreground">
                              {keyName}
                            </div>
                          </TableCell>
                          <TableCell className="whitespace-nowrap">
                            <Badge variant={statusMeta.variant}>{statusMeta.label}</Badge>
                          </TableCell>
                          <TableCell className="min-w-[260px] text-xs">
                            <div className="text-foreground">{c.message || "--"}</div>
                            {detailStr ? (
                              <div className="mt-0.5 break-all font-mono text-[11px] text-muted-foreground">
                                {detailStr}
                              </div>
                            ) : null}
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </div>
            </>
          )}
        </CardContent>
      </Card>

      <ConfirmDialog
        open={Boolean(pendingRestartSvc)}
        title={`确认重启 ${pendingRestartSvc?.name || ""}`}
        description={`确定要串行重启 ${pendingRestartSvc?.service || ""}.service 并执行重启后健康验证吗？该核心上的现有代理连接将会短暂中断。`}
        confirmLabel="确认重启"
        destructive
        loading={Boolean(restartingSvc)}
        onConfirm={handleConfirmRestart}
        onCancel={() => setPendingRestartSvc(null)}
      />
    </div>
  );
}
