import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { RefreshCw, ShieldCheck } from "lucide-react";
import { useAuthSession } from "@/hooks/useAuthSession";
import { useRequestGuard } from "@/hooks/useRequestGuard";
import { notifyError, notifySuccess, notifyWarn } from "@/lib/clipboard";
import { fmtDateTime } from "@/lib/format";
import { notificationText } from "@/lib/notifications";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { EmptyState, ErrorState, TableLoadingSkeleton } from "@/components/shared/EmptyState";
import { InfoBanner } from "@/components/shared/InfoBanner";
import { coresFeatureApi, type CertEndpointDetailed } from "./api";

function getEndpointBadge(
  ep: CertEndpointDetailed | undefined,
  hasLatestCheck: boolean
): { variant: "ok" | "warn" | "err" | "neutral"; label: string } {
  if (!hasLatestCheck || !ep) {
    return { variant: "neutral", label: "尚未巡检" };
  }
  if (!ep.ok) {
    return { variant: "err", label: "巡检失败" };
  }
  if (!ep.matches_disk) {
    return { variant: "warn", label: "指纹与磁盘不一致" };
  }
  return { variant: "ok", label: "正常且一致" };
}

export function CertLifecycleTab() {
  const queryClient = useQueryClient();
  const { authenticated, sessionEpoch } = useAuthSession();
  const guard = useRequestGuard(sessionEpoch);
  const [tlsAddr, setTlsAddr] = useState("");
  const [checking, setChecking] = useState(false);

  const query = useQuery({
    queryKey: ["cert-status", sessionEpoch],
    enabled: authenticated,
    queryFn: coresFeatureApi.getCertStatus,
  });

  const handleCheck = async () => {
    const ticket = guard.begin();
    setChecking(true);
    try {
      const res = await coresFeatureApi.runCertCheck(tlsAddr.trim() || undefined);
      if (!guard.isValid(ticket)) return;
      const check = res.check;
      if (!check) {
        notifyWarn("已提交巡检，但响应未包含完整检查结果，请核对下表");
      } else if (!check.overall_ok) {
        notifyError(check.error_message || "证书巡检发现异常，请检查下表明细");
      } else if (check.stale_loaded_cert) {
        notifyWarn("证书巡检完成，但服务端点加载的证书指纹与磁盘文件不一致");
      } else {
        notifySuccess("证书与实时 TLS / QUIC 巡检通过");
      }
      void queryClient.invalidateQueries({ queryKey: ["cert-status"] });
      void queryClient.invalidateQueries({ queryKey: ["cores"] });
      void queryClient.invalidateQueries({ queryKey: ["overview"] });
    } catch (err) {
      if (guard.isValid(ticket)) {
        notifyError(err);
      }
    } finally {
      if (guard.isValid(ticket)) {
        setChecking(false);
      }
    }
  };

  if (query.isLoading && !query.data) return <TableLoadingSkeleton rows={4} />;
  if (query.error && !query.data) {
    return <ErrorState error={query.error} onRetry={() => void query.refetch()} />;
  }

  const data = query.data;
  if (!data) return <EmptyState title="暂无证书状态数据" />;

  const warnDays = data.warn_days_threshold ?? 14;
  const criticalDays = data.critical_days_threshold ?? 3;
  const hasLatestCheck = Boolean(data.latest_check) || (data.history || []).length > 0;
  const nginxBadge = getEndpointBadge(data.endpoints?.nginx_tls, hasLatestCheck);
  const hy2Badge = getEndpointBadge(data.endpoints?.hy2_quic, hasLatestCheck);
  const diskDays = data.disk_cert?.days_remaining;
  const renewalHistory = data.renewal_history || [];

  return (
    <div className="space-y-4">
      {Boolean(query.error) && (
        <InfoBanner
          tone="err"
          action={
            <Button size="xs" variant="secondary" onClick={() => void query.refetch()}>
              重试
            </Button>
          }
        >
          证书状态刷新失败：{notificationText(query.error, "err")}
        </InfoBanner>
      )}

      {(data.active_alerts || []).map((al, i) => (
        <InfoBanner key={al.id ?? i} tone="err">
          活动证书告警：{al.message}
        </InfoBanner>
      ))}

      {data.public_key_matched === false && (
        <InfoBanner tone="err">
          磁盘证书与私钥公钥不匹配，或无法读取证书/私钥，请立即检查证书部署路径与权限。
        </InfoBanner>
      )}

      {data.latest_check && !data.latest_check.overall_ok && (
        <InfoBanner tone="err">
          最近一次证书巡检未通过：
          {data.latest_check.error_message || "请检查下方域名匹配、文件权限、Hook 与端点握手明细"}
        </InfoBanner>
      )}

      {data.stale_loaded_cert && (
        <InfoBanner tone="warn">
          服务端探测到运行中进程加载的证书指纹与磁盘文件不一致，请检查续期 Hook 并重载对应服务端点。
        </InfoBanner>
      )}

      {data.stale && (
        <InfoBanner tone="warn">
          当前证书巡检记录已超过巡检周期（{data.check_interval_secs || "--"} 秒）或尚未执行实时巡检，请点击“立即执行 TLS 巡检”确认实时状态。
        </InfoBanner>
      )}

      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle>证书生命周期与实时 TLS 巡检（OPS-02）</CardTitle>
              <CardDescription>
                期望域名：<span className="font-mono">{data.expected_domain || "--"}</span>
                {data.disk_fingerprint ? (
                  <>
                    {" "}
                    · 磁盘指纹：<span className="font-mono">{data.disk_fingerprint}</span>
                  </>
                ) : null}
              </CardDescription>
            </div>
            <Button
              size="sm"
              variant="secondary"
              onClick={() => void query.refetch()}
              disabled={query.isFetching}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${query.isFetching ? "animate-spin" : ""}`} />
              刷新
            </Button>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-3 md:grid-cols-2">
            <div className="space-y-1.5 rounded-lg border border-border bg-secondary/25 p-3 text-xs">
              <div className="flex justify-between gap-2">
                <span className="text-muted-foreground">证书路径</span>
                <span className="break-all text-right font-mono">{data.cert_path || "--"}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-muted-foreground">私钥路径</span>
                <span className="break-all text-right font-mono">{data.key_path || "--"}</span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">公私钥配对</span>
                <Badge variant={data.public_key_matched ? "ok" : "err"}>
                  {data.public_key_matched ? "匹配" : "不匹配 / 未知"}
                </Badge>
              </div>
              <div className="flex items-start justify-between gap-2">
                <span className="shrink-0 text-muted-foreground">文件权限</span>
                <div className="text-right">
                  <Badge variant={data.permissions?.ok ? "ok" : "err"}>
                    {data.permissions?.ok ? "合规" : "异常"}
                  </Badge>
                  {data.permissions?.detail ? (
                    <div className="mt-1 break-all font-mono text-[11px] text-muted-foreground">
                      {data.permissions.detail}
                    </div>
                  ) : null}
                </div>
              </div>
            </div>

            <div className="space-y-1.5 rounded-lg border border-border bg-secondary/25 p-3 text-xs">
              <div className="flex justify-between gap-2">
                <span className="text-muted-foreground">磁盘证书主体</span>
                <span className="truncate font-mono">
                  {data.disk_cert?.subject || "未读取到磁盘证书"}
                </span>
              </div>
              {data.disk_cert?.san && data.disk_cert.san.length > 0 && (
                <div className="flex items-start justify-between gap-2">
                  <span className="shrink-0 text-muted-foreground">证书 SAN</span>
                  <span className="break-all text-right font-mono text-[11px] text-muted-foreground">
                    {data.disk_cert.san.join(", ")}
                  </span>
                </div>
              )}
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">剩余天数 / 截止</span>
                {data.disk_cert && diskDays !== undefined ? (
                  <div className="flex items-center gap-1.5">
                    <Badge
                      variant={
                        diskDays > warnDays ? "ok" : diskDays > criticalDays ? "warn" : "err"
                      }
                    >
                      {diskDays < 0 ? `已过期 (${diskDays} 天)` : `${diskDays} 天`}
                    </Badge>
                    <span className="font-mono text-[11px] text-muted-foreground">
                      {data.disk_cert.not_after}
                    </span>
                  </div>
                ) : (
                  <Badge variant="err">未读取</Badge>
                )}
              </div>
              <div className="flex items-start justify-between gap-2">
                <span className="shrink-0 text-muted-foreground">续期 Hook</span>
                <div className="text-right">
                  <Badge
                    variant={
                      data.hook?.ok
                        ? "ok"
                        : data.hook?.exists === false
                          ? "err"
                          : "warn"
                    }
                  >
                    {data.hook?.ok
                      ? "就绪"
                      : data.hook?.exists === false
                        ? "脚本缺失"
                        : data.hook?.executable === false
                          ? "不可执行"
                          : "异常"}
                  </Badge>
                  {data.hook?.path ? (
                    <div className="mt-1 break-all font-mono text-[11px] text-muted-foreground">
                      {data.hook.path}
                    </div>
                  ) : null}
                  {data.hook?.detail ? (
                    <div className="break-all text-[11px] text-muted-foreground">
                      {data.hook.detail}
                    </div>
                  ) : null}
                </div>
              </div>
            </div>
          </div>

          {/* Endpoints loaded fingerprints */}
          <div className="grid gap-3 md:grid-cols-2">
            <div className="space-y-1.5 rounded-lg border border-border px-3 py-2.5 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="font-medium">Nginx / Web TLS 端点</span>
                <Badge variant={nginxBadge.variant}>{nginxBadge.label}</Badge>
              </div>
              <div className="flex justify-between gap-2 text-[11px]">
                <span className="text-muted-foreground">加载指纹</span>
                <span className="break-all text-right font-mono text-foreground">
                  {data.endpoints?.nginx_tls?.loaded_fingerprint || "未探测 / 无"}
                </span>
              </div>
              <div className="break-all font-mono text-[11px] text-muted-foreground">
                {data.endpoints?.nginx_tls?.detail || "尚未执行实时探测"}
              </div>
            </div>

            <div className="space-y-1.5 rounded-lg border border-border px-3 py-2.5 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="font-medium">Hysteria2 QUIC 端点</span>
                <Badge variant={hy2Badge.variant}>{hy2Badge.label}</Badge>
              </div>
              <div className="flex justify-between gap-2 text-[11px]">
                <span className="text-muted-foreground">加载指纹</span>
                <span className="break-all text-right font-mono text-foreground">
                  {data.endpoints?.hy2_quic?.loaded_fingerprint || "未探测 / 无"}
                </span>
              </div>
              <div className="break-all font-mono text-[11px] text-muted-foreground">
                {data.endpoints?.hy2_quic?.detail || "尚未执行实时探测"}
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 pt-1">
            <Input
              value={tlsAddr}
              onChange={(e) => setTlsAddr(e.target.value)}
              placeholder="可选：指定 TLS 探测地址，如 127.0.0.1:443"
              className="max-w-xs font-mono"
            />
            <Button size="sm" onClick={() => void handleCheck()} disabled={checking}>
              <ShieldCheck className="h-3.5 w-3.5" />
              {checking ? "检测中..." : "立即执行 TLS 巡检"}
            </Button>
          </div>
        </CardContent>
      </Card>

      {renewalHistory.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>续期 Hook 执行记录</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>执行时间</TableHead>
                    <TableHead>来源 / 退出码</TableHead>
                    <TableHead>结果</TableHead>
                    <TableHead>磁盘 / Nginx / HY2 指纹</TableHead>
                    <TableHead>详情</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {renewalHistory.map((r) => (
                    <TableRow key={r.id}>
                      <TableCell className="whitespace-nowrap text-xs tabular-nums">
                        {fmtDateTime(r.executed_at)}
                      </TableCell>
                      <TableCell className="whitespace-nowrap font-mono text-xs">
                        {r.source} (exit={r.exit_code})
                      </TableCell>
                      <TableCell>
                        <Badge variant={r.ok ? "ok" : "err"}>{r.ok ? "成功" : "失败"}</Badge>
                      </TableCell>
                      <TableCell className="font-mono text-[11px] text-muted-foreground">
                        <div>磁盘: {r.cert_fingerprint || "--"}</div>
                        <div>Nginx: {r.nginx_fingerprint || "--"}</div>
                        <div>HY2: {r.hy2_fingerprint || "--"}</div>
                      </TableCell>
                      <TableCell className="min-w-[180px] break-all text-xs text-muted-foreground">
                        {r.detail || "--"}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader>
          <CardTitle>近期证书巡检历史</CardTitle>
        </CardHeader>
        <CardContent>
          {(data.history || []).length === 0 ? (
            <EmptyState title="尚未执行实时证书巡检，请点击上方“立即执行 TLS 巡检”" />
          ) : (
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>巡检时间</TableHead>
                    <TableHead>剩余天数</TableHead>
                    <TableHead>域名</TableHead>
                    <TableHead>权限</TableHead>
                    <TableHead>Hook</TableHead>
                    <TableHead>Nginx TLS</TableHead>
                    <TableHead>HY2 QUIC</TableHead>
                    <TableHead>综合结论与详情</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {data.history.map((h, idx) => (
                    <TableRow key={h.id ?? idx}>
                      <TableCell className="whitespace-nowrap text-xs tabular-nums">
                        {fmtDateTime(h.checked_at)}
                      </TableCell>
                      <TableCell className="whitespace-nowrap font-mono text-xs tabular-nums">
                        {h.days_remaining} 天
                      </TableCell>
                      <TableCell>
                        <Badge variant={h.domain_matched ? "ok" : "err"}>
                          {h.domain_matched ? "匹配" : "不匹配"}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <Badge variant={h.permissions_ok ? "ok" : "err"}>
                          {h.permissions_ok ? "正常" : "异常"}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <Badge variant={h.hook_ok ? "ok" : "warn"}>
                          {h.hook_ok ? "正常" : "异常"}
                        </Badge>
                      </TableCell>
                      <TableCell className="min-w-[160px] text-xs">
                        <Badge
                          variant={
                            (h.nginx_tls_ok ?? h.tls_handshake_ok) ? "ok" : "err"
                          }
                          className="mb-1"
                        >
                          {(h.nginx_tls_ok ?? h.tls_handshake_ok) ? "通过" : "失败"}
                        </Badge>
                        {h.nginx_loaded_fingerprint ? (
                          <div className="font-mono text-[10px] text-muted-foreground">
                            FP: {h.nginx_loaded_fingerprint}
                          </div>
                        ) : null}
                        {h.tls_handshake_detail ? (
                          <div className="break-all text-[11px] text-muted-foreground">
                            {h.tls_handshake_detail}
                          </div>
                        ) : null}
                      </TableCell>
                      <TableCell className="min-w-[160px] text-xs">
                        {h.hy2_quic_ok === undefined && !h.hy2_quic_detail && !h.hy2_loaded_fingerprint ? (
                          <span className="text-muted-foreground">--</span>
                        ) : (
                          <>
                            <Badge
                              variant={h.hy2_quic_ok ? "ok" : "err"}
                              className="mb-1"
                            >
                              {h.hy2_quic_ok ? "通过" : "失败"}
                            </Badge>
                            {h.hy2_loaded_fingerprint ? (
                              <div className="font-mono text-[10px] text-muted-foreground">
                                FP: {h.hy2_loaded_fingerprint}
                              </div>
                            ) : null}
                            {h.hy2_quic_detail ? (
                              <div className="break-all text-[11px] text-muted-foreground">
                                {h.hy2_quic_detail}
                              </div>
                            ) : null}
                          </>
                        )}
                      </TableCell>
                      <TableCell className="min-w-[180px] text-xs">
                        <div className="flex flex-wrap items-center gap-1">
                          <Badge variant={h.overall_ok ? "ok" : "err"}>
                            {h.overall_ok ? "通过" : "失败"}
                          </Badge>
                          {h.stale_loaded_cert && (
                            <Badge variant="warn">加载陈旧</Badge>
                          )}
                        </div>
                        {h.error_message ? (
                          <div className="mt-1 break-all text-[11px] text-[var(--status-err)]">
                            {h.error_message}
                          </div>
                        ) : null}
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
  );
}
