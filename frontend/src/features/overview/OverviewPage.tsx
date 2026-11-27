import { Copy, Cpu, Database, Layers, Network, Pencil, QrCode, ShieldCheck, Zap } from "lucide-react";
import { useMemorySecrets } from "@/hooks/useMemorySecrets";
import { findRevealedNodeUri } from "@/hooks/useOverviewQuery";
import { copyText, notifyError } from "@/lib/clipboard";
import { fmtBps, fmtBytes, fmtUptime } from "@/lib/format";
import type { InboundItem, OverviewResponse } from "@/types/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { ProgressBar } from "@/components/ui/progress";
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { EmptyState, ErrorState } from "@/components/shared/EmptyState";
import { ProtocolBadge } from "@/components/shared/ProtocolBadge";
import { InboundStatusBadge } from "@/components/shared/StatusBadge";
import { TrafficChart } from "./TrafficChart";

export function OverviewPage({
  data,
  isLoading,
  error,
  onRetry,
  onEditInbound,
  onShowQr,
}: {
  data?: OverviewResponse;
  isLoading: boolean;
  error: unknown;
  onRetry: () => void;
  onEditInbound: (inbound: InboundItem) => void;
  onShowQr: (title: string, uri: string) => void;
}) {
  const { userSecrets, clientSecrets } = useMemorySecrets();

  if (error && !data) {
    return <ErrorState error={error} onRetry={onRetry} />;
  }

  if (isLoading && !data) {
    return (
      <div className="space-y-4">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
          {Array.from({ length: 4 }).map((_, i) => (
            <Card key={i} className="p-4">
              <Skeleton className="mb-3 h-4 w-24" />
              <Skeleton className="mb-2 h-6 w-36" />
              <Skeleton className="h-2 w-full" />
            </Card>
          ))}
        </div>
        <Card className="p-4">
          <Skeleton className="h-[260px] w-full" />
        </Card>
      </div>
    );
  }

  if (!data) return null;

  const used = data.total_used_bytes || 0;
  const quota = data.total_quota_bytes || 0;
  const quotaPct = quota > 0 ? Math.min(100, (used / quota) * 100) : 100;
  const quotaTone = quota > 0 ? (quotaPct >= 90 ? "danger" : quotaPct >= 75 ? "warn" : "default") : "default";

  const sys = data.system;
  const memUsedGb = ((sys?.mem_used_mb || 0) / 1024).toFixed(2);
  const memTotalGb = ((sys?.mem_total_mb || 0) / 1024).toFixed(2);
  const allCoresOk = (data.cores || []).length > 0 && (data.cores || []).every((c) => c.active);
  const inbounds = data.inbounds || [];

  const resolveUri = (ib: InboundItem): string | null => {
    const uri = findRevealedNodeUri(ib.protocol, userSecrets, clientSecrets, ib.id);
    if (!uri) {
      notifyError("当前暂无已揭示的启用用户链接，请先在「订阅管理」中再认证揭示");
      return null;
    }
    return uri;
  };

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {/* KPI 1: Quota */}
        <Card className="flex flex-col justify-between p-4">
          <div className="flex items-center justify-between text-xs font-medium text-muted-foreground">
            <span>总流量配额</span>
            <Database className="h-4 w-4" />
          </div>
          <div className="mt-2.5 flex items-baseline gap-1.5 tabular-nums">
            <span className="text-xl font-semibold tracking-tight text-foreground">
              {fmtBytes(used)}
            </span>
            <span className="text-xs text-muted-foreground">
              / {quota > 0 ? fmtBytes(quota) : "无限制"}
            </span>
          </div>
          <div className="mt-3 flex items-center gap-2.5">
            <ProgressBar percent={quotaPct} tone={quotaTone} className="flex-1" />
            <span className="text-xs font-medium text-muted-foreground tabular-nums">
              {quota > 0 ? `${quotaPct.toFixed(1)}%` : "∞"}
            </span>
          </div>
        </Card>

        {/* KPI 2: Live Bandwidth */}
        <Card className="flex flex-col justify-between p-4">
          <div className="flex items-center justify-between text-xs font-medium text-muted-foreground">
            <span>实时带宽（整机网卡）</span>
            <Zap className="h-4 w-4" />
          </div>
          <div className="mt-2.5 flex flex-wrap items-center gap-2 font-mono text-[15px] font-semibold tabular-nums">
            <span className="text-[var(--status-ok)]">↑ {fmtBps(sys?.live_up_bps)}</span>
            <span className="text-border">/</span>
            <span className="text-[var(--chart-down)]">↓ {fmtBps(sys?.live_down_bps)}</span>
          </div>
          <div className="mt-2.5 text-[11.5px] text-muted-foreground tabular-nums">
            代理 ↑{fmtBps(sys?.proxy_up_bps)} ↓{fmtBps(sys?.proxy_down_bps)} ·{" "}
            {fmtUptime(sys?.uptime_secs)}
          </div>
        </Card>

        {/* KPI 3: CPU & RAM */}
        <Card className="flex flex-col justify-between p-4">
          <div className="flex items-center justify-between text-xs font-medium text-muted-foreground">
            <span>系统负载</span>
            <Cpu className="h-4 w-4" />
          </div>
          <div className="mt-2.5 flex flex-wrap items-baseline gap-x-2 gap-y-1 text-[15px] font-semibold tabular-nums">
            <span>
              CPU{" "}
              <span className="text-foreground">
                {sys ? `${(sys.cpu_percent || 0).toFixed(1)}%` : "--"}
              </span>
            </span>
            <span className="text-muted-foreground">·</span>
            <span>
              RAM{" "}
              <span className="text-foreground">
                {sys ? `${memUsedGb}/${memTotalGb} GB` : "--"}
              </span>
            </span>
          </div>
          <div className="mt-2.5 text-[11.5px] text-muted-foreground tabular-nums">
            {sys
              ? `内存 ${(sys.mem_used_mb || 0).toFixed(0)} / ${(sys.mem_total_mb || 0).toFixed(0)} MiB · ${sys.poll_interval_secs || 3}秒采样${sys.collector_degraded ? " (采集异常)" : ""}`
              : "等待采样"}
          </div>
        </Card>

        {/* KPI 4: Online Inbounds */}
        <Card className="flex flex-col justify-between p-4">
          <div className="flex items-center justify-between text-xs font-medium text-muted-foreground">
            <span>在线入站</span>
            <Network className="h-4 w-4" />
          </div>
          <div className="mt-2.5 flex items-center justify-between gap-2">
            <span className="text-xl font-semibold tracking-tight text-foreground tabular-nums">
              {data.online_inbounds || 0} / {data.total_inbounds || 0} 在线
            </span>
            <Badge variant={allCoresOk ? "ok" : "warn"}>
              <ShieldCheck className="h-3 w-3" />
              <span className="tabular-nums">
                {data.active_users || 0}/{data.total_users || 0} 活跃
              </span>
            </Badge>
          </div>
          <div className="mt-2.5 text-[11.5px] text-muted-foreground">
            {allCoresOk ? "Xray + Hysteria2 双内核正常" : "存在已停止的内核服务"}
            {typeof data.total_clients === "number" ? ` · ${data.total_clients} 个独立客户端` : ""}
          </div>
        </Card>
      </div>

      <TrafficChart samples={data.traffic_24h || []} />

      <Card>
        <CardHeader className="border-b border-border/60">
          <CardTitle>
            <Layers className="h-4 w-4 text-muted-foreground" />
            <span>活跃入站</span>
          </CardTitle>
          <span className="text-xs text-muted-foreground">节点域名：{data.public_host}</span>
        </CardHeader>
        <CardContent className="p-0">
          {inbounds.length === 0 ? (
            <div className="p-4">
              <EmptyState title="暂无入站配置" description="点击右上角「+ 添加入站」创建第一个入站服务" />
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>备注</TableHead>
                  <TableHead>协议</TableHead>
                  <TableHead>端口</TableHead>
                  <TableHead>已用流量</TableHead>
                  <TableHead>状态</TableHead>
                  <TableHead className="text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {inbounds.map((ib) => (
                  <TableRow key={ib.id}>
                    <TableCell className="font-medium text-foreground">
                      {ib.remark || ib.tag}
                    </TableCell>
                    <TableCell>
                      <ProtocolBadge protocol={ib.protocol} />
                    </TableCell>
                    <TableCell className="font-mono tabular-nums">{ib.port}</TableCell>
                    <TableCell className="font-medium tabular-nums">
                      {fmtBytes((ib.total_up || 0) + (ib.total_down || 0))}
                    </TableCell>
                    <TableCell>
                      <InboundStatusBadge status={ib.runtime_status} enabled={ib.enabled} />
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="inline-flex items-center justify-end gap-1">
                        <Button
                          variant="ghost"
                          size="icon"
                          title="二维码"
                          aria-label={`查看 ${ib.remark} 二维码`}
                          onClick={() => {
                            const uri = resolveUri(ib);
                            if (uri) onShowQr(`${ib.remark} 节点二维码`, uri);
                          }}
                        >
                          <QrCode className="h-3.5 w-3.5" />
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon"
                          title="复制节点链接"
                          aria-label={`复制 ${ib.remark} 节点链接`}
                          onClick={() => {
                            const uri = resolveUri(ib);
                            if (uri) void copyText(uri, "节点链接已复制");
                          }}
                        >
                          <Copy className="h-3.5 w-3.5" />
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon"
                          title="编辑入站"
                          aria-label={`编辑入站 ${ib.remark}`}
                          onClick={() => onEditInbound(ib)}
                        >
                          <Pencil className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
