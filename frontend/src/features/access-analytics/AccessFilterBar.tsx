import type { FormEvent } from "react";
import { RefreshCw, Search, X } from "lucide-react";
import { fmtDateTime } from "@/lib/format";
import type {
  AccessAnalyticsSnapshot,
  AccessClientOption,
  AccessInboundOption,
} from "@/types/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Label, Select } from "@/components/ui/input";
import { ErrorState } from "@/components/shared/EmptyState";
import { InfoBanner } from "@/components/shared/InfoBanner";
import {
  ACCESS_RANGE_OPTIONS,
  buildAccessStatusNotice,
  resolveClientFilterValue,
  type AccessFilterState,
  type AccessHoursValue,
} from "./accessUtils";

function StatusBadge({ status }: { status?: string }) {
  if (status === "collecting") return <Badge variant="ok">采集正常</Badge>;
  if (status === "waiting") return <Badge variant="info">等待数据</Badge>;
  if (status === "stale") return <Badge variant="warn">采集延迟</Badge>;
  if (status === "error") return <Badge variant="err">采集异常</Badge>;
  return <Badge variant="neutral">{status || "未知"}</Badge>;
}

export function AccessFilterBar({
  draft,
  applied,
  autoRefresh,
  onAutoRefreshChange,
  onDraftChange,
  onImmediateChange,
  onSubmit,
  onReset,
  onRefresh,
  isFetching,
  snapshot,
  inboundOptions,
  clientOptions,
  clientAliases,
  error,
}: {
  draft: AccessFilterState;
  applied: AccessFilterState;
  autoRefresh: boolean;
  onAutoRefreshChange: (checked: boolean) => void;
  onDraftChange: (next: AccessFilterState) => void;
  onImmediateChange: <K extends keyof AccessFilterState>(
    key: K,
    value: AccessFilterState[K]
  ) => void;
  onSubmit: () => void;
  onReset: () => void;
  onRefresh: () => void;
  isFetching: boolean;
  snapshot?: AccessAnalyticsSnapshot;
  inboundOptions: AccessInboundOption[];
  clientOptions: AccessClientOption[];
  clientAliases: Record<string, string>;
  error: unknown;
}) {
  const handleFormSubmit = (e: FormEvent) => {
    e.preventDefault();
    onSubmit();
  };

  const clientOptionRows = clientOptions.map((c) => {
    const val = resolveClientFilterValue(c);
    const label = `${c.name}${c.deleted ? "（已删除）" : ""}`;
    return { value: val, label };
  });

  const hasSelectedClient =
    !draft.client || clientOptionRows.some((opt) => opt.value === draft.client);
  if (!hasSelectedClient && draft.client) {
    clientOptionRows.push({
      value: draft.client,
      label: clientAliases[draft.client] || draft.client,
    });
  }

  const hasSelectedInbound =
    !draft.inbound || inboundOptions.some((ib) => ib.tag === draft.inbound);

  const statusNotice = buildAccessStatusNotice(snapshot, fmtDateTime);

  return (
    <Card className="min-w-0">
      <CardHeader className="border-b border-border/60">
        <div className="min-w-0 space-y-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <CardTitle>接入流量</CardTitle>
            <StatusBadge status={snapshot?.status} />
          </div>
          <p className="text-xs text-muted-foreground">
            从来源地址追踪流量，查看应用与目标分布
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5">
          <label className="inline-flex cursor-pointer items-center gap-1.5 text-xs text-muted-foreground select-none">
            <input
              type="checkbox"
              checked={autoRefresh}
              onChange={(e) => onAutoRefreshChange(e.target.checked)}
              className="h-3.5 w-3.5 rounded border-border accent-foreground"
            />
            <span>每五秒刷新</span>
          </label>
          <Button size="sm" variant="secondary" onClick={onRefresh} disabled={isFetching}>
            <RefreshCw className={`h-3.5 w-3.5 ${isFetching ? "animate-spin" : ""}`} />
            刷新
          </Button>
        </div>
      </CardHeader>

      <CardContent className="space-y-3.5 pt-4">
        <form
          onSubmit={handleFormSubmit}
          className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-6 lg:items-end"
        >
          <div className="min-w-0">
            <Label htmlFor="aaRange">时间范围</Label>
            <Select
              id="aaRange"
              value={draft.hours}
              onChange={(e) =>
                onImmediateChange("hours", e.target.value as AccessHoursValue)
              }
            >
              {ACCESS_RANGE_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </Select>
          </div>

          <div className="min-w-0">
            <Label htmlFor="aaInbound">入站</Label>
            <Select
              id="aaInbound"
              value={draft.inbound}
              onChange={(e) => onImmediateChange("inbound", e.target.value)}
            >
              <option value="">全部入站</option>
              {inboundOptions.map((item) => (
                <option key={item.tag} value={item.tag}>
                  {item.remark || item.tag} · {item.port}
                </option>
              ))}
              {!hasSelectedInbound && (
                <option value={draft.inbound}>{draft.inbound}</option>
              )}
            </Select>
          </div>

          <div className="min-w-0">
            <Label htmlFor="aaClient">客户端</Label>
            <Select
              id="aaClient"
              value={draft.client}
              onChange={(e) => onImmediateChange("client", e.target.value)}
            >
              <option value="">全部客户端</option>
              {clientOptionRows.map((opt, idx) => (
                <option key={`${opt.value}-${idx}`} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </Select>
          </div>

          <div className="min-w-0">
            <Label htmlFor="aaSource">来源地址</Label>
            <Input
              id="aaSource"
              className="font-mono"
              value={draft.sourceIp}
              onChange={(e) => onDraftChange({ ...draft, sourceIp: e.target.value })}
              placeholder="精确来源地址"
            />
          </div>

          <div className="min-w-0">
            <Label htmlFor="aaSearch">目标或关键词</Label>
            <Input
              id="aaSearch"
              value={draft.search}
              onChange={(e) => onDraftChange({ ...draft, search: e.target.value })}
              placeholder="域名、地址或标识"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Button type="submit" size="sm" className="flex-1 sm:flex-none">
              <Search className="h-3.5 w-3.5" />
              查询
            </Button>
            <Button type="button" size="sm" variant="secondary" onClick={onReset}>
              <X className="h-3.5 w-3.5" />
              清除
            </Button>
          </div>
        </form>

        <div
          role="status"
          className="text-xs text-muted-foreground tabular-nums"
        >
          {statusNotice}
        </div>

        {snapshot?.collector_enabled === false && (
          <InfoBanner tone="warn">
            接入流量采集器当前未启用或处于等待配置状态。
          </InfoBanner>
        )}

        {(snapshot?.dropped || 0) > 0 || (snapshot?.corrupt || 0) > 0 ? (
          <InfoBanner tone="warn">
            检测到 {snapshot?.dropped || 0} 条容量溢出、{snapshot?.corrupt || 0} 条损坏记录。
          </InfoBanner>
        ) : null}

        {snapshot?.geo_ready === false && (
          <InfoBanner tone="warn">
            归属地数据库不可用，来源地区可能显示为未知。
          </InfoBanner>
        )}

        {snapshot?.protocol_note && (
          <InfoBanner tone="info">{snapshot.protocol_note}</InfoBanner>
        )}

        {Boolean(error) && (
          <div className="space-y-1.5">
            <ErrorState error={error} onRetry={onRefresh} />
            {snapshot && (
              <div className="text-xs text-muted-foreground">
                当前显示上次查询结果（已按筛选 {applied.hours}h 保留视图）。
              </div>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
