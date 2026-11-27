import { useEffect, useMemo, useState, type FormEvent } from "react";
import { useQuery } from "@tanstack/react-query";
import { Download, RotateCcw, Search } from "lucide-react";
import { useAuthSession } from "@/hooks/useAuthSession";
import { fmtBytes } from "@/lib/format";
import { apiUrl } from "@/services/api-client";
import { statsApi } from "@/services/endpoints";
import type { InboundItem, UserItem } from "@/types/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input, Label, Select } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { ErrorState, TableLoadingSkeleton } from "@/components/shared/EmptyState";
import { InfoBanner } from "@/components/shared/InfoBanner";
import { ProtocolBadge } from "@/components/shared/ProtocolBadge";
import { AggregatesChart } from "./AggregatesChart";
import { PurgeAggregatesDialog } from "./PurgeAggregatesDialog";
import {
  buildAggQueryString,
  groupSeriesByPeriod,
  type AggFilterValues,
} from "./trafficUtils";

const DEFAULT_AGG_FILTERS: AggFilterValues = {
  granularity: "day",
  userId: "",
  protocol: "",
  inboundTag: "",
  from: "",
  to: "",
};

export function AggregatesTab({
  users,
  inbounds,
}: {
  users: UserItem[];
  inbounds: InboundItem[];
}) {
  const { authenticated, sessionEpoch } = useAuthSession();

  const [draft, setDraft] = useState<AggFilterValues>(DEFAULT_AGG_FILTERS);
  const [applied, setApplied] = useState<AggFilterValues>(DEFAULT_AGG_FILTERS);
  const [purgeOpen, setPurgeOpen] = useState(false);

  useEffect(() => {
    setDraft(DEFAULT_AGG_FILTERS);
    setApplied(DEFAULT_AGG_FILTERS);
    setPurgeOpen(false);
  }, [authenticated, sessionEpoch]);

  const queryString = useMemo(() => buildAggQueryString(applied), [applied]);
  const draftQueryString = useMemo(() => buildAggQueryString(draft), [draft]);

  const summaryQ = useQuery({
    queryKey: ["stats-summary", sessionEpoch, queryString],
    queryFn: () => statsApi.summary(queryString),
    enabled: authenticated,
  });

  const storageQ = useQuery({
    queryKey: ["stats-storage", sessionEpoch],
    queryFn: statsApi.storage,
    enabled: authenticated,
  });

  const inboundByTag = useMemo(() => {
    const map = new Map<string, InboundItem>();
    for (const ib of inbounds) map.set(ib.tag, ib);
    return map;
  }, [inbounds]);

  const handleApply = (e: FormEvent) => {
    e.preventDefault();
    setApplied({ ...draft });
    if (buildAggQueryString(draft) === queryString) {
      void summaryQ.refetch();
      void storageQ.refetch();
    }
  };

  const handleReset = () => {
    setDraft(DEFAULT_AGG_FILTERS);
    setApplied(DEFAULT_AGG_FILTERS);
  };

  const tot = summaryQ.data?.totals;
  const stor = storageQ.data;
  const diskInfo = storageQ.isLoading && !stor
    ? "--"
    : stor?.disk
      ? `${Number(stor.disk.used_percent || 0).toFixed(1)}% · DB ${fmtBytes(stor.db_file_bytes || 0)}`
      : "永久保留";
  const diskSub =
    stor?.disk && (stor.disk.free_bytes || stor.disk.total_bytes)
      ? `可用 ${fmtBytes(stor.disk.free_bytes)} / 总 ${fmtBytes(stor.disk.total_bytes)}`
      : undefined;

  const rows = summaryQ.data?.series || [];
  const periodBuckets = useMemo(() => groupSeriesByPeriod(rows), [rows]);
  const periodPlaceholder = draft.granularity === "month" ? "YYYY-MM" : "YYYY-MM-DD";

  return (
    <div className="min-w-0 space-y-4">
      <InfoBanner
        tone="ok"
        action={
          <>
            <Button
              size="sm"
              variant="secondary"
              onClick={() => {
                window.location.href = apiUrl(`/stats/export?format=csv&${draftQueryString}`);
              }}
            >
              <Download className="h-3.5 w-3.5" />
              导出 CSV
            </Button>
            <Button
              size="sm"
              variant="secondary"
              onClick={() => {
                window.location.href = apiUrl(`/stats/export?format=json&${draftQueryString}`);
              }}
            >
              <Download className="h-3.5 w-3.5" />
              导出 JSON
            </Button>
            <Button size="sm" variant="destructive" onClick={() => setPurgeOpen(true)}>
              显式手动清理聚合
            </Button>
          </>
        }
      >
        永久保留策略：日/月聚合统计（traffic_agg_daily / traffic_agg_monthly）默认永久保留，访问明细清理与磁盘告警绝不自动删除聚合数据；仅支持管理员显式手动发起清理。
      </InfoBanner>

      <Card className="min-w-0 space-y-4 p-4">
        <form onSubmit={handleApply} className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-7 lg:items-end">
          <div className="min-w-0">
            <Label htmlFor="aggGranularity">粒度</Label>
            <Select
              id="aggGranularity"
              value={draft.granularity}
              onChange={(e) => setDraft((f) => ({ ...f, granularity: e.target.value }))}
            >
              <option value="day">按日 (day)</option>
              <option value="month">按月 (month)</option>
            </Select>
          </div>
          <div className="min-w-0">
            <Label htmlFor="aggUserSelect">用户</Label>
            <Select
              id="aggUserSelect"
              value={draft.userId}
              onChange={(e) => setDraft((f) => ({ ...f, userId: e.target.value }))}
            >
              <option value="">全部用户</option>
              {users.map((u) => (
                <option key={u.id} value={String(u.id)}>
                  {u.name} (#{u.id})
                </option>
              ))}
            </Select>
          </div>
          <div className="min-w-0">
            <Label htmlFor="aggProtoSelect">协议</Label>
            <Select
              id="aggProtoSelect"
              value={draft.protocol}
              onChange={(e) => setDraft((f) => ({ ...f, protocol: e.target.value }))}
            >
              <option value="">全部协议</option>
              <option value="vless-reality">vless-reality</option>
              <option value="hysteria2">hysteria2</option>
            </Select>
          </div>
          <div className="min-w-0">
            <Label htmlFor="aggInboundInput">入站标签</Label>
            <Input
              id="aggInboundInput"
              list="agg-inbound-options"
              className="font-mono"
              value={draft.inboundTag}
              onChange={(e) => setDraft((f) => ({ ...f, inboundTag: e.target.value }))}
              placeholder="如 in-443-tcp"
            />
            <datalist id="agg-inbound-options">
              {inbounds.map((ib) => (
                <option key={ib.id} value={ib.tag}>
                  {ib.remark ? `${ib.remark} (${ib.port})` : `端口 ${ib.port}`}
                </option>
              ))}
            </datalist>
          </div>
          <div className="min-w-0">
            <Label htmlFor="aggFromInput">起始 ({periodPlaceholder})</Label>
            <Input
              id="aggFromInput"
              className="font-mono"
              value={draft.from}
              onChange={(e) => setDraft((f) => ({ ...f, from: e.target.value }))}
              placeholder="留空不限"
            />
          </div>
          <div className="min-w-0">
            <Label htmlFor="aggToInput">截止 ({periodPlaceholder})</Label>
            <Input
              id="aggToInput"
              className="font-mono"
              value={draft.to}
              onChange={(e) => setDraft((f) => ({ ...f, to: e.target.value }))}
              placeholder="留空不限"
            />
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button type="submit" size="sm" className="flex-1 sm:flex-none">
              <Search className="h-3.5 w-3.5" />
              查询统计
            </Button>
            <Button type="button" size="sm" variant="secondary" onClick={handleReset} title="重置筛选">
              <RotateCcw className="h-3.5 w-3.5" />
            </Button>
          </div>
        </form>

        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <div className="min-w-0 rounded-lg border border-border bg-secondary/40 p-3">
            <div className="text-xs text-muted-foreground">查询范围上传</div>
            <div className="mt-1 text-base font-semibold tabular-nums">
              {tot ? fmtBytes(tot.up_bytes) : "--"}
            </div>
          </div>
          <div className="min-w-0 rounded-lg border border-border bg-secondary/40 p-3">
            <div className="text-xs text-muted-foreground">查询范围下载</div>
            <div className="mt-1 text-base font-semibold tabular-nums">
              {tot ? fmtBytes(tot.down_bytes) : "--"}
            </div>
          </div>
          <div className="min-w-0 rounded-lg border border-border bg-secondary/40 p-3">
            <div className="text-xs text-muted-foreground">查询范围总流量</div>
            <div className="mt-1 text-base font-semibold tabular-nums">
              {tot
                ? fmtBytes(tot.total_bytes || (tot.up_bytes || 0) + (tot.down_bytes || 0))
                : "--"}
            </div>
          </div>
          <div className="min-w-0 rounded-lg border border-border bg-secondary/40 p-3">
            <div className="text-xs text-muted-foreground">数据目录存储</div>
            <div className="mt-1 truncate text-base font-semibold tabular-nums">{diskInfo}</div>
            {diskSub && (
              <div className="mt-0.5 truncate text-[11px] text-muted-foreground tabular-nums">
                {diskSub}
              </div>
            )}
          </div>
        </div>

        {!summaryQ.error && !summaryQ.isLoading && periodBuckets.length > 0 && (
          <AggregatesChart buckets={periodBuckets} granularity={applied.granularity} />
        )}

        <CardContent className="p-0">
          {summaryQ.error ? (
            <ErrorState error={summaryQ.error} onRetry={() => void summaryQ.refetch()} />
          ) : summaryQ.isLoading ? (
            <TableLoadingSkeleton rows={4} />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>周期</TableHead>
                  <TableHead>用户</TableHead>
                  <TableHead>协议</TableHead>
                  <TableHead>入站标签</TableHead>
                  <TableHead>上传</TableHead>
                  <TableHead>下载</TableHead>
                  <TableHead>合计</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={7} className="py-8 text-center text-xs text-muted-foreground">
                      当前筛选范围内暂无聚合记录
                    </TableCell>
                  </TableRow>
                ) : (
                  rows.map((r, i) => {
                    const matchedIb = inboundByTag.get(r.inbound_tag);
                    return (
                      <TableRow key={`${r.period_key}-${r.user_id}-${r.inbound_tag}-${i}`}>
                        <TableCell className="whitespace-nowrap font-mono text-xs">
                          {r.period_key}
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          <span>{r.user_label || `#${r.user_id}`}</span>
                          {r.user_deleted && (
                            <Badge variant="neutral" className="ml-1.5">
                              已删除用户
                            </Badge>
                          )}
                        </TableCell>
                        <TableCell>
                          {r.protocol === "unavailable" ? (
                            <Badge variant="neutral">不可用</Badge>
                          ) : (
                            <ProtocolBadge protocol={r.protocol} />
                          )}
                        </TableCell>
                        <TableCell className="whitespace-nowrap font-mono text-xs">
                          <span>{r.inbound_tag || "--"}</span>
                          {matchedIb?.remark && (
                            <span className="ml-1.5 font-sans text-[11px] text-muted-foreground">
                              ({matchedIb.remark})
                            </span>
                          )}
                        </TableCell>
                        <TableCell className="whitespace-nowrap tabular-nums">
                          {fmtBytes(r.up_bytes)}
                        </TableCell>
                        <TableCell className="whitespace-nowrap tabular-nums">
                          {fmtBytes(r.down_bytes)}
                        </TableCell>
                        <TableCell className="whitespace-nowrap font-semibold tabular-nums">
                          {fmtBytes(r.total_bytes)}
                        </TableCell>
                      </TableRow>
                    );
                  })
                )}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      <PurgeAggregatesDialog
        open={purgeOpen}
        onClose={() => setPurgeOpen(false)}
        onPurged={() => {
          void summaryQ.refetch();
          void storageQ.refetch();
        }}
      />
    </div>
  );
}
