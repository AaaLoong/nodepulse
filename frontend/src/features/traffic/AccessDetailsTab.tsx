import { useEffect, useMemo, useState, type FormEvent } from "react";
import { useQuery } from "@tanstack/react-query";
import { RotateCcw, Search } from "lucide-react";
import { useAuthSession } from "@/hooks/useAuthSession";
import { notifyError, notifySuccess } from "@/lib/clipboard";
import { fmtBytes, fmtDateTime } from "@/lib/format";
import { statsApi } from "@/services/endpoints";
import type { InboundItem, UserItem } from "@/types/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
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
import {
  buildAccessDetailsQueryString,
  isFieldUnavailable,
  type AccessDetailsFilterValues,
} from "./trafficUtils";

const DEFAULT_ACCESS_DETAILS_FILTERS: AccessDetailsFilterValues = {
  userId: "",
  protocol: "",
  inboundTag: "",
  appCategory: "",
};

function AvailField({
  val,
  unavailable,
  keyName,
}: {
  val: string;
  unavailable: string[];
  keyName: string;
}) {
  if (isFieldUnavailable(val, unavailable, keyName)) {
    return <Badge variant="neutral">不可用</Badge>;
  }
  return <span>{val}</span>;
}

export function AccessDetailsTab({
  users,
  inbounds,
}: {
  users: UserItem[];
  inbounds: InboundItem[];
}) {
  const { authenticated, sessionEpoch, getSessionEpoch } = useAuthSession();

  const [page, setPage] = useState(1);
  const [draft, setDraft] = useState<AccessDetailsFilterValues>(DEFAULT_ACCESS_DETAILS_FILTERS);
  const [applied, setApplied] = useState<AccessDetailsFilterValues>(
    DEFAULT_ACCESS_DETAILS_FILTERS
  );
  const [cleaning, setCleaning] = useState(false);

  useEffect(() => {
    setPage(1);
    setDraft(DEFAULT_ACCESS_DETAILS_FILTERS);
    setApplied(DEFAULT_ACCESS_DETAILS_FILTERS);
    setCleaning(false);
  }, [authenticated, sessionEpoch]);

  const queryString = useMemo(
    () => buildAccessDetailsQueryString(applied, page, 50),
    [applied, page]
  );

  const { data, isLoading, isFetching, error, refetch } = useQuery({
    queryKey: ["stats-access-details", sessionEpoch, queryString],
    queryFn: () => statsApi.accessDetails(queryString),
    enabled: authenticated,
  });

  const handleCleanup = async () => {
    const startEpoch = getSessionEpoch();
    setCleaning(true);
    try {
      const res = await statsApi.cleanupAccessDetails();
      if (getSessionEpoch() !== startEpoch) return;
      notifySuccess(
        `已清理 ${res.report?.deleted_rows || 0} 条过期明细（永久聚合数据完好未动）`
      );
      setPage(1);
      await refetch();
    } catch (err) {
      if (getSessionEpoch() === startEpoch) notifyError(err);
    } finally {
      if (getSessionEpoch() === startEpoch) setCleaning(false);
    }
  };

  const handleFilterSubmit = (e: FormEvent) => {
    e.preventDefault();
    setPage(1);
    setApplied({ ...draft });
    if (page === 1 && buildAccessDetailsQueryString(draft, 1, 50) === queryString) {
      void refetch();
    }
  };

  const handleReset = () => {
    setPage(1);
    setDraft(DEFAULT_ACCESS_DETAILS_FILTERS);
    setApplied(DEFAULT_ACCESS_DETAILS_FILTERS);
  };

  const items = data?.items || [];
  const totalPages = Math.max(1, data?.total_pages || 1);
  const collectorErrors = data?.collector_errors || [];
  const collectorGaps = data?.collector_gaps || [];
  const errs = collectorErrors.length;
  const gaps = collectorGaps.length;

  return (
    <Card className="min-w-0">
      <CardHeader className="border-b border-border/60">
        <CardTitle>访问明细分析（精确按用户 ID 筛选）</CardTitle>
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs text-muted-foreground">
            明细保留 {data?.retention_days || 7} 天（仅清理过期明细，绝不删永久聚合）
          </span>
          <Button
            size="sm"
            variant="secondary"
            disabled={cleaning}
            onClick={() => void handleCleanup()}
          >
            {cleaning ? "清理中..." : "清理过期明细（不动永久聚合）"}
          </Button>
        </div>
      </CardHeader>
      <CardContent className="space-y-4 pt-4">
        <form
          onSubmit={handleFilterSubmit}
          className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-5 lg:items-end"
        >
          <div className="min-w-0">
            <Label htmlFor="accUserSelect">精确用户 (user_id)</Label>
            <Select
              id="accUserSelect"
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
            <Label htmlFor="accProtoSelect">协议</Label>
            <Select
              id="accProtoSelect"
              value={draft.protocol}
              onChange={(e) => setDraft((f) => ({ ...f, protocol: e.target.value }))}
            >
              <option value="">全部协议</option>
              <option value="vless-reality">vless-reality</option>
              <option value="hysteria2">hysteria2</option>
            </Select>
          </div>
          <div className="min-w-0">
            <Label htmlFor="accInboundInput">入站标签</Label>
            <Input
              id="accInboundInput"
              list="acc-inbound-options"
              className="font-mono"
              value={draft.inboundTag}
              onChange={(e) => setDraft((f) => ({ ...f, inboundTag: e.target.value }))}
              placeholder="可选"
            />
            <datalist id="acc-inbound-options">
              {inbounds.map((ib) => (
                <option key={ib.id} value={ib.tag}>
                  {ib.remark ? `${ib.remark} (${ib.port})` : `端口 ${ib.port}`}
                </option>
              ))}
            </datalist>
          </div>
          <div className="min-w-0">
            <Label htmlFor="accCategoryInput">应用分类</Label>
            <Input
              id="accCategoryInput"
              value={draft.appCategory}
              onChange={(e) => setDraft((f) => ({ ...f, appCategory: e.target.value }))}
              placeholder="如 unknown"
            />
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button type="submit" size="sm" className="flex-1 sm:flex-none">
              <Search className="h-3.5 w-3.5" />
              筛选明细
            </Button>
            <Button type="button" size="sm" variant="secondary" onClick={handleReset} title="重置筛选">
              <RotateCcw className="h-3.5 w-3.5" />
            </Button>
          </div>
        </form>

        {(errs > 0 || gaps > 0) && (
          <InfoBanner tone="warn">
            <div className="space-y-1">
              <div>
                注意：检测到 {errs} 条采集源错误、{gaps} 条历史采集缺口（缺失或不可用字段已如实标为「不可用」）。
              </div>
              {errs > 0 && (
                <div className="text-[11.5px] opacity-90">
                  异常采集源：{collectorErrors.map((e) => e.source).filter(Boolean).join("、") || "--"}
                </div>
              )}
              {gaps > 0 && (
                <div className="text-[11.5px] opacity-90">
                  缺口起始：
                  {collectorGaps
                    .slice(0, 3)
                    .map((g) => `${g.source} (${fmtDateTime(g.started_at)})`)
                    .join("；")}
                  {gaps > 3 ? ` 等共 ${gaps} 处` : ""}
                </div>
              )}
            </div>
          </InfoBanner>
        )}

        {error ? (
          <ErrorState error={error} onRetry={() => void refetch()} />
        ) : isLoading ? (
          <TableLoadingSkeleton rows={5} />
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>时间</TableHead>
                <TableHead>用户</TableHead>
                <TableHead>协议 / 入站</TableHead>
                <TableHead>目标</TableHead>
                <TableHead>上传 / 下载</TableHead>
                <TableHead>应用分类与依据</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {items.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={6} className="py-8 text-center text-xs text-muted-foreground">
                    暂无匹配的访问明细记录
                  </TableCell>
                </TableRow>
              ) : (
                items.map((it) => {
                  const uf = it.unavailable_fields || [];
                  const hostUnavail = isFieldUnavailable(it.dest_host, uf, "dest_host");
                  const ipUnavail = isFieldUnavailable(it.dest_ip, uf, "dest_ip");
                  const destUnavail = hostUnavail && ipUnavail;
                  const bytesUnavail =
                    it.up_bytes === null ||
                    it.down_bytes === null ||
                    uf.includes("up_bytes") ||
                    uf.includes("down_bytes");
                  const catUnavail = isFieldUnavailable(it.app_category, uf, "app_category");

                  return (
                    <TableRow key={it.id}>
                      <TableCell className="whitespace-nowrap text-xs tabular-nums">
                        {fmtDateTime(it.connected_at)}
                      </TableCell>
                      <TableCell className="whitespace-nowrap">
                        <span>{it.user_label || `#${it.user_id}`}</span>
                        {it.user_deleted && (
                          <Badge variant="neutral" className="ml-1.5">
                            已删除用户
                          </Badge>
                        )}
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-xs">
                        <AvailField val={it.protocol} unavailable={uf} keyName="protocol" />{" "}
                        <span className="font-mono text-muted-foreground">
                          <AvailField val={it.inbound_tag} unavailable={uf} keyName="inbound_tag" />
                        </span>
                      </TableCell>
                      <TableCell className="max-w-[260px] break-all font-mono text-xs">
                        {destUnavail ? (
                          <Badge variant="neutral">不可用</Badge>
                        ) : (
                          <span>
                            {!hostUnavail ? it.dest_host : it.dest_ip}:
                            {it.dest_port_display || "-"}
                          </span>
                        )}
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-xs tabular-nums">
                        {bytesUnavail ? (
                          <Badge variant="neutral">不可用</Badge>
                        ) : (
                          <>
                            ↑{fmtBytes(it.up_bytes)} / ↓{fmtBytes(it.down_bytes)}
                          </>
                        )}
                      </TableCell>
                      <TableCell className="space-y-1">
                        <div>
                          {catUnavail ? (
                            <Badge variant="neutral">不可用</Badge>
                          ) : it.app_category === "unknown" ? (
                            <Badge variant="neutral">未知</Badge>
                          ) : (
                            <Badge variant="info">{it.app_category}</Badge>
                          )}
                        </div>
                        {it.classification_basis &&
                          it.classification_basis !== "unavailable" && (
                            <div className="text-[11px] text-muted-foreground">
                              依据: {it.classification_basis} ({it.classification_version || "-"})
                            </div>
                          )}
                      </TableCell>
                    </TableRow>
                  );
                })
              )}
            </TableBody>
          </Table>
        )}

        <div className="flex flex-wrap items-center justify-between gap-2 pt-1 text-xs text-muted-foreground">
          <span className="tabular-nums">
            第 {data?.page || page} / {totalPages} 页（共 {data?.total || 0} 条）
          </span>
          <div className="flex gap-1.5">
            <Button
              size="sm"
              variant="secondary"
              disabled={page <= 1 || isFetching}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
            >
              上一页
            </Button>
            <Button
              size="sm"
              variant="secondary"
              disabled={page >= totalPages || isFetching}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
            >
              下一页
            </Button>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
