import { useEffect, useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { RefreshCw } from "lucide-react";
import { useAuthSession } from "@/hooks/useAuthSession";
import { fmtBytes } from "@/lib/format";
import { accessAnalyticsApi } from "@/services/endpoints";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { EmptyState, ErrorState, TableLoadingSkeleton } from "@/components/shared/EmptyState";
import {
  buildAccessQueryParams,
  formatNetworkLabel,
  formatOutboundLabel,
  formatRuleKindLabel,
  type AccessFilterState,
} from "./accessUtils";

export function ApplicationDetailDialog({
  open,
  appId,
  appName,
  filters,
  onClose,
}: {
  open: boolean;
  appId: string;
  appName: string;
  filters: AccessFilterState;
  onClose: () => void;
}) {
  const { authenticated, sessionEpoch } = useAuthSession();
  const [page, setPage] = useState(1);

  useEffect(() => {
    setPage(1);
  }, [appId, filters.hours, filters.inbound, filters.client, filters.sourceIp, filters.search, sessionEpoch]);

  const queryString = useMemo(() => {
    const params = buildAccessQueryParams(filters, true);
    params.set("application", appId);
    params.set("page", String(page));
    return params.toString();
  }, [appId, filters, page]);

  const query = useQuery({
    queryKey: ["access-app-details", sessionEpoch, queryString],
    enabled: authenticated && open && Boolean(appId),
    queryFn: ({ signal }) => accessAnalyticsApi.applications(queryString, signal),
  });

  const details = query.data?.details;
  const items = details?.items || [];
  const total = details?.total || 0;
  const pageSize = details?.page_size || 20;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const currentPage = details?.page || page;
  const selectionLabel = filters.sourceIp.trim()
    ? `来源：${filters.sourceIp.trim()}`
    : "全部来源";

  return (
    <Dialog open={open} onOpenChange={(o) => !o && onClose()}>
      <DialogContent size="xl">
        <DialogHeader>
          <DialogTitle>
            {details?.name || appName || appId || "应用访问明细"} · 目标明细
          </DialogTitle>
        </DialogHeader>

        <DialogBody className="space-y-3">
          <div className="text-xs text-muted-foreground tabular-nums">
            {selectionLabel} · 共 {total} 个目标组合
          </div>

          {query.isLoading ? (
            <TableLoadingSkeleton rows={5} />
          ) : query.error ? (
            <ErrorState error={query.error} onRetry={() => void query.refetch()} />
          ) : !details || items.length === 0 ? (
            <EmptyState title="此范围暂无目标记录" />
          ) : (
            <div className="rounded-lg border border-border">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>目标 / 端口</TableHead>
                    <TableHead>协议 / 出站</TableHead>
                    <TableHead>上传 / 下载</TableHead>
                    <TableHead>连接</TableHead>
                    <TableHead>分类依据</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {items.map((item, idx) => (
                    <TableRow key={`${item.target}-${item.port}-${idx}`}>
                      <TableCell className="max-w-[270px] break-all font-mono text-xs text-foreground">
                        <div>{item.target || "--"}</div>
                        <div className="mt-0.5 text-[11px] text-muted-foreground">
                          端口 {item.port}
                        </div>
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-xs">
                        <div>{formatNetworkLabel(item.network)}</div>
                        <div className="text-muted-foreground">
                          {formatOutboundLabel(item.outbound)}
                        </div>
                      </TableCell>
                      <TableCell className="whitespace-nowrap font-mono text-xs tabular-nums">
                        <div className="text-[var(--access-up)]">↑ {fmtBytes(item.up)}</div>
                        <div className="text-[var(--access-down)]">↓ {fmtBytes(item.down)}</div>
                      </TableCell>
                      <TableCell className="whitespace-nowrap font-mono text-xs tabular-nums">
                        {item.connections}
                      </TableCell>
                      <TableCell className="min-w-[180px] text-xs">
                        {(item.rules || []).length > 0 ? (
                          <div className="space-y-1.5">
                            {item.rules.map((rule, rIdx) => (
                              <div key={rIdx}>
                                <span>{formatRuleKindLabel(rule.kind)}：</span>
                                <span className="font-mono break-all text-foreground">
                                  {rule.pattern}
                                </span>
                                {rule.source && (
                                  <div className="text-[11px] text-muted-foreground">
                                    {rule.source}
                                  </div>
                                )}
                              </div>
                            ))}
                          </div>
                        ) : (
                          <span className="text-muted-foreground">未命中已知应用规则</span>
                        )}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}

          {!query.isLoading && !query.error && details && (
            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border/60 pt-2.5 text-xs text-muted-foreground">
              <span className="tabular-nums">
                第 {currentPage} / {totalPages} 页
              </span>
              <div className="flex items-center gap-1.5">
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={page <= 1 || query.isFetching}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                >
                  上一页
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={page >= totalPages || query.isFetching}
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                >
                  下一页
                </Button>
              </div>
            </div>
          )}
        </DialogBody>

        <DialogFooter>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => void query.refetch()}
            disabled={query.isFetching}
          >
            <RefreshCw className={`h-3.5 w-3.5 ${query.isFetching ? "animate-spin" : ""}`} />
            {query.error ? "重试" : "刷新"}
          </Button>
          <Button size="sm" onClick={onClose}>
            关闭
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
