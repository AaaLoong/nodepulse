import { useEffect, useMemo, useState, type FormEvent } from "react";
import { useQuery } from "@tanstack/react-query";
import { Eye, RefreshCw, RotateCcw, Search } from "lucide-react";
import { useAuthSession } from "@/hooks/useAuthSession";
import { fmtDateTime } from "@/lib/format";
import type { AuditLogItem } from "@/types/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Label, Select } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { EmptyState, ErrorState, TableLoadingSkeleton } from "@/components/shared/EmptyState";
import { AuditLogDetailDialog } from "./AuditLogDetailDialog";
import { AUDIT_PAGE_SIZE, auditFeatureApi, formatAuditResultVariant } from "./audit-api";

interface AuditFilterState {
  actor: string;
  action: string;
  objectType: string;
  result: string;
  requestId: string;
}

const EMPTY_FILTERS: AuditFilterState = {
  actor: "",
  action: "",
  objectType: "",
  result: "",
  requestId: "",
};

export function AuditLogsPanel() {
  const { authenticated, sessionEpoch } = useAuthSession();

  const [page, setPage] = useState(1);
  const [draft, setDraft] = useState<AuditFilterState>(EMPTY_FILTERS);
  const [applied, setApplied] = useState<AuditFilterState>(EMPTY_FILTERS);
  const [selectedLog, setSelectedLog] = useState<AuditLogItem | null>(null);

  // Close open detail modal when session changes or terminates
  useEffect(() => {
    setSelectedLog(null);
  }, [authenticated, sessionEpoch]);

  const queryString = useMemo(() => {
    const p = new URLSearchParams();
    p.set("page", String(page));
    p.set("page_size", String(AUDIT_PAGE_SIZE));
    if (applied.actor.trim()) p.set("actor", applied.actor.trim());
    if (applied.action.trim()) p.set("action", applied.action.trim());
    if (applied.objectType.trim()) p.set("object_type", applied.objectType.trim());
    if (applied.result) p.set("result", applied.result);
    if (applied.requestId.trim()) p.set("request_id", applied.requestId.trim());
    return p.toString();
  }, [page, applied]);

  const logsQuery = useQuery({
    queryKey: ["audit-logs", sessionEpoch, queryString],
    enabled: authenticated,
    queryFn: () => auditFeatureApi.listLogs(queryString),
  });

  const handleApplyFilters = (e: FormEvent) => {
    e.preventDefault();
    setPage(1);
    setApplied({ ...draft });
  };

  const handleResetFilters = () => {
    setDraft(EMPTY_FILTERS);
    setApplied(EMPTY_FILTERS);
    setPage(1);
  };

  const logs = logsQuery.data;
  const totalPages = Math.max(1, logs?.total_pages ?? 1);
  const hasActiveFilter =
    Boolean(applied.actor.trim()) ||
    Boolean(applied.action.trim()) ||
    Boolean(applied.objectType.trim()) ||
    Boolean(applied.result) ||
    Boolean(applied.requestId.trim());

  return (
    <>
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle>管理员操作审计流水（自动脱敏）</CardTitle>
              <CardDescription>
                按操作者、动作、对象类型、结果与 Request ID 精确筛选，每页展示 30 条记录。
              </CardDescription>
            </div>
            <Button size="sm" variant="secondary" onClick={() => void logsQuery.refetch()}>
              <RefreshCw className={`h-3.5 w-3.5 ${logsQuery.isFetching ? "animate-spin" : ""}`} />
              刷新
            </Button>
          </div>
        </CardHeader>

        <CardContent className="space-y-4">
          <form onSubmit={handleApplyFilters} className="space-y-3">
            <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-5">
              <div>
                <Label htmlFor="audActorFilter">操作者 (actor)</Label>
                <Input
                  id="audActorFilter"
                  value={draft.actor}
                  onChange={(e) => setDraft((s) => ({ ...s, actor: e.target.value }))}
                  placeholder="如 admin"
                />
              </div>
              <div>
                <Label htmlFor="audActionFilter">动作 (action)</Label>
                <Input
                  id="audActionFilter"
                  value={draft.action}
                  onChange={(e) => setDraft((s) => ({ ...s, action: e.target.value }))}
                  placeholder="如 restore_backup"
                  className="font-mono"
                />
              </div>
              <div>
                <Label htmlFor="audObjFilter">对象类型</Label>
                <Input
                  id="audObjFilter"
                  value={draft.objectType}
                  onChange={(e) => setDraft((s) => ({ ...s, objectType: e.target.value }))}
                  placeholder="如 user / backup"
                  className="font-mono"
                />
              </div>
              <div>
                <Label htmlFor="audResultFilter">执行结果</Label>
                <Select
                  id="audResultFilter"
                  value={draft.result}
                  onChange={(e) => {
                    const nextResult = e.target.value;
                    const next = { ...draft, result: nextResult };
                    setDraft(next);
                    setApplied(next);
                    setPage(1);
                  }}
                >
                  <option value="">全部结果</option>
                  <option value="ok">成功 (ok)</option>
                  <option value="failed">失败 (failed)</option>
                  <option value="rolled_back">已回滚 (rolled_back)</option>
                  <option value="degraded">降级受限 (degraded)</option>
                  <option value="denied">拒绝 (denied)</option>
                  <option value="error">异常 (error)</option>
                </Select>
              </div>
              <div>
                <Label htmlFor="audReqIdFilter">Request ID</Label>
                <Input
                  id="audReqIdFilter"
                  value={draft.requestId}
                  onChange={(e) => setDraft((s) => ({ ...s, requestId: e.target.value }))}
                  placeholder="req-..."
                  className="font-mono"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-end gap-2">
              {hasActiveFilter && (
                <Button type="button" size="sm" variant="ghost" onClick={handleResetFilters}>
                  <RotateCcw className="h-3.5 w-3.5" />
                  清空筛选
                </Button>
              )}
              <Button type="submit" size="sm">
                <Search className="h-3.5 w-3.5" />
                查询审计
              </Button>
            </div>
          </form>

          {logsQuery.isLoading ? (
            <TableLoadingSkeleton rows={6} />
          ) : logsQuery.error ? (
            <ErrorState error={logsQuery.error} onRetry={() => void logsQuery.refetch()} />
          ) : !logs || logs.items.length === 0 ? (
            <EmptyState
              title="暂无匹配的审计日志"
              description={hasActiveFilter ? "请尝试调整或清空筛选条件。" : undefined}
            />
          ) : (
            <>
              <div className="hidden overflow-x-auto md:block">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>时间</TableHead>
                      <TableHead>操作者</TableHead>
                      <TableHead>动作</TableHead>
                      <TableHead>目标对象</TableHead>
                      <TableHead>结果</TableHead>
                      <TableHead>Request ID</TableHead>
                      <TableHead>脱敏详情</TableHead>
                      <TableHead className="text-right">查看</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {logs.items.map((item) => (
                      <TableRow
                        key={item.id}
                        onClick={() => setSelectedLog(item)}
                        className="cursor-pointer"
                      >
                        <TableCell className="whitespace-nowrap text-xs tabular-nums text-muted-foreground">
                          {fmtDateTime(item.ts)}
                        </TableCell>
                        <TableCell className="font-mono text-xs">{item.actor}</TableCell>
                        <TableCell className="font-mono text-xs font-medium">{item.action}</TableCell>
                        <TableCell className="font-mono text-xs text-muted-foreground">
                          {item.object_type}
                          {item.object_id ? `:${item.object_id}` : ""}
                        </TableCell>
                        <TableCell>
                          <Badge variant={formatAuditResultVariant(item.result)}>
                            {item.result}
                          </Badge>
                        </TableCell>
                        <TableCell className="max-w-[140px] truncate font-mono text-[11px] text-muted-foreground">
                          {item.request_id || "--"}
                        </TableCell>
                        <TableCell className="max-w-[240px] truncate font-mono text-[11px] text-muted-foreground">
                          {item.detail_json || "{}"}
                        </TableCell>
                        <TableCell className="text-right">
                          <Button
                            size="xs"
                            variant="ghost"
                            aria-label={`查看审计详情 #${item.id}`}
                            onClick={(e) => {
                              e.stopPropagation();
                              setSelectedLog(item);
                            }}
                          >
                            <Eye className="h-3 w-3" />
                            详情
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>

              <div className="space-y-2.5 md:hidden">
                {logs.items.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setSelectedLog(item)}
                    className="w-full cursor-pointer space-y-1.5 rounded-lg border border-border bg-secondary/20 p-3 text-left text-xs transition-colors hover:bg-accent/50"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-medium text-foreground">{item.action}</span>
                      <Badge variant={formatAuditResultVariant(item.result)}>{item.result}</Badge>
                    </div>
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
                      <span className="font-mono">
                        {item.actor} → {item.object_type}
                        {item.object_id ? `:${item.object_id}` : ""}
                      </span>
                      <span className="tabular-nums">{fmtDateTime(item.ts)}</span>
                    </div>
                    {item.request_id && (
                      <div className="truncate font-mono text-[11px] text-muted-foreground">
                        Req: {item.request_id}
                      </div>
                    )}
                    <div className="truncate font-mono text-[11px] text-muted-foreground">
                      {item.detail_json || "{}"}
                    </div>
                  </button>
                ))}
              </div>
            </>
          )}

          {logs && (
            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border pt-3 text-xs text-muted-foreground">
              <span className="tabular-nums">
                第 {logs.page} / {logs.total_pages || 1} 页 · 共 {logs.total} 条（每页{" "}
                {logs.page_size || AUDIT_PAGE_SIZE} 条）
              </span>
              <div className="flex items-center gap-2">
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={page <= 1 || logsQuery.isFetching}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                >
                  上一页
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={page >= totalPages || (logs.total_pages ?? 0) === 0 || logsQuery.isFetching}
                  onClick={() => setPage((p) => p + 1)}
                >
                  下一页
                </Button>
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      <AuditLogDetailDialog item={selectedLog} onClose={() => setSelectedLog(null)} />
    </>
  );
}
