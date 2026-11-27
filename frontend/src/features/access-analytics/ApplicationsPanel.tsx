import { useMemo } from "react";
import { ArrowDown, ArrowUp, ArrowUpDown, ChevronRight } from "lucide-react";
import { fmtBytes, fmtDateTime } from "@/lib/format";
import type { AccessApplicationSummary } from "@/types/api";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { EmptyState, TableLoadingSkeleton } from "@/components/shared/EmptyState";
import {
  computeAppTrafficSegments,
  filterAndPaginateApps,
  formatByteRate,
  formatLastSeenDisplay,
  type AppSort,
  type AppSortKey,
} from "./accessUtils";

export function ApplicationsPanel({
  applications,
  selectedSourceIp,
  selectedSourceLocation,
  nowSec,
  onClearSourceIp,
  appSearch,
  onAppSearchChange,
  page,
  sort,
  onSortChange,
  onPageChange,
  onSelectApp,
  isLoading,
  hasError,
}: {
  applications: AccessApplicationSummary[];
  selectedSourceIp: string;
  selectedSourceLocation?: string;
  nowSec?: number;
  onClearSourceIp: () => void;
  appSearch: string;
  onAppSearchChange: (keyword: string) => void;
  page: number;
  sort: AppSort;
  onSortChange: (key: AppSortKey) => void;
  onPageChange: (page: number) => void;
  onSelectApp: (app: { id: string; name: string }) => void;
  isLoading: boolean;
  hasError: boolean;
}) {
  const paginated = useMemo(
    () => filterAndPaginateApps(applications, appSearch, page, 15, sort),
    [appSearch, applications, page, sort]
  );
  const sortState = (...keys: AppSortKey[]) => keys.includes(sort.key) ? (sort.direction === "asc" ? "ascending" as const : "descending" as const) : "none" as const;
  const sortButton = (key: AppSortKey, label: string) => {
    const selected = sort.key === key;
    const Icon = selected ? sort.direction === "asc" ? ArrowUp : ArrowDown : ArrowUpDown;
    return (
      <button type="button" data-app-sort={key} onClick={() => onSortChange(key)}
        aria-label={label + (selected ? (sort.direction === "asc" ? "，当前升序，点击降序" : "，当前降序，点击升序") : "，点击降序")}
        className={"inline-flex min-h-9 cursor-pointer items-center gap-1 rounded px-1 text-xs transition-colors hover:bg-accent hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring " + (selected ? "font-semibold text-foreground" : "text-muted-foreground")}>
        {label}<Icon className="h-3 w-3 shrink-0" aria-hidden="true" />
      </button>
    );
  };

  const selectedIpTrimmed = selectedSourceIp.trim();
  const scopeLabel = selectedIpTrimmed
    ? `当前范围：来源 ${selectedSourceLocation ? `${selectedSourceLocation} · ` : ""}${selectedIpTrimmed}`
    : "当前范围：全部来源";

  return (
    <Card className="min-w-0 lg:col-span-7 xl:col-span-8">
      <CardHeader className="border-b border-border/60">
        <div className="min-w-0 space-y-0.5">
          <CardTitle>应用与服务</CardTitle>
          <div className="flex min-w-0 flex-wrap items-center gap-2 text-xs text-muted-foreground">
            <span className="truncate font-mono">{scopeLabel}</span>
            {selectedIpTrimmed && (
              <Button size="sm" variant="ghost" onClick={onClearSourceIp} className="h-6 shrink-0 px-2">
                查看全部来源
              </Button>
            )}
          </div>
        </div>
        <div className="w-full sm:w-[200px]">
          <Input
            id="aaAppSearch"
            value={appSearch}
            onChange={(e) => onAppSearchChange(e.target.value)}
            placeholder="筛选应用"
            aria-label="筛选应用"
          />
        </div>
      </CardHeader>

      <CardContent className="space-y-3 pt-3">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
          <div className="flex flex-wrap items-center gap-3">
            <span className="inline-flex items-center gap-1.5 font-medium text-[var(--access-up)]">
              <span
                aria-hidden="true"
                className="h-2 w-2 rounded-full bg-[var(--access-up)]"
              />
              <span>↑ 上传</span>
            </span>
            <span className="inline-flex items-center gap-1.5 font-medium text-[var(--access-down)]">
              <span
                aria-hidden="true"
                className="h-2 w-2 rounded-full bg-[var(--access-down)]"
              />
              <span>↓ 下载</span>
            </span>
          </div>
          <span className="text-[11px] text-muted-foreground">
            占比条长度表示应用占当前筛选范围的总流量
          </span>
        </div>

        {isLoading && applications.length === 0 ? (
          <TableLoadingSkeleton rows={6} />
        ) : paginated.items.length === 0 ? (
          <EmptyState
            title={
              hasError && applications.length === 0
                ? "加载失败，请点击查询重试"
                : "暂无匹配的应用流量"
            }
          />
        ) : (
          <div className="rounded-lg border border-border">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="px-2.5">应用 / 服务</TableHead>
                  <TableHead className="px-2.5" aria-sort={sortState("traffic", "up", "down")}>
                    <div>{sortButton("traffic", "流量与占比")}</div>
                    <div className="flex items-center gap-1">{sortButton("up", "上传")}{sortButton("down", "下载")}</div>
                  </TableHead>
                  <TableHead className="px-2.5" aria-sort={sortState("rate")}>{sortButton("rate", "当前速率")}</TableHead>
                  <TableHead className="px-2.5" aria-sort={sortState("targets", "connections")}>
                    <div>{sortButton("targets", "目标")}</div><div>{sortButton("connections", "连接")}</div>
                  </TableHead>
                  <TableHead className="px-2.5" aria-sort={sortState("last_seen")} title="最后匹配到此应用规则的流量时间">{sortButton("last_seen", "最近连接时间")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {paginated.items.map((app) => {
                  const seg = computeAppTrafficSegments(
                    app.up,
                    app.down,
                    paginated.grandTotalBytes
                  );
                  const upRate = Math.max(0, Number(app.up_rate) || 0);
                  const downRate = Math.max(0, Number(app.down_rate) || 0);
                  const lastSeen = formatLastSeenDisplay(app.last_seen, nowSec, fmtDateTime);
                  const barTooltipText = `总流量 ${fmtBytes(seg.totalBytes)}（占当前范围 ${seg.totalSharePct.toFixed(1)}%） · ↑ 上传 ${fmtBytes(seg.upBytes)}（${seg.upWithinAppPct.toFixed(1)}%） · ↓ 下载 ${fmtBytes(seg.downBytes)}（${seg.downWithinAppPct.toFixed(1)}%）`;

                  return (
                    <TableRow
                      key={app.id}
                      data-app-id={app.id}
                      className="cursor-pointer"
                      onClick={(event) => {
                        if ((event.target as HTMLElement).closest("button, a")) return;
                        onSelectApp({ id: app.id, name: app.name });
                      }}
                    >
                      <TableCell className="min-w-[120px] px-2.5">
                        <button
                          type="button"
                          onClick={() => onSelectApp({ id: app.id, name: app.name })}
                          className="inline-flex cursor-pointer items-center gap-0.5 rounded-xs text-left font-semibold text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                        >
                          <span>{app.name}</span>
                          <ChevronRight className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                        </button>
                        {app.recent_active && (
                          <div className="mt-0.5 inline-flex items-center gap-1 text-[11px] text-[var(--status-ok)]">
                            <span
                              aria-hidden="true"
                              className="h-1.5 w-1.5 rounded-full bg-[var(--status-ok)]"
                            />
                            <span>最近活跃</span>
                          </div>
                        )}
                      </TableCell>

                      <TableCell className="min-w-[160px] px-2.5">
                        <div className="flex items-baseline justify-between gap-2 whitespace-nowrap tabular-nums">
                          <strong className="font-mono text-foreground">
                            {fmtBytes(seg.totalBytes)}
                          </strong>
                          <span className="text-xs text-muted-foreground">
                            {seg.totalSharePct.toFixed(1)}%
                          </span>
                        </div>

                        <Tooltip>
                          <TooltipTrigger asChild>
                            <div
                              className="mt-1.5 flex h-1.5 w-full overflow-hidden rounded-full bg-secondary"
                              title={barTooltipText}
                              aria-label={barTooltipText}
                              role="img"
                            >
                              {seg.totalSharePct > 0 && (
                                <div
                                  className="flex h-full overflow-hidden rounded-full"
                                  style={{ width: `${seg.totalSharePct}%` }}
                                >
                                  {seg.upBarPct > 0 && (
                                    <div
                                      data-direction="up"
                                      className="h-full bg-[var(--access-up)]"
                                      style={{ width: `${seg.upBarPct}%` }}
                                    />
                                  )}
                                  {seg.downBarPct > 0 && (
                                    <div
                                      data-direction="down"
                                      className="h-full bg-[var(--access-down)]"
                                      style={{ width: `${seg.downBarPct}%` }}
                                    />
                                  )}
                                </div>
                              )}
                            </div>
                          </TooltipTrigger>
                          <TooltipContent className="space-y-1">
                            <div className="font-medium tabular-nums">
                              总计 {fmtBytes(seg.totalBytes)}（{seg.totalSharePct.toFixed(1)}%）
                            </div>
                            <div className="flex items-center justify-between gap-3 font-mono text-[11.5px] tabular-nums">
                              <span className="inline-flex items-center gap-1.5">
                                <span
                                  aria-hidden="true"
                                  className="h-2 w-2 rounded-full bg-[var(--access-up)]"
                                />
                                <span>↑ 上传</span>
                              </span>
                              <span>
                                {fmtBytes(seg.upBytes)}（{seg.upWithinAppPct.toFixed(1)}%）
                              </span>
                            </div>
                            <div className="flex items-center justify-between gap-3 font-mono text-[11.5px] tabular-nums">
                              <span className="inline-flex items-center gap-1.5">
                                <span
                                  aria-hidden="true"
                                  className="h-2 w-2 rounded-full bg-[var(--access-down)]"
                                />
                                <span>↓ 下载</span>
                              </span>
                              <span>
                                {fmtBytes(seg.downBytes)}（{seg.downWithinAppPct.toFixed(1)}%）
                              </span>
                            </div>
                          </TooltipContent>
                        </Tooltip>

                        <div className="mt-1.5 flex flex-wrap items-center gap-x-2.5 gap-y-0.5 font-mono text-[11.5px] tabular-nums">
                          <span className="text-[var(--access-up)]">
                            ↑ {fmtBytes(seg.upBytes)}
                          </span>
                          <span className="text-[var(--access-down)]">
                            ↓ {fmtBytes(seg.downBytes)}
                          </span>
                        </div>
                      </TableCell>

                      <TableCell className="min-w-[96px] px-2.5 whitespace-nowrap font-mono text-xs tabular-nums">
                        <div
                          className={
                            upRate > 0
                              ? "font-medium text-[var(--access-up)]"
                              : "text-muted-foreground"
                          }
                        >
                          ↑ {formatByteRate(upRate)}
                        </div>
                        <div
                          className={
                            downRate > 0
                              ? "font-medium text-[var(--access-down)]"
                              : "text-muted-foreground"
                          }
                        >
                          ↓ {formatByteRate(downRate)}
                        </div>
                      </TableCell>

                      <TableCell className="min-w-[84px] px-2.5 whitespace-nowrap text-xs tabular-nums">
                        <div>{app.targets} 个目标</div>
                        <div className="text-muted-foreground">{app.connections} 次连接</div>
                      </TableCell>

                      <TableCell className="min-w-[80px] px-2.5 whitespace-nowrap text-xs tabular-nums">
                        <span
                          title={lastSeen.exactTitle}
                          className={
                            lastSeen.hasRecord
                              ? app.recent_active
                                ? "font-medium text-foreground"
                                : "text-muted-foreground"
                              : "text-muted-foreground"
                          }
                        >
                          {lastSeen.relativeText}
                        </span>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border/60 pt-2.5 text-xs text-muted-foreground">
          <span className="tabular-nums">
            共 {paginated.filteredTotal} 项 · 第 {paginated.page} / {paginated.totalPages} 页
          </span>
          <div className="flex items-center gap-1.5">
            <Button
              size="sm"
              variant="secondary"
              disabled={paginated.page <= 1}
              onClick={() => onPageChange(Math.max(1, paginated.page - 1))}
            >
              上一页
            </Button>
            <Button
              size="sm"
              variant="secondary"
              disabled={paginated.page >= paginated.totalPages}
              onClick={() => onPageChange(Math.min(paginated.totalPages, paginated.page + 1))}
            >
              下一页
            </Button>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
