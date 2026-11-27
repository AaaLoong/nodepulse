import { useMemo } from "react";
import { Check } from "lucide-react";
import { fmtBytes, fmtDateTime } from "@/lib/format";
import type { AccessClientOption, AccessSourceItem } from "@/types/api";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Select } from "@/components/ui/input";
import { EmptyState, TableLoadingSkeleton } from "@/components/shared/EmptyState";
import {
  buildClientLookup,
  formatByteRate,
  formatLastSeenDisplay,
  resolveClientFilterValue,
  sortAccessSources,
  type AccessSortMode,
} from "./accessUtils";

export function SourcesPanel({
  sources,
  clientOptions,
  selectedSourceIp,
  selectedInbound = "",
  selectedClient = "",
  nowSec,
  sortMode,
  onSortChange,
  onSelectSourceIp,
  onSelectInbound,
  onClearSourceIp,
  onSelectClient,
  isLoading,
  hasError,
}: {
  sources: AccessSourceItem[];
  clientOptions: AccessClientOption[];
  selectedSourceIp: string;
  selectedInbound?: string;
  selectedClient?: string;
  nowSec?: number;
  sortMode: AccessSortMode;
  onSortChange: (mode: AccessSortMode) => void;
  onSelectSourceIp: (ip: string) => void;
  onSelectInbound: (inbound: string) => void;
  onClearSourceIp: () => void;
  onSelectClient: (clientValue: string, displayLabel: string) => void;
  isLoading: boolean;
  hasError: boolean;
}) {
  const clientLookup = useMemo(() => buildClientLookup(clientOptions), [clientOptions]);
  const sortedSources = useMemo(
    () => sortAccessSources(sources, sortMode),
    [sources, sortMode]
  );

  const selectedTrimmed = selectedSourceIp.trim();

  return (
    <Card className="min-w-0 lg:col-span-5 xl:col-span-4">
      <CardHeader className="border-b border-border/60">
        <div className="flex items-center gap-2">
          <CardTitle>接入来源</CardTitle>
          <span className="text-xs text-muted-foreground tabular-nums">
            ({sortedSources.length})
          </span>
        </div>
        <Select
          aria-label="来源排序"
          value={sortMode}
          onChange={(e) => onSortChange(e.target.value as AccessSortMode)}
          className="h-7 w-auto text-xs"
        >
          <option value="traffic">按流量</option>
          <option value="rate">按速率</option>
          <option value="recent">按最近活动</option>
        </Select>
      </CardHeader>

      <CardContent className="space-y-3 pt-3">
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border/70 bg-secondary/40 px-2.5 py-2">
          <div className="min-w-0 text-xs">
            {selectedTrimmed ? (
              <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                <span className="font-medium text-foreground">已筛选来源</span>
                <span className="truncate font-mono text-foreground">{selectedTrimmed}</span>
              </div>
            ) : (
              <div className="flex flex-wrap items-center gap-1.5 text-muted-foreground">
                <span className="font-medium text-foreground">全部来源</span>
                <span>· 点击下方卡片单独查看应用</span>
              </div>
            )}
          </div>
          <Button
            size="sm"
            variant="secondary"
            disabled={!selectedTrimmed}
            onClick={onClearSourceIp}
          >
            查看全部来源
          </Button>
        </div>

        {isLoading && sortedSources.length === 0 ? (
          <TableLoadingSkeleton rows={5} />
        ) : sortedSources.length === 0 ? (
          <EmptyState
            title={hasError ? "加载失败，请点击查询重试" : "此时间范围暂无接入记录"}
          />
        ) : (
          <div className="max-h-[340px] space-y-2.5 overflow-y-auto px-1 py-1 lg:max-h-[650px]">
            {sortedSources.map((source) => {
              const connected = source.active_connections != null && source.active_connections > 0;
              const connectionLabel = source.active_connections == null ? "状态暂不可用" : connected ? "正在连接" : "无连接";
              const isSelected = source.source_ip === selectedTrimmed;
              const upRate = Math.max(0, Number(source.up_rate) || 0);
              const downRate = Math.max(0, Number(source.down_rate) || 0);
              const lastSeen = formatLastSeenDisplay(source.last_seen, nowSec, fmtDateTime);
              const hasChips =
                (source.inbound_tags || []).length > 0 || (source.emails || []).length > 0;

              return (
                <div
                  key={source.source_ip}
                  data-source-card={source.source_ip}
                  data-selected={isSelected ? "true" : "false"}
                  className={`relative rounded-lg border transition-colors ${
                    isSelected
                      ? "border-foreground/75 bg-secondary/75 shadow-xs"
                      : "border-border bg-card hover:border-foreground/30 hover:bg-secondary/35"
                  }`}
                >
                  {isSelected && (
                    <span
                      aria-hidden="true"
                      className="absolute inset-y-1.5 left-0 w-1 rounded-r-full bg-foreground"
                    />
                  )}

                  <button
                    type="button"
                    data-source-ip={source.source_ip}
                    aria-pressed={isSelected}
                    onClick={() => onSelectSourceIp(source.source_ip)}
                    title={
                      isSelected
                        ? "已选中：再次点击取消此来源筛选"
                        : "点击查看此来源的应用与服务"
                    }
                    className={`group block w-full cursor-pointer text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
                      hasChips ? "rounded-t-[7px] pb-2" : "rounded-[7px] pb-3"
                    } ${isSelected ? "pl-4 pr-3 pt-3" : "px-3 pt-3"}`}
                  >
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <span className="min-w-0 flex-1 font-mono text-[13px] font-semibold text-foreground break-all">
                        {source.source_ip}
                      </span>
                      <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                        {isSelected && (
                          <span className="inline-flex items-center gap-1 rounded bg-foreground px-1.5 py-0.5 text-[11px] font-medium text-background">
                            <Check className="h-3 w-3" aria-hidden="true" />
                            <span>已选中</span>
                          </span>
                        )}
                        <span data-connection-state={connected ? "connected" : "disconnected"}
                          title={source.active_connections == null ? "无法读取内核实时连接状态；未使用累计连接数或近期活动推断" : "当前存活 " + source.active_connections + " 条代理流（每 5 秒刷新）"}
                          className="inline-flex items-center gap-1.5 text-[11px] text-muted-foreground">
                          <span aria-hidden="true" className={"h-2 w-2 shrink-0 rounded-full " + (connected ? "bg-[var(--status-ok)]" : "bg-muted-foreground")} />
                          {connectionLabel}
                        </span>
                      </div>
                    </div>

                    <div className="mt-1.5 flex flex-wrap items-center justify-between gap-x-2 gap-y-1 text-xs text-muted-foreground">
                      <span>{source.location || "归属地未知"}</span>
                      <span title={lastSeen.exactTitle} className="tabular-nums">
                        最近连接时间：{lastSeen.relativeText}
                      </span>
                    </div>

                    <div className="mt-2 flex flex-wrap items-baseline justify-between gap-2 text-xs tabular-nums">
                      <strong
                        className="font-mono text-[13px] text-foreground"
                        title={`上传 ${fmtBytes(source.up)} · 下载 ${fmtBytes(source.down)}`}
                      >
                        {fmtBytes((source.up || 0) + (source.down || 0))}
                      </strong>
                      <span className="text-muted-foreground">
                        {source.connections} 次连接 · {source.targets} 个目标
                      </span>
                    </div>

                    <div className="mt-1 flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
                      <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 font-mono text-[11.5px] tabular-nums">
                        <span
                          className={
                            upRate > 0
                              ? "font-medium text-[var(--access-up)]"
                              : "text-muted-foreground"
                          }
                        >
                          ↑ {formatByteRate(upRate)}
                        </span>
                        <span
                          className={
                            downRate > 0
                              ? "font-medium text-[var(--access-down)]"
                              : "text-muted-foreground"
                          }
                        >
                          ↓ {formatByteRate(downRate)}
                        </span>
                      </div>

                      <span
                        className={`text-[11px] ${
                          isSelected
                            ? "font-medium text-foreground"
                            : "text-muted-foreground group-hover:text-foreground"
                        }`}
                      >
                        {isSelected ? "再次点击取消筛选" : "点击查看应用"}
                      </span>
                    </div>
                  </button>

                  {hasChips && (
                    <div
                      className={`flex flex-wrap items-center gap-1.5 border-t border-border/50 pb-2.5 pt-2 ${
                        isSelected ? "pl-4 pr-3" : "px-3"
                      }`}
                    >
                      {(source.inbound_tags || []).map((inbound) => {
                        const inboundActive = Boolean(selectedInbound) && selectedInbound === inbound;
                        return (
                          <button
                            key={`ib-${inbound}`}
                            type="button"
                            aria-pressed={inboundActive}
                            onClick={() => onSelectInbound(inbound)}
                            className={`cursor-pointer rounded border px-1.5 py-0.5 font-mono text-[11px] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
                              inboundActive
                                ? "border-foreground/70 bg-foreground text-background"
                                : "border-border/70 bg-secondary/50 text-muted-foreground hover:border-foreground/40 hover:bg-accent hover:text-foreground"
                            }`}
                            title={
                              inboundActive
                                ? `已按入站筛选：${inbound}（再次点击取消）`
                                : `按入站筛选：${inbound}`
                            }
                          >
                            {inbound}
                          </button>
                        );
                      })}
                      {(source.emails || []).map((email) => {
                        const matched = clientLookup.get(email);
                        const filterVal = resolveClientFilterValue(matched, email);
                        const label = matched?.name || email;
                        const clientActive = Boolean(selectedClient) && selectedClient === filterVal;
                        return (
                          <button
                            key={`cl-${email}`}
                            type="button"
                            aria-pressed={clientActive}
                            onClick={() => onSelectClient(filterVal, label)}
                            title={
                              clientActive ? `已选中客户端：${label}` : "精确筛选此客户端"
                            }
                            className={`inline-flex max-w-full cursor-pointer items-center break-all rounded-md border px-2 py-0.5 text-[11.5px] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
                              clientActive
                                ? "border-foreground/70 bg-foreground font-medium text-background"
                                : "border-border bg-secondary/70 text-foreground hover:border-foreground/40 hover:bg-accent"
                            }`}
                          >
                            {label}
                          </button>
                        );
                      })}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
