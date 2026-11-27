import { useCallback, useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Copy, FileText, RefreshCw, Search, X } from "lucide-react";
import { useAuthSession } from "@/hooks/useAuthSession";
import { usePrimaryActionHandler } from "@/hooks/usePrimaryAction";
import { useRequestGuard } from "@/hooks/useRequestGuard";
import { copyText, notifyError } from "@/lib/clipboard";
import { logsApi } from "@/services/endpoints";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Select } from "@/components/ui/input";
import { SegmentedTabs, type SegmentedTabItem } from "@/components/ui/tabs";
import { EmptyState, ErrorState, TableLoadingSkeleton } from "@/components/shared/EmptyState";

type LogServiceId = "xray" | "hysteria-server" | "nodepulse" | "nginx";
type LogLineCount = 50 | 100 | 200;

const LOG_SERVICES: SegmentedTabItem<LogServiceId>[] = [
  { id: "xray", label: "Xray-core" },
  { id: "hysteria-server", label: "Hysteria2" },
  { id: "nodepulse", label: "NodePulse" },
  { id: "nginx", label: "Nginx" },
];

const LINE_OPTIONS: LogLineCount[] = [50, 100, 200];

export function LogsPage() {
  const { authenticated, sessionEpoch } = useAuthSession();
  const [service, setService] = useState<LogServiceId>("xray");
  const [lines, setLines] = useState<LogLineCount>(100);
  const [keyword, setKeyword] = useState("");

  const refreshGuard = useRequestGuard(`logs:${sessionEpoch}:${service}:${lines}`);

  const { data, error, isLoading, isFetching, refetch } = useQuery({
    queryKey: ["logs", sessionEpoch, service, lines],
    enabled: authenticated,
    queryFn: () => logsApi.get(service, lines),
    refetchInterval: false,
  });

  const handleRefresh = useCallback(async () => {
    if (!authenticated) return;
    const ticket = refreshGuard.begin();
    const res = await refetch();
    if (!refreshGuard.isValid(ticket)) return;
    if (res.isError && res.error) {
      notifyError(res.error);
    }
  }, [authenticated, refetch, refreshGuard]);

  usePrimaryActionHandler("logs", () => {
    void handleRefresh();
  });

  const rawLines = useMemo(
    () => (Array.isArray(data?.lines) ? data.lines : []),
    [data?.lines]
  );

  const trimmedKeyword = keyword.trim().toLowerCase();

  const filteredLines = useMemo(() => {
    if (!trimmedKeyword) return rawLines;
    return rawLines.filter((line) => line.toLowerCase().includes(trimmedKeyword));
  }, [rawLines, trimmedKeyword]);

  const handleCopy = () => {
    if (filteredLines.length === 0) return;
    void copyText(filteredLines.join("\n"), "日志内容已复制");
  };

  const activeServiceLabel =
    LOG_SERVICES.find((item) => item.id === service)?.label ?? service;

  return (
    <Card className="min-w-0">
      <CardHeader className="min-w-0 gap-3">
        <div className="min-w-0 space-y-1">
          <CardTitle>
            <FileText className="h-4 w-4 text-muted-foreground" />
            <span>核心与面板运行日志</span>
          </CardTitle>
          <CardDescription>
            读取最近脱敏 journald 服务日志，仅在当前页面加载并支持本地关键字即时过滤。
          </CardDescription>
        </div>

        <div className="flex w-full flex-wrap items-center justify-between gap-2.5 pt-1">
          <SegmentedTabs
            items={LOG_SERVICES}
            value={service}
            onChange={(next) => setService(next)}
            className="max-w-full"
          />

          <div className="flex flex-wrap items-center gap-2">
            <Select
              aria-label="日志行数"
              value={String(lines)}
              onChange={(e) => {
                const n = Number(e.target.value);
                if (n === 50 || n === 100 || n === 200) {
                  setLines(n);
                }
              }}
              className="w-28"
            >
              {LINE_OPTIONS.map((count) => (
                <option key={count} value={String(count)}>
                  {count} 行
                </option>
              ))}
            </Select>

            <Button
              size="sm"
              variant="secondary"
              onClick={handleCopy}
              disabled={isLoading || Boolean(error) || filteredLines.length === 0}
            >
              <Copy className="h-3.5 w-3.5" />
              复制
            </Button>

            <Button
              size="sm"
              onClick={() => void handleRefresh()}
              disabled={!authenticated || isFetching}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${isFetching ? "animate-spin" : ""}`} />
              刷新
            </Button>
          </div>
        </div>
      </CardHeader>

      <CardContent className="min-w-0 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="relative w-full sm:max-w-sm">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-muted-foreground" />
            <Input
              aria-label="过滤关键字"
              value={keyword}
              onChange={(e) => setKeyword(e.target.value)}
              placeholder="过滤关键字..."
              className="pl-8 pr-8"
            />
            {keyword && (
              <button
                type="button"
                aria-label="清空过滤关键字"
                onClick={() => setKeyword("")}
                className="absolute right-2 top-1.5 inline-flex h-5 w-5 items-center justify-center rounded text-muted-foreground hover:bg-accent hover:text-foreground cursor-pointer"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            )}
          </div>

          {!isLoading && !error && (
            <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
              <Badge variant="neutral" className="font-normal">
                {activeServiceLabel}
              </Badge>
              <span className="tabular-nums">
                {trimmedKeyword
                  ? `匹配 ${filteredLines.length} / ${rawLines.length} 行`
                  : `共 ${rawLines.length} 行`}
              </span>
            </div>
          )}
        </div>

        {isLoading ? (
          <TableLoadingSkeleton rows={6} />
        ) : error ? (
          <ErrorState error={error} onRetry={() => void handleRefresh()} />
        ) : rawLines.length === 0 ? (
          <EmptyState
            title="暂无可显示的日志输出"
            description={`${activeServiceLabel} 在最近 ${lines} 行范围内没有返回日志记录，或宿主日志采集当前不可用。`}
            action={
              <Button size="sm" variant="secondary" onClick={() => void handleRefresh()}>
                重新获取
              </Button>
            }
          />
        ) : filteredLines.length === 0 ? (
          <EmptyState
            title="暂无匹配日志记录"
            description="当前关键字未命中任何日志行，可修改或清空关键字后查看完整输出。"
            action={
              <Button size="sm" variant="secondary" onClick={() => setKeyword("")}>
                清空过滤条件
              </Button>
            }
          />
        ) : (
          <div className="w-full min-w-0 max-w-full overflow-hidden rounded-lg border border-border bg-[var(--terminal-bg)]">
            <pre className="max-h-[540px] w-full overflow-auto p-3.5 font-mono text-[11.5px] leading-relaxed text-[var(--terminal-fg)] whitespace-pre">
              {filteredLines.join("\n")}
            </pre>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
