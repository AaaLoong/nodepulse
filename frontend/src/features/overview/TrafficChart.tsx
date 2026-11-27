import { useMemo } from "react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { TrendingUp } from "lucide-react";
import { fmtBps, fmtBytes, fmtTimeHM } from "@/lib/format";
import type { TrafficPoint } from "@/types/api";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { EmptyState } from "@/components/shared/EmptyState";

interface ChartDatum extends TrafficPoint {
  timeLabel: string;
}

export function TrafficChart({ samples }: { samples: TrafficPoint[] }) {
  const data = useMemo<ChartDatum[]>(() => {
    if (!Array.isArray(samples)) return [];
    return samples.map((s) => ({
      ...s,
      up_bps: Number(s.up_bps) || 0,
      down_bps: Number(s.down_bps) || 0,
      timeLabel: fmtTimeHM(s.ts),
    }));
  }, [samples]);

  return (
    <Card>
      <CardHeader className="border-b border-border/60">
        <CardTitle>
          <TrendingUp className="h-4 w-4 text-muted-foreground" />
          <span>网络流量 (24小时)</span>
        </CardTitle>
        <div className="flex items-center gap-4 text-xs text-muted-foreground">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-0.5 w-4 rounded-full bg-[var(--chart-up)]" />
            上传 (↑)
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-0.5 w-4 rounded-full bg-[var(--chart-down)]" />
            下载 (↓)
          </span>
        </div>
      </CardHeader>
      <CardContent className="pt-4">
        {data.length === 0 ? (
          <EmptyState
            title="暂无 24 小时流量样本"
            description="系统每 3 秒采样一次网卡与代理流量，待首个周期落库后将在此展示真实趋势（不伪造历史曲线）。"
          />
        ) : (
          <div className="space-y-2">
            {data.length === 1 && (
              <div className="text-[11.5px] text-muted-foreground">
                当前仅采集到 1 个时间点样本（{data[0].timeLabel}），将在后续采样周期逐步形成连续趋势。
              </div>
            )}
            <div className="h-[248px] w-full min-w-0">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={data} margin={{ top: 8, right: 12, left: 6, bottom: 0 }}>
                  <defs>
                    <linearGradient id="npChartDown" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="var(--chart-down)" stopOpacity={0.22} />
                      <stop offset="100%" stopColor="var(--chart-down)" stopOpacity={0.01} />
                    </linearGradient>
                    <linearGradient id="npChartUp" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="var(--chart-up)" stopOpacity={0.18} />
                      <stop offset="100%" stopColor="var(--chart-up)" stopOpacity={0.01} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid stroke="var(--border)" strokeDasharray="3 3" vertical={false} />
                  <XAxis
                    dataKey="timeLabel"
                    tick={{ fill: "var(--muted-foreground)", fontSize: 11 }}
                    axisLine={false}
                    tickLine={false}
                    minTickGap={32}
                  />
                  <YAxis
                    width={68}
                    tickFormatter={(v) => fmtBps(Number(v))}
                    tick={{ fill: "var(--muted-foreground)", fontSize: 11 }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip
                    content={({ active, payload }) => {
                      if (!active || !payload?.length) return null;
                      const pt = payload[0]?.payload as ChartDatum | undefined;
                      if (!pt) return null;
                      const periodTotal = (pt.up_delta || 0) + (pt.down_delta || 0);
                      return (
                        <div className="rounded-lg border border-border bg-popover px-3 py-2 text-xs shadow-lg">
                          <div className="mb-1 font-medium text-foreground tabular-nums">
                            {pt.timeLabel}
                            {pt.gap ? "（存在采样缺口）" : ""}
                          </div>
                          <div className="flex items-center justify-between gap-4 text-foreground tabular-nums">
                            <span className="text-muted-foreground">↑ 上传</span>
                            <span className="font-mono font-semibold">{fmtBps(pt.up_bps)}</span>
                          </div>
                          <div className="flex items-center justify-between gap-4 text-[var(--chart-down)] tabular-nums">
                            <span className="text-muted-foreground">↓ 下载</span>
                            <span className="font-mono font-semibold">{fmtBps(pt.down_bps)}</span>
                          </div>
                          {periodTotal > 0 && (
                            <div className="mt-1 border-t border-border pt-1 text-[11px] text-muted-foreground tabular-nums">
                              周期累计：{fmtBytes(periodTotal)}
                            </div>
                          )}
                        </div>
                      );
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="down_bps"
                    stroke="var(--chart-down)"
                    strokeWidth={2}
                    fill="url(#npChartDown)"
                    isAnimationActive={false}
                  />
                  <Area
                    type="monotone"
                    dataKey="up_bps"
                    stroke="var(--chart-up)"
                    strokeWidth={2}
                    fill="url(#npChartUp)"
                    isAnimationActive={false}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
