import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { fmtBytes } from "@/lib/format";
import type { PeriodBucket } from "./trafficUtils";

export function AggregatesChart({
  buckets,
  granularity,
}: {
  buckets: PeriodBucket[];
  granularity: string;
}) {
  if (buckets.length === 0) return null;

  return (
    <div className="rounded-lg border border-border bg-secondary/20 p-3.5">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <span className="text-xs font-medium text-foreground">
          {granularity === "month" ? "按月流量分布" : "按日流量分布"}（真实聚合周期）
        </span>
        <div className="flex items-center gap-4 text-[11.5px] text-muted-foreground">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-xs bg-[var(--chart-up)]" />
            上传
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-xs bg-[var(--chart-down)]" />
            下载
          </span>
        </div>
      </div>

      {buckets.length === 1 && (
        <div className="mb-2 text-[11px] text-muted-foreground">
          当前仅存在 1 个统计周期（{buckets[0].period_key}），不补充虚假历史周期。
        </div>
      )}

      <div className="h-[190px] w-full min-w-0">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={buckets} margin={{ top: 6, right: 8, left: 4, bottom: 0 }}>
            <CartesianGrid stroke="var(--border)" strokeDasharray="3 3" vertical={false} />
            <XAxis
              dataKey="period_key"
              tick={{ fill: "var(--muted-foreground)", fontSize: 11 }}
              axisLine={false}
              tickLine={false}
              minTickGap={24}
            />
            <YAxis
              width={64}
              tickFormatter={(v) => fmtBytes(Number(v))}
              tick={{ fill: "var(--muted-foreground)", fontSize: 11 }}
              axisLine={false}
              tickLine={false}
            />
            <Tooltip
              cursor={{ fill: "var(--accent)", opacity: 0.4 }}
              content={({ active, payload }) => {
                if (!active || !payload?.length) return null;
                const row = payload[0]?.payload as PeriodBucket | undefined;
                if (!row) return null;
                return (
                  <div className="rounded-lg border border-border bg-popover px-3 py-2 text-xs shadow-lg">
                    <div className="mb-1 font-mono font-medium text-foreground">
                      {row.period_key}
                    </div>
                    <div className="flex items-center justify-between gap-4 text-foreground tabular-nums">
                      <span className="text-muted-foreground">↑ 上传</span>
                      <span className="font-mono font-semibold">{fmtBytes(row.up_bytes)}</span>
                    </div>
                    <div className="flex items-center justify-between gap-4 text-[var(--chart-down)] tabular-nums">
                      <span className="text-muted-foreground">↓ 下载</span>
                      <span className="font-mono font-semibold">{fmtBytes(row.down_bytes)}</span>
                    </div>
                    <div className="mt-1 flex items-center justify-between gap-4 border-t border-border pt-1 text-muted-foreground tabular-nums">
                      <span>合计</span>
                      <span className="font-mono font-semibold text-foreground">
                        {fmtBytes(row.total_bytes)}
                      </span>
                    </div>
                  </div>
                );
              }}
            />
            <Bar
              dataKey="up_bytes"
              stackId="traffic"
              fill="var(--chart-up)"
              radius={[0, 0, 0, 0]}
              isAnimationActive={false}
            />
            <Bar
              dataKey="down_bytes"
              stackId="traffic"
              fill="var(--chart-down)"
              radius={[3, 3, 0, 0]}
              isAnimationActive={false}
            />
          </BarChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}
