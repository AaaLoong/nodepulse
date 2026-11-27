import { fmtBytes } from "@/lib/format";
import type { AccessAnalyticsSnapshot } from "@/types/api";
import { Card } from "@/components/ui/card";
import { formatByteRate } from "./accessUtils";

export function AccessKpiStrip({
  snapshot,
}: {
  snapshot?: AccessAnalyticsSnapshot;
}) {
  const totals = snapshot?.totals;
  const activeCount = (snapshot?.sources || []).filter((s) => s.recent_active).length;
  const upRate = Math.max(0, Number(totals?.up_rate) || 0);
  const downRate = Math.max(0, Number(totals?.down_rate) || 0);
  const totalRate = upRate + downRate;

  return (
    <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
      <Card className="min-w-0 p-4">
        <div className="text-xs text-muted-foreground">区间流量</div>
        <div className="mt-1.5 font-mono text-xl font-semibold tracking-tight text-foreground tabular-nums sm:text-2xl">
          {totals ? fmtBytes((totals.up || 0) + (totals.down || 0)) : "—"}
        </div>
        <div className="mt-1 flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-xs tabular-nums">
          {totals ? (
            <>
              <span className="text-[var(--access-up)]">
                ↑ 上传 {fmtBytes(totals.up)}
              </span>
              <span className="text-[var(--access-down)]">
                ↓ 下载 {fmtBytes(totals.down)}
              </span>
            </>
          ) : (
            <span className="text-muted-foreground">上传 — · 下载 —</span>
          )}
        </div>
      </Card>

      <Card className="min-w-0 p-4">
        <div className="text-xs text-muted-foreground">当前总速率</div>
        <div
          className={`mt-1.5 font-mono text-xl font-semibold tracking-tight tabular-nums sm:text-2xl ${
            totals && totalRate === 0 ? "text-muted-foreground" : "text-foreground"
          }`}
        >
          {totals ? formatByteRate(totalRate) : "—"}
        </div>
        <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs tabular-nums">
          <span className="text-muted-foreground">最近15秒均值</span>
          {totals && (
            <>
              <span
                className={
                  upRate > 0
                    ? "font-mono font-medium text-[var(--access-up)]"
                    : "font-mono text-muted-foreground"
                }
              >
                ↑ {formatByteRate(upRate)}
              </span>
              <span
                className={
                  downRate > 0
                    ? "font-mono font-medium text-[var(--access-down)]"
                    : "font-mono text-muted-foreground"
                }
              >
                ↓ {formatByteRate(downRate)}
              </span>
            </>
          )}
        </div>
      </Card>

      <Card className="min-w-0 p-4">
        <div className="text-xs text-muted-foreground">接入来源</div>
        <div className="mt-1.5 font-mono text-xl font-semibold tracking-tight text-foreground tabular-nums sm:text-2xl">
          {totals ? totals.source_count || 0 : "—"}
        </div>
        <div className="mt-1 text-xs text-muted-foreground tabular-nums">
          {snapshot ? `最近活跃 ${activeCount}` : "最近活跃 —"}
        </div>
      </Card>

      <Card className="min-w-0 p-4">
        <div className="text-xs text-muted-foreground">访问目标</div>
        <div className="mt-1.5 font-mono text-xl font-semibold tracking-tight text-foreground tabular-nums sm:text-2xl">
          {totals ? totals.target_count || 0 : "—"}
        </div>
        <div className="mt-1 text-xs text-muted-foreground tabular-nums">
          {totals ? `连接 ${totals.connections || 0}` : "连接 —"}
        </div>
      </Card>
    </div>
  );
}
