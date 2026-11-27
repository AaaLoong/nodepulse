import { useEffect, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useAuthSession } from "@/hooks/useAuthSession";
import { notifyError, notifySuccess } from "@/lib/clipboard";
import { fmtBytes, fmtDate } from "@/lib/format";
import { usersApi } from "@/services/endpoints";
import type { UserItem } from "@/types/api";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { ProgressBar } from "@/components/ui/progress";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { ConfirmDialog } from "@/components/shared/ConfirmDialog";
import { EmptyState } from "@/components/shared/EmptyState";
import { UserStatusBadge } from "@/components/shared/StatusBadge";

export function QuotaTab({
  users,
  onEditUser,
}: {
  users: UserItem[];
  onEditUser: (user: UserItem) => void;
}) {
  const { authenticated, sessionEpoch, getSessionEpoch } = useAuthSession();
  const queryClient = useQueryClient();
  const [resetTarget, setResetTarget] = useState<UserItem | null>(null);
  const [resetting, setResetting] = useState(false);

  useEffect(() => {
    setResetTarget(null);
    setResetting(false);
  }, [authenticated, sessionEpoch]);

  const handleConfirmReset = async () => {
    if (!resetTarget) return;
    const startEpoch = getSessionEpoch();
    setResetting(true);
    try {
      await usersApi.resetTraffic(resetTarget.id);
      if (getSessionEpoch() !== startEpoch) return;
      notifySuccess("流量统计已清零");
      setResetTarget(null);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["users"] }),
        queryClient.invalidateQueries({ queryKey: ["overview"] }),
      ]);
    } catch (err) {
      if (getSessionEpoch() === startEpoch) notifyError(err);
    } finally {
      if (getSessionEpoch() === startEpoch) setResetting(false);
    }
  };

  return (
    <>
      <Card className="min-w-0">
        <CardHeader className="border-b border-border/60">
          <CardTitle>用户流量与配额管控</CardTitle>
          <span className="text-xs text-muted-foreground">
            每 3 秒自动同步 Xray + Hysteria2 代理计费账本并执行超额/到期策略（Asia/Shanghai）
          </span>
        </CardHeader>
        <CardContent className="p-0">
          {users.length === 0 ? (
            <div className="p-4">
              <EmptyState title="暂无用户" />
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>用户</TableHead>
                  <TableHead>上传</TableHead>
                  <TableHead>下载</TableHead>
                  <TableHead>已用 / 配额</TableHead>
                  <TableHead>到期时间 (北京时间)</TableHead>
                  <TableHead>状态</TableHead>
                  <TableHead className="text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {users.map((u) => {
                  const pct =
                    u.quota_bytes > 0 ? Math.min(100, (u.used_bytes / u.quota_bytes) * 100) : 100;
                  const tone =
                    u.quota_bytes > 0
                      ? pct >= 90
                        ? "danger"
                        : pct >= 75
                          ? "warn"
                          : "default"
                      : "default";
                  const quotaText =
                    u.quota_bytes > 0
                      ? `${fmtBytes(u.used_bytes)} / ${fmtBytes(u.quota_bytes)} (${pct.toFixed(1)}%)`
                      : `${fmtBytes(u.used_bytes)} / 不限`;

                  return (
                    <TableRow key={u.id}>
                      <TableCell>
                        <div className="font-medium text-foreground">{u.name}</div>
                        {u.note && (
                          <div className="text-[11.5px] text-muted-foreground">{u.note}</div>
                        )}
                      </TableCell>
                      <TableCell className="whitespace-nowrap tabular-nums">
                        {fmtBytes(u.up_bytes)}
                      </TableCell>
                      <TableCell className="whitespace-nowrap tabular-nums">
                        {fmtBytes(u.down_bytes)}
                      </TableCell>
                      <TableCell className="min-w-[200px] space-y-1.5">
                        <div className="text-xs tabular-nums">{quotaText}</div>
                        <ProgressBar percent={pct} tone={tone} />
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-xs tabular-nums">
                        {fmtDate(u.expire_at)}
                      </TableCell>
                      <TableCell>
                        <UserStatusBadge user={u} />
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <Button size="sm" variant="secondary" onClick={() => onEditUser(u)}>
                            调整配额
                          </Button>
                          <Button
                            size="sm"
                            variant="destructive"
                            onClick={() => setResetTarget(u)}
                          >
                            清零流量
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      <ConfirmDialog
        open={Boolean(resetTarget)}
        title="清零当前周期流量"
        description={`确认将用户「${resetTarget?.name || ""}」的当前周期已用上传/下载流量清零？（累计历史与永久聚合统计保留）`}
        confirmLabel="确认清零"
        destructive
        loading={resetting}
        onCancel={() => !resetting && setResetTarget(null)}
        onConfirm={handleConfirmReset}
      />
    </>
  );
}
