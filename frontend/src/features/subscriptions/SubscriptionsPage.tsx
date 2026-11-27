import { useEffect, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Copy, Eye, EyeOff, KeyRound, Pencil, QrCode, RefreshCw, ShieldAlert, Trash2, Users } from "lucide-react";
import { useAuthSession } from "@/hooks/useAuthSession";
import { useMemorySecrets } from "@/hooks/useMemorySecrets";
import { useReauth } from "@/hooks/useReauth";
import { useRequestGuard, type RequestGuardTicket } from "@/hooks/useRequestGuard";
import { copyText, notifyError, notifySuccess } from "@/lib/clipboard";
import { fmtBytes, fmtDate } from "@/lib/format";
import { usersApi } from "@/services/endpoints";
import type { ClientSummary, InboundItem, UserItem } from "@/types/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { ProgressBar } from "@/components/ui/progress";
import { ConfirmDialog } from "@/components/shared/ConfirmDialog";
import { EmptyState, ErrorState, TableLoadingSkeleton } from "@/components/shared/EmptyState";
import { UserStatusBadge } from "@/components/shared/StatusBadge";
import { ClientsDrawer } from "./ClientsDrawer";
import { OnlineConnsBadge } from "./OnlineConnsBadge";
import { SubscriptionPreviewDialog } from "./SubscriptionPreviewDialog";

const URL_LABELS: Array<["universal" | "clash" | "qx" | "raw", string, string]> = [
  ["universal", "聚合通用订阅", "聚合通用订阅链接"],
  ["clash", "Clash / Mihomo", "Clash/Mihomo 链接"],
  ["qx", "Quantumult X", "Quantumult X 链接"],
  ["raw", "Shadowrocket / Raw", "Base64 Raw 链接"],
];

export function SubscriptionsPage({
  users,
  inbounds,
  isLoading,
  error,
  onRetry,
  onAddUser,
  onEditUser,
  onShowQr,
}: {
  users: UserItem[];
  inbounds: InboundItem[];
  isLoading: boolean;
  error: unknown;
  onRetry: () => void;
  onAddUser: () => void;
  onEditUser: (user: UserItem) => void;
  onShowQr: (title: string, uri: string) => void;
}) {
  const queryClient = useQueryClient();
  const { authenticated, sessionEpoch } = useAuthSession();
  const {
    userSecrets,
    beginUserReveal,
    isUserRevealValid,
    setUserSecrets,
    clearUserSecrets,
    clearClientSecrets,
  } = useMemorySecrets();
  const { requestReauthToken } = useReauth();

  const sessionGuard = useRequestGuard("subscriptions");
  const actionGuard = useRequestGuard("subscriptions-action");
  const sessionTicketRef = useRef<RequestGuardTicket | null>(null);

  useEffect(() => {
    if (!authenticated) {
      sessionGuard.invalidate();
      sessionTicketRef.current = null;
      return;
    }
    sessionTicketRef.current = sessionGuard.begin("subscriptions");
  }, [authenticated, sessionEpoch, sessionGuard]);

  const [clientsUserId, setClientsUserId] = useState<number | null>(null);
  const [previewTarget, setPreviewTarget] = useState<{
    id: number;
    name: string;
    isClient: boolean;
  } | null>(null);
  const [confirmAction, setConfirmAction] = useState<{
    kind: "del" | "rot-tok" | "rot-cred";
    user: UserItem;
  } | null>(null);
  const [actionLoading, setActionLoading] = useState(false);

  const clientsUser =
    clientsUserId !== null ? users.find((u) => u.id === clientsUserId) ?? null : null;

  const handleRevealUser = async (u: UserItem) => {
    const mountTicket = sessionTicketRef.current;
    if (!mountTicket || !sessionGuard.isValid(mountTicket)) return;
    const secretTicket = beginUserReveal(u.id);

    const tok = await requestReauthToken({
      title: `揭示用户聚合凭证 — ${u.name}`,
      detail:
        "需要验证管理员密码以一次性揭示该用户的聚合订阅链接及协议凭证（揭示结果仅保留在当前页面内存中）。",
      action: "reveal_user_secrets",
      objectId: String(u.id),
      requestBody: {},
      idempotencyKey: "",
    });
    if (!tok || !sessionGuard.isValid(mountTicket) || !isUserRevealValid(u.id, secretTicket)) {
      return;
    }

    try {
      const res = await usersApi.revealSecrets(u.id, tok);
      if (!sessionGuard.isValid(mountTicket) || !isUserRevealValid(u.id, secretTicket)) {
        return;
      }
      setUserSecrets(u.id, res, secretTicket.secretsEpoch, secretTicket.generation);
      notifySuccess("已揭示用户聚合链接（退出或超时将自动清除）");
    } catch (err) {
      if (sessionGuard.isValid(mountTicket) && isUserRevealValid(u.id, secretTicket)) {
        notifyError(err);
      }
    }
  };

  const runConfirmedAction = async () => {
    if (!confirmAction) return;
    const { kind, user } = confirmAction;
    const ticket = actionGuard.begin();
    setActionLoading(true);
    try {
      if (kind === "del") {
        const res = await usersApi.remove(user.id);
        clearUserSecrets(user.id);
        for (const c of user.clients_summary || []) {
          clearClientSecrets(c.id);
        }
        queryClient.removeQueries({ queryKey: ["user-clients", user.id] });
        if (!actionGuard.isValid(ticket)) return;
        if (clientsUserId === user.id) setClientsUserId(null);
        if (previewTarget && !previewTarget.isClient && previewTarget.id === user.id) {
          setPreviewTarget(null);
        }
        notifySuccess(res.message || "用户已删除");
        await Promise.all([
          queryClient.invalidateQueries({ queryKey: ["users"] }),
          queryClient.invalidateQueries({ queryKey: ["overview"] }),
        ]);
      } else if (kind === "rot-tok") {
        const res = await usersApi.rotateToken(user.id, user.version);
        clearUserSecrets(user.id);
        if (!actionGuard.isValid(ticket)) return;
        notifySuccess(res.message || "订阅令牌已轮换");
        await queryClient.invalidateQueries({ queryKey: ["users"] });
      } else {
        const res = await usersApi.rotateCredentials(user.id, user.version);
        clearUserSecrets(user.id);
        for (const c of user.clients_summary || []) {
          clearClientSecrets(c.id);
        }
        if (!actionGuard.isValid(ticket)) return;
        notifySuccess(res.message || "代理凭证已轮换并同步内核");
        await Promise.all([
          queryClient.invalidateQueries({ queryKey: ["users"] }),
          queryClient.invalidateQueries({ queryKey: ["overview"] }),
          queryClient.invalidateQueries({ queryKey: ["user-clients", user.id] }),
        ]);
      }
      if (actionGuard.isValid(ticket)) {
        setConfirmAction(null);
      }
    } catch (err) {
      if (actionGuard.isValid(ticket)) {
        notifyError(err);
      }
    } finally {
      if (actionGuard.isValid(ticket)) {
        setActionLoading(false);
      }
    }
  };

  if (error && !users.length) {
    return <ErrorState error={error} onRetry={onRetry} />;
  }

  if (isLoading && !users.length) {
    return <TableLoadingSkeleton rows={4} />;
  }

  if (!users.length) {
    return (
      <EmptyState
        title="暂无订阅用户"
        description="点击下方按钮或右上角新建用户并分配独立客户端"
        action={
          <Button size="sm" onClick={onAddUser}>
            + 新建用户
          </Button>
        }
      />
    );
  }

  return (
    <>
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        {users.map((u) => {
          const pct = u.quota_bytes > 0 ? Math.min(100, (u.used_bytes / u.quota_bytes) * 100) : 100;
          const tone =
            u.quota_bytes > 0 ? (pct >= 90 ? "danger" : pct >= 75 ? "warn" : "default") : "default";
          const quotaLabel =
            u.quota_bytes > 0
              ? `${fmtBytes(u.used_bytes)} / ${fmtBytes(u.quota_bytes)}`
              : `${fmtBytes(u.used_bytes)} / 不限`;
          const revealed = userSecrets[u.id];

          return (
            <Card key={u.id} className="space-y-3.5 p-4">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-[15px] font-semibold text-foreground">{u.name}</span>
                    <UserStatusBadge user={u} />
                    <Badge variant="neutral">{u.client_count || 0} 个客户端</Badge>
                    <OnlineConnsBadge
                      onlineConns={u.online_conns}
                      unavailableReason={u.online_conns_unavailable_reason}
                      scope={u.online_conns_scope}
                      labelPrefix="HY2 在线"
                    />
                  </div>
                  <div className="text-xs text-muted-foreground">
                    聚合 Token:{" "}
                    <span className="font-mono">{u.sub_token_preview || "****"}</span> · 到期:{" "}
                    {fmtDate(u.expire_at)}
                    {u.auto_reset_enabled ? ` · 每月 ${u.reset_day} 日自动重置` : ""}
                    {u.note ? ` · ${u.note}` : ""}
                  </div>
                </div>

                <div className="flex shrink-0 items-center gap-1">
                  <Button
                    variant="ghost"
                    size="icon"
                    title="在线预览订阅（默认脱敏）"
                    aria-label={`预览 ${u.name} 订阅`}
                    onClick={() => setPreviewTarget({ id: u.id, name: u.name, isClient: false })}
                  >
                    <Eye className="h-3.5 w-3.5" />
                  </Button>
                  <Button
                    variant="ghost"
                    size="icon"
                    title="编辑用户"
                    aria-label={`编辑 ${u.name}`}
                    onClick={() => onEditUser(u)}
                  >
                    <Pencil className="h-3.5 w-3.5" />
                  </Button>
                  <Button
                    variant="ghost"
                    size="icon"
                    title="删除用户"
                    aria-label={`删除 ${u.name}`}
                    className="hover:text-[var(--status-err)]"
                    onClick={() => setConfirmAction({ kind: "del", user: u })}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                </div>
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between text-xs">
                  <span className="text-muted-foreground">共享周期已用 / 配额</span>
                  <span className="font-semibold tabular-nums">{quotaLabel}</span>
                </div>
                <ProgressBar percent={pct} tone={tone} />
              </div>

              {revealed ? (
                <div className="space-y-2.5 rounded-lg border border-border bg-secondary/40 p-3">
                  <div className="flex items-start gap-2 text-xs font-medium text-[var(--status-warn)]">
                    <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                    <span>
                      {revealed.scope_warning ||
                        "用户聚合订阅（包含全部有效客户端，权限较大；按设备分发请优先点击“管理客户端”使用独立订阅）"}
                    </span>
                  </div>
                  <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                    {URL_LABELS.map(([key, label, copyLabel]) => (
                      <button
                        key={key}
                        type="button"
                        onClick={() => void copyText(revealed.urls[key] || "", `已复制${copyLabel}`)}
                        className="flex cursor-pointer items-center justify-between rounded-md border border-border bg-card px-2.5 py-1.5 text-xs font-medium hover:border-foreground/30 hover:bg-secondary"
                      >
                        <span>{label}</span>
                        <span className="inline-flex items-center gap-1 text-muted-foreground">
                          <Copy className="h-3 w-3" />
                          复制
                        </span>
                      </button>
                    ))}
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {(revealed.nodes || []).map((n, idx) => (
                      <Button
                        key={`${n.inbound_id ?? idx}-${n.name}`}
                        size="sm"
                        variant="secondary"
                        onClick={() => void copyText(n.uri, `已复制 ${n.name}`)}
                      >
                        复制 {n.name}
                      </Button>
                    ))}
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() =>
                        onShowQr(`${u.name} — 用户聚合订阅二维码`, revealed.urls.universal)
                      }
                    >
                      <QrCode className="h-3 w-3" />
                      聚合二维码
                    </Button>
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => clearUserSecrets(u.id)}
                    >
                      <EyeOff className="h-3 w-3" />
                      隐藏已揭示凭证
                    </Button>
                  </div>
                </div>
              ) : (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-dashed border-border bg-secondary/30 px-3 py-2">
                  <span className="text-xs text-muted-foreground">
                    凭证与聚合订阅链接默认已脱敏保护（B14）；推荐通过独立客户端按设备分发
                  </span>
                  <Button size="sm" variant="secondary" onClick={() => void handleRevealUser(u)}>
                    再认证揭示聚合链接
                  </Button>
                </div>
              )}

              <CardContent className="flex flex-wrap gap-2 p-0 pt-0.5">
                <Button size="sm" onClick={() => setClientsUserId(u.id)}>
                  <Users className="h-3.5 w-3.5" />
                  管理客户端 ({u.client_count || 0})
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => setConfirmAction({ kind: "rot-tok", user: u })}
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  轮换聚合Token
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => setConfirmAction({ kind: "rot-cred", user: u })}
                >
                  <KeyRound className="h-3.5 w-3.5" />
                  轮换默认凭证
                </Button>
              </CardContent>
            </Card>
          );
        })}
      </div>

      <ClientsDrawer
        user={clientsUser}
        inbounds={inbounds}
        onClose={() => setClientsUserId(null)}
        onShowQr={onShowQr}
        onPreviewClient={(c: ClientSummary) =>
          setPreviewTarget({
            id: c.id,
            name: `${clientsUser?.name || ""} / ${c.name}`,
            isClient: true,
          })
        }
      />

      <SubscriptionPreviewDialog
        open={Boolean(previewTarget)}
        targetId={previewTarget?.id ?? null}
        targetName={previewTarget?.name || ""}
        isClient={Boolean(previewTarget?.isClient)}
        onClose={() => setPreviewTarget(null)}
      />

      <ConfirmDialog
        open={Boolean(confirmAction)}
        title={
          confirmAction?.kind === "del"
            ? "确认删除用户"
            : confirmAction?.kind === "rot-tok"
              ? "确认轮换聚合订阅 Token"
              : "确认轮换代理凭证"
        }
        description={
          confirmAction?.kind === "del"
            ? `确认删除用户「${confirmAction.user.name}」？其订阅链接和代理凭证将立即撤销（历史聚合统计将永久保留）。`
            : confirmAction?.kind === "rot-tok"
              ? `确认轮换用户「${confirmAction.user.name}」的订阅 Token？\n旧订阅链接将立即失效，已缓存的代理连接不受影响（不会重启内核）。`
              : `确认轮换用户「${confirmAction?.user.name || ""}」的代理凭证（VLESS UUID 与 Hysteria2 密码）？\n旧代理凭证将失效并重新应用内核配置，用户需刷新订阅。`
        }
        confirmLabel={confirmAction?.kind === "del" ? "删除用户" : "确认执行"}
        destructive={confirmAction?.kind === "del"}
        loading={actionLoading}
        onCancel={() => {
          if (!actionLoading) setConfirmAction(null);
        }}
        onConfirm={runConfirmedAction}
      />
    </>
  );
}
