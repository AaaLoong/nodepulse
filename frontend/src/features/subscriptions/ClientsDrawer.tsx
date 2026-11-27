import { useCallback, useEffect, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Copy, Eye, EyeOff, KeyRound, Plus, QrCode, RefreshCw, Shield, Trash2 } from "lucide-react";
import { useAuthSession } from "@/hooks/useAuthSession";
import { useMemorySecrets } from "@/hooks/useMemorySecrets";
import { useReauth } from "@/hooks/useReauth";
import { useRequestGuard, type RequestGuardTicket } from "@/hooks/useRequestGuard";
import { copyText, notifyError, notifySuccess } from "@/lib/clipboard";
import { fmtBytes, fmtDate } from "@/lib/format";
import { notificationText } from "@/lib/notifications";
import { clientsApi } from "@/services/endpoints";
import type { ClientSummary, InboundItem, UserItem } from "@/types/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input, Label, Select } from "@/components/ui/input";
import { Sheet, SheetBody, SheetContent, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { ConfirmDialog } from "@/components/shared/ConfirmDialog";
import { EmptyState, ErrorState, TableLoadingSkeleton } from "@/components/shared/EmptyState";
import { InfoBanner } from "@/components/shared/InfoBanner";
import { ProtocolBadge } from "@/components/shared/ProtocolBadge";
import { ClientEditDialog, ClientInboundsDialog } from "./ClientFormDialogs";
import { OnlineConnsBadge } from "./OnlineConnsBadge";

const CLIENT_URL_LABELS: Array<["universal" | "clash" | "qx" | "raw", string]> = [
  ["universal", "独立通用订阅"],
  ["clash", "Clash / Mihomo"],
  ["qx", "Quantumult X"],
  ["raw", "Shadowrocket / Raw"],
];

export function ClientsDrawer({
  user,
  inbounds,
  onClose,
  onShowQr,
  onPreviewClient,
}: {
  user: UserItem | null;
  inbounds: InboundItem[];
  onClose: () => void;
  onShowQr: (title: string, uri: string) => void;
  onPreviewClient: (client: ClientSummary) => void;
}) {
  const queryClient = useQueryClient();
  const { authenticated, sessionEpoch } = useAuthSession();
  const {
    clientSecrets,
    beginClientReveal,
    isClientRevealValid,
    setClientSecrets,
    clearClientSecrets,
  } = useMemorySecrets();
  const { requestReauthToken } = useReauth();

  const drawerScopeKey = user ? `user-${user.id}` : "closed";
  const drawerGuard = useRequestGuard(drawerScopeKey);
  const actionGuard = useRequestGuard(drawerScopeKey);
  const drawerTicketRef = useRef<RequestGuardTicket | null>(null);

  useEffect(() => {
    if (!authenticated || !user) {
      drawerGuard.invalidate();
      drawerTicketRef.current = null;
      return;
    }
    drawerTicketRef.current = drawerGuard.begin(drawerScopeKey);
  }, [authenticated, drawerGuard, drawerScopeKey, sessionEpoch, user]);

  const [showCreate, setShowCreate] = useState(false);
  const [newName, setNewName] = useState("");
  const [newProto, setNewProto] = useState("vless-reality");
  const [newExpire, setNewExpire] = useState("");
  const [newNote, setNewNote] = useState("");
  const [newIbIds, setNewIbIds] = useState<number[]>([]);
  const [createErr, setCreateErr] = useState("");
  const [creating, setCreating] = useState(false);
  const [togglingId, setTogglingId] = useState<number | null>(null);

  const [editTarget, setEditTarget] = useState<ClientSummary | null>(null);
  const [inboundsTarget, setInboundsTarget] = useState<ClientSummary | null>(null);
  const [confirmAction, setConfirmAction] = useState<{
    kind: "rot-cred" | "rot-tok" | "del";
    client: ClientSummary;
  } | null>(null);
  const [actionLoading, setActionLoading] = useState(false);

  const userId = user?.id ?? null;
  const inboundsRef = useRef(inbounds);
  inboundsRef.current = inbounds;

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ["user-clients", userId],
    queryFn: () => clientsApi.listForUser(userId!),
    enabled: Boolean(userId) && authenticated,
  });

  useEffect(() => {
    setShowCreate(false);
    setCreateErr("");
    setNewName("");
    setNewNote("");
    setNewExpire("");
    setNewProto("vless-reality");
    setEditTarget(null);
    setInboundsTarget(null);
    setConfirmAction(null);
    setCreating(false);
    setActionLoading(false);
    setTogglingId(null);
    if (!userId) {
      setNewIbIds([]);
      return;
    }
    setNewIbIds(
      inboundsRef.current
        .filter((ib) => ib.protocol === "vless-reality" && ib.enabled)
        .map((ib) => ib.id)
    );
  }, [userId]);

  const handleProtoChange = (nextProto: string) => {
    setNewProto(nextProto);
    setNewIbIds(
      inbounds.filter((ib) => ib.protocol === nextProto && ib.enabled).map((ib) => ib.id)
    );
  };

  const refreshBoth = useCallback(async () => {
    await Promise.all([
      refetch(),
      queryClient.invalidateQueries({ queryKey: ["users"] }),
    ]);
  }, [queryClient, refetch]);

  const handleCreate = async () => {
    if (!user) return;
    if (!newName.trim()) {
      setCreateErr("请输入客户端名称");
      return;
    }
    const ticket = actionGuard.begin();
    setCreating(true);
    setCreateErr("");
    try {
      const payload: Record<string, unknown> = {
        name: newName.trim(),
        protocol: newProto,
        inbound_ids: newIbIds,
        note: newNote.trim(),
      };
      if (newExpire) payload.expire_date = newExpire;
      await clientsApi.create(user.id, payload);
      if (!actionGuard.isValid(ticket)) return;
      notifySuccess("独立客户端已创建并同步");
      setNewName("");
      setNewNote("");
      setNewExpire("");
      setNewIbIds(
        inboundsRef.current
          .filter((ib) => ib.protocol === newProto && ib.enabled)
          .map((ib) => ib.id)
      );
      setShowCreate(false);
      await refreshBoth();
    } catch (err) {
      if (!actionGuard.isValid(ticket)) return;
      setCreateErr(
        err instanceof Error && err.message ? err.message : notificationText(err, "err")
      );
    } finally {
      if (actionGuard.isValid(ticket)) {
        setCreating(false);
      }
    }
  };

  const handleReveal = async (c: ClientSummary) => {
    const drawerTicket = drawerTicketRef.current;
    if (!drawerTicket || !drawerGuard.isValid(drawerTicket)) return;
    const secretTicket = beginClientReveal(c.id);

    const tok = await requestReauthToken({
      title: `揭示客户端独立订阅 — ${c.name}`,
      detail: "需要密码再认证以一次性揭示该独立客户端的专属订阅链接与协议凭证。",
      action: "reveal_client_secrets",
      objectId: String(c.id),
      requestBody: {},
      idempotencyKey: "",
    });
    if (
      !tok ||
      !drawerGuard.isValid(drawerTicket) ||
      !isClientRevealValid(c.id, secretTicket)
    ) {
      return;
    }
    try {
      const rev = await clientsApi.revealSecrets(c.id, tok);
      if (!drawerGuard.isValid(drawerTicket) || !isClientRevealValid(c.id, secretTicket)) {
        return;
      }
      setClientSecrets(c.id, rev, secretTicket.secretsEpoch, secretTicket.generation);
      notifySuccess("已揭示客户端独立订阅链接");
    } catch (err) {
      if (drawerGuard.isValid(drawerTicket) && isClientRevealValid(c.id, secretTicket)) {
        notifyError(err);
      }
    }
  };

  const handleToggle = async (c: ClientSummary) => {
    const ticket = actionGuard.begin();
    setTogglingId(c.id);
    try {
      await clientsApi.patch(c.id, { version: c.version, enabled: !c.enabled });
      if (!actionGuard.isValid(ticket)) return;
      notifySuccess(c.enabled ? "客户端已停用" : "客户端已启用");
      await refreshBoth();
    } catch (err) {
      if (actionGuard.isValid(ticket)) {
        notifyError(err);
      }
    } finally {
      if (actionGuard.isValid(ticket)) {
        setTogglingId(null);
      }
    }
  };

  const runConfirmedAction = async () => {
    if (!confirmAction) return;
    const { kind, client } = confirmAction;
    const ticket = actionGuard.begin();
    setActionLoading(true);
    try {
      if (kind === "rot-cred") {
        const res = await clientsApi.rotateCredentials(client.id, client.version);
        clearClientSecrets(client.id);
        if (!actionGuard.isValid(ticket)) return;
        notifySuccess(`凭证已轮换至版本 ${res.cred_version || "?"}`);
        await refreshBoth();
      } else if (kind === "rot-tok") {
        await clientsApi.rotateToken(client.id, client.version);
        clearClientSecrets(client.id);
        if (!actionGuard.isValid(ticket)) return;
        notifySuccess("客户端独立订阅令牌已轮换");
        await refreshBoth();
      } else {
        await clientsApi.remove(client.id);
        clearClientSecrets(client.id);
        if (!actionGuard.isValid(ticket)) return;
        notifySuccess("客户端已删除");
        await refreshBoth();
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

  const clients = data?.clients || [];
  const matchingInbounds = inbounds.filter((ib) => ib.protocol === newProto);

  return (
    <>
      <Sheet open={Boolean(user)} onOpenChange={(o) => !o && onClose()}>
        <SheetContent side="right">
          <SheetHeader>
            <SheetTitle>管理独立客户端 — {user?.name}</SheetTitle>
          </SheetHeader>
          <SheetBody className="space-y-4">
            <InfoBanner
              tone="info"
              action={
                <Button size="sm" onClick={() => setShowCreate((v) => !v)}>
                  <Plus className="h-3.5 w-3.5" />
                  新增客户端
                </Button>
              }
            >
              每个独立客户端拥有专属协议凭证、同协议入站授权与<b>客户端独立订阅 Token</b>
              （仅包含该客户端节点，不会泄露同用户其他客户端凭证）。所有客户端共享父用户配额。
            </InfoBanner>

            {showCreate && (
              <Card className="space-y-3 bg-secondary/40 p-4">
                <div className="text-sm font-semibold">新建独立客户端</div>
                {createErr && (
                  <div
                    role="alert"
                    className="rounded-md border border-[var(--status-err-border)] bg-[var(--status-err-bg)] px-3 py-2 text-xs text-[var(--status-err)]"
                  >
                    {createErr}
                  </div>
                )}
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <Label htmlFor="cliNewName">客户端名称 / 设备标签</Label>
                    <Input
                      id="cliNewName"
                      value={newName}
                      onChange={(e) => setNewName(e.target.value)}
                      placeholder="例如：MacBook-VLESS"
                    />
                  </div>
                  <div>
                    <Label htmlFor="cliNewProto">协议（创建后不可更改）</Label>
                    <Select
                      id="cliNewProto"
                      value={newProto}
                      onChange={(e) => handleProtoChange(e.target.value)}
                    >
                      <option value="vless-reality">VLESS + Reality</option>
                      <option value="hysteria2">Hysteria2</option>
                    </Select>
                  </div>
                </div>
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <Label htmlFor="cliNewExpire">可选到期日期（仅可收紧父用户期限）</Label>
                    <Input
                      id="cliNewExpire"
                      type="date"
                      value={newExpire}
                      onChange={(e) => setNewExpire(e.target.value)}
                    />
                  </div>
                  <div>
                    <Label htmlFor="cliNewNote">备注</Label>
                    <Input
                      id="cliNewNote"
                      value={newNote}
                      onChange={(e) => setNewNote(e.target.value)}
                      placeholder="可选描述"
                    />
                  </div>
                </div>
                <div>
                  <Label>授权同协议入站</Label>
                  <div className="flex flex-wrap gap-3 rounded-md border border-border bg-card p-2.5">
                    {matchingInbounds.length ? (
                      matchingInbounds.map((ib) => (
                        <label
                          key={ib.id}
                          className="inline-flex cursor-pointer items-center gap-1.5 text-xs"
                        >
                          <input
                            type="checkbox"
                            checked={newIbIds.includes(ib.id)}
                            onChange={() =>
                              setNewIbIds((prev) =>
                                prev.includes(ib.id)
                                  ? prev.filter((x) => x !== ib.id)
                                  : [...prev, ib.id]
                              )
                            }
                            className="h-3.5 w-3.5 rounded border-border accent-foreground"
                          />
                          <span>
                            {ib.remark} ({ib.tag}:{ib.port})
                            {!ib.enabled ? " [已停用]" : ""}
                          </span>
                        </label>
                      ))
                    ) : (
                      <span className="text-xs text-muted-foreground">
                        暂无 {newProto} 入站（客户端可先保存，稍后授权入站）
                      </span>
                    )}
                  </div>
                </div>
                <div className="flex justify-end gap-2">
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => setShowCreate(false)}
                    disabled={creating}
                  >
                    取消
                  </Button>
                  <Button size="sm" onClick={() => void handleCreate()} disabled={creating}>
                    {creating ? "创建中..." : "创建并应用"}
                  </Button>
                </div>
              </Card>
            )}

            {error ? (
              <ErrorState error={error} onRetry={() => void refetch()} />
            ) : isLoading ? (
              <TableLoadingSkeleton rows={3} />
            ) : clients.length === 0 ? (
              <EmptyState
                title="该用户暂无独立客户端"
                description="点击上方「新增客户端」为设备签发独立凭证"
              />
            ) : (
              <div className="space-y-3">
                {clients.map((c) => {
                  const rev = clientSecrets[c.id];
                  const ibNames = (c.inbound_ids || []).map((iid) => {
                    const hit = inbounds.find((x) => x.id === iid);
                    return hit ? hit.remark : `#${iid}`;
                  });
                  const used = c.used_bytes ?? (c.up_bytes || 0) + (c.down_bytes || 0);

                  return (
                    <Card key={c.id} className="space-y-2.5 bg-secondary/30 p-3.5">
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div className="min-w-0 space-y-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-semibold text-foreground">{c.name}</span>
                            <ProtocolBadge protocol={c.protocol} />
                            {c.active ? (
                              <Badge variant="ok">有效</Badge>
                            ) : c.enabled ? (
                              <Badge variant="warn">受限/到期</Badge>
                            ) : (
                              <Badge variant="neutral">已停用</Badge>
                            )}
                            <OnlineConnsBadge
                              onlineConns={c.online_conns}
                              unavailableReason={c.online_conns_unavailable_reason}
                              labelPrefix="在线"
                            />
                          </div>
                          <div className="font-mono text-[11.5px] tabular-nums text-muted-foreground">
                            ID #{c.id} · v{c.version} · cred v{c.cred_version} · Token{" "}
                            {c.sub_token_preview || "****"} · 周期用量 {fmtBytes(used)} · 到期{" "}
                            {fmtDate(c.expire_at)}
                          </div>
                          <div className="text-xs text-muted-foreground">
                            已授权入站：
                            {ibNames.length ? (
                              <span className="text-foreground">{ibNames.join("、")}</span>
                            ) : (
                              <span className="text-[var(--status-warn)]">
                                未授权任何入站（不发布节点）
                              </span>
                            )}
                            {c.note ? ` · 备注: ${c.note}` : ""}
                          </div>
                        </div>
                      </div>

                      <div className="flex flex-wrap gap-1.5">
                        <Button size="sm" onClick={() => void handleReveal(c)}>
                          <Eye className="h-3 w-3" />
                          揭示独立订阅
                        </Button>
                        <Button
                          size="sm"
                          variant="secondary"
                          disabled={togglingId === c.id}
                          onClick={() => void handleToggle(c)}
                        >
                          {togglingId === c.id ? "处理中..." : c.enabled ? "停用" : "启用"}
                        </Button>
                        <Button size="sm" variant="secondary" onClick={() => setInboundsTarget(c)}>
                          入站授权
                        </Button>
                        <Button size="sm" variant="secondary" onClick={() => setEditTarget(c)}>
                          编辑
                        </Button>
                        <Button
                          size="sm"
                          variant="secondary"
                          onClick={() => setConfirmAction({ kind: "rot-cred", client: c })}
                        >
                          <KeyRound className="h-3 w-3" />
                          轮换凭证
                        </Button>
                        <Button
                          size="sm"
                          variant="secondary"
                          onClick={() => setConfirmAction({ kind: "rot-tok", client: c })}
                        >
                          <RefreshCw className="h-3 w-3" />
                          轮换Token
                        </Button>
                        <Button size="sm" variant="secondary" onClick={() => onPreviewClient(c)}>
                          预览
                        </Button>
                        <Button
                          size="sm"
                          variant="destructive"
                          onClick={() => setConfirmAction({ kind: "del", client: c })}
                        >
                          <Trash2 className="h-3 w-3" />
                          删除
                        </Button>
                      </div>

                      {rev && (
                        <div className="space-y-2 rounded-md border border-border bg-card p-3">
                          <div className="flex items-center justify-between text-xs font-medium text-[var(--status-ok)]">
                            <span className="inline-flex items-center gap-1.5">
                              <Shield className="h-3.5 w-3.5" />
                              客户端独立订阅（作用域：仅此客户端 #{c.id}）
                            </span>
                            <button
                              type="button"
                              onClick={() => clearClientSecrets(c.id)}
                              className="inline-flex cursor-pointer items-center gap-1 text-muted-foreground hover:text-foreground"
                            >
                              <EyeOff className="h-3 w-3" />
                              隐藏
                            </button>
                          </div>
                          <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                            {CLIENT_URL_LABELS.map(([k, lbl]) => (
                              <button
                                key={k}
                                type="button"
                                onClick={() =>
                                  void copyText(rev.urls[k] || "", "已复制客户端独立订阅链接")
                                }
                                className="flex cursor-pointer items-center justify-between rounded-md border border-border bg-secondary/50 px-2.5 py-1.5 text-xs font-medium hover:border-foreground/30 hover:bg-secondary"
                              >
                                <span>{lbl}</span>
                                <span className="inline-flex items-center gap-1 text-muted-foreground">
                                  <Copy className="h-3 w-3" />
                                  复制
                                </span>
                              </button>
                            ))}
                          </div>
                          <div className="break-all font-mono text-[11.5px] text-muted-foreground">
                            {c.protocol === "vless-reality"
                              ? `UUID: ${rev.vless_uuid || "-"}`
                              : `HY2 Auth: ${c.core_identity}:${rev.hy2_password || "-"}`}
                          </div>
                          <div className="flex flex-wrap gap-1.5">
                            {(rev.nodes || []).map((n, idx) => (
                              <Button
                                key={`${n.inbound_id ?? idx}-${n.name}`}
                                size="sm"
                                variant="secondary"
                                onClick={() => void copyText(n.uri, `已复制客户端节点 ${n.name}`)}
                              >
                                复制节点 {n.name}
                              </Button>
                            ))}
                            <Button
                              size="sm"
                              variant="secondary"
                              onClick={() =>
                                onShowQr(`${c.name} — 客户端独立订阅二维码`, rev.urls.universal)
                              }
                            >
                              <QrCode className="h-3 w-3" />
                              独立二维码
                            </Button>
                          </div>
                        </div>
                      )}
                    </Card>
                  );
                })}
              </div>
            )}
          </SheetBody>
        </SheetContent>
      </Sheet>

      <ClientEditDialog
        client={editTarget}
        onClose={() => setEditTarget(null)}
        onSaved={refreshBoth}
      />

      <ClientInboundsDialog
        client={inboundsTarget}
        inbounds={inbounds}
        onClose={() => setInboundsTarget(null)}
        onSaved={refreshBoth}
      />

      <ConfirmDialog
        open={Boolean(confirmAction)}
        title={
          confirmAction?.kind === "rot-cred"
            ? "确认轮换客户端协议凭证"
            : confirmAction?.kind === "rot-tok"
              ? "确认轮换客户端独立订阅 Token"
              : "确认删除客户端"
        }
        description={
          confirmAction?.kind === "rot-cred"
            ? `确认轮换客户端「${confirmAction.client.name}」的协议凭证？旧连接将被撤销，其他客户端不受影响。`
            : confirmAction?.kind === "rot-tok"
              ? `确认轮换客户端「${confirmAction.client.name}」的独立订阅 Token？（不重启核心，其他客户端 Token 不变）`
              : `确认删除客户端「${confirmAction?.client.name || ""}」？其凭证与独立订阅将立即撤销（历史账本按墓碑 ID 永久保留）。`
        }
        confirmLabel={confirmAction?.kind === "del" ? "删除客户端" : "确认执行"}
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
