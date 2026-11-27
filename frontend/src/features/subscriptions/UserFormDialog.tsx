import { useEffect, useRef, useState, type FormEvent } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useMemorySecrets } from "@/hooks/useMemorySecrets";
import { useRequestGuard } from "@/hooks/useRequestGuard";
import { notifyError, notifySuccess } from "@/lib/clipboard";
import { expireToInputDate } from "@/lib/format";
import { notificationText } from "@/lib/notifications";
import { usersApi } from "@/services/endpoints";
import type { InboundItem, UserItem } from "@/types/api";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input, Label, Select } from "@/components/ui/input";

function sameIdSet(a: number[], b: number[]): boolean {
  if (a.length !== b.length) return false;
  const setB = new Set(b);
  return a.every((id) => setB.has(id));
}

export function UserFormDialog({
  open,
  user,
  inbounds,
  onClose,
}: {
  open: boolean;
  user: UserItem | null;
  inbounds: InboundItem[];
  onClose: () => void;
}) {
  const queryClient = useQueryClient();
  const { clearUserSecrets, clearClientSecrets } = useMemorySecrets();
  const guard = useRequestGuard(open ? `user-form-${user?.id ?? "new"}` : "closed");

  const [name, setName] = useState("");
  const [subToken, setSubToken] = useState("");
  const [quotaGb, setQuotaGb] = useState("0");
  const [expireDate, setExpireDate] = useState("");
  const [origExpireAt, setOrigExpireAt] = useState(0);
  const [origDateVal, setOrigDateVal] = useState("");
  const [vlessUuid, setVlessUuid] = useState("");
  const [vlessFlow, setVlessFlow] = useState("xtls-rprx-vision");
  const [hy2Password, setHy2Password] = useState("");
  const [note, setNote] = useState("");
  const [selectedInbounds, setSelectedInbounds] = useState<number[]>([]);
  const [autoReset, setAutoReset] = useState(false);
  const [resetDay, setResetDay] = useState(1);
  const [enabled, setEnabled] = useState(true);
  const [errorMsg, setErrorMsg] = useState("");
  const [saving, setSaving] = useState(false);

  const initKeyRef = useRef<string>("closed");
  const inboundsRef = useRef(inbounds);
  inboundsRef.current = inbounds;
  const userRef = useRef(user);
  userRef.current = user;

  useEffect(() => {
    const nextKey = open ? `open:${user?.id ?? "new"}` : "closed";
    if (!open) {
      initKeyRef.current = "closed";
      setSaving(false);
      setErrorMsg("");
      return;
    }
    if (initKeyRef.current === nextKey) return;
    initKeyRef.current = nextKey;

    const u = userRef.current;
    const ibs = inboundsRef.current;
    setErrorMsg("");
    const qGb =
      u && u.quota_bytes > 0
        ? (u.quota_bytes / 1024 ** 3).toFixed(2).replace(/\.00$/, "")
        : "0";
    const expAt = u ? u.expire_at || 0 : 0;
    const dVal = expireToInputDate(expAt);

    setName(u ? u.name : "");
    setSubToken("");
    setQuotaGb(qGb);
    setExpireDate(dVal);
    setOrigExpireAt(expAt);
    setOrigDateVal(dVal);
    setVlessUuid("");
    setVlessFlow(u ? u.vless_flow ?? "" : "xtls-rprx-vision");
    setHy2Password("");
    setNote(u ? u.note || "" : "");
    setSelectedInbounds(
      u ? u.inbound_ids || [] : ibs.filter((i) => i.enabled).map((i) => i.id)
    );
    setAutoReset(Boolean(u?.auto_reset_enabled));
    setResetDay(u?.reset_day || 1);
    setEnabled(u ? u.enabled : true);
  }, [open, user?.id]);

  const vlessClientCount = (user?.clients_summary || []).filter(
    (c) => c.protocol === "vless-reality"
  ).length;
  const hy2ClientCount = (user?.clients_summary || []).filter(
    (c) => c.protocol === "hysteria2"
  ).length;
  const hasMultiSameProtoClients = Boolean(user && (vlessClientCount > 1 || hy2ClientCount > 1));

  const toggleInbound = (id: number) => {
    setSelectedInbounds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg("");
    const trimmedName = name.trim();
    if (!trimmedName) {
      setErrorMsg("请输入用户名");
      return;
    }

    const gb = Math.max(0, Number(quotaGb) || 0);
    const payload: Record<string, unknown> = {
      name: trimmedName,
      sub_token: subToken.trim() || null,
      vless_uuid: vlessUuid.trim() || null,
      vless_flow: vlessFlow,
      hy2_password: hy2Password.trim() || null,
      enabled,
      quota_bytes: Math.round(gb * 1024 ** 3),
      note: note.trim(),
      auto_reset_enabled: autoReset,
      reset_day: Math.max(1, Math.min(31, Number(resetDay) || 1)),
    };

    if (user) {
      payload.version = user.version;
      // If user has >1 clients of same protocol and inbound grants weren't changed, omit inbound_ids
      // so quota/expiry/note edits don't collide with AMBIGUOUS_MULTI_CLIENT_USER.
      if (!hasMultiSameProtoClients || !sameIdSet(selectedInbounds, user.inbound_ids || [])) {
        payload.inbound_ids = selectedInbounds;
      }
    } else {
      payload.inbound_ids = selectedInbounds;
    }

    // SPEC USR-04 (F13): Preserve exact original timestamp if date field was not modified!
    if (user && expireDate === origDateVal) {
      payload.expire_at = origExpireAt;
    } else if (!expireDate) {
      payload.expire_at = 0;
    } else {
      payload.expire_date = expireDate;
    }

    const ticket = guard.begin();
    setSaving(true);
    try {
      const res = user
        ? await usersApi.update(user.id, payload)
        : await usersApi.create(payload);
      if (user) {
        clearUserSecrets(user.id);
        if (
          vlessUuid.trim() ||
          hy2Password.trim() ||
          vlessFlow !== (user.vless_flow ?? "")
        ) {
          for (const c of user.clients_summary || []) {
            if (c.is_default) clearClientSecrets(c.id);
          }
        }
      }
      if (!guard.isValid(ticket)) return;
      notifySuccess(res.message || "用户配置已保存");
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["users"] }),
        queryClient.invalidateQueries({ queryKey: ["overview"] }),
        ...(user ? [queryClient.invalidateQueries({ queryKey: ["user-clients", user.id] })] : []),
      ]);
      if (guard.isValid(ticket)) {
        onClose();
      }
    } catch (err) {
      if (!guard.isValid(ticket)) return;
      const msg = err instanceof Error && err.message ? err.message : notificationText(err, "err");
      setErrorMsg(msg);
      notifyError(err);
    } finally {
      if (guard.isValid(ticket)) {
        setSaving(false);
      }
    }
  };

  const keepHint = user ? "留空保持原值不变（查看请先密码再认证揭示）" : "";

  return (
    <Dialog open={open} onOpenChange={(o) => !o && !saving && onClose()}>
      <DialogContent size="md">
        <DialogHeader>
          <DialogTitle>{user ? `编辑用户 — ${user.name}` : "新建订阅用户"}</DialogTitle>
        </DialogHeader>
        <form onSubmit={handleSubmit}>
          <DialogBody className="space-y-3.5">
            {errorMsg && (
              <div
                role="alert"
                className="rounded-md border border-[var(--status-err-border)] bg-[var(--status-err-bg)] px-3 py-2 text-xs text-[var(--status-err)]"
              >
                {errorMsg}
              </div>
            )}

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <Label htmlFor="uName">用户名 (显示名称)</Label>
                <Input
                  id="uName"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  required
                />
              </div>
              <div>
                <Label htmlFor="uToken">
                  订阅 Token（{user ? "留空保持原值不变" : "留空自动生成 ≥128-bit"}）
                </Label>
                <Input
                  id="uToken"
                  className="font-mono"
                  value={subToken}
                  onChange={(e) => setSubToken(e.target.value)}
                  placeholder={keepHint || "留空自动生成"}
                />
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <Label htmlFor="uQuotaGb">总流量配额 (GiB，0=不限)</Label>
                <Input
                  id="uQuotaGb"
                  type="number"
                  step="0.1"
                  min={0}
                  value={quotaGb}
                  onChange={(e) => setQuotaGb(e.target.value)}
                />
              </div>
              <div>
                <Label htmlFor="uExpire">到期日期（北京时间，选择当日则次日 00:00 截止）</Label>
                <Input
                  id="uExpire"
                  type="date"
                  value={expireDate}
                  onChange={(e) => setExpireDate(e.target.value)}
                />
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <Label htmlFor="uUuid">
                  VLESS UUID（{user ? "留空保持原值不变" : "留空自动生成"}）
                </Label>
                <Input
                  id="uUuid"
                  className="font-mono"
                  value={vlessUuid}
                  onChange={(e) => setVlessUuid(e.target.value)}
                  placeholder={keepHint || "留空自动生成"}
                />
              </div>
              <div>
                <Label htmlFor="uFlow">VLESS Flow</Label>
                <Select
                  id="uFlow"
                  value={vlessFlow}
                  onChange={(e) => setVlessFlow(e.target.value)}
                >
                  <option value="xtls-rprx-vision">xtls-rprx-vision</option>
                  <option value="">无 (空)</option>
                </Select>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <Label htmlFor="uHy2Pass">
                  Hysteria2 密码（{user ? "留空保持原值不变" : "留空自动生成"}）
                </Label>
                <Input
                  id="uHy2Pass"
                  className="font-mono"
                  value={hy2Password}
                  onChange={(e) => setHy2Password(e.target.value)}
                  placeholder={keepHint || "留空自动生成"}
                />
              </div>
              <div>
                <Label htmlFor="uNote">备注</Label>
                <Input
                  id="uNote"
                  value={note}
                  onChange={(e) => setNote(e.target.value)}
                />
              </div>
            </div>

            <div>
              <Label>授权入站（可分别勾选 VLESS / Hysteria2）</Label>
              <div className="flex flex-wrap gap-3 rounded-md border border-border bg-secondary/40 p-2.5">
                {inbounds.length ? (
                  inbounds.map((ib) => (
                    <label
                      key={ib.id}
                      className="inline-flex cursor-pointer items-center gap-1.5 text-[12.5px] text-foreground"
                    >
                      <input
                        type="checkbox"
                        checked={selectedInbounds.includes(ib.id)}
                        onChange={() => toggleInbound(ib.id)}
                        className="h-3.5 w-3.5 rounded border-border accent-foreground"
                      />
                      <span>
                        {ib.remark} ({ib.protocol})
                      </span>
                    </label>
                  ))
                ) : (
                  <span className="text-xs text-muted-foreground">暂无入站</span>
                )}
              </div>
              {hasMultiSameProtoClients && (
                <p className="mt-1 text-[11.5px] text-muted-foreground">
                  该用户存在多个同协议独立客户端；未改动入站勾选时可直接保存配额与期限，如需调整各设备入站授权请使用「管理客户端 → 入站授权」。
                </p>
              )}
            </div>

            <div className="grid grid-cols-1 items-center gap-3 sm:grid-cols-2">
              <label className="inline-flex cursor-pointer items-center gap-2 text-[13px] font-medium">
                <input
                  type="checkbox"
                  checked={autoReset}
                  onChange={(e) => setAutoReset(e.target.checked)}
                  className="h-4 w-4 rounded border-border accent-foreground"
                />
                <span>按月自动重置流量（默认关闭）</span>
              </label>
              <div>
                <Label htmlFor="uResetDay">每月重置日 (1-31，短月取月末)</Label>
                <Input
                  id="uResetDay"
                  type="number"
                  min={1}
                  max={31}
                  value={resetDay}
                  onChange={(e) => setResetDay(Number(e.target.value))}
                />
              </div>
            </div>

            <label className="inline-flex cursor-pointer items-center gap-2 text-[13px] font-medium">
              <input
                type="checkbox"
                checked={enabled}
                onChange={(e) => setEnabled(e.target.checked)}
                className="h-4 w-4 rounded border-border accent-foreground"
              />
              <span>启用此用户</span>
            </label>
          </DialogBody>
          <DialogFooter>
            <Button variant="secondary" type="button" onClick={onClose} disabled={saving}>
              取消
            </Button>
            <Button type="submit" disabled={saving}>
              {saving ? "保存中..." : "保存并应用"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
