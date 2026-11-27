import { useEffect, useRef, useState, type FormEvent } from "react";
import { useRequestGuard } from "@/hooks/useRequestGuard";
import { notifyError, notifySuccess } from "@/lib/clipboard";
import { expireToInputDate } from "@/lib/format";
import { notificationText } from "@/lib/notifications";
import { clientsApi } from "@/services/endpoints";
import type { ClientSummary, InboundItem } from "@/types/api";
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

export function ClientEditDialog({
  client,
  onClose,
  onSaved,
}: {
  client: ClientSummary | null;
  onClose: () => void;
  onSaved: () => Promise<void>;
}) {
  const guard = useRequestGuard(client ? `client-edit-${client.id}` : "closed");
  const [name, setName] = useState("");
  const [note, setNote] = useState("");
  const [expireDate, setExpireDate] = useState("");
  const [origExpireAt, setOrigExpireAt] = useState(0);
  const [origDateVal, setOrigDateVal] = useState("");
  const [vlessFlow, setVlessFlow] = useState("xtls-rprx-vision");
  const [err, setErr] = useState("");
  const [saving, setSaving] = useState(false);

  const clientRef = useRef(client);
  clientRef.current = client;
  const initIdRef = useRef<number | null>(null);

  useEffect(() => {
    const c = clientRef.current;
    if (!c) {
      initIdRef.current = null;
      setSaving(false);
      setErr("");
      return;
    }
    if (initIdRef.current === c.id) return;
    initIdRef.current = c.id;
    setErr("");
    setName(c.name || "");
    setNote(c.note || "");
    const expAt = c.expire_at || 0;
    const dVal = expireToInputDate(expAt);
    setExpireDate(dVal);
    setOrigExpireAt(expAt);
    setOrigDateVal(dVal);
    setVlessFlow(c.vless_flow || "");
  }, [client?.id]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!client) return;
    if (!name.trim()) {
      setErr("请输入客户端名称");
      return;
    }
    const payload: Record<string, unknown> = {
      version: client.version,
      name: name.trim(),
      note: note.trim(),
    };
    if (client.protocol === "vless-reality") {
      payload.vless_flow = vlessFlow;
    }
    if (expireDate !== origDateVal) {
      if (!expireDate) payload.expire_at = 0;
      else payload.expire_date = expireDate;
    } else {
      payload.expire_at = origExpireAt;
    }

    const ticket = guard.begin();
    setSaving(true);
    setErr("");
    try {
      await clientsApi.patch(client.id, payload);
      if (!guard.isValid(ticket)) return;
      notifySuccess("客户端信息已更新");
      await onSaved();
      if (guard.isValid(ticket)) {
        onClose();
      }
    } catch (error) {
      if (!guard.isValid(ticket)) return;
      setErr(
        error instanceof Error && error.message
          ? error.message
          : notificationText(error, "err")
      );
      notifyError(error);
    } finally {
      if (guard.isValid(ticket)) {
        setSaving(false);
      }
    }
  };

  return (
    <Dialog open={Boolean(client)} onOpenChange={(o) => !o && !saving && onClose()}>
      <DialogContent size="sm" overlayClassName="z-[55]" className="z-[60]">
        <DialogHeader>
          <DialogTitle>编辑客户端 — {client?.name}</DialogTitle>
        </DialogHeader>
        <form onSubmit={handleSubmit}>
          <DialogBody className="space-y-3">
            {err && (
              <div
                role="alert"
                className="rounded-md border border-[var(--status-err-border)] bg-[var(--status-err-bg)] px-3 py-2 text-xs text-[var(--status-err)]"
              >
                {err}
              </div>
            )}
            <div>
              <Label htmlFor="editCliName">客户端名称</Label>
              <Input
                id="editCliName"
                value={name}
                onChange={(e) => setName(e.target.value)}
                required
              />
            </div>
            <div>
              <Label htmlFor="editCliNote">备注</Label>
              <Input
                id="editCliNote"
                value={note}
                onChange={(e) => setNote(e.target.value)}
              />
            </div>
            <div>
              <Label htmlFor="editCliExpire">可选到期日期（留空永不单独到期）</Label>
              <Input
                id="editCliExpire"
                type="date"
                value={expireDate}
                onChange={(e) => setExpireDate(e.target.value)}
              />
            </div>
            {client?.protocol === "vless-reality" && (
              <div>
                <Label htmlFor="editCliFlow">VLESS Flow</Label>
                <Select
                  id="editCliFlow"
                  value={vlessFlow}
                  onChange={(e) => setVlessFlow(e.target.value)}
                >
                  <option value="xtls-rprx-vision">xtls-rprx-vision</option>
                  <option value="">无 (空)</option>
                </Select>
              </div>
            )}
          </DialogBody>
          <DialogFooter>
            <Button variant="secondary" type="button" onClick={onClose} disabled={saving}>
              取消
            </Button>
            <Button type="submit" disabled={saving}>
              {saving ? "保存中..." : "保存"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export function ClientInboundsDialog({
  client,
  inbounds,
  onClose,
  onSaved,
}: {
  client: ClientSummary | null;
  inbounds: InboundItem[];
  onClose: () => void;
  onSaved: () => Promise<void>;
}) {
  const guard = useRequestGuard(client ? `client-inbounds-${client.id}` : "closed");
  const [selected, setSelected] = useState<number[]>([]);
  const [err, setErr] = useState("");
  const [saving, setSaving] = useState(false);

  const clientRef = useRef(client);
  clientRef.current = client;
  const initIdRef = useRef<number | null>(null);

  useEffect(() => {
    const c = clientRef.current;
    if (!c) {
      initIdRef.current = null;
      setSaving(false);
      setErr("");
      return;
    }
    if (initIdRef.current === c.id) return;
    initIdRef.current = c.id;
    setErr("");
    setSelected(c.inbound_ids || []);
  }, [client?.id]);

  const sameProto = client ? inbounds.filter((ib) => ib.protocol === client.protocol) : [];

  const toggle = (id: number) => {
    setSelected((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const handleSave = async () => {
    if (!client) return;
    const ticket = guard.begin();
    setSaving(true);
    setErr("");
    try {
      await clientsApi.setInbounds(client.id, client.version, selected);
      if (!guard.isValid(ticket)) return;
      notifySuccess("客户端入站授权已更新");
      await onSaved();
      if (guard.isValid(ticket)) {
        onClose();
      }
    } catch (error) {
      if (!guard.isValid(ticket)) return;
      setErr(
        error instanceof Error && error.message
          ? error.message
          : notificationText(error, "err")
      );
      notifyError(error);
    } finally {
      if (guard.isValid(ticket)) {
        setSaving(false);
      }
    }
  };

  return (
    <Dialog open={Boolean(client)} onOpenChange={(o) => !o && !saving && onClose()}>
      <DialogContent size="sm" overlayClassName="z-[55]" className="z-[60]">
        <DialogHeader>
          <DialogTitle>入站授权 — {client?.name}</DialogTitle>
        </DialogHeader>
        <DialogBody className="space-y-3">
          {err && (
            <div
              role="alert"
              className="rounded-md border border-[var(--status-err-border)] bg-[var(--status-err-bg)] px-3 py-2 text-xs text-[var(--status-err)]"
            >
              {err}
            </div>
          )}
          <p className="text-xs text-muted-foreground">
            选择允许此客户端 ({client?.protocol}) 接入的同协议入站（取消全部将撤回节点发布）：
          </p>
          <div className="space-y-2 rounded-md border border-border bg-secondary/40 p-3">
            {sameProto.length ? (
              sameProto.map((ib) => (
                <label
                  key={ib.id}
                  className="flex cursor-pointer items-center justify-between gap-2 text-[13px]"
                >
                  <span className="inline-flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={selected.includes(ib.id)}
                      onChange={() => toggle(ib.id)}
                      className="h-4 w-4 rounded border-border accent-foreground"
                    />
                    <span className="font-medium">
                      {ib.remark}
                      {!ib.enabled && (
                        <span className="ml-1 text-xs text-muted-foreground">(已停用)</span>
                      )}
                    </span>
                  </span>
                  <span className="font-mono text-xs text-muted-foreground">
                    {ib.tag}:{ib.port}
                  </span>
                </label>
              ))
            ) : (
              <div className="text-xs text-muted-foreground">暂无匹配的同协议入站</div>
            )}
          </div>
        </DialogBody>
        <DialogFooter>
          <Button variant="secondary" type="button" onClick={onClose} disabled={saving}>
            取消
          </Button>
          <Button type="button" onClick={() => void handleSave()} disabled={saving}>
            {saving ? "保存中..." : "保存授权"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
