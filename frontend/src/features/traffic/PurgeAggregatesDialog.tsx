import { useEffect, useState, type FormEvent } from "react";
import { useAuthSession } from "@/hooks/useAuthSession";
import { useReauth } from "@/hooks/useReauth";
import { notifyError, notifySuccess } from "@/lib/clipboard";
import { newIdemKey } from "@/lib/crypto";
import { statsApi } from "@/services/endpoints";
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
import { InfoBanner } from "@/components/shared/InfoBanner";
import { PURGE_CONFIRM_PHRASE, validateManualPurgeInput } from "./trafficUtils";

export function PurgeAggregatesDialog({
  open,
  onClose,
  onPurged,
}: {
  open: boolean;
  onClose: () => void;
  onPurged: () => void;
}) {
  const { authenticated, sessionEpoch, getSessionEpoch } = useAuthSession();
  const { requestReauthToken } = useReauth();

  const [granularity, setGranularity] = useState("day");
  const [userId, setUserId] = useState("");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [reason, setReason] = useState("");
  const [confirm, setConfirm] = useState("");
  const [validationError, setValidationError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const resetForm = () => {
    setGranularity("day");
    setUserId("");
    setFrom("");
    setTo("");
    setReason("");
    setConfirm("");
    setValidationError("");
    setSubmitting(false);
  };

  useEffect(() => {
    if (!open || !authenticated) {
      resetForm();
    }
  }, [open, authenticated, sessionEpoch]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setValidationError("");
    const check = validateManualPurgeInput({
      confirm,
      from,
      to,
      userIdRaw: userId,
    });
    if (!check.ok) {
      setValidationError(check.error);
      return;
    }

    const payload = {
      confirm: confirm.trim(),
      granularity,
      from: from.trim(),
      to: to.trim(),
      user_id: check.userId,
      reason: reason.trim(),
    };
    const idem = newIdemKey("purge-agg");
    const startEpoch = getSessionEpoch();
    const tok = await requestReauthToken({
      title: "手动清理永久聚合统计",
      detail: "此操作将不可逆删除指定范围的永久聚合统计，需要密码再认证。",
      action: "purge_permanent_aggregates",
      objectId: "aggregates",
      requestBody: payload,
      idempotencyKey: idem,
    });
    if (!tok || getSessionEpoch() !== startEpoch) return;

    setSubmitting(true);
    try {
      const res = await statsApi.manualPurge(payload, idem, tok);
      if (getSessionEpoch() !== startEpoch) return;
      notifySuccess(
        `已手动清理：日表 ${res.deleted_daily_rows || 0} 行，月表 ${res.deleted_monthly_rows || 0} 行`
      );
      onPurged();
      onClose();
    } catch (err) {
      if (getSessionEpoch() === startEpoch) notifyError(err);
    } finally {
      if (getSessionEpoch() === startEpoch) setSubmitting(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={(o) => !o && !submitting && onClose()}>
      <DialogContent size="md">
        <DialogHeader>
          <DialogTitle>显式手动清理永久聚合统计</DialogTitle>
        </DialogHeader>
        <form onSubmit={handleSubmit}>
          <DialogBody className="space-y-3">
            <InfoBanner tone="warn">
              永久聚合统计默认永久保留，绝不会自动清理。此操作将不可逆删除指定起止范围内的聚合统计行。
            </InfoBanner>
            {validationError && <InfoBanner tone="err">{validationError}</InfoBanner>}
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <Label htmlFor="purgeGran">粒度</Label>
                <Select
                  id="purgeGran"
                  value={granularity}
                  onChange={(e) => setGranularity(e.target.value)}
                >
                  <option value="day">仅按日 (day)</option>
                  <option value="month">仅按月 (month)</option>
                  <option value="both">日 + 月 (both)</option>
                </Select>
              </div>
              <div>
                <Label htmlFor="purgeUserId">指定用户 ID（留空表示全部）</Label>
                <Input
                  id="purgeUserId"
                  className="font-mono"
                  value={userId}
                  onChange={(e) => setUserId(e.target.value)}
                  placeholder="可选数字 ID"
                />
              </div>
            </div>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <Label htmlFor="purgeFrom">起始周期 (如 2025-01-01 或 2025-01)</Label>
                <Input
                  id="purgeFrom"
                  className="font-mono"
                  value={from}
                  onChange={(e) => setFrom(e.target.value)}
                  required
                />
              </div>
              <div>
                <Label htmlFor="purgeTo">截止周期</Label>
                <Input
                  id="purgeTo"
                  className="font-mono"
                  value={to}
                  onChange={(e) => setTo(e.target.value)}
                  required
                />
              </div>
            </div>
            <div>
              <Label htmlFor="purgeReason">清理原因</Label>
              <Input
                id="purgeReason"
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                placeholder="例如：手工归档后释放空间"
              />
            </div>
            <div>
              <Label htmlFor="purgeConfirm">
                请输入确认口令 <span className="font-mono">{PURGE_CONFIRM_PHRASE}</span>
              </Label>
              <Input
                id="purgeConfirm"
                className="font-mono"
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
                placeholder={PURGE_CONFIRM_PHRASE}
                required
              />
            </div>
          </DialogBody>
          <DialogFooter>
            <Button variant="secondary" type="button" onClick={onClose} disabled={submitting}>
              取消
            </Button>
            <Button variant="destructive" type="submit" disabled={submitting}>
              {submitting ? "清理中..." : "确认删除指定范围"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
