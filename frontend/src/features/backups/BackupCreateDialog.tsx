import { useEffect, useState, type FormEvent } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useRequestGuard } from "@/hooks/useRequestGuard";
import { notifyError, notifySuccess } from "@/lib/clipboard";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input, Label } from "@/components/ui/input";
import { backupFeatureApi } from "./backup-api";

export function BackupCreateDialog({
  open,
  onClose,
}: {
  open: boolean;
  onClose: () => void;
}) {
  const queryClient = useQueryClient();
  const guard = useRequestGuard(open ? "open" : "closed");
  const [includeStats, setIncludeStats] = useState(false);
  const [note, setNote] = useState("");
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!open) {
      setSubmitting(false);
      setNote("");
      setIncludeStats(false);
    }
  }, [open]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (submitting) return;
    const ticket = guard.begin();
    setSubmitting(true);
    try {
      const res = await backupFeatureApi.createManual(includeStats, note.trim());
      if (!guard.isValid(ticket)) return;
      const label = res.backup?.filename ? `：${res.backup.filename}` : "";
      notifySuccess(`手动备份已创建${label}`);
      void queryClient.invalidateQueries({ queryKey: ["backups"] });
      onClose();
    } catch (err) {
      if (guard.isValid(ticket)) {
        notifyError(err);
      }
    } finally {
      if (guard.isValid(ticket)) {
        setSubmitting(false);
      }
    }
  };

  return (
    <Dialog open={open} onOpenChange={(o) => !o && !submitting && onClose()}>
      <DialogContent size="sm">
        <DialogHeader>
          <DialogTitle>创建手动备份</DialogTitle>
          <DialogDescription>
            系统不做任何自动业务备份；按需手动打包当前数据库与核心配置快照。
          </DialogDescription>
        </DialogHeader>
        <form onSubmit={handleSubmit}>
          <DialogBody className="space-y-4">
            <div className="space-y-1.5">
              <Label htmlFor="backupNoteInput">备份备注（可选）</Label>
              <Input
                id="backupNoteInput"
                maxLength={256}
                value={note}
                onChange={(e) => setNote(e.target.value)}
                placeholder="例如：升级或变更规则前人工快照"
              />
            </div>

            <label className="flex cursor-pointer items-start gap-2.5 rounded-lg border border-border bg-secondary/20 p-3 text-xs leading-relaxed text-foreground">
              <input
                type="checkbox"
                checked={includeStats}
                onChange={(e) => setIncludeStats(e.target.checked)}
                className="mt-0.5 h-3.5 w-3.5 shrink-0 rounded border-border accent-foreground"
              />
              <span>
                包含历史流量统计表（不勾选则仅备份业务配置与用户，且恢复时保留目标机永久聚合统计）
              </span>
            </label>
          </DialogBody>
          <DialogFooter>
            <Button type="button" variant="secondary" onClick={onClose} disabled={submitting}>
              取消
            </Button>
            <Button type="submit" disabled={submitting}>
              {submitting ? "打包中..." : "立即创建手动备份"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
