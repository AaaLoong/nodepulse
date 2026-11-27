import { useEffect, useRef, useState, type ChangeEvent, type FormEvent } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useRequestGuard } from "@/hooks/useRequestGuard";
import { notifyError, notifySuccess } from "@/lib/clipboard";
import { fmtBytes } from "@/lib/format";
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
import { InfoBanner } from "@/components/shared/InfoBanner";
import {
  MAX_BACKUP_IMPORT_BYTES,
  backupFeatureApi,
  isSupportedBackupFilename,
} from "./backup-api";

export function BackupImportDialog({
  open,
  onClose,
}: {
  open: boolean;
  onClose: () => void;
}) {
  const queryClient = useQueryClient();
  const guard = useRequestGuard(open ? "open" : "closed");
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [rawText, setRawText] = useState("");
  const [fileName, setFileName] = useState("");
  const [fileBytes, setFileBytes] = useState(0);
  const [fileError, setFileError] = useState("");
  const [reading, setReading] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  const resetFileState = () => {
    setRawText("");
    setFileName("");
    setFileBytes(0);
    setFileError("");
    setReading(false);
    setSubmitting(false);
    if (fileInputRef.current) {
      fileInputRef.current.value = "";
    }
  };

  useEffect(() => {
    if (!open) {
      resetFileState();
    }
  }, [open]);

  const handleFile = async (e: ChangeEvent<HTMLInputElement>) => {
    guard.invalidate();
    setReading(false);
    const file = e.target.files?.[0];
    setRawText("");
    setFileError("");
    if (!file) {
      setFileName("");
      setFileBytes(0);
      return;
    }

    setFileName(file.name);
    setFileBytes(file.size);

    if (!isSupportedBackupFilename(file.name)) {
      setFileError("仅支持 .json 或 .npbak.json 格式的备份文件");
      return;
    }
    if (file.size === 0) {
      setFileError("导入文件内容不能为空");
      return;
    }
    if (file.size > MAX_BACKUP_IMPORT_BYTES) {
      setFileError(`备份文件超过 64 MiB 上限（当前 ${fmtBytes(file.size)}）`);
      return;
    }

    const ticket = guard.begin();
    setReading(true);
    try {
      const txt = await file.text();
      if (!guard.isValid(ticket)) return;
      const utf8Bytes = new Blob([txt]).size;
      if (!txt.trim() || utf8Bytes === 0) {
        setFileError("导入文件内容不能为空");
        return;
      }
      if (utf8Bytes > MAX_BACKUP_IMPORT_BYTES) {
        setFileError("编码后备份内容超过 64 MiB 上限");
        return;
      }
      try {
        const parsed: unknown = JSON.parse(txt);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          setFileError("备份文件内容必须为有效的 JSON 对象结构");
          return;
        }
      } catch {
        setFileError("文件不是有效的 JSON 格式，无法导入");
        return;
      }
      setRawText(txt);
    } catch (err) {
      if (guard.isValid(ticket)) {
        setFileError("读取本地文件失败，请重试");
        notifyError(err);
      }
    } finally {
      if (guard.isValid(ticket)) {
        setReading(false);
      }
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (submitting || reading) return;
    if (!rawText || fileError) {
      notifyError(fileError || "请先选择有效的 .json / .npbak.json 备份文件");
      return;
    }
    const ticket = guard.begin();
    setSubmitting(true);
    try {
      const res = await backupFeatureApi.importPackage(rawText);
      if (!guard.isValid(ticket)) return;
      notifySuccess(`外部备份导入并校验通过：${res.backup?.id || res.backup?.filename || "OK"}`);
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
          <DialogTitle>导入外部备份包</DialogTitle>
          <DialogDescription>
            支持 `.json` / `.npbak.json` 备份文件（上限 64 MiB，导入时自动校验格式版本与 SHA-256）。
          </DialogDescription>
        </DialogHeader>
        <form onSubmit={handleSubmit}>
          <DialogBody className="space-y-3">
            <div className="space-y-1.5">
              <Label htmlFor="backupImportFile">选择备份文件</Label>
              <Input
                ref={fileInputRef}
                id="backupImportFile"
                type="file"
                accept=".json,.npbak.json,application/json"
                disabled={submitting}
                onChange={(e) => void handleFile(e)}
                className="cursor-pointer py-1.5 text-xs"
              />
              {fileName && (
                <div className="text-[11px] text-muted-foreground">
                  已选文件：{fileName}（{fmtBytes(fileBytes)}）
                </div>
              )}
            </div>

            {reading && <InfoBanner tone="info">正在读取并校验本地 JSON 文件...</InfoBanner>}
            {fileError && <InfoBanner tone="err">{fileError}</InfoBanner>}
          </DialogBody>
          <DialogFooter>
            <Button type="button" variant="secondary" onClick={onClose} disabled={submitting}>
              取消
            </Button>
            <Button type="submit" disabled={submitting || reading || !rawText || !!fileError}>
              {submitting ? "导入并校验中..." : "上传并校验导入"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
