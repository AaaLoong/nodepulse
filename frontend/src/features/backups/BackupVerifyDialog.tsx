import { Copy } from "lucide-react";
import { copyText } from "@/lib/clipboard";
import { Badge } from "@/components/ui/badge";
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
import { InfoBanner } from "@/components/shared/InfoBanner";
import type { BackupVerifyReportFull } from "./backup-api";

export function BackupVerifyDialog({
  report,
  filename,
  onClose,
}: {
  report: BackupVerifyReportFull | null;
  filename: string;
  onClose: () => void;
}) {
  return (
    <Dialog open={!!report} onOpenChange={(o) => !o && onClose()}>
      <DialogContent size="md">
        <DialogHeader>
          <DialogTitle>备份完整性校验报告</DialogTitle>
          <DialogDescription className="font-mono text-xs">{filename}</DialogDescription>
        </DialogHeader>
        {report && (
          <DialogBody className="space-y-3 text-xs">
            <InfoBanner tone={report.valid ? "ok" : "err"}>
              {report.valid
                ? "所有校验项均通过，该备份包完好且可用于恢复。"
                : "校验未通过，该备份存在缺失、篡改或兼容性问题，禁止直接恢复。"}
            </InfoBanner>

            <div className="grid gap-2 rounded-lg border border-border bg-secondary/20 p-3">
              {report.backup_id && (
                <div className="flex items-center justify-between gap-2">
                  <span className="text-muted-foreground">备份 ID</span>
                  <span className="font-mono text-foreground">{report.backup_id}</span>
                </div>
              )}
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">磁盘文件存在</span>
                <Badge variant={report.file_exists ? "ok" : "err"}>
                  {report.file_exists ? "正常" : "缺失"}
                </Badge>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">文件 SHA-256 核验</span>
                <Badge variant={report.file_sha256_ok ? "ok" : "err"}>
                  {report.file_sha256_ok ? "一致" : "篡改 / 不匹配"}
                </Badge>
              </div>
              {report.format_version !== undefined && (
                <div className="flex items-center justify-between gap-2">
                  <span className="text-muted-foreground">包格式版本</span>
                  <Badge variant={report.format_version_ok !== false ? "ok" : "err"}>
                    fmt v{report.format_version} (
                    {report.format_version_ok !== false ? "支持" : "不支持"})
                  </Badge>
                </div>
              )}
              {report.sqlite_sha256_ok !== undefined && (
                <div className="flex items-center justify-between gap-2">
                  <span className="text-muted-foreground">SQLite 快照校验和</span>
                  <Badge variant={report.sqlite_sha256_ok ? "ok" : "err"}>
                    {report.sqlite_sha256_ok ? "一致" : "损坏 / 不匹配"}
                  </Badge>
                </div>
              )}
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">SQLite PRAGMA 完整性</span>
                <span className="font-mono text-foreground">{report.integrity_check || "--"}</span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">数据结构兼容性</span>
                <Badge variant={report.schema_compatible ? "ok" : "warn"}>
                  DB V{report.schema_version} ({report.schema_compatible ? "兼容" : "不兼容"})
                </Badge>
              </div>
              {report.include_stats !== undefined && (
                <div className="flex items-center justify-between gap-2">
                  <span className="text-muted-foreground">统计表归档</span>
                  <Badge variant={report.include_stats ? "ok" : "neutral"}>
                    {report.include_stats ? "含历史流量统计" : "仅业务配置"}
                  </Badge>
                </div>
              )}
            </div>

            {(report.expected_file_sha256 || report.actual_file_sha256) && (
              <div className="space-y-1.5 rounded-lg border border-border bg-secondary/10 p-3 font-mono text-[11px]">
                {report.expected_file_sha256 && (
                  <div className="flex items-center justify-between gap-2">
                    <span className="shrink-0 text-muted-foreground">期望 SHA256：</span>
                    <span className="truncate text-foreground" title={report.expected_file_sha256}>
                      {report.expected_file_sha256}
                    </span>
                    <Button
                      size="icon-sm"
                      variant="ghost"
                      aria-label="复制期望 SHA256"
                      onClick={() => void copyText(report.expected_file_sha256 || "", "已复制 SHA256")}
                    >
                      <Copy className="h-3 w-3" />
                    </Button>
                  </div>
                )}
                {report.actual_file_sha256 && (
                  <div className="flex items-center justify-between gap-2">
                    <span className="shrink-0 text-muted-foreground">实际 SHA256：</span>
                    <span className="truncate text-foreground" title={report.actual_file_sha256}>
                      {report.actual_file_sha256}
                    </span>
                    <Button
                      size="icon-sm"
                      variant="ghost"
                      aria-label="复制实际 SHA256"
                      onClick={() => void copyText(report.actual_file_sha256 || "", "已复制 SHA256")}
                    >
                      <Copy className="h-3 w-3" />
                    </Button>
                  </div>
                )}
              </div>
            )}

            {(report.errors || []).length > 0 && (
              <div className="space-y-1 rounded-lg border border-[var(--status-err-border)] bg-[var(--status-err-bg)] p-3 text-[var(--status-err)]">
                <div className="font-medium">校验异常明细：</div>
                {report.errors!.map((err, i) => (
                  <div key={i} className="break-all">
                    • {err}
                  </div>
                ))}
              </div>
            )}
          </DialogBody>
        )}
        <DialogFooter>
          <Button onClick={onClose}>关闭</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
