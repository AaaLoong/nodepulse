import { Copy } from "lucide-react";
import { copyText } from "@/lib/clipboard";
import { fmtDateTime } from "@/lib/format";
import type { AuditLogItem } from "@/types/api";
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
import { formatAuditResultVariant } from "./audit-api";

type AuditLogWithVersion = AuditLogItem & { config_version?: number };

function formatDetailJson(raw: string): string {
  if (!raw || !raw.trim()) return "{}";
  try {
    const parsed: unknown = JSON.parse(raw);
    return JSON.stringify(parsed, null, 2);
  } catch {
    return raw;
  }
}

export function AuditLogDetailDialog({
  item,
  onClose,
}: {
  item: AuditLogWithVersion | null;
  onClose: () => void;
}) {
  const formattedJson = item ? formatDetailJson(item.detail_json) : "";

  return (
    <Dialog open={!!item} onOpenChange={(o) => !o && onClose()}>
      <DialogContent size="lg">
        <DialogHeader>
          <DialogTitle>审计日志脱敏详情</DialogTitle>
          <DialogDescription className="font-mono text-xs">
            记录 #{item?.id ?? "--"} · {item?.action ?? "--"}
          </DialogDescription>
        </DialogHeader>
        {item && (
          <DialogBody className="space-y-3 text-xs">
            <div className="grid gap-2 rounded-lg border border-border bg-secondary/20 p-3 sm:grid-cols-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">操作时间</span>
                <span className="font-mono tabular-nums text-foreground">
                  {fmtDateTime(item.ts)}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">操作者</span>
                <span className="font-mono text-foreground">{item.actor || "--"}</span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">动作 (action)</span>
                <span className="font-mono font-medium text-foreground">{item.action}</span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">结果</span>
                <Badge variant={formatAuditResultVariant(item.result)}>{item.result}</Badge>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">目标对象</span>
                <span className="font-mono text-foreground">
                  {item.object_type}
                  {item.object_id ? `:${item.object_id}` : ""}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">配置版本</span>
                <span className="font-mono tabular-nums text-foreground">
                  {typeof item.config_version === "number" && item.config_version > 0
                    ? `v${item.config_version}`
                    : "--"}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2 sm:col-span-2">
                <span className="shrink-0 text-muted-foreground">Request ID</span>
                <div className="inline-flex min-w-0 items-center gap-1">
                  <span className="truncate font-mono text-foreground" title={item.request_id}>
                    {item.request_id || "--"}
                  </span>
                  {item.request_id && (
                    <Button
                      size="icon-sm"
                      variant="ghost"
                      aria-label="复制 Request ID"
                      onClick={() => void copyText(item.request_id, "已复制 Request ID")}
                    >
                      <Copy className="h-3 w-3" />
                    </Button>
                  )}
                </div>
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="font-medium text-foreground">脱敏详情 JSON</span>
                <Button
                  size="xs"
                  variant="ghost"
                  onClick={() => void copyText(formattedJson, "已复制脱敏详情 JSON")}
                >
                  <Copy className="h-3 w-3" />
                  复制 JSON
                </Button>
              </div>
              <pre className="max-h-72 overflow-auto rounded-lg border border-border bg-secondary/20 p-3 font-mono text-[11px] leading-relaxed text-foreground">
                {formattedJson}
              </pre>
            </div>
          </DialogBody>
        )}
        <DialogFooter>
          <Button onClick={onClose}>关闭</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
