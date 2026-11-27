import { Copy } from "lucide-react";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { buildQrSvgPath } from "@/lib/qr";
import { copyText } from "@/lib/clipboard";

export function QrDialog({
  open,
  title,
  content,
  onClose,
}: {
  open: boolean;
  title: string;
  content: string;
  onClose: () => void;
}) {
  const qr = content ? buildQrSvgPath(content) : null;

  return (
    <Dialog open={open} onOpenChange={(o) => !o && onClose()}>
      <DialogContent size="sm">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
        </DialogHeader>
        <DialogBody className="flex flex-col items-center gap-3 text-center">
          <div className="inline-flex rounded-lg border border-border bg-white p-3">
            {qr ? (
              <svg
                width={224}
                height={224}
                viewBox={`0 0 ${qr.viewBox} ${qr.viewBox}`}
                shapeRendering="crispEdges"
              >
                <rect width={qr.viewBox} height={qr.viewBox} fill="#ffffff" />
                <path d={qr.path} fill="#09090b" />
              </svg>
            ) : (
              <div className="flex h-[224px] w-[224px] items-center justify-center text-xs text-zinc-500">
                内容过长无法生成二维码
              </div>
            )}
          </div>
          <div className="w-full break-all rounded-md border border-border bg-secondary/50 px-3 py-2 font-mono text-[11.5px] text-muted-foreground select-all">
            {content}
          </div>
        </DialogBody>
        <DialogFooter>
          <Button variant="secondary" onClick={onClose}>
            关闭
          </Button>
          <Button onClick={() => copyText(content, "链接已复制")}>
            <Copy className="h-3.5 w-3.5" />
            复制链接
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
