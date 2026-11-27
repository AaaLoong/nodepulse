import { useEffect, useRef, useState, type FormEvent } from "react";
import { ShieldAlert } from "lucide-react";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import { InfoBanner } from "@/components/shared/InfoBanner";

export function ReauthDialog({
  open,
  title,
  description,
  errorMsg,
  submitting,
  onCancel,
  onSubmit,
}: {
  open: boolean;
  title: string;
  description: string;
  errorMsg: string;
  submitting: boolean;
  onCancel: () => void;
  onSubmit: (password: string) => void;
}) {
  const [password, setPassword] = useState("");
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) {
      setPassword("");
      const t = window.setTimeout(() => inputRef.current?.focus(), 30);
      return () => window.clearTimeout(t);
    }
    setPassword("");
    return undefined;
  }, [open]);

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    const pw = password;
    setPassword("");
    onSubmit(pw);
  };

  return (
    <Dialog open={open} onOpenChange={(o) => !o && !submitting && onCancel()}>
      <DialogContent
        size="sm"
        overlayClassName="z-[65]"
        className="z-[70]"
      >
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-[var(--status-warn)]" />
            <span>{title}</span>
          </DialogTitle>
        </DialogHeader>
        <form onSubmit={handleSubmit}>
          <DialogBody className="space-y-3">
            <InfoBanner tone="warn">{description}</InfoBanner>
            {errorMsg && (
              <div
                role="alert"
                className="rounded-md border border-[var(--status-err-border)] bg-[var(--status-err-bg)] px-3 py-2 text-xs text-[var(--status-err)]"
              >
                {errorMsg}
              </div>
            )}
            <div>
              <Label htmlFor="reauthPasswordInput">当前管理员密码</Label>
              <Input
                ref={inputRef}
                id="reauthPasswordInput"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete="current-password"
                placeholder="请输入当前管理员密码"
                required
              />
            </div>
          </DialogBody>
          <DialogFooter>
            <Button variant="secondary" type="button" onClick={onCancel} disabled={submitting}>
              取消
            </Button>
            <Button type="submit" disabled={submitting}>
              {submitting ? "验证中..." : "验证并继续"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
