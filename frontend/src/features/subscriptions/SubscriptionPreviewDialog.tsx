import { useCallback, useEffect, useRef, useState } from "react";
import { Copy, RotateCw, ShieldAlert } from "lucide-react";
import { useAuthSession } from "@/hooks/useAuthSession";
import { useReauth } from "@/hooks/useReauth";
import { useRequestGuard } from "@/hooks/useRequestGuard";
import { copyText, notifySuccess } from "@/lib/clipboard";
import { notificationText } from "@/lib/notifications";
import { clientsApi, usersApi } from "@/services/endpoints";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { SegmentedTabs } from "@/components/ui/tabs";
import { InfoBanner } from "@/components/shared/InfoBanner";

type SubFormat = "mihomo" | "shadowrocket" | "quantumultx" | "raw";

const FORMAT_TABS: Array<{ id: SubFormat; label: string }> = [
  { id: "mihomo", label: "Mihomo / Clash" },
  { id: "shadowrocket", label: "Shadowrocket" },
  { id: "quantumultx", label: "Quantumult X" },
  { id: "raw", label: "Raw Base64" },
];

export function SubscriptionPreviewDialog({
  open,
  targetId,
  targetName,
  isClient,
  onClose,
}: {
  open: boolean;
  targetId: number | null;
  targetName: string;
  isClient: boolean;
  onClose: () => void;
}) {
  const { authenticated } = useAuthSession();
  const { requestReauthToken } = useReauth();
  const dialogScopeKey = open && targetId ? `${isClient ? "client" : "user"}-${targetId}` : "closed";
  const guard = useRequestGuard(dialogScopeKey);

  const [fmt, setFmt] = useState<SubFormat>("mihomo");
  const [content, setContent] = useState("");
  const [metaText, setMetaText] = useState("");
  const [redacted, setRedacted] = useState(false);
  const [loading, setLoading] = useState(false);
  const [revealing, setRevealing] = useState(false);
  const [errorMsg, setErrorMsg] = useState("");

  const openRef = useRef(open);
  openRef.current = open;
  const fmtRef = useRef(fmt);
  fmtRef.current = fmt;
  const targetIdRef = useRef(targetId);
  targetIdRef.current = targetId;
  const isClientRef = useRef(isClient);
  isClientRef.current = isClient;

  const fetchFmt = useCallback(
    async (
      format: SubFormat,
      reauthToken = ""
    ): Promise<{ ok: boolean; redacted: boolean }> => {
      const reqTargetId = targetIdRef.current;
      const reqIsClient = isClientRef.current;
      if (!reqTargetId || !openRef.current) {
        return { ok: false, redacted: false };
      }

      const ticket = guard.begin(dialogScopeKey);
      setLoading(true);
      setErrorMsg("");
      try {
        const res = reqIsClient
          ? await clientsApi.previewSubscription(reqTargetId, format, reauthToken || undefined)
          : await usersApi.previewSubscription(reqTargetId, format, reauthToken || undefined);

        if (
          !guard.isValid(ticket) ||
          !openRef.current ||
          fmtRef.current !== format ||
          targetIdRef.current !== reqTargetId ||
          isClientRef.current !== reqIsClient
        ) {
          return { ok: false, redacted: false };
        }

        const text = res.content || "";
        const lines = text.split("\n").length;
        const isRed = Boolean(res.secrets_redacted);
        setContent(text);
        setRedacted(isRed);
        setMetaText(
          `${res.filename || format} · ${lines} 行 · ${text.length} 字节${isRed ? " · 已脱敏" : " · 原文"}`
        );
        return { ok: true, redacted: isRed };
      } catch (err) {
        if (
          !guard.isValid(ticket) ||
          !openRef.current ||
          fmtRef.current !== format ||
          targetIdRef.current !== reqTargetId ||
          isClientRef.current !== reqIsClient
        ) {
          return { ok: false, redacted: false };
        }
        setContent("");
        setMetaText("");
        setRedacted(false);
        setErrorMsg("预览失败：" + notificationText(err, "err"));
        return { ok: false, redacted: false };
      } finally {
        if (guard.isValid(ticket)) {
          setLoading(false);
        }
      }
    },
    [dialogScopeKey, guard]
  );

  useEffect(() => {
    if (!open || !targetId || !authenticated) {
      guard.invalidate();
      setFmt("mihomo");
      setContent("");
      setMetaText("");
      setRedacted(false);
      setErrorMsg("");
      setLoading(false);
      setRevealing(false);
      return;
    }
    void fetchFmt(fmt);
  }, [authenticated, fetchFmt, fmt, guard, isClient, open, targetId]);

  const handleRevealRaw = async () => {
    if (!targetId || !open) return;
    const reqFmt = fmt;
    const reqTargetId = targetId;
    const reqIsClient = isClient;
    const reauthTicket = guard.begin(dialogScopeKey);

    setRevealing(true);
    try {
      const tok = await requestReauthToken({
        title: `查看订阅原文 — ${targetName}`,
        detail: `需要密码再认证以查看 ${reqFmt} 格式的未脱敏订阅内容（含真实协议凭证）。`,
        action: reqIsClient ? "preview_client_subscription_raw" : "preview_subscription_raw",
        objectId: String(reqTargetId),
        requestBody: { format: reqFmt },
        idempotencyKey: "",
      });
      if (
        !tok ||
        !guard.isValid(reauthTicket) ||
        !openRef.current ||
        fmtRef.current !== reqFmt ||
        targetIdRef.current !== reqTargetId ||
        isClientRef.current !== reqIsClient
      ) {
        return;
      }

      const result = await fetchFmt(reqFmt, tok);
      if (
        result.ok &&
        !result.redacted &&
        openRef.current &&
        fmtRef.current === reqFmt &&
        targetIdRef.current === reqTargetId &&
        isClientRef.current === reqIsClient
      ) {
        notifySuccess("已加载未脱敏订阅原文");
      }
    } finally {
      setRevealing(false);
    }
  };

  const scopeLabel = isClient ? "客户端独立订阅预览" : "用户聚合订阅预览";
  const lines = content ? content.split("\n").length : 0;
  const displayContent =
    content.length > 24000
      ? `${content.slice(0, 24000)}\n\n... (已截断预览，共 ${lines} 行，点击下方复制获取完整内容)`
      : content;

  return (
    <Dialog open={open} onOpenChange={(o) => !o && onClose()}>
      <DialogContent
        size="lg"
        overlayClassName={isClient ? "z-[55]" : undefined}
        className={isClient ? "z-[60]" : undefined}
      >
        <DialogHeader>
          <DialogTitle>
            {scopeLabel} — {targetName}
          </DialogTitle>
        </DialogHeader>
        <DialogBody className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <SegmentedTabs
              items={FORMAT_TABS}
              value={fmt}
              onChange={(next) => setFmt(next)}
            />
            <span className="font-mono text-xs text-muted-foreground">{metaText}</span>
          </div>

          {redacted && (
            <InfoBanner
              tone="warn"
              action={
                <Button
                  size="sm"
                  disabled={loading || revealing}
                  onClick={() => void handleRevealRaw()}
                >
                  <ShieldAlert className="h-3.5 w-3.5" />
                  {revealing ? "验证中..." : "密码再认证查看原文"}
                </Button>
              }
            >
              默认预览已脱敏所有协议凭证（替换为 [REDACTED_REAUTH_REQUIRED]），需要密码再认证后方可查看完整原文。
            </InfoBanner>
          )}

          {errorMsg ? (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[var(--status-err-border)] bg-[var(--status-err-bg)] p-4 text-xs text-[var(--status-err)]">
              <span>{errorMsg}</span>
              <Button
                size="sm"
                variant="secondary"
                disabled={loading}
                onClick={() => void fetchFmt(fmt)}
              >
                <RotateCw className="h-3 w-3" />
                重新加载
              </Button>
            </div>
          ) : (
            <pre className="max-h-[420px] overflow-auto rounded-lg border border-border bg-[var(--terminal-bg)] p-3.5 font-mono text-xs leading-relaxed text-[var(--terminal-fg)]">
              {loading ? "正在加载..." : displayContent || "(空)"}
            </pre>
          )}
        </DialogBody>
        <DialogFooter>
          <Button variant="secondary" onClick={onClose}>
            关闭
          </Button>
          <Button
            disabled={!content}
            onClick={() => void copyText(content, "当前订阅预览内容已复制")}
          >
            <Copy className="h-3.5 w-3.5" />
            复制当前配置
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
