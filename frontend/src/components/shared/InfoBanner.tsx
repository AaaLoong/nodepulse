import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

export function InfoBanner({
  tone = "info",
  children,
  action,
  className,
}: {
  tone?: "info" | "warn" | "ok" | "err";
  children: ReactNode;
  action?: ReactNode;
  className?: string;
}) {
  const toneClass =
    tone === "ok"
      ? "border-[var(--status-ok-border)] bg-[var(--status-ok-bg)] text-[var(--status-ok)]"
      : tone === "warn"
        ? "border-[var(--status-warn-border)] bg-[var(--status-warn-bg)] text-[var(--status-warn)]"
        : tone === "err"
          ? "border-[var(--status-err-border)] bg-[var(--status-err-bg)] text-[var(--status-err)]"
          : "border-[var(--status-info-border)] bg-[var(--status-info-bg)] text-[var(--status-info)]";

  return (
    <div
      className={cn(
        "flex flex-wrap items-center justify-between gap-3 rounded-lg border px-3.5 py-2.5 text-[12.5px] leading-relaxed",
        toneClass,
        className
      )}
    >
      <div className="min-w-0 flex-1">{children}</div>
      {action && <div className="flex shrink-0 flex-wrap items-center gap-2">{action}</div>}
    </div>
  );
}
