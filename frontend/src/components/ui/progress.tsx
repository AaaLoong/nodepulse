import { cn } from "@/lib/utils";

export function ProgressBar({
  percent,
  tone = "default",
  className,
}: {
  percent: number;
  tone?: "default" | "warn" | "danger";
  className?: string;
}) {
  const clamped = Math.max(0, Math.min(100, percent));
  const fillColor =
    tone === "danger"
      ? "bg-[var(--status-err)]"
      : tone === "warn"
        ? "bg-[var(--status-warn)]"
        : "bg-foreground";
  return (
    <div className={cn("h-1.5 w-full overflow-hidden rounded-full bg-secondary", className)}>
      <div
        className={cn("h-full rounded-full transition-[width] duration-300", fillColor)}
        style={{ width: `${clamped}%` }}
      />
    </div>
  );
}
