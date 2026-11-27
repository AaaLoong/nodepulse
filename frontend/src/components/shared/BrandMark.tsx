import { Activity } from "lucide-react";

export function BrandMark({ size = "md" }: { size?: "sm" | "md" }) {
  return (
    <div className="flex items-center gap-2.5 select-none">
      <div
        className={
          size === "sm"
            ? "flex h-7 w-7 items-center justify-center rounded-md border border-border bg-primary text-primary-foreground"
            : "flex h-8 w-8 items-center justify-center rounded-lg border border-border bg-primary text-primary-foreground"
        }
      >
        <Activity className={size === "sm" ? "h-4 w-4" : "h-4.5 w-4.5"} />
      </div>
      <div className="flex flex-col leading-none">
        <span className={size === "sm" ? "text-sm font-semibold tracking-tight" : "text-base font-semibold tracking-tight"}>
          NodePulse
        </span>
      </div>
    </div>
  );
}
