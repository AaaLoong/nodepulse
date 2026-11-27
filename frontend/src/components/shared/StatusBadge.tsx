import { Badge } from "@/components/ui/badge";
import type { UserItem } from "@/types/api";

export function InboundStatusBadge({ status, enabled }: { status?: string; enabled: boolean }) {
  const effective = status || (enabled ? "online" : "disabled");
  if (effective === "online") {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[var(--status-ok)]">
        <span className="h-1.5 w-1.5 rounded-full bg-[var(--status-ok)]" />
        运行中
      </span>
    );
  }
  if (effective === "pending") {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[var(--status-warn)]">
        <span className="h-1.5 w-1.5 rounded-full bg-[var(--status-warn)]" />
        待生效
      </span>
    );
  }
  if (effective === "core_down") {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[var(--status-err)]">
        <span className="h-1.5 w-1.5 rounded-full bg-[var(--status-err)]" />
        核心未运行
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
      <span className="h-1.5 w-1.5 rounded-full bg-muted-foreground" />
      已停用
    </span>
  );
}

export function UserStatusBadge({ user }: { user: Pick<UserItem, "enabled" | "over_quota" | "expired"> }) {
  if (!user.enabled) return <Badge variant="neutral">已手动禁用</Badge>;
  if (user.over_quota) return <Badge variant="err">已超流量配额</Badge>;
  if (user.expired) return <Badge variant="warn">已过期</Badge>;
  return <Badge variant="ok">正常运行</Badge>;
}
