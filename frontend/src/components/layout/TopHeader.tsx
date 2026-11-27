import { ChevronRight, MapPin, Menu, Search } from "lucide-react";
import { useAuthSession } from "@/hooks/useAuthSession";
import { fmtCountdown } from "@/lib/format";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import type { TabId } from "@/types/api";
import { getNavItem } from "./nav-config";

export function TopHeader({
  activeTab,
  regionLabel,
  onOpenMobileMenu,
  onOpenCommandPalette,
  onPrimaryAction,
}: {
  activeTab: TabId;
  regionLabel: string;
  onOpenMobileMenu: () => void;
  onOpenCommandPalette: () => void;
  onPrimaryAction: () => void;
}) {
  const { authenticated, deadlines, remaining } = useAuthSession();
  const navItem = getNavItem(activeTab);

  const sessionVariant =
    !authenticated || !deadlines.effectiveExpiresAt
      ? "neutral"
      : remaining.effRem <= 60
        ? "err"
        : remaining.effRem <= 180
          ? "warn"
          : "neutral";

  const sessionText =
    authenticated && deadlines.effectiveExpiresAt
      ? `空闲 ${fmtCountdown(remaining.idleRem)} · 绝对 ${fmtCountdown(remaining.absRem)}`
      : "会话 --:--";

  return (
    <header className="sticky top-0 z-20 flex flex-wrap items-center justify-between gap-3 border-b border-border bg-background/95 px-4 py-3 backdrop-blur-xs lg:px-6">
      <div className="flex min-w-0 flex-wrap items-center gap-2.5">
        <Button
          id="menuToggleBtn"
          variant="secondary"
          size="icon"
          onClick={onOpenMobileMenu}
          className="lg:hidden"
          aria-label="打开菜单"
        >
          <Menu className="h-4 w-4" />
        </Button>

        <div className="flex min-w-0 flex-col">
          <div className="flex items-center gap-1 text-[11px] text-muted-foreground">
            <span>NodePulse</span>
            <ChevronRight className="h-3 w-3" />
            <span>{navItem.group}</span>
            <ChevronRight className="h-3 w-3" />
            <span className="text-foreground font-medium">{navItem.label}</span>
          </div>
          <h1 id="pageTitle" className="truncate text-lg font-semibold tracking-tight text-foreground">
            {navItem.pageTitle}
          </h1>
        </div>

        <Badge variant="neutral" className="hidden sm:inline-flex font-normal">
          <MapPin className="h-3 w-3 text-muted-foreground" />
          <span id="regionText" className="max-w-[240px] truncate">
            {regionLabel || "加载中..."}
          </span>
        </Badge>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <Button
          variant="outline"
          size="sm"
          onClick={onOpenCommandPalette}
          className="hidden md:inline-flex gap-2 text-muted-foreground"
          title="快捷命令面板 (Ctrl+K)"
        >
          <Search className="h-3.5 w-3.5" />
          <span>快速跳转...</span>
          <kbd className="rounded border border-border bg-secondary px-1.5 py-0.5 font-mono text-[10px]">
            Ctrl K
          </kbd>
        </Button>

        <Tooltip>
          <TooltipTrigger asChild>
            <Badge id="sessionTimerBadge" variant={sessionVariant} className="font-mono tabular-nums">
              {sessionText}
            </Badge>
          </TooltipTrigger>
          <TooltipContent>
            服务端会话期限：空闲 15 分钟 / 绝对 8 小时（后台轮询不续期）
          </TooltipContent>
        </Tooltip>

        <Button id="primaryActionBtn" size="sm" onClick={onPrimaryAction}>
          {navItem.primaryLabel}
        </Button>
      </div>
    </header>
  );
}
