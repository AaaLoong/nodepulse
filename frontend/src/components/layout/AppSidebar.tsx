import { LogOut, Moon, PanelLeftClose, PanelLeftOpen, Sun } from "lucide-react";
import { cn } from "@/lib/utils";
import { useTheme } from "@/hooks/useTheme";
import { useAuthSession } from "@/hooks/useAuthSession";
import { BrandMark } from "@/components/shared/BrandMark";
import { Button } from "@/components/ui/button";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { Sheet, SheetContent, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import type { CoreStatus, TabId } from "@/types/api";
import { NAV_GROUPS } from "./nav-config";

function CoreMiniList({
  cores,
  collapsed,
}: {
  cores: CoreStatus[];
  collapsed: boolean;
}) {
  if (!cores.length) {
    return (
      <div className="flex items-center gap-2 text-xs text-muted-foreground">
        <span className="h-2 w-2 shrink-0 rounded-full bg-muted-foreground/60" />
        {!collapsed && <span>加载内核状态...</span>}
      </div>
    );
  }
  return (
    <div className="space-y-1.5">
      {cores.map((c) => {
        const ver = String(c.version || "")
          .replace(/^Version:\s*/i, "")
          .replace(/^Xray\s+/i, "v")
          .split(/\s+/)[0];
        const shortName = c.name === "Xray-core" ? "Xray" : "Hy2";
        const label = `${shortName} ${ver} ${c.active ? "运行中" : "已停止"}`;
        const row = (
          <div
            key={c.service}
            className="flex items-center gap-2 text-[12px] text-muted-foreground"
          >
            <span
              className={cn(
                "h-2 w-2 shrink-0 rounded-full",
                c.active ? "bg-[var(--status-ok)]" : "bg-[var(--status-err)]"
              )}
            />
            {!collapsed && <span className="truncate">{label}</span>}
          </div>
        );
        return collapsed ? (
          <Tooltip key={c.service}>
            <TooltipTrigger asChild>{row}</TooltipTrigger>
            <TooltipContent side="right">
              {label} · {c.version}
            </TooltipContent>
          </Tooltip>
        ) : (
          row
        );
      })}
    </div>
  );
}

function SidebarBody({
  activeTab,
  onSelectTab,
  cores,
  collapsed,
  onToggleCollapse,
  showCollapseBtn,
}: {
  activeTab: TabId;
  onSelectTab: (tab: TabId) => void;
  cores: CoreStatus[];
  collapsed: boolean;
  onToggleCollapse?: () => void;
  showCollapseBtn?: boolean;
}) {
  const { theme, toggleTheme } = useTheme();
  const { logout } = useAuthSession();

  return (
    <div className="flex h-full flex-col bg-card">
      <div
        className={cn(
          "flex h-14 items-center border-b border-border px-3.5",
          collapsed ? "justify-center" : "justify-between"
        )}
      >
        {!collapsed && <BrandMark size="sm" />}
        {showCollapseBtn && onToggleCollapse && (
          <Button
            variant="ghost"
            size="icon"
            onClick={onToggleCollapse}
            aria-label={collapsed ? "展开侧边栏" : "折叠侧边栏"}
            title={collapsed ? "展开侧边栏" : "折叠侧边栏"}
          >
            {collapsed ? (
              <PanelLeftOpen className="h-4 w-4" />
            ) : (
              <PanelLeftClose className="h-4 w-4" />
            )}
          </Button>
        )}
      </div>

      <nav className="flex-1 space-y-4 overflow-y-auto px-2.5 py-3" aria-label="主导航">
        {NAV_GROUPS.map((group) => (
          <div key={group.group}>
            {!collapsed && (
              <div className="mb-1 px-2.5 text-[11px] font-medium tracking-wider text-muted-foreground uppercase">
                {group.group}
              </div>
            )}
            <div className="space-y-0.5">
              {group.items.map((item) => {
                const Icon = item.icon;
                const active = item.id === activeTab;
                const btn = (
                  <button
                    key={item.id}
                    type="button"
                    data-tab={item.id}
                    aria-label={item.label}
                    aria-current={active ? "page" : undefined}
                    onClick={() => onSelectTab(item.id)}
                    className={cn(
                      "flex w-full items-center gap-2.5 rounded-md px-2.5 py-1.5 text-[13px] font-medium transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                      collapsed && "justify-center px-2",
                      active
                        ? "bg-secondary text-foreground font-semibold"
                        : "text-muted-foreground hover:bg-secondary/60 hover:text-foreground"
                    )}
                  >
                    <Icon className="h-4 w-4 shrink-0" />
                    {!collapsed && <span className="truncate">{item.label}</span>}
                  </button>
                );

                return collapsed ? (
                  <Tooltip key={item.id}>
                    <TooltipTrigger asChild>{btn}</TooltipTrigger>
                    <TooltipContent side="right">{item.label}</TooltipContent>
                  </Tooltip>
                ) : (
                  btn
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      <div className="border-t border-border p-3 space-y-3">
        <CoreMiniList cores={cores} collapsed={collapsed} />
        <div className={cn("flex gap-1.5 border-t border-border pt-2.5", collapsed && "flex-col")}>
          <Button
            id="themeToggleBtn"
            variant="secondary"
            size="sm"
            onClick={toggleTheme}
            className="flex-1 justify-center"
            title="切换浅色/深色主题"
          >
            {theme === "dark" ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
            {!collapsed && <span>{theme === "dark" ? "浅色" : "深色"}</span>}
          </Button>
          <Button
            id="logoutBtn"
            variant="secondary"
            size="sm"
            onClick={() => void logout()}
            className="flex-1 justify-center"
            title="退出登录"
          >
            <LogOut className="h-3.5 w-3.5" />
            {!collapsed && <span>退出</span>}
          </Button>
        </div>
      </div>
    </div>
  );
}

export function AppSidebar({
  activeTab,
  onSelectTab,
  cores,
  collapsed,
  onToggleCollapse,
  mobileOpen,
  onMobileOpenChange,
}: {
  activeTab: TabId;
  onSelectTab: (tab: TabId) => void;
  cores: CoreStatus[];
  collapsed: boolean;
  onToggleCollapse: () => void;
  mobileOpen: boolean;
  onMobileOpenChange: (open: boolean) => void;
}) {
  return (
    <>
      <aside
        className={cn(
          "hidden lg:fixed lg:inset-y-0 lg:left-0 lg:z-30 lg:flex lg:flex-col border-r border-border bg-card transition-[width] duration-200",
          collapsed ? "lg:w-[64px]" : "lg:w-[228px]"
        )}
      >
        <SidebarBody
          activeTab={activeTab}
          onSelectTab={onSelectTab}
          cores={cores}
          collapsed={collapsed}
          onToggleCollapse={onToggleCollapse}
          showCollapseBtn
        />
      </aside>

      <Sheet open={mobileOpen} onOpenChange={onMobileOpenChange}>
        <SheetContent side="left" className="p-0">
          <SheetHeader className="sr-only">
            <SheetTitle>导航菜单</SheetTitle>
          </SheetHeader>
          <SidebarBody
            activeTab={activeTab}
            onSelectTab={(tab) => {
              onSelectTab(tab);
              onMobileOpenChange(false);
            }}
            cores={cores}
            collapsed={false}
          />
        </SheetContent>
      </Sheet>
    </>
  );
}
