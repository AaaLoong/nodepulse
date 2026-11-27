import type { ReactNode } from "react";
import { useState } from "react";
import { cn } from "@/lib/utils";
import type { AlertItem, ConfigSyncSummary, CoreStatus, TabId } from "@/types/api";
import { AppSidebar } from "./AppSidebar";
import { TopHeader } from "./TopHeader";
import { StatusBanners } from "./StatusBanners";
import { CommandPalette } from "./CommandPalette";

export function AppShell({
  activeTab,
  onSelectTab,
  regionLabel,
  cores,
  configSync,
  alerts,
  retryingSync,
  onRetryApply,
  onPrimaryAction,
  onOpenAddInbound,
  onOpenAddUser,
  children,
}: {
  activeTab: TabId;
  onSelectTab: (tab: TabId) => void;
  regionLabel: string;
  cores: CoreStatus[];
  configSync?: ConfigSyncSummary;
  alerts?: AlertItem[];
  retryingSync: boolean;
  onRetryApply: () => void;
  onPrimaryAction: () => void;
  onOpenAddInbound: () => void;
  onOpenAddUser: () => void;
  children: ReactNode;
}) {
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [cmdOpen, setCmdOpen] = useState(false);

  return (
    <div id="appView" className="min-h-screen bg-background text-foreground">
      <AppSidebar
        activeTab={activeTab}
        onSelectTab={onSelectTab}
        cores={cores}
        collapsed={sidebarCollapsed}
        onToggleCollapse={() => setSidebarCollapsed((c) => !c)}
        mobileOpen={mobileOpen}
        onMobileOpenChange={setMobileOpen}
      />

      <div
        className={cn(
          "flex min-h-screen min-w-0 flex-col transition-[padding] duration-200",
          sidebarCollapsed ? "lg:pl-[64px]" : "lg:pl-[228px]"
        )}
      >
        <TopHeader
          activeTab={activeTab}
          regionLabel={regionLabel}
          onOpenMobileMenu={() => setMobileOpen(true)}
          onOpenCommandPalette={() => setCmdOpen(true)}
          onPrimaryAction={onPrimaryAction}
        />

        <main className="mx-auto w-full max-w-[1440px] flex-1 space-y-4 px-4 py-5 lg:px-6">
          <StatusBanners
            configSync={configSync}
            alerts={alerts}
            retryingSync={retryingSync}
            onRetryApply={onRetryApply}
          />
          {children}
        </main>
      </div>

      <CommandPalette
        open={cmdOpen}
        onOpenChange={setCmdOpen}
        onNavigate={onSelectTab}
        onOpenAddInbound={onOpenAddInbound}
        onOpenAddUser={onOpenAddUser}
        onApplyConfigs={onRetryApply}
      />
    </div>
  );
}
