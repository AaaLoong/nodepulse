import { useCallback, useEffect, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { AuthSessionProvider, useAuthSession } from "@/hooks/useAuthSession";
import { MemorySecretsProvider } from "@/hooks/useMemorySecrets";
import {
  useApplyConfigsMutation,
  useOverviewQuery,
  useUsersQuery,
} from "@/hooks/useOverviewQuery";
import { dispatchPrimaryAction } from "@/hooks/usePrimaryAction";
import { ReauthProvider } from "@/hooks/useReauth";
import { ThemeProvider } from "@/hooks/useTheme";
import { ALL_NAV_ITEMS } from "@/components/layout/nav-config";
import { AppShell } from "@/components/layout/AppShell";
import { QrDialog } from "@/components/shared/QrDialog";
import { BrandMark } from "@/components/shared/BrandMark";
import { Toaster } from "@/components/ui/sonner";
import { TooltipProvider } from "@/components/ui/tooltip";
import { AccessAnalyticsPage } from "@/features/access-analytics/AccessAnalyticsPage";
import { AuditPage } from "@/features/audit/AuditPage";
import { LoginView } from "@/features/auth/LoginView";
import { BackupsPage } from "@/features/backups/BackupsPage";
import { CoresPage } from "@/features/cores/CoresPage";
import { InboundFormDialog } from "@/features/inbounds/InboundFormDialog";
import { InboundsPage } from "@/features/inbounds/InboundsPage";
import { LogsPage } from "@/features/logs/LogsPage";
import { OverviewPage } from "@/features/overview/OverviewPage";
import { RulesPage } from "@/features/rules/RulesPage";
import { SettingsPage } from "@/features/settings/SettingsPage";
import { SubscriptionsPage } from "@/features/subscriptions/SubscriptionsPage";
import { UserFormDialog } from "@/features/subscriptions/UserFormDialog";
import { TrafficPage } from "@/features/traffic/TrafficPage";
import type { InboundItem, TabId, UserItem } from "@/types/api";

const VALID_TABS = new Set<TabId>(ALL_NAV_ITEMS.map((item) => item.id));

function readTabFromHash(): TabId {
  if (typeof window === "undefined") return "overview";
  const raw = window.location.hash.replace(/^#/, "").trim() as TabId;
  return VALID_TABS.has(raw) ? raw : "overview";
}

function DashboardApp() {
  const queryClient = useQueryClient();
  const { booting, authenticated, sessionEpoch } = useAuthSession();

  const [activeTab, setActiveTabState] = useState<TabId>(readTabFromHash);
  const [inboundDialog, setInboundDialog] = useState<{
    open: boolean;
    inbound: InboundItem | null;
  }>({ open: false, inbound: null });
  const [userDialog, setUserDialog] = useState<{
    open: boolean;
    user: UserItem | null;
  }>({ open: false, user: null });
  const [qrDialog, setQrDialog] = useState<{
    open: boolean;
    title: string;
    content: string;
  }>({ open: false, title: "", content: "" });

  const setActiveTab = useCallback((tab: TabId) => {
    setActiveTabState(tab);
    if (typeof window !== "undefined") {
      const nextHash = `#${tab}`;
      if (window.location.hash !== nextHash) {
        window.history.replaceState(null, "", nextHash);
      }
    }
  }, []);

  useEffect(() => {
    const onHashChange = () => {
      const next = readTabFromHash();
      setActiveTabState(next);
    };
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  // Close transient modals whenever session ends or rotates
  useEffect(() => {
    setInboundDialog({ open: false, inbound: null });
    setUserDialog({ open: false, user: null });
    setQrDialog({ open: false, title: "", content: "" });
  }, [authenticated, sessionEpoch]);

  const overviewQuery = useOverviewQuery(activeTab === "overview");
  const usersQuery = useUsersQuery();
  const applyMutation = useApplyConfigsMutation();

  if (booting) {
    return (
      <div className="flex min-h-screen flex-col items-center justify-center gap-3 bg-background text-muted-foreground">
        <BrandMark />
        <p className="text-xs">正在检查管理员会话...</p>
      </div>
    );
  }

  if (!authenticated) {
    return <LoginView />;
  }

  const overview = overviewQuery.data;
  const inbounds = overview?.inbounds || [];
  const users = usersQuery.data?.users || [];

  const handleOpenAddInbound = () => setInboundDialog({ open: true, inbound: null });
  const handleEditInbound = (inbound: InboundItem) => setInboundDialog({ open: true, inbound });
  const handleOpenAddUser = () => setUserDialog({ open: true, user: null });
  const handleEditUser = (user: UserItem) => setUserDialog({ open: true, user });
  const handleShowQr = (title: string, content: string) =>
    setQrDialog({ open: true, title, content });

  const handlePrimaryAction = () => {
    switch (activeTab) {
      case "overview":
      case "inbounds":
        handleOpenAddInbound();
        break;
      case "subscriptions":
      case "traffic":
        handleOpenAddUser();
        break;
      case "cores":
        applyMutation.mutate();
        break;
      case "settings":
        setActiveTab("backups");
        break;
      case "rules":
        dispatchPrimaryAction("rules");
        break;
      case "access":
        if (!dispatchPrimaryAction("access")) {
          void queryClient.invalidateQueries({ queryKey: ["access-analytics"] });
        }
        break;
      case "backups":
        dispatchPrimaryAction("backups");
        break;
      case "audit":
        dispatchPrimaryAction("audit");
        break;
      case "logs":
        if (!dispatchPrimaryAction("logs")) {
          void queryClient.invalidateQueries({ queryKey: ["logs"] });
        }
        break;
      default:
        break;
    }
  };

  return (
    <>
      <AppShell
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        regionLabel={overview?.region_label || ""}
        cores={overview?.cores || []}
        configSync={overview?.config_sync}
        alerts={overview?.alerts}
        retryingSync={applyMutation.isPending}
        onRetryApply={() => applyMutation.mutate()}
        onPrimaryAction={handlePrimaryAction}
        onOpenAddInbound={handleOpenAddInbound}
        onOpenAddUser={handleOpenAddUser}
      >
        {activeTab === "overview" && (
          <OverviewPage
            data={overview}
            isLoading={overviewQuery.isLoading}
            error={overviewQuery.error}
            onRetry={() => void overviewQuery.refetch()}
            onEditInbound={handleEditInbound}
            onShowQr={handleShowQr}
          />
        )}

        {activeTab === "inbounds" && (
          <InboundsPage
            inbounds={inbounds}
            isLoading={overviewQuery.isLoading}
            error={overviewQuery.error}
            onRetry={() => void overviewQuery.refetch()}
            onApplyConfigs={() => applyMutation.mutate()}
            applying={applyMutation.isPending}
            onEditInbound={handleEditInbound}
            onAddInbound={handleOpenAddInbound}
            onShowQr={handleShowQr}
          />
        )}

        {activeTab === "subscriptions" && (
          <SubscriptionsPage
            users={users}
            inbounds={inbounds}
            isLoading={usersQuery.isLoading}
            error={usersQuery.error}
            onRetry={() => void usersQuery.refetch()}
            onAddUser={handleOpenAddUser}
            onEditUser={handleEditUser}
            onShowQr={handleShowQr}
          />
        )}

        {activeTab === "rules" && <RulesPage />}

        {activeTab === "traffic" && (
          <TrafficPage users={users} inbounds={inbounds} onEditUser={handleEditUser} />
        )}

        {activeTab === "access" && <AccessAnalyticsPage inbounds={inbounds} />}

        {activeTab === "cores" && <CoresPage />}

        {activeTab === "backups" && <BackupsPage />}

        {activeTab === "audit" && <AuditPage />}

        {activeTab === "logs" && <LogsPage />}

        {activeTab === "settings" && <SettingsPage />}
      </AppShell>

      <InboundFormDialog
        open={inboundDialog.open}
        inbound={inboundDialog.inbound}
        publicHost={overview?.public_host || ""}
        onClose={() => setInboundDialog({ open: false, inbound: null })}
      />

      <UserFormDialog
        open={userDialog.open}
        user={userDialog.user}
        inbounds={inbounds}
        onClose={() => setUserDialog({ open: false, user: null })}
      />

      <QrDialog
        open={qrDialog.open}
        title={qrDialog.title}
        content={qrDialog.content}
        onClose={() => setQrDialog({ open: false, title: "", content: "" })}
      />
    </>
  );
}

export function App() {
  return (
    <ThemeProvider>
      <MemorySecretsProvider>
        <AuthSessionProvider>
          <ReauthProvider>
            <TooltipProvider delayDuration={200}>
              <DashboardApp />
              <Toaster />
            </TooltipProvider>
          </ReauthProvider>
        </AuthSessionProvider>
      </MemorySecretsProvider>
    </ThemeProvider>
  );
}

export default App;
