import type { InboundItem } from "@/types/api";
import { AccessFilterBar } from "./AccessFilterBar";
import { AccessKpiStrip } from "./AccessKpiStrip";
import { ApplicationDetailDialog } from "./ApplicationDetailDialog";
import { ApplicationsPanel } from "./ApplicationsPanel";
import { SourcesPanel } from "./SourcesPanel";
import { useAccessAnalytics } from "./useAccessAnalytics";

export function AccessAnalyticsPage({
  inbounds,
  active,
}: {
  inbounds: InboundItem[];
  active?: boolean;
}) {
  const vm = useAccessAnalytics({ inbounds, active });
  const combinedError =
    vm.snapshotQuery.error ||
    vm.appsQuery.error ||
    (vm.hasSourceFilter ? vm.sourcesSnapshotQuery.error : null);

  return (
    <div id="accessAnalyticsPage" ref={vm.rootRef} className="min-w-0 space-y-4">
      <AccessFilterBar
        draft={vm.draft}
        applied={vm.applied}
        autoRefresh={vm.autoRefresh}
        onAutoRefreshChange={vm.setAutoRefresh}
        onDraftChange={vm.setDraft}
        onImmediateChange={vm.updateImmediateField}
        onSubmit={vm.submitDraftFilters}
        onReset={vm.resetAllFilters}
        onRefresh={vm.refreshAll}
        isFetching={
          vm.snapshotQuery.isFetching ||
          vm.appsQuery.isFetching ||
          vm.sourcesSnapshotQuery.isFetching
        }
        snapshot={vm.snapshot}
        inboundOptions={vm.inboundOptions}
        clientOptions={vm.clientOptions}
        clientAliases={vm.clientAliases}
        error={combinedError}
      />

      <AccessKpiStrip snapshot={vm.snapshot} />

      <div className="grid grid-cols-1 items-start gap-4 lg:grid-cols-12">
        <SourcesPanel
          sources={vm.sources}
          clientOptions={vm.clientOptions}
          selectedSourceIp={vm.applied.sourceIp}
          selectedInbound={vm.applied.inbound}
          selectedClient={vm.applied.client}
          nowSec={vm.nowSec}
          sortMode={vm.sortMode}
          onSortChange={vm.setSortMode}
          onSelectSourceIp={vm.selectSourceIp}
          onSelectInbound={vm.selectInbound}
          onClearSourceIp={vm.clearSourceIp}
          onSelectClient={vm.selectClientFromChip}
          isLoading={
            vm.hasSourceFilter
              ? vm.sourcesSnapshotQuery.isLoading && vm.sources.length === 0
              : vm.snapshotQuery.isLoading
          }
          hasError={Boolean(combinedError)}
        />

        <ApplicationsPanel
          applications={vm.applications}
          selectedSourceIp={vm.applied.sourceIp}
          selectedSourceLocation={vm.selectedSource?.location}
          nowSec={vm.nowSec}
          onClearSourceIp={vm.clearSourceIp}
          appSearch={vm.appSearch}
          onAppSearchChange={vm.handleAppSearchChange}
          page={vm.appPage}
          sort={vm.appSort}
          onSortChange={vm.changeAppSort}
          onPageChange={vm.setAppPage}
          onSelectApp={vm.setDetailApp}
          isLoading={vm.appsQuery.isLoading}
          hasError={Boolean(vm.appsQuery.error)}
        />
      </div>

      <div className="text-xs leading-relaxed text-muted-foreground">
        保留三十天，从启用时开始记录。应用分类依据域名或明确网段，不代表设备上实际运行的软件；最近活跃不等同于在线人数。独立高速代理的连接字节暂不可用。
      </div>

      <ApplicationDetailDialog
        open={Boolean(vm.detailApp)}
        appId={vm.detailApp?.id || ""}
        appName={vm.detailApp?.name || ""}
        filters={vm.applied}
        onClose={() => vm.setDetailApp(null)}
      />
    </div>
  );
}
