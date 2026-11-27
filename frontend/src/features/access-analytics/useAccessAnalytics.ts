import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useAuthSession } from "@/hooks/useAuthSession";
import { accessAnalyticsApi } from "@/services/endpoints";
import type {
  AccessAnalyticsSnapshot,
  AccessApplicationsResponse,
  AccessApplicationSummary,
  AccessClientOption,
  AccessInboundOption,
  AccessSourceItem,
  InboundItem,
} from "@/types/api";
import {
  buildAccessQueryParams,
  DEFAULT_ACCESS_FILTERS,
  DEFAULT_APP_SORT,
  mergeInboundOptions,
  type AccessFilterState,
  type AccessSortMode,
  type AppSort,
  type AppSortKey,
} from "./accessUtils";

function isElementDisplayed(el: HTMLElement | null): boolean {
  if (!el) return true;
  return el.getClientRects().length > 0;
}

export function useAccessAnalytics({
  inbounds,
  active,
}: {
  inbounds: InboundItem[];
  active?: boolean;
}) {
  const { authenticated, sessionEpoch } = useAuthSession();
  const queryClient = useQueryClient();
  const rootRef = useRef<HTMLDivElement | null>(null);

  const [draft, setDraft] = useState<AccessFilterState>(DEFAULT_ACCESS_FILTERS);
  const [applied, setApplied] = useState<AccessFilterState>(DEFAULT_ACCESS_FILTERS);
  const [sortMode, setSortMode] = useState<AccessSortMode>("traffic");
  const [appSearch, setAppSearch] = useState("");
  const [appPage, setAppPage] = useState(1);
  const [appSort, setAppSort] = useState<AppSort>(DEFAULT_APP_SORT);
  const [nowSec, setNowSec] = useState(() => Date.now() / 1000);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [detailApp, setDetailApp] = useState<{ id: string; name: string } | null>(null);
  const [clientAliases, setClientAliases] = useState<Record<string, string>>({});

  const [docVisible, setDocVisible] = useState(
    () => typeof document === "undefined" || !document.hidden
  );
  const [online, setOnline] = useState(
    () => typeof navigator === "undefined" || navigator.onLine
  );
  const [domVisible, setDomVisible] = useState(true);

  useEffect(() => {
    const onVis = () => setDocVisible(!document.hidden);
    const onOnline = () => setOnline(true);
    const onOffline = () => setOnline(false);
    document.addEventListener("visibilitychange", onVis);
    window.addEventListener("online", onOnline);
    window.addEventListener("offline", onOffline);
    return () => {
      document.removeEventListener("visibilitychange", onVis);
      window.removeEventListener("online", onOnline);
      window.removeEventListener("offline", onOffline);
    };
  }, []);

  useEffect(() => {
    const el = rootRef.current;
    if (!el) return;
    setDomVisible(isElementDisplayed(el));
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(() => {
      setDomVisible(isElementDisplayed(el));
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  // Clear all transient & cached state on logout or session epoch rotation
  useEffect(() => {
    setDraft(DEFAULT_ACCESS_FILTERS);
    setApplied(DEFAULT_ACCESS_FILTERS);
    setSortMode("traffic");
    setAppSort(DEFAULT_APP_SORT);
    setAppSearch("");
    setAppPage(1);
    setDetailApp(null);
    setClientAliases({});
    void queryClient.cancelQueries({ queryKey: ["access-analytics"] });
    void queryClient.cancelQueries({ queryKey: ["access-app-details"] });
    if (!authenticated) {
      queryClient.removeQueries({ queryKey: ["access-analytics"] });
      queryClient.removeQueries({ queryKey: ["access-app-details"] });
    }
  }, [authenticated, queryClient, sessionEpoch]);

  const isCurrentActive = (active ?? true) && domVisible;
  const shouldPoll = authenticated && isCurrentActive && docVisible && online && autoRefresh;

  // One shared wall-clock timer, independent of API polling and auto-refresh.
  useEffect(() => {
    if (!authenticated || !isCurrentActive || !docVisible) return;
    const tick = () => setNowSec(Date.now() / 1000);
    tick();
    const timer = window.setInterval(tick, 1000);
    return () => window.clearInterval(timer);
  }, [authenticated, isCurrentActive, docVisible]);

  const changeAppSort = useCallback((key: AppSortKey) => {
    setAppSort((prev) => ({ key, direction: prev.key === key && prev.direction === "desc" ? "asc" : "desc" }));
    setAppPage(1);
  }, []);

  const filteredQueryString = useMemo(
    () => buildAccessQueryParams(applied, true).toString(),
    [applied]
  );
  const baseQueryString = useMemo(
    () => buildAccessQueryParams(applied, false).toString(),
    [applied]
  );
  const hasSourceFilter = Boolean(applied.sourceIp.trim());

  const pollingInterval = useCallback(() => {
    if (
      !authenticated ||
      (active ?? true) === false ||
      !autoRefresh ||
      (typeof document !== "undefined" && document.hidden) ||
      (typeof navigator !== "undefined" && !navigator.onLine) ||
      !isElementDisplayed(rootRef.current)
    ) {
      return false as const;
    }
    return 5000;
  }, [active, authenticated, autoRefresh]);

  const snapshotQuery = useQuery({
    queryKey: ["access-analytics", "snapshot", sessionEpoch, filteredQueryString],
    enabled: authenticated && isCurrentActive,
    refetchInterval: shouldPoll ? pollingInterval : false,
    queryFn: ({ signal }) => accessAnalyticsApi.snapshot(filteredQueryString, signal),
  });

  // Preserve full left-side sources list when a source_ip is selected
  const sourcesSnapshotQuery = useQuery({
    queryKey: ["access-analytics", "sources", sessionEpoch, baseQueryString],
    enabled: authenticated && isCurrentActive && hasSourceFilter,
    refetchInterval: shouldPoll && hasSourceFilter ? pollingInterval : false,
    initialData: () =>
      queryClient.getQueryData<AccessAnalyticsSnapshot>([
        "access-analytics",
        "snapshot",
        sessionEpoch,
        baseQueryString,
      ]),
    queryFn: ({ signal }) => accessAnalyticsApi.snapshot(baseQueryString, signal),
  });

  const appsQuery = useQuery<AccessApplicationsResponse>({
    queryKey: ["access-analytics", "apps", sessionEpoch, filteredQueryString],
    enabled: authenticated && isCurrentActive,
    refetchInterval: shouldPoll ? pollingInterval : false,
    placeholderData: (previousData, previousQuery) => {
      const previousKey = previousQuery?.queryKey;
      if (
        previousData &&
        Array.isArray(previousKey) &&
        previousKey[0] === "access-analytics" &&
        previousKey[1] === "apps" &&
        previousKey[2] === sessionEpoch &&
        previousKey[3] === filteredQueryString
      ) {
        return previousData;
      }
      return undefined;
    },
    queryFn: ({ signal }) => accessAnalyticsApi.applications(filteredQueryString, signal),
  });

  const snapshot = snapshotQuery.data;
  const sources: AccessSourceItem[] = hasSourceFilter
    ? sourcesSnapshotQuery.data?.sources || snapshot?.sources || []
    : snapshot?.sources || [];
  const inboundOptions: AccessInboundOption[] = useMemo(
    () => mergeInboundOptions(inbounds, snapshot?.inbound_options),
    [inbounds, snapshot?.inbound_options]
  );
  const clientOptions: AccessClientOption[] = snapshot?.client_options || [];
  const applications: AccessApplicationSummary[] = appsQuery.data?.applications || [];
  const selectedSource = useMemo(
    () => sources.find((source) => source.source_ip === applied.sourceIp.trim()),
    [applied.sourceIp, sources]
  );

  const refreshAll = useCallback(() => {
    void snapshotQuery.refetch();
    void appsQuery.refetch();
    if (hasSourceFilter) void sourcesSnapshotQuery.refetch();
  }, [appsQuery, hasSourceFilter, snapshotQuery, sourcesSnapshotQuery]);

  const submitDraftFilters = useCallback(() => {
    const next: AccessFilterState = {
      ...draft,
      sourceIp: draft.sourceIp.trim(),
      search: draft.search.trim(),
    };
    setDraft(next);
    setAppPage(1);
    const nextQ = buildAccessQueryParams(next, true).toString();
    if (nextQ === filteredQueryString) {
      refreshAll();
    } else {
      setApplied(next);
    }
  }, [draft, filteredQueryString, refreshAll]);

  const updateImmediateField = useCallback(
    <K extends keyof AccessFilterState>(key: K, value: AccessFilterState[K]) => {
      setDraft((prev) => ({ ...prev, [key]: value }));
      setApplied((prev) => ({ ...prev, [key]: value }));
      setAppPage(1);
    },
    []
  );

  const selectSourceIp = useCallback((ip: string) => {
    setDraft((prev) => {
      const nextIp = prev.sourceIp.trim() === ip ? "" : ip;
      return { ...prev, sourceIp: nextIp };
    });
    setApplied((prev) => {
      const nextIp = prev.sourceIp.trim() === ip ? "" : ip;
      return { ...prev, sourceIp: nextIp };
    });
    setAppPage(1);
  }, []);

  const selectInbound = useCallback((inbound: string) => {
    setDraft((prev) => ({ ...prev, inbound: prev.inbound === inbound ? "" : inbound }));
    setApplied((prev) => ({ ...prev, inbound: prev.inbound === inbound ? "" : inbound }));
    setAppPage(1);
  }, []);

  const clearSourceIp = useCallback(() => {
    setDraft((prev) => ({ ...prev, sourceIp: "" }));
    setApplied((prev) => ({ ...prev, sourceIp: "" }));
    setAppPage(1);
  }, []);

  const selectClientFromChip = useCallback((clientValue: string, displayLabel: string) => {
    setClientAliases((prev) => ({ ...prev, [clientValue]: displayLabel }));
    setDraft((prev) => ({ ...prev, client: clientValue }));
    setApplied((prev) => ({ ...prev, client: clientValue }));
    setAppPage(1);
  }, []);

  const resetAllFilters = useCallback(() => {
    setDraft(DEFAULT_ACCESS_FILTERS);
    setApplied(DEFAULT_ACCESS_FILTERS);
    setAppSearch("");
    setAppPage(1);
  }, []);

  const handleAppSearchChange = useCallback((val: string) => {
    setAppSearch(val);
    setAppPage(1);
  }, []);

  return {
    rootRef,
    draft,
    setDraft,
    applied,
    sortMode,
    setSortMode,
    appSearch,
    handleAppSearchChange,
    appPage,
    appSort,
    changeAppSort,
    setAppPage,
    autoRefresh,
    setAutoRefresh,
    detailApp,
    setDetailApp,
    clientAliases,
    snapshot,
    sources,
    inboundOptions,
    clientOptions,
    applications,
    selectedSource,
    snapshotQuery,
    sourcesSnapshotQuery,
    appsQuery,
    hasSourceFilter,
    nowSec,
    refreshAll,
    submitDraftFilters,
    updateImmediateField,
    selectSourceIp,
    selectInbound,
    clearSourceIp,
    selectClientFromChip,
    resetAllFilters,
  };
}
