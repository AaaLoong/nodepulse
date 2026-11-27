import type {
  AccessAnalyticsSnapshot,
  AccessApplicationSummary,
  AccessClientOption,
  AccessInboundOption,
  AccessSourceItem,
  InboundItem,
} from "@/types/api";

export type AccessHoursValue = "1" | "24" | "168" | "720";
export type AccessSortMode = "traffic" | "rate" | "recent";
export type AppSortKey = "traffic" | "up" | "down" | "rate" | "targets" | "connections" | "last_seen";
export interface AppSort { key: AppSortKey; direction: "asc" | "desc" }
export const DEFAULT_APP_SORT: AppSort = { key: "traffic", direction: "desc" };

export function sortAccessApps(apps: AccessApplicationSummary[], sort: AppSort): AccessApplicationSummary[] {
  const value = (app: AccessApplicationSummary) => {
    if (sort.key === "traffic") return sanitizeNonNegative(app.up) + sanitizeNonNegative(app.down);
    if (sort.key === "rate") return sanitizeNonNegative(app.up_rate) + sanitizeNonNegative(app.down_rate);
    if (sort.key === "last_seen") return normalizeUnixTsMilliseconds(app.last_seen);
    return sanitizeNonNegative(app[sort.key]);
  };
  return apps.slice().sort((a, b) =>
    (value(a) - value(b)) * (sort.direction === "asc" ? 1 : -1) ||
    (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)
  );
}

export interface AccessFilterState {
  hours: AccessHoursValue;
  inbound: string;
  client: string;
  sourceIp: string;
  search: string;
}

export const DEFAULT_ACCESS_FILTERS: AccessFilterState = {
  hours: "24",
  inbound: "",
  client: "",
  sourceIp: "",
  search: "",
};

export const ACCESS_RANGE_OPTIONS: Array<{ value: AccessHoursValue; label: string }> = [
  { value: "1", label: "最近一小时" },
  { value: "24", label: "最近一天" },
  { value: "168", label: "最近七天" },
  { value: "720", label: "最近三十天" },
];

export function buildAccessQueryParams(
  filters: AccessFilterState,
  includeSourceIp: boolean
): URLSearchParams {
  const q = new URLSearchParams();
  q.set("hours", filters.hours || "24");
  const inbound = filters.inbound.trim();
  if (inbound) q.set("inbound", inbound);
  const client = filters.client.trim();
  if (client) {
    if (client.startsWith("client:")) {
      const idPart = client.slice("client:".length);
      const numId = Number(idPart);
      if (Number.isInteger(numId) && numId > 0) {
        q.set("client_id", String(numId));
      } else if (idPart) {
        q.set("email", idPart);
      }
    } else {
      q.set("email", client);
    }
  }
  const search = filters.search.trim();
  if (search) q.set("search", search);
  const sourceIp = filters.sourceIp.trim();
  if (includeSourceIp && sourceIp) q.set("source_ip", sourceIp);
  return q;
}

export function mergeInboundOptions(
  propInbounds: InboundItem[],
  apiInbounds?: AccessInboundOption[]
): AccessInboundOption[] {
  const byTag = new Map<string, AccessInboundOption>();
  for (const ib of propInbounds) {
    if (!ib.tag) continue;
    byTag.set(ib.tag, {
      id: ib.id,
      tag: ib.tag,
      remark: ib.remark,
      protocol: ib.protocol,
      port: ib.port,
    });
  }
  for (const opt of apiInbounds || []) {
    if (!opt.tag) continue;
    const prev = byTag.get(opt.tag);
    byTag.set(opt.tag, {
      id: opt.id ?? prev?.id,
      tag: opt.tag,
      remark: opt.remark ?? prev?.remark,
      protocol: opt.protocol ?? prev?.protocol,
      port: opt.port ?? prev?.port ?? 0,
    });
  }
  return Array.from(byTag.values());
}

export function buildClientLookup(clients: AccessClientOption[]): Map<string, AccessClientOption> {
  const map = new Map<string, AccessClientOption>();
  for (const client of clients) {
    if (client.identity) map.set(client.identity, client);
    for (const alias of client.aliases || []) {
      if (alias) map.set(alias, client);
    }
  }
  return map;
}

export function resolveClientFilterValue(
  client?: AccessClientOption,
  rawIdentity = ""
): string {
  if (client?.id && client.id > 0) return `client:${client.id}`;
  return rawIdentity || client?.identity || "";
}

export function sortAccessSources(
  sources: AccessSourceItem[],
  sortMode: AccessSortMode
): AccessSourceItem[] {
  const list = sources.slice();
  if (sortMode === "rate") {
    return list.sort(
      (a, b) => (b.up_rate || 0) + (b.down_rate || 0) - ((a.up_rate || 0) + (a.down_rate || 0))
    );
  }
  if (sortMode === "recent") {
    return list.sort((a, b) => (b.last_seen || 0) - (a.last_seen || 0));
  }
  return list.sort((a, b) => (b.up || 0) + (b.down || 0) - ((a.up || 0) + (a.down || 0)));
}

export interface PaginatedAppsResult {
  items: AccessApplicationSummary[];
  filteredTotal: number;
  grandTotalBytes: number;
  page: number;
  totalPages: number;
}

export function filterAndPaginateApps(
  apps: AccessApplicationSummary[],
  keyword: string,
  requestedPage: number,
  pageSize = 15,
  sort: AppSort = DEFAULT_APP_SORT
): PaginatedAppsResult {
  const kw = keyword.trim().toLowerCase();
  const grandTotalBytes = apps.reduce(
    (sum, app) => sum + (app.up || 0) + (app.down || 0),
    0
  );
  const filtered = kw
    ? apps.filter((app) => (app.name || "").toLowerCase().includes(kw))
    : apps;
  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const page = Math.min(Math.max(1, requestedPage), totalPages);
  const items = sortAccessApps(filtered, sort).slice((page - 1) * pageSize, page * pageSize);
  return {
    items,
    filteredTotal: filtered.length,
    grandTotalBytes,
    page,
    totalPages,
  };
}

export function normalizeUnixTsSeconds(ts: number | null | undefined): number {
  const num = Number(ts);
  if (!Number.isFinite(num) || num <= 0) return 0;
  return num > 1e12 ? Math.floor(num / 1000) : Math.floor(num);
}

function normalizeUnixTsMilliseconds(ts: number | null | undefined): number {
  const num = Number(ts);
  if (!Number.isFinite(num) || num <= 0) return 0;
  return num > 1e12 ? num : num * 1000;
}

export function formatByteRate(bytesPerSec: number | null | undefined): string {
  const num = Number(bytesPerSec);
  if (!Number.isFinite(num) || num <= 0) return "0 B/s";
  if (num < 0.01) return "< 0.01 B/s";
  const units = ["B/s", "KB/s", "MB/s", "GB/s", "TB/s"];
  let idx = num < 1 ? 0 : Math.floor(Math.log(num) / Math.log(1024));
  idx = Math.min(units.length - 1, Math.max(0, idx));
  const scaled = num / Math.pow(1024, idx);
  const formatted =
    scaled >= 100
      ? scaled.toFixed(0)
      : scaled >= 10
        ? scaled.toFixed(1)
        : scaled.toFixed(2);
  return `${formatted} ${units[idx]}`;
}

export interface LastSeenDisplay {
  relativeText: string;
  exactTitle: string;
  hasRecord: boolean;
}

export function formatRelativeLastSeen(
  lastSeen: number | null | undefined,
  nowInput?: number | null
): string {
  const tsMs = normalizeUnixTsMilliseconds(lastSeen);
  if (tsMs <= 0) return "暂无记录";
  const resolvedNow =
    nowInput === undefined || nowInput === null
      ? Date.now()
      : normalizeUnixTsMilliseconds(nowInput);
  const nowMs = resolvedNow > 0 ? resolvedNow : Date.now();
  const diffSec = Math.max(0, Math.floor((nowMs - tsMs) / 1000));
  if (diffSec < 60) return `${diffSec} 秒前`;
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)} 分钟前`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)} 小时前`;
  return `${Math.floor(diffSec / 86400)} 天前`;
}

export function formatLastSeenDisplay(
  lastSeen: number | null | undefined,
  nowInput: number | null | undefined,
  formatDateTimeFn: (tsSec: number) => string
): LastSeenDisplay {
  const tsSec = normalizeUnixTsSeconds(lastSeen);
  if (tsSec <= 0) {
    return {
      relativeText: "暂无记录",
      exactTitle: "暂无记录",
      hasRecord: false,
    };
  }
  return {
    relativeText: formatRelativeLastSeen(lastSeen, nowInput),
    exactTitle: `北京时间 ${formatDateTimeFn(tsSec)}`,
    hasRecord: true,
  };
}

export interface AppTrafficSegments {
  upBytes: number;
  downBytes: number;
  totalBytes: number;
  totalSharePct: number;
  upBarPct: number;
  downBarPct: number;
  upWithinAppPct: number;
  downWithinAppPct: number;
}

function sanitizeNonNegative(value: number | null | undefined): number {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? n : 0;
}

export function computeAppTrafficSegments(
  up: number | null | undefined,
  down: number | null | undefined,
  grandTotalBytes: number | null | undefined
): AppTrafficSegments {
  const upBytes = sanitizeNonNegative(up);
  const downBytes = sanitizeNonNegative(down);
  const totalBytes = upBytes + downBytes;
  const grandTotal = sanitizeNonNegative(grandTotalBytes);

  const rawTotalShare = grandTotal > 0 ? (100 * totalBytes) / grandTotal : 0;
  const totalSharePct = Math.max(0, Math.min(100, rawTotalShare));

  const upWithinAppPct = totalBytes > 0 ? (100 * upBytes) / totalBytes : 0;
  const downWithinAppPct = totalBytes > 0 ? (100 * downBytes) / totalBytes : 0;

  const upBarPct = upBytes > 0 && totalBytes > 0 ? upWithinAppPct : 0;
  const downBarPct =
    downBytes > 0 && totalBytes > 0
      ? upBytes > 0
        ? Math.max(0, 100 - upBarPct)
        : 100
      : 0;

  return {
    upBytes,
    downBytes,
    totalBytes,
    totalSharePct,
    upBarPct,
    downBarPct,
    upWithinAppPct,
    downWithinAppPct,
  };
}

export function formatNetworkLabel(network?: string): string {
  if (network === "tcp") return "可靠传输";
  if (network === "udp") return "数据报";
  return network || "--";
}

export function formatOutboundLabel(outbound?: string): string {
  if (outbound === "direct") return "直连";
  if (outbound === "blocked") return "拦截";
  return outbound || "--";
}

export function formatRuleKindLabel(kind?: string): string {
  if (kind === "domain") return "域名后缀";
  if (kind === "full") return "完整域名";
  if (kind === "regexp") return "正则规则";
  if (kind === "cidr") return "地址网段";
  return "规则";
}

export function buildAccessStatusNotice(
  snapshot: AccessAnalyticsSnapshot | undefined,
  formatDateTimeFn: (tsSec: number) => string
): string {
  if (!snapshot) return "正在等待采集数据";
  const statusMap: Record<string, string> = {
    collecting: "采集正常",
    waiting: "等待首批流量数据",
    stale: "采集延迟，请检查内核采集状态",
    error: "采集异常，请查看服务日志",
  };
  const statusText = statusMap[snapshot.status] || "采集状态未知";
  const tsSec = normalizeUnixTsSeconds(snapshot.updated_at);
  const updatedText = tsSec > 0 ? `更新于 ${formatDateTimeFn(tsSec)}` : "从启用时开始统计";
  const geoText = snapshot.geo_ready === false ? " · 归属地数据库不可用" : "";
  const overflowText =
    snapshot.dropped || snapshot.corrupt
      ? ` · 检测到 ${snapshot.dropped || 0} 条容量溢出、${snapshot.corrupt || 0} 条损坏记录`
      : "";
  return `${statusText} · ${updatedText}${geoText}${overflowText}`;
}
