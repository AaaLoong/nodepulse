import type { AggregateSeriesRow } from "@/types/api";

export interface AggFilterValues {
  granularity: string;
  userId: string;
  protocol: string;
  inboundTag: string;
  from: string;
  to: string;
}

export interface AccessDetailsFilterValues {
  userId: string;
  protocol: string;
  inboundTag: string;
  appCategory: string;
}

export interface PeriodBucket {
  period_key: string;
  up_bytes: number;
  down_bytes: number;
  total_bytes: number;
}

export function buildAggQueryString(filter: AggFilterValues): string {
  const q = new URLSearchParams();
  q.set("granularity", filter.granularity || "day");
  if (filter.userId) q.set("user_id", filter.userId);
  if (filter.protocol) q.set("protocol", filter.protocol);
  if (filter.inboundTag.trim()) q.set("inbound_tag", filter.inboundTag.trim());
  if (filter.from.trim()) q.set("from", filter.from.trim());
  if (filter.to.trim()) q.set("to", filter.to.trim());
  return q.toString();
}

export function buildAccessDetailsQueryString(
  filter: AccessDetailsFilterValues,
  page: number,
  pageSize = 50
): string {
  const q = new URLSearchParams({
    page: String(Math.max(1, page)),
    page_size: String(pageSize),
  });
  if (filter.userId) q.set("user_id", filter.userId);
  if (filter.protocol) q.set("protocol", filter.protocol);
  if (filter.inboundTag.trim()) q.set("inbound_tag", filter.inboundTag.trim());
  if (filter.appCategory.trim()) q.set("app_category", filter.appCategory.trim());
  return q.toString();
}

/**
 * Aggregate raw API series rows by period_key without fabricating missing buckets.
 */
export function groupSeriesByPeriod(series: AggregateSeriesRow[]): PeriodBucket[] {
  const map = new Map<string, PeriodBucket>();
  for (const row of series) {
    const key = row.period_key || "";
    if (!key) continue;
    const prev = map.get(key) || { period_key: key, up_bytes: 0, down_bytes: 0, total_bytes: 0 };
    const up = Number(row.up_bytes) || 0;
    const down = Number(row.down_bytes) || 0;
    const tot = Number(row.total_bytes) || up + down;
    prev.up_bytes += up;
    prev.down_bytes += down;
    prev.total_bytes += tot;
    map.set(key, prev);
  }
  return Array.from(map.values()).sort((a, b) => a.period_key.localeCompare(b.period_key));
}

export function isFieldUnavailable(
  val: string | null | undefined,
  unavailableFields: string[] | undefined,
  keyName: string
): boolean {
  if (val === "unavailable" || val === null || val === undefined || val === "") return true;
  return Array.isArray(unavailableFields) && unavailableFields.includes(keyName);
}

export const PURGE_CONFIRM_PHRASE = "PURGE_PERMANENT_AGGREGATES";

export function validateManualPurgeInput(input: {
  confirm: string;
  from: string;
  to: string;
  userIdRaw: string;
}): { ok: true; userId: number | null } | { ok: false; error: string } {
  const fromTrim = input.from.trim();
  const toTrim = input.to.trim();
  if (!fromTrim || !toTrim) {
    return { ok: false, error: "请填写完整的起始周期与截止周期" };
  }
  const uidTrim = input.userIdRaw.trim();
  let parsedUid: number | null = null;
  if (uidTrim) {
    const n = Number(uidTrim);
    if (!Number.isInteger(n) || n <= 0) {
      return { ok: false, error: "指定用户 ID 必须为正整数（留空表示全部用户）" };
    }
    parsedUid = n;
  }
  if (input.confirm.trim() !== PURGE_CONFIRM_PHRASE) {
    return {
      ok: false,
      error: `请输入准确的确认口令 ${PURGE_CONFIRM_PHRASE}`,
    };
  }
  return { ok: true, userId: parsedUid };
}
