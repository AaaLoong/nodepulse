const TZ_OFFSET_SECS = 8 * 3600; // Asia/Shanghai (UTC+8, SPEC USR-04)

export function fmtBytes(b: number | null | undefined): string {
  const v = Math.max(0, Number(b) || 0);
  if (v === 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = Math.floor(Math.log(v) / Math.log(1024));
  i = Math.min(i, units.length - 1);
  const num = v / Math.pow(1024, i);
  return (num >= 100 ? num.toFixed(0) : num >= 10 ? num.toFixed(1) : num.toFixed(2)) + " " + units[i];
}

export function fmtBps(bps: number | null | undefined): string {
  const v = Math.max(0, Number(bps) || 0);
  if (v < 1000) return v.toFixed(0) + " bps";
  if (v < 1e6) return (v / 1e3).toFixed(1) + " Kbps";
  if (v < 1e9) return (v / 1e6).toFixed(1) + " Mbps";
  return (v / 1e9).toFixed(2) + " Gbps";
}

export function fmtUptime(sec: number | null | undefined): string {
  const s = Number(sec) || 0;
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `已运行 ${d} 天 ${h} 小时`;
  if (h > 0) return `已运行 ${h} 小时 ${m} 分钟`;
  return `已运行 ${m} 分钟`;
}

export function fmtCountdown(sec: number): string {
  const s = Math.max(0, Math.floor(sec));
  const hh = Math.floor(s / 3600);
  const mm = Math.floor((s % 3600) / 60);
  const ss = s % 60;
  if (hh > 0) return `${hh}h${String(mm).padStart(2, "0")}m`;
  return `${String(mm).padStart(2, "0")}:${String(ss).padStart(2, "0")}`;
}

export function shanghaiParts(ts: number) {
  const d = new Date((Number(ts) + TZ_OFFSET_SECS) * 1000);
  return {
    y: d.getUTCFullYear(),
    m: String(d.getUTCMonth() + 1).padStart(2, "0"),
    d: String(d.getUTCDate()).padStart(2, "0"),
    hh: String(d.getUTCHours()).padStart(2, "0"),
    mm: String(d.getUTCMinutes()).padStart(2, "0"),
    ss: String(d.getUTCSeconds()).padStart(2, "0"),
  };
}

export function fmtDate(ts: number | null | undefined): string {
  if (!ts || ts <= 0) return "永不过期";
  const p = shanghaiParts(ts);
  if (p.hh === "00" && p.mm === "00" && p.ss === "00") {
    const prev = shanghaiParts(ts - 86400);
    return `${prev.y}-${prev.m}-${prev.d} (次日00:00截止)`;
  }
  return `${p.y}-${p.m}-${p.d} ${p.hh}:${p.mm} CST`;
}

export function expireToInputDate(ts: number | null | undefined): string {
  if (!ts || ts <= 0) return "";
  const p = shanghaiParts(ts);
  if (p.hh === "00" && p.mm === "00" && p.ss === "00") {
    const prev = shanghaiParts(ts - 86400);
    return `${prev.y}-${prev.m}-${prev.d}`;
  }
  return `${p.y}-${p.m}-${p.d}`;
}

export function fmtDateTime(ts: number | null | undefined): string {
  if (!ts || ts <= 0) return "--";
  const p = shanghaiParts(ts);
  return `${p.y}-${p.m}-${p.d} ${p.hh}:${p.mm}:${p.ss}`;
}

export function fmtTimeHM(ts: number): string {
  const p = shanghaiParts(ts);
  return `${p.hh}:${p.mm}`;
}
