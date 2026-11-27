import test from "node:test";
import assert from "node:assert/strict";
import {
  expireToInputDate,
  fmtBps,
  fmtBytes,
  fmtCountdown,
  fmtDate,
  fmtDateTime,
  fmtTimeHM,
  fmtUptime,
} from "../format.ts";

test("Asia/Shanghai expire date formatting handles midnight cutoffs and non-midnight times", () => {
  // 2026-11-26T00:00:00+08:00 == 2026-11-25T16:00:00Z
  const midnightCst = Date.parse("2026-11-26T00:00:00+08:00") / 1000;
  assert.equal(fmtDate(midnightCst), "2026-11-25 (次日00:00截止)");
  assert.equal(expireToInputDate(midnightCst), "2026-11-25");

  // Non-midnight time stays on exact CST date & time
  const afternoonCst = Date.parse("2026-11-25T14:35:00+08:00") / 1000;
  assert.equal(fmtDate(afternoonCst), "2026-11-25 14:35 CST");
  assert.equal(expireToInputDate(afternoonCst), "2026-11-25");
  assert.equal(fmtDateTime(afternoonCst), "2026-11-25 14:35:00");
  assert.equal(fmtTimeHM(afternoonCst), "14:35");

  // Never expire
  assert.equal(fmtDate(0), "永不过期");
  assert.equal(fmtDate(null), "永不过期");
  assert.equal(expireToInputDate(0), "");
  assert.equal(fmtDateTime(0), "--");
});

test("byte, bps, uptime, and countdown formatters handle edge values", () => {
  assert.equal(fmtBytes(0), "0 B");
  assert.equal(fmtBytes(-50), "0 B");
  assert.equal(fmtBytes(1024), "1.00 KB");
  assert.equal(fmtBytes(15 * 1024 * 1024), "15.0 MB");

  assert.equal(fmtBps(500), "500 bps");
  assert.equal(fmtBps(2500), "2.5 Kbps");
  assert.equal(fmtBps(15_000_000), "15.0 Mbps");
  assert.equal(fmtBps(2_500_000_000), "2.50 Gbps");

  assert.equal(fmtUptime(900), "已运行 15 分钟");
  assert.equal(fmtUptime(7320), "已运行 2 小时 2 分钟");
  assert.equal(fmtUptime(90000), "已运行 1 天 1 小时");

  assert.equal(fmtCountdown(-5), "00:00");
  assert.equal(fmtCountdown(65), "01:05");
  assert.equal(fmtCountdown(3665), "1h01m");
});
