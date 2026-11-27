import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  buildAccessDetailsQueryString,
  buildAggQueryString,
  groupSeriesByPeriod,
  isFieldUnavailable,
  PURGE_CONFIRM_PHRASE,
  validateManualPurgeInput,
} from "./trafficUtils.ts";

describe("trafficUtils", () => {
  it("builds aggregate query string with trimmed fields and defaults", () => {
    const q = buildAggQueryString({
      granularity: "month",
      userId: "42",
      protocol: "vless-reality",
      inboundTag: " in-443 ",
      from: " 2026-01 ",
      to: " 2026-11 ",
    });
    const params = new URLSearchParams(q);
    assert.equal(params.get("granularity"), "month");
    assert.equal(params.get("user_id"), "42");
    assert.equal(params.get("protocol"), "vless-reality");
    assert.equal(params.get("inbound_tag"), "in-443");
    assert.equal(params.get("from"), "2026-01");
    assert.equal(params.get("to"), "2026-11");
  });

  it("builds access details query string with pagination and filters", () => {
    const q = buildAccessDetailsQueryString(
      {
        userId: "7",
        protocol: "hysteria2",
        inboundTag: " hy2-8443 ",
        appCategory: " streaming ",
      },
      3,
      50
    );
    const params = new URLSearchParams(q);
    assert.equal(params.get("page"), "3");
    assert.equal(params.get("page_size"), "50");
    assert.equal(params.get("user_id"), "7");
    assert.equal(params.get("protocol"), "hysteria2");
    assert.equal(params.get("inbound_tag"), "hy2-8443");
    assert.equal(params.get("app_category"), "streaming");
  });

  it("groups real aggregate series by period_key without fabricating gaps", () => {
    const grouped = groupSeriesByPeriod([
      {
        period_key: "2026-11-26",
        user_id: 2,
        user_label: "bob",
        user_deleted: false,
        protocol: "hysteria2",
        inbound_tag: "hy2",
        up_bytes: 100,
        down_bytes: 200,
        total_bytes: 300,
      },
      {
        period_key: "2026-11-24",
        user_id: 1,
        user_label: "alice",
        user_deleted: false,
        protocol: "vless-reality",
        inbound_tag: "vless",
        up_bytes: 50,
        down_bytes: 150,
        total_bytes: 200,
      },
      {
        period_key: "2026-11-26",
        user_id: 1,
        user_label: "alice",
        user_deleted: false,
        protocol: "vless-reality",
        inbound_tag: "vless",
        up_bytes: 400,
        down_bytes: 600,
        total_bytes: 1000,
      },
    ]);

    assert.equal(grouped.length, 2);
    assert.deepEqual(grouped[0], {
      period_key: "2026-11-24",
      up_bytes: 50,
      down_bytes: 150,
      total_bytes: 200,
    });
    assert.deepEqual(grouped[1], {
      period_key: "2026-11-26",
      up_bytes: 500,
      down_bytes: 800,
      total_bytes: 1300,
    });
  });

  it("detects unavailable fields truthfully", () => {
    assert.equal(isFieldUnavailable("unavailable", [], "dest_host"), true);
    assert.equal(isFieldUnavailable(null, [], "up_bytes"), true);
    assert.equal(isFieldUnavailable("github.com", ["dest_host"], "dest_host"), true);
    assert.equal(isFieldUnavailable("github.com", ["dest_ip"], "dest_host"), false);
  });

  it("validates manual purge passphrase, dates, and optional user_id", () => {
    assert.deepEqual(
      validateManualPurgeInput({
        confirm: PURGE_CONFIRM_PHRASE,
        from: "2025-01-01",
        to: "2025-12-31",
        userIdRaw: "",
      }),
      { ok: true, userId: null }
    );

    assert.deepEqual(
      validateManualPurgeInput({
        confirm: ` ${PURGE_CONFIRM_PHRASE} `,
        from: "2025-01",
        to: "2025-06",
        userIdRaw: "12",
      }),
      { ok: true, userId: 12 }
    );

    const badPass = validateManualPurgeInput({
      confirm: "WRONG",
      from: "2025-01-01",
      to: "2025-01-31",
      userIdRaw: "",
    });
    assert.equal(badPass.ok, false);

    const badUid = validateManualPurgeInput({
      confirm: PURGE_CONFIRM_PHRASE,
      from: "2025-01-01",
      to: "2025-01-31",
      userIdRaw: "-3",
    });
    assert.equal(badUid.ok, false);
  });
});
