import { test } from "node:test";
import assert from "node:assert/strict";
import { notificationText } from "../notifications.ts";
import { canonicalJsonString, sha256FallbackHex } from "../crypto.ts";
import { expireToInputDate, fmtBytes, fmtDate } from "../format.ts";
import { buildQrSvgPath } from "../qr.ts";

test("notificationText converts technical English failures to pure Chinese", () => {
  const samples = [
    new Error("Failed to fetch"),
    { code: "INVALID_CREDENTIALS", error: "invalid credentials" },
    { code: "VERSION_CONFLICT", message: "row version mismatch" },
    "tls handshake unknown option -quic",
    "connection refused at https://example.com:8443/path",
    "task-abc12345 failed with timeout",
    "totally unhandled ascii diagnostics text",
  ];

  for (const s of samples) {
    const out = notificationText(s, "err");
    assert.ok(out.length > 0);
    assert.doesNotMatch(out, /[a-z]/i, `Unexpected ASCII letters in notification: ${out}`);
  }

  assert.equal(notificationText("用户登录：invalid credentials", "err"), "用户登录：身份验证失败，请检查账号密码或重新登录。");
  assert.equal(notificationText("", "ok"), "操作成功。");
});

test("canonicalJsonString sorts keys deterministically and strips undefined", () => {
  const a = canonicalJsonString({ z: 1, a: "x", nested: { b: true, a: null }, drop: undefined });
  const b = canonicalJsonString({ nested: { a: null, b: true }, a: "x", z: 1 });
  assert.equal(a, b);
  assert.equal(a, '{"a":"x","nested":{"a":null,"b":true},"z":1}');
  assert.equal(
    sha256FallbackHex("abc"),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  );
});

test("format helpers align with Asia/Shanghai midnight boundary", () => {
  // 2026-12-02 00:00:00 CST == 2026-12-01 16:00:00 UTC == 1796140800
  const midnightCst = Date.UTC(2026, 11, 1, 16, 0, 0) / 1000;
  assert.equal(fmtDate(midnightCst), "2026-12-01 (次日00:00截止)");
  assert.equal(expireToInputDate(midnightCst), "2026-12-01");
  assert.equal(fmtDate(0), "永不过期");
  assert.equal(fmtBytes(1536), "1.50 KB");
});

test("buildQrSvgPath produces valid SVG path for normal URIs and rejects oversize input", () => {
  const qr = buildQrSvgPath("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=reality#US");
  assert.ok(qr !== null);
  assert.ok(qr.viewBox >= 29);
  assert.match(qr.path, /^M\d+/);
  assert.equal(buildQrSvgPath("x".repeat(2000)), null);
});
