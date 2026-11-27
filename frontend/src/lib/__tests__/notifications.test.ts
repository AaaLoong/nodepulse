import test from "node:test";
import assert from "node:assert/strict";
import { notificationText } from "../notifications.ts";

test("notificationText translates backend error codes and preserves raw input objects", () => {
  const rawErr = { code: "REAUTH_REQUIRED", message: "reauth required" };
  const snapshot = JSON.stringify(rawErr);

  const text = notificationText(rawErr, "err");
  assert.equal(text, "请先完成密码验证。");
  assert.equal(JSON.stringify(rawErr), snapshot);

  assert.equal(
    notificationText({ code: "VERSION_CONFLICT", message: "version mismatch" }, "err"),
    "数据已发生变化，请刷新后重试。"
  );
  assert.equal(
    notificationText({ code: "IDEMPOTENCY_CONFLICT", message: "mismatch" }, "err"),
    "重复请求的内容不一致，请重新提交。"
  );
});

test("notificationText normalizes English failure reasons to pure Chinese without leaking URLs", () => {
  assert.equal(notificationText("Failed to fetch", "err"), "网络请求失败，请检查连接后重试。");
  assert.equal(notificationText("Request timed out", "err"), "请求超时，请稍后重试。");
  const out = notificationText("Webhook failed: https://secret.example.com/hook", "err");
  assert.ok(!out.includes("secret.example.com"));
  assert.ok(!/[a-z]/i.test(out));
});
