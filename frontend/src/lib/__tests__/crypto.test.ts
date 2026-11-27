import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  canonicalJsonHash,
  canonicalJsonString,
  newIdemKey,
  sha256FallbackHex,
} from "../crypto.ts";

test("canonicalJsonString sorts keys recursively and omits undefined properties", () => {
  const obj = {
    z: 1,
    a: undefined,
    b: { d: "测试", c: [true, null, undefined, { y: 2, x: 1 }] },
  };
  assert.equal(
    canonicalJsonString(obj),
    '{"b":{"c":[true,null,null,{"x":1,"y":2}],"d":"测试"},"z":1}'
  );
  assert.equal(canonicalJsonString(null), "null");
  assert.equal(canonicalJsonString(undefined), "null");
});

test("sha256FallbackHex matches node:crypto sha256 for ASCII and UTF-8", () => {
  const samples = [
    "",
    "{}",
    '{"action":"reveal","id":42}',
    '{"note":"北京测试节点 🚀","values":[1,2,3]}',
  ];
  for (const input of samples) {
    const expected = createHash("sha256").update(input, "utf8").digest("hex");
    assert.equal(sha256FallbackHex(input), expected);
  }
});

test("canonicalJsonHash produces deterministic SHA-256 hex without WebCrypto", async () => {
  const a = await canonicalJsonHash({ b: 2, a: 1, skip: undefined });
  const b = await canonicalJsonHash({ a: 1, b: 2 });
  const expected = createHash("sha256").update('{"a":1,"b":2}', "utf8").digest("hex");
  assert.equal(a, expected);
  assert.equal(b, expected);
});

test("newIdemKey includes prefix and generates unique tokens", () => {
  const k1 = newIdemKey("create-user");
  const k2 = newIdemKey("create-user");
  assert.ok(k1.startsWith("create-user-"));
  assert.ok(k2.startsWith("create-user-"));
  assert.notEqual(k1, k2);
});
