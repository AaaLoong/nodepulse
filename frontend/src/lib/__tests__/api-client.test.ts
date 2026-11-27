import test from "node:test";
import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const srcRoot = path.resolve(here, "../..");

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier.startsWith("@/")) {
      const target = path.join(srcRoot, `${specifier.slice(2)}.ts`);
      return { url: pathToFileURL(target).href, shortCircuit: true };
    }
    return nextResolve(specifier, context);
  },
});

const apiClient = await import("../../services/api-client.ts");

function setWindowBase(base: string | undefined) {
  (globalThis as Record<string, unknown>).window =
    base === undefined ? {} : { __NP_BASE__: base };
}

test("getBasePath and apiUrl handle placeholder, trailing slashes, and hidden prefix", () => {
  setWindowBase(undefined);
  assert.equal(apiClient.getBasePath(), "");
  assert.equal(apiClient.apiUrl("/auth/status"), "/api/auth/status");

  setWindowBase("__BASE_" + "PATH__");
  assert.equal(apiClient.getBasePath(), "");

  setWindowBase("/np-secret42/");
  assert.equal(apiClient.getBasePath(), "/np-secret42");
  assert.equal(apiClient.apiUrl("overview"), "/np-secret42/api/overview");

  setWindowBase("/np-secret42");
  assert.equal(apiClient.apiUrl("/inbounds"), "/np-secret42/api/inbounds");
});

test("withIdempotency attaches unique Idempotency-Key header", () => {
  const h1 = apiClient.withIdempotency("create-user", { "X-Custom": "1" });
  const h2 = apiClient.withIdempotency("create-user");
  assert.ok(h1["Idempotency-Key"].startsWith("create-user-"));
  assert.equal(h1["X-Custom"], "1");
  assert.notEqual(h1["Idempotency-Key"], h2["Idempotency-Key"]);
});

test("apiFetchRaw 401 handler fires only for active session non-excluded endpoints", async () => {
  setWindowBase("/np-secret42");
  const originalFetch = globalThis.fetch;
  const reasons: string[] = [];
  apiClient.registerUnauthorizedHandler((r) => reasons.push(r));
  apiClient.setApiSessionGeneration(1);

  try {
    // 1. Standard endpoint 401 triggers handler
    globalThis.fetch = async () =>
      new Response(JSON.stringify({ code: "UNAUTHORIZED", message: "会话已过期" }), {
        status: 401,
      });
    await assert.rejects(
      () => apiClient.apiFetchRaw("/overview"),
      (err: unknown) => err instanceof apiClient.ApiError && err.status === 401
    );
    assert.deepEqual(reasons, ["会话已过期"]);

    // 2. /auth/status & /auth/logout 401 do NOT trigger handler
    reasons.length = 0;
    const statusRes = await apiClient.apiFetchRaw("/auth/status");
    assert.equal(statusRes.status, 401);
    const logoutRes = await apiClient.apiFetchRaw("/auth/logout", { method: "POST" });
    assert.equal(logoutRes.status, 401);
    assert.equal(reasons.length, 0);

    // 3. Password-check INVALID_CREDENTIALS on login/reauth does NOT trigger handler
    globalThis.fetch = async () =>
      new Response(JSON.stringify({ code: "INVALID_CREDENTIALS", message: "密码错误" }), {
        status: 401,
      });
    const loginRes = await apiClient.apiFetchRaw("/auth/login", { method: "POST" });
    assert.equal(loginRes.ok, false);
    assert.equal(loginRes.status, 401);
    const reauthRes = await apiClient.apiFetchRaw("/auth/reauthenticate", { method: "POST" });
    assert.equal(reauthRes.status, 401);
    assert.equal(reasons.length, 0);

    // 4. Stale 401 from an older session generation must NOT log out newer session
    globalThis.fetch = async () => {
      apiClient.setApiSessionGeneration(2);
      return new Response(JSON.stringify({ code: "UNAUTHORIZED", message: "旧会话过期" }), {
        status: 401,
      });
    };
    await assert.rejects(
      () => apiClient.apiFetchRaw("/overview"),
      (err: unknown) => err instanceof apiClient.ApiError && err.status === 401
    );
    assert.equal(reasons.length, 0);
  } finally {
    apiClient.registerUnauthorizedHandler(null);
    globalThis.fetch = originalFetch;
    delete (globalThis as Record<string, unknown>).window;
  }
});
