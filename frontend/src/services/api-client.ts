import { newIdemKey } from "@/lib/crypto";
import { notificationText } from "@/lib/notifications";

declare global {
  interface Window {
    __NP_BASE__?: string;
  }
}

export function getBasePath(): string {
  if (typeof window === "undefined") return "";
  const b = window.__NP_BASE__ || "";
  if (!b || b === "__BASE_" + "PATH__") return "";
  return b.replace(/\/+$/, "");
}

export function apiUrl(path: string): string {
  const normalized = path.startsWith("/") ? path : `/${path}`;
  return `${getBasePath()}/api${normalized}`;
}

export class ApiError extends Error {
  status: number;
  code: string;
  field?: string;
  data: Record<string, unknown>;

  constructor(status: number, data: Record<string, unknown>, message?: string) {
    super(message || String(data.error || data.message || `请求失败 (${status})`));
    this.name = "ApiError";
    this.status = status;
    this.code = String(data.code || "");
    this.field = typeof data.field === "string" ? data.field : undefined;
    this.data = data;
  }
}

type UnauthorizedHandler = (reasonMsg: string) => void;
let onUnauthorizedHandler: UnauthorizedHandler | null = null;
let currentSessionGeneration = 1;

export function registerUnauthorizedHandler(handler: UnauthorizedHandler | null) {
  onUnauthorizedHandler = handler;
}

export function setApiSessionGeneration(generation: number) {
  currentSessionGeneration = generation;
}

export function getApiSessionGeneration(): number {
  return currentSessionGeneration;
}

export interface ApiRawResult<T = Record<string, unknown>> {
  ok: boolean;
  status: number;
  data: T;
}

export async function apiFetchRaw<T = Record<string, unknown>>(
  path: string,
  opts: RequestInit = {}
): Promise<ApiRawResult<T>> {
  const reqGeneration = currentSessionGeneration;
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(opts.headers as Record<string, string> | undefined),
  };

  const res = await fetch(apiUrl(path), {
    credentials: "same-origin",
    ...opts,
    headers,
  });

  const text = await res.text();
  let data: Record<string, unknown> = {};
  try {
    data = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  } catch {
    data = { error: text };
  }

  if (res.status === 401) {
    const code = String(data.code || "");
    const cleanPath = path.split("?")[0];
    const isPasswordCheck =
      (cleanPath === "/auth/login" ||
        cleanPath === "/auth/reauthenticate" ||
        cleanPath === "/auth/password") &&
      (code === "INVALID_CREDENTIALS" || code === "INVALID_CURRENT_PASSWORD");

    if (!isPasswordCheck && cleanPath !== "/auth/status" && cleanPath !== "/auth/logout") {
      const reason = String(data.message || "登录状态已失效，请重新登录");
      if (reqGeneration === currentSessionGeneration) {
        onUnauthorizedHandler?.(reason);
      }
      throw new ApiError(401, data, reason);
    }
  }

  return {
    ok: res.ok,
    status: res.status,
    data: data as T,
  };
}

export async function apiFetch<T = Record<string, unknown>>(
  path: string,
  opts: RequestInit = {}
): Promise<T> {
  const r = await apiFetchRaw<T & { error?: string; message?: string; code?: string }>(path, opts);
  if (!r.ok) {
    throw new ApiError(r.status, r.data as Record<string, unknown>);
  }
  return r.data;
}

export function withIdempotency(prefix: string, extraHeaders?: Record<string, string>) {
  return {
    "Idempotency-Key": newIdemKey(prefix),
    ...(extraHeaders || {}),
  };
}

export async function downloadProtectedFile(
  path: string,
  filename: string,
  reauthToken: string
): Promise<void> {
  const reqGeneration = currentSessionGeneration;
  const res = await fetch(apiUrl(path), {
    credentials: "same-origin",
    headers: { "X-Reauth-Token": reauthToken },
  });
  if (res.status === 401) {
    if (reqGeneration === currentSessionGeneration) {
      onUnauthorizedHandler?.("会话已失效，请重新登录");
    }
    throw new Error("会话已失效，请重新登录");
  }
  if (!res.ok) {
    let msg = `下载失败 (${res.status})`;
    try {
      const j = (await res.json()) as { message?: string; error?: string };
      msg = j.message || j.error || msg;
    } catch {
      // keep fallback message
    }
    throw new Error(notificationText(msg, "err"));
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
