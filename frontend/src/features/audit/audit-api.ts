import { apiFetchRaw } from "@/services/api-client";
import { auditApi } from "@/services/endpoints";

export const AUDIT_PAGE_SIZE = 30;

export type WebhookSeverity = "info" | "warning" | "critical";

export interface WebhookDispatchOutcome {
  delivered: boolean;
  status: "sent" | "failed" | "deduped" | "skipped" | string;
  attempts: number;
  http_status: number;
  error: string;
  delivery_id: number;
}

export const auditFeatureApi = {
  getWebhook: () => auditApi.getWebhook(),

  saveWebhook: (payload: Record<string, unknown>) => auditApi.saveWebhook(payload),

  testWebhookRaw: (message: string) =>
    apiFetchRaw<{
      ok?: boolean;
      outcome?: WebhookDispatchOutcome;
      message?: string;
      error?: string;
    }>("/alerts/webhooks/test", {
      method: "POST",
      body: JSON.stringify({ message }),
    }),

  listLogs: (query: string) => auditApi.listLogs(query),
};

export function normalizeWebhookSeverity(raw?: string | null): WebhookSeverity {
  const s = (raw || "").trim().toLowerCase();
  if (s === "info") return "info";
  if (s === "critical" || s === "error") return "critical";
  return "warning";
}

export function looksLikeMaskedWebhookUrl(url: string, maskedHint?: string | null): boolean {
  const trimmed = url.trim();
  if (!trimmed) return false;
  if (maskedHint && maskedHint.includes("***") && trimmed === maskedHint.trim()) {
    return true;
  }
  const withoutScheme = trimmed.replace(/^https?:\/\//i, "");
  const authority = withoutScheme.split(/[/?#]/)[0] || "";
  if (authority.includes("***@")) return true;
  const qIdx = trimmed.indexOf("?");
  if (qIdx >= 0) {
    const query = trimmed.slice(qIdx + 1);
    if (/(?:^|&)[^=]+=\*{3,}(?:&|$)/.test(query)) return true;
  }
  return false;
}

export function validateWebhookUrlInput(
  rawUrl: string,
  maskedHint?: string | null
): string | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return "请输入包含 http:// 或 https:// 前缀的完整 Webhook URL（不能留空或使用脱敏占位提交）";
  }
  if (trimmed.length > 1024) {
    return "Webhook URL 长度不能超过 1024 个字符";
  }
  if (looksLikeMaskedWebhookUrl(trimmed, maskedHint)) {
    return "检测到脱敏占位 URL，请输入完整真实的 Webhook URL";
  }
  if (trimmed.startsWith("-") || /[\s\u0000-\u001F\u007F]/.test(trimmed)) {
    return "Webhook URL 不能以 - 开头，且不能包含空白或控制字符";
  }
  if (!/^https?:\/\//i.test(trimmed)) {
    return "Webhook URL 必须以 https:// 或 http:// 开头";
  }
  const rest = trimmed.replace(/^https?:\/\//i, "");
  const hostPart = rest.split(/[/?#]/)[0] || "";
  const hostOnly = hostPart.includes("@") ? hostPart.split("@").pop() || "" : hostPart;
  if (!hostOnly) {
    return "Webhook URL 缺少有效主机名";
  }
  return null;
}

export function formatDeliveryStatus(status: string): {
  label: string;
  variant: "ok" | "neutral" | "warn" | "err";
} {
  switch (status) {
    case "sent":
    case "delivered":
    case "ok":
      return { label: "发送成功", variant: "ok" };
    case "deduped":
      return { label: "去重跳过", variant: "neutral" };
    case "skipped":
      return { label: "已跳过", variant: "warn" };
    case "failed":
      return { label: "投递失败", variant: "err" };
    default:
      return { label: status || "未知", variant: "err" };
  }
}

export function formatAuditResultVariant(
  result: string
): "ok" | "warn" | "err" | "neutral" {
  switch (result) {
    case "ok":
      return "ok";
    case "rolled_back":
    case "degraded":
      return "warn";
    case "failed":
    case "error":
    case "denied":
      return "err";
    default:
      return "neutral";
  }
}
