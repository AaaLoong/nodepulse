export type NotificationType = "ok" | "err" | "warn" | "info";

/**
 * Pure Chinese notification text normalization (never mutates raw API payloads or log data).
 */
export function notificationText(value: unknown, type: NotificationType = "err"): string {
  const obj = value && typeof value === "object" ? (value as { message?: unknown; error?: unknown; code?: unknown }) : null;
  const raw = String(obj ? obj.message || obj.error || "" : value ?? "").trim();
  const code = obj && typeof obj.code === "string" ? obj.code : "";
  const fallback =
    type === "ok"
      ? "操作成功。"
      : type === "warn"
        ? "出现警告，请查看日志了解详情。"
        : type === "info"
          ? "有新的系统提示，请查看日志了解详情。"
          : "操作失败，请查看日志了解详情。";
  if (!raw) return fallback;

  const causes: Array<[RegExp, string]> = [
    [/(?:unknown option|unrecognized flag|invalid option).*quic/i, "当前证书探测工具不支持快速传输协议，无法完成握手验证。"],
    [/failed to fetch|networkerror|network request failed|load failed/i, "网络请求失败，请检查连接后重试。"],
    [/connection refused|actively refused/i, "目标服务拒绝连接，请检查服务是否运行。"],
    [/timed? ?out|timeout|deadline exceeded/i, "请求超时，请稍后重试。"],
    [/database (?:is )?locked|database busy/i, "数据库正忙，请稍后重试。"],
    [/disk full|no space left|insufficient disk space/i, "磁盘空间不足，请释放空间后重试。"],
    [/permission denied|operation not permitted|access is denied/i, "权限不足，无法完成操作。"],
    [/no such file|file not found|cannot find the file/i, "所需文件不存在，请检查文件路径。"],
    [/certificate.*expired|certexpired/i, "证书已过期，请检查证书续期状态。"],
    [/notvalidforname|hostname mismatch|certificate.*name.*mismatch/i, "证书域名不匹配，请检查服务域名和证书。"],
    [/unknownissuer|unknown ca|self.signed|certificate verify failed|invalid peer certificate/i, "证书信任链验证失败，请检查证书及信任配置。"],
    [/connection reset|broken pipe|unexpected eof|unexpected end of/i, "连接或响应意外中断，请检查服务后重试。"],
    [/name or service not known|failed to lookup|dns.*(?:failed|error)/i, "域名解析失败，请检查网络及解析配置。"],
    [/rate limit|too many requests/i, "请求过于频繁，请稍后重试。"],
    [/invalid credentials|invalid password|unauthorized/i, "身份验证失败，请检查账号密码或重新登录。"],
    [/invalid json|unexpected token|json.*parse/i, "响应或提交的数据格式不正确，请检查后重试。"],
  ];

  for (const [pattern, translated] of causes) {
    if (pattern.test(raw)) {
      const prefix = raw.match(/^([\u3400-\u9fff][\u3400-\u9fff\d\s，、（）()]{1,36})\s*[:：]/);
      return (prefix ? prefix[1].trim() + "：" : "") + translated;
    }
  }

  const codes: Record<string, string> = {
    INVALID_CREDENTIALS: "账号或密码不正确。",
    INVALID_CURRENT_PASSWORD: "当前密码不正确。",
    REAUTH_REQUIRED: "请先完成密码验证。",
    REAUTH_INVALID: "密码验证已失效，请重新验证。",
    VERSION_CONFLICT: "数据已发生变化，请刷新后重试。",
    PORT_CONFLICT: "端口已被占用，请更换端口。",
    CONFIG_APPLY_FAILED: "配置应用失败，请检查配置和服务日志。",
    CORE_RESTART_FAILED: "内核重启失败，请查看服务日志。",
    DB_ERROR: "数据库操作失败，请查看日志。",
    MAINTENANCE_ACTIVE: "系统维护中，请稍后重试。",
    RECOVERY_IN_PROGRESS: "系统正在恢复，请稍后重试。",
    RECOVERY_DEGRADED_RESTRICTED: "恢复出现异常，部分操作暂时受限。",
    IDEMPOTENCY_CONFLICT: "重复请求的内容不一致，请重新提交。",
    IDEMPOTENCY_IN_PROGRESS: "该操作正在处理中，请勿重复提交。",
    IDEMPOTENCY_KEY_EXPIRED: "操作请求已过期，请重新提交。",
    RATE_LIMITED: "请求过于频繁，请稍后重试。",
    ROLLBACK_CONFIG_INCOMPATIBLE: "目标版本与当前配置不兼容，请检查回滚配置。",
    SAVED_CONFIG_ALSO_INCOMPATIBLE: "已保存的配置也与目标版本不兼容。",
    PAYLOAD_TOO_LARGE: "提交内容过大，请缩小后重试。",
    NOT_FOUND: "请求的资源不存在。",
    METHOD_NOT_ALLOWED: "当前操作方式不受支持。",
    INVALID_JSON: "提交的数据格式不正确。",
    CERT_CHECK_FAILED: "证书巡检失败，请查看日志。",
  };

  if (code && codes[code] && !/[\u3400-\u9fff]/.test(raw)) {
    return codes[code];
  }

  let text = raw;
  const phrases: Array<[RegExp, string]> = [
    [/\b(?:successfully|succeeded|success|ok)\b/gi, "成功"],
    [/\brolled_back\b/gi, "已回滚"],
    [/\bcancelled\b/gi, "已取消"],
    [/\bdegraded\b/gi, "异常受限"],
    [/\bpending_apply\b/gi, "等待应用"],
    [/\bpending\b/gi, "等待处理"],
    [/\bqueued\b/gi, "排队中"],
    [/\bdownloading\b/gi, "下载中"],
    [/\bverifying\b/gi, "校验中"],
    [/\bvalidating\b/gi, "验证中"],
    [/\bswitching\b/gi, "切换中"],
    [/\brestarting\b/gi, "重启中"],
    [/\bhealth_checking\b/gi, "健康检查中"],
    [/\bapplied\b/gi, "已生效"],
    [/\bfailed\b/gi, "失败"],
    [/\bdelivered\b/gi, "已送达"],
    [/\bskipped\b/gi, "已跳过"],
    [/\brunning\b/gi, "运行中"],
    [/\bstopped\b/gi, "已停止"],
    [/\b(?:hysteria-server|hysteria2|hy2)\b/gi, "高速代理"],
    [/\bquic\b/gi, "快速传输协议"],
    [/\bxray\b/gi, "代理内核"],
    [/\breality\b/gi, "真实握手"],
    [/\bnginx\b/gi, "网页服务"],
    [/\bopenssl\b/gi, "证书工具"],
    [/\b(?:tls|ssl)\b/gi, "加密连接"],
    [/\bwebhook\b/gi, "告警推送"],
    [/\bgithub\b/gi, "官方仓库"],
    [/\breleases?\b/gi, "版本列表"],
    [/\btokens?\b/gi, "令牌"],
    [/\bcred\s+v(\d+)/gi, "凭证版本 $1"],
    [/\bv(?=\d)/gi, "版本 "],
    [/\bhttp\b/gi, "响应状态"],
    [/\burl\b/gi, "地址"],
    [/\bhook\b/gi, "续期脚本"],
    [/\bverify return code:\s*0\s*\(成功\)/gi, "证书验证通过"],
    [/\bsni\s*=/gi, "服务域名="],
    [/\bexit_code\s*=/gi, "退出状态="],
  ];

  for (const [pattern, translated] of phrases) {
    text = text.replace(pattern, translated);
  }

  text = text
    .replace(/https?:\/\/[^\s，；）)]+/gi, "目标地址")
    .replace(/\b(?:[a-z0-9-]+\.)+[a-z][a-z0-9.-]*\b/gi, "目标文件或域名")
    .replace(/\b[0-9a-f]{8}-[0-9a-f-]{27,}\b/gi, "指定任务")
    .replace(/\btask-[a-z0-9-]+\b/gi, "指定任务");

  if (!/[a-z]/i.test(text)) return text;

  const prefix = text.match(/^([\u3400-\u9fff][\u3400-\u9fff\d\s，、（）()]{1,48})\s*[:：]/);
  return prefix ? prefix[1].trim() + "：" + fallback : fallback;
}
