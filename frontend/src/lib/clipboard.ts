import { toast } from "sonner";
import { notificationText } from "./notifications";

export function notifySuccess(msg: string) {
  toast.success(notificationText(msg, "ok"));
}

export function notifyError(err: unknown) {
  toast.error(notificationText(err, "err"));
}

export function notifyWarn(msg: unknown) {
  toast.warning(notificationText(msg, "warn"));
}

export function notifyInfo(msg: unknown) {
  toast.info(notificationText(msg, "info"));
}

export async function copyText(text: string, label = "已复制到剪贴板"): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    notifySuccess(label);
    return true;
  } catch {
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
      notifySuccess(label);
      return true;
    } catch {
      notifyError("复制失败，请手动选中文本复制");
      return false;
    }
  }
}
