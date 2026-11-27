import { Badge } from "@/components/ui/badge";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";

export function formatOnlineUnavailableReason(
  reason?: string | null,
  scope?: string | null
): string {
  if (scope === "hysteria2_only" || reason === "xray_online_connections_not_collected") {
    return "VLESS (Xray) 不采集实时在线连接数，仅 Hysteria2 支持在线数统计 (xray_online_connections_not_collected)";
  }
  if (reason === "hysteria2_collector_degraded") {
    return "Hysteria2 遥测采集当前处于异常降级状态，暂不返回在线数 (hysteria2_collector_degraded)";
  }
  return reason || "当前协议或采集状态不支持在线连接数统计";
}

export function OnlineConnsBadge({
  onlineConns,
  unavailableReason,
  scope,
  labelPrefix = "在线",
}: {
  onlineConns: number | null | undefined;
  unavailableReason?: string | null;
  scope?: string | null;
  labelPrefix?: string;
}) {
  if (onlineConns === null || onlineConns === undefined) {
    const reasonText = formatOnlineUnavailableReason(unavailableReason, scope);
    return (
      <Tooltip>
        <TooltipTrigger asChild>
          <span
            tabIndex={0}
            title={reasonText}
            className="inline-flex cursor-help items-center rounded-md border border-dashed border-border px-1.5 py-0.5 text-[11.5px] text-muted-foreground"
          >
            在线: 不可用
          </span>
        </TooltipTrigger>
        <TooltipContent>{reasonText}</TooltipContent>
      </Tooltip>
    );
  }

  if (scope === "hysteria2_only") {
    const partialReason = formatOnlineUnavailableReason(unavailableReason, scope);
    return (
      <Tooltip>
        <TooltipTrigger asChild>
          <span tabIndex={0} title={partialReason} className="inline-flex cursor-help">
            <Badge variant="info">
              {labelPrefix} {onlineConns}
            </Badge>
          </span>
        </TooltipTrigger>
        <TooltipContent>{partialReason}</TooltipContent>
      </Tooltip>
    );
  }

  return (
    <Badge variant="info">
      {labelPrefix} {onlineConns}
    </Badge>
  );
}
