import { useCallback, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { usePrimaryActionHandler } from "@/hooks/usePrimaryAction";
import { SegmentedTabs } from "@/components/ui/tabs";
import { AuditLogsPanel } from "./AuditLogsPanel";
import { WebhookConfigPanel } from "./WebhookConfigPanel";

type AuditSubTab = "logs" | "webhook";

export function AuditPage() {
  const queryClient = useQueryClient();
  const [subTab, setSubTab] = useState<AuditSubTab>("logs");

  const handlePrimaryRefresh = useCallback(() => {
    if (subTab === "logs") {
      void queryClient.refetchQueries({ queryKey: ["audit-logs"], type: "active" });
      void queryClient.invalidateQueries({ queryKey: ["webhook"] });
    } else {
      void queryClient.refetchQueries({ queryKey: ["webhook"], type: "active" });
      void queryClient.invalidateQueries({ queryKey: ["audit-logs"] });
    }
  }, [queryClient, subTab]);

  usePrimaryActionHandler("audit", handlePrimaryRefresh);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <SegmentedTabs
          value={subTab}
          onChange={setSubTab}
          items={[
            { id: "logs", label: "操作审计日志" },
            { id: "webhook", label: "Webhook 告警配置与投递" },
          ]}
        />
      </div>

      {subTab === "logs" ? <AuditLogsPanel /> : <WebhookConfigPanel />}
    </div>
  );
}
