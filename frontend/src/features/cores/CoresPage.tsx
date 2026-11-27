import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { useAuthSession } from "@/hooks/useAuthSession";
import { SegmentedTabs } from "@/components/ui/tabs";
import { coresFeatureApi } from "./api";
import { CertLifecycleTab } from "./CertLifecycleTab";
import { CoresStatusTab } from "./CoresStatusTab";
import { XrayUpgradeTab } from "./XrayUpgradeTab";

type CoreSubTab = "status" | "xray" | "cert";

export function CoresPage() {
  const { authenticated, sessionEpoch } = useAuthSession();
  const [subTab, setSubTab] = useState<CoreSubTab>("status");

  useEffect(() => {
    setSubTab("status");
  }, [authenticated, sessionEpoch]);

  const coresQuery = useQuery({
    queryKey: ["cores", sessionEpoch],
    enabled: authenticated && subTab === "status",
    queryFn: coresFeatureApi.getCores,
  });

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <SegmentedTabs
          value={subTab}
          onChange={setSubTab}
          items={[
            { id: "status", label: "内核与健康诊断" },
            { id: "xray", label: "Xray 官方版本升级与回滚" },
            { id: "cert", label: "证书生命周期与 TLS 巡检" },
          ]}
        />
      </div>

      {subTab === "status" && (
        <CoresStatusTab
          data={coresQuery.data}
          isLoading={coresQuery.isLoading}
          error={coresQuery.error}
          onRetry={() => void coresQuery.refetch()}
        />
      )}
      {subTab === "xray" && <XrayUpgradeTab />}
      {subTab === "cert" && <CertLifecycleTab />}
    </div>
  );
}
