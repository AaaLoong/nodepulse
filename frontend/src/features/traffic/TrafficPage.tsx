import { useEffect, useState } from "react";
import { useAuthSession } from "@/hooks/useAuthSession";
import type { InboundItem, UserItem } from "@/types/api";
import { SegmentedTabs } from "@/components/ui/tabs";
import { QuotaTab } from "./QuotaTab";
import { AggregatesTab } from "./AggregatesTab";
import { AccessDetailsTab } from "./AccessDetailsTab";

type TrafficSubTab = "quota" | "agg" | "access";

export function TrafficPage({
  users,
  inbounds,
  onEditUser,
}: {
  users: UserItem[];
  inbounds: InboundItem[];
  onEditUser: (user: UserItem) => void;
}) {
  const { authenticated, sessionEpoch } = useAuthSession();
  const [sub, setSub] = useState<TrafficSubTab>("quota");

  useEffect(() => {
    setSub("quota");
  }, [authenticated, sessionEpoch]);

  return (
    <div className="min-w-0 space-y-4">
      <SegmentedTabs
        value={sub}
        onChange={setSub}
        items={[
          { id: "quota", label: "用户配额管控" },
          { id: "agg", label: "永久聚合统计" },
          { id: "access", label: "访问明细（7天保留）" },
        ]}
      />

      {sub === "quota" && <QuotaTab users={users} onEditUser={onEditUser} />}
      {sub === "agg" && <AggregatesTab users={users} inbounds={inbounds} />}
      {sub === "access" && <AccessDetailsTab users={users} inbounds={inbounds} />}
    </div>
  );
}
