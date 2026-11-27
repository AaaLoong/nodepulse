import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useAuthSession } from "@/hooks/useAuthSession";
import { useDocumentVisible, useOnlineStatus } from "@/hooks/useMediaQuery";
import { notifyError, notifySuccess } from "@/lib/clipboard";
import { coresApi, overviewApi, usersApi } from "@/services/endpoints";
import type { RevealedClientSecrets, RevealedUserSecrets } from "@/types/api";

export function useOverviewQuery(pollWhenActive: boolean) {
  const { authenticated } = useAuthSession();
  const visible = useDocumentVisible();
  const online = useOnlineStatus();

  return useQuery({
    queryKey: ["overview"],
    queryFn: overviewApi.get,
    enabled: authenticated,
    refetchInterval: authenticated && pollWhenActive && visible && online ? 3000 : false,
    refetchIntervalInBackground: false,
  });
}

export function useUsersQuery() {
  const { authenticated } = useAuthSession();
  return useQuery({
    queryKey: ["users"],
    queryFn: usersApi.list,
    enabled: authenticated,
  });
}

export function useApplyConfigsMutation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: () => coresApi.apply(),
    onSuccess: (res) => {
      notifySuccess(res.message || "配置已校验并应用");
      void queryClient.invalidateQueries({ queryKey: ["overview"] });
      void queryClient.invalidateQueries({ queryKey: ["cores"] });
    },
    onError: (err) => {
      notifyError(err);
    },
  });
}

export function findRevealedNodeUri(
  protocol: string,
  userSecrets: Record<number, RevealedUserSecrets>,
  clientSecrets: Record<number, RevealedClientSecrets>,
  inboundId?: number
): string | null {
  if (inboundId !== undefined) {
    for (const rev of Object.values(userSecrets)) {
      const hit = (rev.nodes || []).find((n) => n.inbound_id === inboundId && n.uri);
      if (hit?.uri) return hit.uri;
    }
    for (const rev of Object.values(clientSecrets)) {
      const hit = (rev.nodes || []).find((n) => n.inbound_id === inboundId && n.uri);
      if (hit?.uri) return hit.uri;
    }
  }

  for (const rev of Object.values(userSecrets)) {
    const hit = (rev.nodes || []).find(
      (n) => (inboundId === undefined || n.inbound_id == null) && n.protocol === protocol && n.uri
    );
    if (hit?.uri) return hit.uri;
  }
  for (const rev of Object.values(clientSecrets)) {
    const hit = (rev.nodes || []).find(
      (n) => (inboundId === undefined || n.inbound_id == null) && n.protocol === protocol && n.uri
    );
    if (hit?.uri) return hit.uri;
  }
  return null;
}
