import { ShieldCheck, Zap } from "lucide-react";
import { Badge } from "@/components/ui/badge";

export function ProtocolBadge({ protocol }: { protocol: string }) {
  if (protocol === "vless-reality") {
    return (
      <Badge variant="ok">
        <ShieldCheck className="h-3 w-3" />
        VLESS + Reality
      </Badge>
    );
  }
  if (protocol === "hysteria2") {
    return (
      <Badge variant="hy2">
        <Zap className="h-3 w-3" />
        Hysteria2
      </Badge>
    );
  }
  return <Badge variant="info">{protocol}</Badge>;
}
