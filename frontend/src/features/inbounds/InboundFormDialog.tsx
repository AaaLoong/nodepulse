import { useEffect, useState, type FormEvent } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { KeyRound, Eye } from "lucide-react";
import { useAuthSession } from "@/hooks/useAuthSession";
import { useReauth } from "@/hooks/useReauth";
import { useRequestGuard } from "@/hooks/useRequestGuard";
import { notifyError, notifySuccess } from "@/lib/clipboard";
import { notificationText } from "@/lib/notifications";
import { inboundsApi } from "@/services/endpoints";
import type { InboundItem } from "@/types/api";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input, Label, Select } from "@/components/ui/input";

interface InboundSettingsShape {
  [key: string]: unknown;
  dest?: string;
  xver?: number;
  server_name?: string;
  private_key?: string;
  public_key?: string;
  short_ids?: string[] | string;
  fingerprint?: string;
  min_client_ver?: string;
  masquerade_url?: string;
  cert_path?: string;
  key_path?: string;
  stats_secret?: string;
  congestion_control?: string;
  bbr_profile?: string;
  brutal_up_mbps?: number;
  brutal_down_mbps?: number;
}

function defaultHy2CertPaths(publicHost: string) {
  const host = publicHost.trim() || "node.example.com";
  return {
    certPath: `/etc/letsencrypt/live/${host}/fullchain.pem`,
    keyPath: `/etc/letsencrypt/live/${host}/privkey.pem`,
  };
}

function bandwidthError(value: string) {
  const mbps = Number(value);
  return !value.trim() || !Number.isFinite(mbps) || mbps < 0 || mbps > 1_000_000 ||
    (mbps > 0 && mbps < 0.524288)
    ? "请输入 0（不限）或 0.524288–1000000 Mbps"
    : "";
}

export function InboundFormDialog({
  open,
  inbound,
  publicHost,
  onClose,
}: {
  open: boolean;
  inbound: InboundItem | null;
  publicHost: string;
  onClose: () => void;
}) {
  const queryClient = useQueryClient();
  const { authenticated } = useAuthSession();
  const { requestReauthToken } = useReauth();
  const dialogScopeKey = open ? (inbound ? `edit:${inbound.id}` : "create") : "closed";
  const requestGuard = useRequestGuard(dialogScopeKey);

  const [tag, setTag] = useState("in-443-tcp");
  const [remark, setRemark] = useState("Node-VLESS");
  const [protocol, setProtocol] = useState("vless-reality");
  const [port, setPort] = useState(443);
  const [listen, setListen] = useState("0.0.0.0");
  const [enabled, setEnabled] = useState(true);
  const [xver, setXver] = useState(0);

  // VLESS Reality fields
  const [dest, setDest] = useState("127.0.0.1:45153");
  const [sni, setSni] = useState("");
  const [privKey, setPrivKey] = useState("");
  const [pubKey, setPubKey] = useState("");
  const [shortIds, setShortIds] = useState("");
  const [fingerprint, setFingerprint] = useState("chrome");
  const [minClientVer, setMinClientVer] = useState("1.8.2");

  // Hysteria2 fields
  const initialCerts = defaultHy2CertPaths(publicHost);
  const [masqueradeUrl, setMasqueradeUrl] = useState("https://127.0.0.1:45153");
  const [certPath, setCertPath] = useState(initialCerts.certPath);
  const [keyPath, setKeyPath] = useState(initialCerts.keyPath);
  const [statsSecret, setStatsSecret] = useState("");
  const [originalSettings, setOriginalSettings] = useState<InboundSettingsShape>({});
  const [congestionControl, setCongestionControl] = useState("auto");
  const [bbrProfile, setBbrProfile] = useState("standard");
  const [brutalUp, setBrutalUp] = useState("0");
  const [brutalDown, setBrutalDown] = useState("0");

  const [errorMsg, setErrorMsg] = useState("");
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!open) return;
    setErrorMsg("");
    let s: InboundSettingsShape = {};
    if (inbound?.settings_json) {
      try {
        s = JSON.parse(inbound.settings_json) as InboundSettingsShape;
      } catch {
        s = {};
      }
    }
    const proto = inbound?.protocol || "vless-reality";
    setOriginalSettings(s && typeof s === "object" && !Array.isArray(s) ? s : {});
    setTag(inbound ? inbound.tag : "in-443-tcp");
    setRemark(inbound ? inbound.remark : "Node-VLESS");
    setProtocol(proto);
    setPort(inbound ? inbound.port : 443);
    setListen(inbound ? inbound.listen : "0.0.0.0");
    setEnabled(inbound ? inbound.enabled : true);
    setXver(Number(s.xver || 0));

    setDest(s.dest || "127.0.0.1:45153");
    setSni(s.server_name || publicHost || "");
    const pVal =
      inbound && (s.private_key === "[REDACTED]" || inbound.has_private_key)
        ? "[REDACTED]"
        : s.private_key || "";
    setPrivKey(pVal);
    setPubKey(s.public_key || "");
    setShortIds(Array.isArray(s.short_ids) ? s.short_ids.join(",") : s.short_ids || "");
    setFingerprint(s.fingerprint || "chrome");
    setMinClientVer(s.min_client_ver || "1.8.2");

    const derivedCerts = defaultHy2CertPaths(publicHost);
    setMasqueradeUrl(s.masquerade_url || "https://127.0.0.1:45153");
    setCertPath(s.cert_path || derivedCerts.certPath);
    setKeyPath(s.key_path || derivedCerts.keyPath);
    const secVal =
      inbound && (s.stats_secret === "[REDACTED]" || inbound.has_stats_secret)
        ? "[REDACTED]"
        : s.stats_secret || "";
    setStatsSecret(secVal);
    setCongestionControl(s.congestion_control ?? "auto");
    setBbrProfile(s.bbr_profile ?? "standard");
    setBrutalUp(String(s.brutal_up_mbps ?? 0));
    setBrutalDown(String(s.brutal_down_mbps ?? 0));
  }, [inbound, open, publicHost]);

  useEffect(() => {
    if (!authenticated || !open) {
      setPrivKey("");
      setStatsSecret("");
    }
  }, [authenticated, open]);

  const handleRevealSecret = async (field: "private_key" | "stats_secret") => {
    if (!inbound) return;
    const ticket = requestGuard.begin(dialogScopeKey);
    const tok = await requestReauthToken({
      title: `揭示入站密钥 — ${inbound.remark}`,
      detail: "查看入站私钥或统计密钥需要当前管理员密码再认证（单次有效）。",
      action: "reveal_inbound_secrets",
      objectId: String(inbound.id),
      requestBody: {},
      idempotencyKey: "",
    });
    if (!tok || !requestGuard.isValid(ticket)) return;
    try {
      const res = await inboundsApi.revealSecrets(inbound.id, tok);
      if (!requestGuard.isValid(ticket)) return;
      const val = String((res.settings && res.settings[field]) || res[field] || "");
      if (field === "private_key") setPrivKey(val);
      else setStatsSecret(val);
      notifySuccess("已揭示当前入站原始密钥");
    } catch (err) {
      if (requestGuard.isValid(ticket)) notifyError(err);
    }
  };

  const handleGenerateRealityKeys = async () => {
    const ticket = requestGuard.begin(dialogScopeKey);
    try {
      const k = await inboundsApi.generateRealityKeys();
      if (!requestGuard.isValid(ticket)) return;
      setPrivKey(k.private_key || "");
      setPubKey(k.public_key || "");
      if (!shortIds.trim() && k.short_id) setShortIds(k.short_id);
      notifySuccess("已生成新的 REALITY 密钥对");
    } catch (err) {
      if (requestGuard.isValid(ticket)) notifyError(err);
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg("");
    if (protocol === "hysteria2" && congestionControl === "brutal") {
      const invalidId = bandwidthError(brutalUp) ? "sBrutalUp" : bandwidthError(brutalDown) ? "sBrutalDown" : null;
      if (invalidId) {
        setErrorMsg("请修正 Brutal 上传或下载带宽后再保存");
        document.getElementById(invalidId)?.focus();
        return;
      }
    }
    setSaving(true);
    const ticket = requestGuard.begin(dialogScopeKey);
    const preservedSettings = inbound?.protocol === protocol ? originalSettings : {};
    const settings =
      protocol === "vless-reality"
        ? {
            ...preservedSettings,
            dest: dest.trim(),
            xver,
            server_name: sni.trim(),
            private_key: privKey.trim(),
            public_key: pubKey.trim(),
            short_ids: shortIds
              .split(",")
              .map((x) => x.trim())
              .filter(Boolean),
            fingerprint: fingerprint.trim() || "chrome",
            min_client_ver: minClientVer.trim() || "1.8.2",
          }
        : {
            ...preservedSettings,
            server_name: sni.trim(),
            masquerade_url: masqueradeUrl.trim(),
            cert_path: certPath.trim(),
            key_path: keyPath.trim(),
            stats_secret: statsSecret.trim(),
            congestion_control: congestionControl,
            bbr_profile: bbrProfile,
            brutal_up_mbps: congestionControl !== "brutal" && bandwidthError(brutalUp) ? 0 : Number(brutalUp),
            brutal_down_mbps: congestionControl !== "brutal" && bandwidthError(brutalDown) ? 0 : Number(brutalDown),
          };

    const payload: Record<string, unknown> = {
      tag: tag.trim(),
      remark: remark.trim(),
      protocol,
      listen: listen.trim() || "0.0.0.0",
      port: Number(port),
      enabled,
      settings,
    };
    if (inbound) payload.version = inbound.version;

    try {
      const res = inbound
        ? await inboundsApi.update(inbound.id, payload)
        : await inboundsApi.create(payload);
      if (!requestGuard.isValid(ticket)) return;
      notifySuccess(res.message || "入站配置已保存并生效");
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["overview"] }),
        queryClient.invalidateQueries({ queryKey: ["users"] }),
      ]);
      if (requestGuard.isValid(ticket)) onClose();
    } catch (err) {
      if (requestGuard.isValid(ticket)) {
        setErrorMsg(notificationText(err, "err"));
        notifyError(err);
      }
    } finally {
      if (requestGuard.isValid(ticket)) setSaving(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={(o) => !o && !saving && onClose()}>
      <DialogContent size="md">
        <DialogHeader>
          <DialogTitle>{inbound ? `编辑入站 — ${inbound.remark}` : "添加入站"}</DialogTitle>
        </DialogHeader>
        <form onSubmit={handleSubmit} className="flex min-h-0 flex-1 flex-col">
          <DialogBody className="min-h-0 space-y-3.5">
            {errorMsg && (
              <div
                role="alert"
                className="rounded-md border border-[var(--status-err-border)] bg-[var(--status-err-bg)] px-3 py-2 text-xs text-[var(--status-err)]"
              >
                {errorMsg}
              </div>
            )}

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <Label htmlFor="ibTag">入站标签 (tag)</Label>
                <Input
                  id="ibTag"
                  className="font-mono"
                  value={tag}
                  onChange={(e) => setTag(e.target.value)}
                  required
                />
              </div>
              <div>
                <Label htmlFor="ibRemark">显示备注</Label>
                <Input
                  id="ibRemark"
                  value={remark}
                  onChange={(e) => setRemark(e.target.value)}
                  required
                />
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <Label htmlFor="ibProto">协议（单机首期最多 1 个 HY2）</Label>
                <Select
                  id="ibProto"
                  value={protocol}
                  onChange={(e) => setProtocol(e.target.value)}
                >
                  <option value="vless-reality">VLESS + Reality (TCP)</option>
                  <option value="hysteria2">Hysteria2 (UDP)</option>
                </Select>
              </div>
              <div>
                <Label htmlFor="ibPort">端口</Label>
                <Input
                  id="ibPort"
                  type="number"
                  min={1}
                  max={65535}
                  value={port}
                  onChange={(e) => setPort(Number(e.target.value))}
                  required
                />
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <Label htmlFor="ibListen">监听地址</Label>
                <Input
                  id="ibListen"
                  className="font-mono"
                  value={listen}
                  onChange={(e) => setListen(e.target.value)}
                />
              </div>
              <div className="flex items-end pb-1.5">
                <label className="inline-flex cursor-pointer items-center gap-2 text-[13px] font-medium text-foreground">
                  <input
                    type="checkbox"
                    checked={enabled}
                    onChange={(e) => setEnabled(e.target.checked)}
                    className="h-4 w-4 rounded border-border accent-foreground"
                  />
                  <span>启用此入站</span>
                </label>
              </div>
            </div>

            {protocol === "vless-reality" ? (
              <div className="space-y-3 border-t border-border pt-3">
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <Label htmlFor="sDest">回落目标 (dest)</Label>
                    <Input
                      id="sDest"
                      className="font-mono"
                      value={dest}
                      onChange={(e) => setDest(e.target.value)}
                    />
                  </div>
                  <div>
                    <Label htmlFor="sSni">SNI (server_name)</Label>
                    <Input
                      id="sSni"
                      className="font-mono"
                      value={sni}
                      onChange={(e) => setSni(e.target.value)}
                    />
                  </div>
                </div>

                <div className="flex flex-wrap justify-end gap-2">
                  {inbound && (
                    <Button
                      size="sm"
                      variant="secondary"
                      type="button"
                      onClick={() => void handleRevealSecret("private_key")}
                    >
                      <Eye className="h-3.5 w-3.5" />
                      密码再认证揭示原私钥
                    </Button>
                  )}
                  <Button
                    size="sm"
                    variant="secondary"
                    type="button"
                    onClick={() => void handleGenerateRealityKeys()}
                  >
                    <KeyRound className="h-3.5 w-3.5" />
                    生成 REALITY 密钥对
                  </Button>
                </div>

                <div>
                  <Label htmlFor="sPrivKey">
                    Reality Private Key
                    {inbound ? "（保留 [REDACTED] 或留空将保持原私钥不变）" : ""}
                  </Label>
                  <Input
                    id="sPrivKey"
                    className="font-mono"
                    value={privKey}
                    onChange={(e) => setPrivKey(e.target.value)}
                    placeholder={inbound ? "[REDACTED]（留空保持原私钥不变）" : ""}
                  />
                </div>

                <div>
                  <Label htmlFor="sPubKey">Reality Public Key</Label>
                  <Input
                    id="sPubKey"
                    className="font-mono"
                    value={pubKey}
                    onChange={(e) => setPubKey(e.target.value)}
                  />
                </div>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <Label htmlFor="sSids">Short IDs (逗号分隔偶数十六进制)</Label>
                    <Input
                      id="sSids"
                      className="font-mono"
                      value={shortIds}
                      onChange={(e) => setShortIds(e.target.value)}
                    />
                  </div>
                  <div>
                    <Label htmlFor="sFp">uTLS Fingerprint</Label>
                    <Input
                      id="sFp"
                      className="font-mono"
                      value={fingerprint}
                      onChange={(e) => setFingerprint(e.target.value)}
                    />
                  </div>
                </div>

                <div>
                  <Label htmlFor="sMinVer">REALITY minClientVer（兼容 Mihomo 建议 1.8.2）</Label>
                  <Input
                    id="sMinVer"
                    className="font-mono"
                    value={minClientVer}
                    onChange={(e) => setMinClientVer(e.target.value)}
                  />
                </div>
              </div>
            ) : (
              <div className="space-y-3 border-t border-border pt-3">
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <Label htmlFor="sHy2Sni">TLS SNI</Label>
                    <Input
                      id="sHy2Sni"
                      className="font-mono"
                      value={sni}
                      onChange={(e) => setSni(e.target.value)}
                    />
                  </div>
                  <div>
                    <Label htmlFor="sMasq">伪装回落 URL</Label>
                    <Input
                      id="sMasq"
                      className="font-mono"
                      value={masqueradeUrl}
                      onChange={(e) => setMasqueradeUrl(e.target.value)}
                    />
                  </div>
                </div>
                <div>
                  <Label htmlFor="sCongestion">拥塞控制</Label>
                  <Select id="sCongestion" value={congestionControl}
                    onChange={(e) => setCongestionControl(e.target.value)} aria-describedby="hy2CongestionHint">
                    <option value="auto">自动协商（默认）</option>
                    <option value="bbr">BBR</option>
                    <option value="reno">Reno</option>
                    <option value="brutal">Brutal（带宽协商）</option>
                  </Select>
                  <p id="hy2CongestionHint" className="mt-1.5 text-xs leading-relaxed text-muted-foreground">
                    {congestionControl === "auto"
                      ? "沿用内核默认行为：与客户端协商 Brutal，未声明带宽时回退 BBR。"
                      : congestionControl === "brutal"
                        ? "客户端需声明带宽才能协商 Brutal；未声明时回退 BBR。以下为每连接协商上限，非账号总限速。"
                        : `强制使用 ${congestionControl === "bbr" ? "BBR" : "Reno"}，忽略客户端的 Brutal 带宽声明。`}
                  </p>
                </div>
                {congestionControl === "bbr" && (
                  <div>
                    <Label htmlFor="sBbrProfile">BBR 配置</Label>
                    <Select id="sBbrProfile" value={bbrProfile} onChange={(e) => setBbrProfile(e.target.value)}>
                      <option value="standard">标准（standard）</option>
                      <option value="conservative">保守（conservative）</option>
                      <option value="aggressive">激进（aggressive）</option>
                    </Select>
                  </div>
                )}
                {congestionControl === "brutal" && (
                  <div className="space-y-2">
                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                      <div>
                        <Label htmlFor="sBrutalUp">客户端上传上限（Mbps）</Label>
                        <Input id="sBrutalUp" type="number" min={0} max={1_000_000} step="any" required
                          value={brutalUp} onChange={(e) => setBrutalUp(e.target.value)}
                          aria-invalid={!!bandwidthError(brutalUp)} aria-describedby="hy2BandwidthHint hy2UploadError" />
                        {bandwidthError(brutalUp) && <p id="hy2UploadError" className="mt-1 text-xs text-[var(--status-err)]">{bandwidthError(brutalUp)}</p>}
                      </div>
                      <div>
                        <Label htmlFor="sBrutalDown">客户端下载上限（Mbps）</Label>
                        <Input id="sBrutalDown" type="number" min={0} max={1_000_000} step="any" required
                          value={brutalDown} onChange={(e) => setBrutalDown(e.target.value)}
                          aria-invalid={!!bandwidthError(brutalDown)} aria-describedby="hy2BandwidthHint hy2DownloadError" />
                        {bandwidthError(brutalDown) && <p id="hy2DownloadError" className="mt-1 text-xs text-[var(--status-err)]">{bandwidthError(brutalDown)}</p>}
                      </div>
                    </div>
                    <p id="hy2BandwidthHint" className="text-xs leading-relaxed text-muted-foreground">
                      0 表示不限；非零范围为 0.524288–1000000 Mbps，支持小数。方向均以客户端为准。
                    </p>
                  </div>
                )}
                <div>
                  <Label htmlFor="sCert">TLS 证书路径 (fullchain.pem)</Label>
                  <Input
                    id="sCert"
                    className="font-mono"
                    value={certPath}
                    onChange={(e) => setCertPath(e.target.value)}
                  />
                </div>
                <div>
                  <Label htmlFor="sKey">TLS 私钥路径 (privkey.pem)</Label>
                  <Input
                    id="sKey"
                    className="font-mono"
                    value={keyPath}
                    onChange={(e) => setKeyPath(e.target.value)}
                  />
                </div>
                <div>
                  <div className="mb-1.5 flex items-center justify-between gap-2">
                    <Label htmlFor="sSecret" className="mb-0">
                      Stats API Secret
                      {inbound ? "（保留 [REDACTED] 或留空将保持原密钥不变）" : ""}
                    </Label>
                    {inbound && (
                      <Button
                        size="sm"
                        variant="secondary"
                        type="button"
                        onClick={() => void handleRevealSecret("stats_secret")}
                      >
                        再认证揭示
                      </Button>
                    )}
                  </div>
                  <Input
                    id="sSecret"
                    className="font-mono"
                    value={statsSecret}
                    onChange={(e) => setStatsSecret(e.target.value)}
                    placeholder={inbound ? "[REDACTED]（留空保持原密钥不变）" : ""}
                  />
                </div>
              </div>
            )}
          </DialogBody>
          <DialogFooter className="shrink-0">
            <Button variant="secondary" type="button" onClick={onClose} disabled={saving}>
              取消
            </Button>
            <Button type="submit" disabled={saving}>
              {saving ? "应用中..." : "保存并应用"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
