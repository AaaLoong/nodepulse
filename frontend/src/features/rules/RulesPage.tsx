import { useCallback, useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { RefreshCw, RotateCcw } from "lucide-react";
import { useAuthSession } from "@/hooks/useAuthSession";
import { usePrimaryActionHandler } from "@/hooks/usePrimaryAction";
import { useRequestGuard } from "@/hooks/useRequestGuard";
import { notifyError, notifySuccess, notifyWarn } from "@/lib/clipboard";
import { fmtDateTime } from "@/lib/format";
import { rulesApi } from "@/services/endpoints";
import type { RuleTemplateConfig, RuleValidationReport } from "@/types/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Label, Select, Textarea } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { ConfirmDialog } from "@/components/shared/ConfirmDialog";
import { ErrorState, TableLoadingSkeleton } from "@/components/shared/EmptyState";
import { InfoBanner } from "@/components/shared/InfoBanner";

const FALLBACK_RULE_CONFIG: RuleTemplateConfig = {
  private_cidrs: [],
  apple_direct: [],
  china_direct: [],
  custom_rules: [],
  include_proxylite: true,
  geoip_cn_direct: true,
  final_action: "PROXY",
  dns: {
    enable: true,
    ipv6: false,
    enhanced_mode: "fake-ip",
    fake_ip_range: "198.18.0.1/16",
    fake_ip_filter: ["+.lan", "+.local"],
    default_nameserver: ["223.5.5.5", "119.29.29.29"],
    proxy_server_nameserver: [
      "https://223.5.5.5/dns-query#DIRECT",
      "https://119.29.29.29/dns-query#DIRECT",
    ],
    direct_nameserver: [
      "https://223.5.5.5/dns-query#DIRECT",
      "https://119.29.29.29/dns-query#DIRECT",
    ],
    nameserver: ["https://1.1.1.1/dns-query#PROXY"],
  },
};

export function RulesPage() {
  const { authenticated } = useAuthSession();
  const queryClient = useQueryClient();
  const previewGuard = useRequestGuard("rules-preview");
  const actionGuard = useRequestGuard("rules-action");

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ["rule-templates"],
    queryFn: rulesApi.get,
    enabled: authenticated,
  });

  const [tplName, setTplName] = useState("custom-template");
  const [tplNote, setTplNote] = useState("");
  const [finalAction, setFinalAction] = useState("PROXY");
  const [includeProxyLite, setIncludeProxyLite] = useState(true);
  const [geoipCn, setGeoipCn] = useState(true);
  const [dnsEnable, setDnsEnable] = useState(true);
  const [dnsIpv6, setDnsIpv6] = useState(false);
  const [dnsMode, setDnsMode] = useState("fake-ip");
  const [customJson, setCustomJson] = useState("[]");
  const [fullJson, setFullJson] = useState("");
  const [origFullJson, setOrigFullJson] = useState("");

  const [previewReport, setPreviewReport] = useState<RuleValidationReport | null>(null);
  const [sampleHead, setSampleHead] = useState<string[] | null>(null);
  const [sampleTail, setSampleTail] = useState<string[] | null>(null);

  const [formError, setFormError] = useState("");
  const [previewing, setPreviewing] = useState(false);
  const [mutating, setMutating] = useState(false);
  const [confirmReset, setConfirmReset] = useState(false);
  const [rollbackVer, setRollbackVer] = useState<number | null>(null);

  useEffect(() => {
    if (!data) return;
    setFormError("");
    const cfg = data.config || null;
    if (cfg) {
      setTplName(data.active_name || "custom-template");
      setFinalAction(cfg.final_action || "PROXY");
      setIncludeProxyLite(cfg.include_proxylite !== false);
      setGeoipCn(cfg.geoip_cn_direct !== false);
      const dns = cfg.dns || {};
      setDnsEnable(dns.enable !== false);
      setDnsIpv6(Boolean(dns.ipv6));
      setDnsMode(dns.enhanced_mode || "fake-ip");
      setCustomJson(JSON.stringify(cfg.custom_rules || [], null, 2));
      const fullStr = JSON.stringify(cfg, null, 2);
      setFullJson(fullStr);
      setOrigFullJson(fullStr);
    }
    setPreviewReport(data.report || null);
    setSampleHead(null);
    setSampleTail(null);
  }, [data]);

  const buildFormConfig = useCallback((): RuleTemplateConfig => {
    const base: RuleTemplateConfig = data?.config
      ? (JSON.parse(JSON.stringify(data.config)) as RuleTemplateConfig)
      : (JSON.parse(JSON.stringify(FALLBACK_RULE_CONFIG)) as RuleTemplateConfig);
    base.final_action = finalAction;
    base.include_proxylite = includeProxyLite;
    base.geoip_cn_direct = geoipCn;
    base.dns = base.dns || {};
    base.dns.enable = dnsEnable;
    base.dns.ipv6 = dnsIpv6;
    base.dns.enhanced_mode = dnsMode;

    const trimmedCustom = customJson.trim();
    if (!trimmedCustom) {
      base.custom_rules = [];
    } else {
      let parsedCustom: unknown;
      try {
        parsedCustom = JSON.parse(trimmedCustom);
      } catch (err) {
        throw new Error(
          `自定义规则 JSON 语法错误：${err instanceof Error ? err.message : String(err)}`
        );
      }
      if (!Array.isArray(parsedCustom)) {
        throw new Error("自定义规则 JSON 必须是数组 ([...])");
      }
      base.custom_rules = parsedCustom as RuleTemplateConfig["custom_rules"];
    }
    return base;
  }, [customJson, data?.config, dnsEnable, dnsIpv6, dnsMode, finalAction, geoipCn, includeProxyLite]);

  const fullJsonModified = Boolean(fullJson.trim() && fullJson.trim() !== origFullJson);

  const buildRuleConfigFromUi = useCallback((): RuleTemplateConfig => {
    const trimmedFull = fullJson.trim();
    if (trimmedFull && trimmedFull !== origFullJson) {
      let parsedFull: unknown;
      try {
        parsedFull = JSON.parse(trimmedFull);
      } catch (err) {
        throw new Error(
          `高级完整 JSON 语法错误：${err instanceof Error ? err.message : String(err)}`
        );
      }
      if (!parsedFull || typeof parsedFull !== "object" || Array.isArray(parsedFull)) {
        throw new Error("高级完整配置 JSON 必须是 JSON 对象 ({...})");
      }
      return parsedFull as RuleTemplateConfig;
    }
    return buildFormConfig();
  }, [buildFormConfig, fullJson, origFullJson]);

  const handlePreview = useCallback(async () => {
    setFormError("");
    const ticket = previewGuard.begin();
    setPreviewing(true);
    try {
      const cfg = buildRuleConfigFromUi();
      const res = await rulesApi.preview(tplName.trim() || "preview", cfg);
      if (!previewGuard.isValid(ticket)) return;
      setPreviewReport(res.report);
      setSampleHead(res.sample_head || null);
      setSampleTail(res.sample_tail || null);
      if (res.report && !res.report.valid) {
        notifyWarn("模板校验未通过，请查看右侧校验报告");
      } else {
        notifySuccess("模板校验通过");
      }
    } catch (err) {
      if (!previewGuard.isValid(ticket)) return;
      const msg = err instanceof Error ? err.message : String(err);
      setFormError(`校验失败：${msg}`);
      notifyError(err);
    } finally {
      if (previewGuard.isValid(ticket)) {
        setPreviewing(false);
      }
    }
  }, [buildRuleConfigFromUi, previewGuard, tplName]);

  usePrimaryActionHandler("rules", () => {
    void handlePreview();
  });

  const handleSave = async () => {
    setFormError("");
    const ticket = actionGuard.begin();
    setMutating(true);
    try {
      const cfg = buildRuleConfigFromUi();
      const res = await rulesApi.save(
        tplName.trim() || "custom-template",
        tplNote.trim(),
        cfg
      );
      if (!actionGuard.isValid(ticket)) return;
      setTplNote("");
      notifySuccess(`已保存并激活分流模板 v${res.version}`);
      await queryClient.invalidateQueries({ queryKey: ["rule-templates"] });
    } catch (err) {
      if (!actionGuard.isValid(ticket)) return;
      const msg = err instanceof Error ? err.message : String(err);
      setFormError(`保存失败：${msg}`);
      notifyError(err);
    } finally {
      if (actionGuard.isValid(ticket)) {
        setMutating(false);
      }
    }
  };

  const handleResetDefault = async () => {
    setFormError("");
    const ticket = actionGuard.begin();
    setMutating(true);
    try {
      const res = await rulesApi.resetDefault();
      if (!actionGuard.isValid(ticket)) return;
      notifySuccess(`已恢复内置默认模板 (v${res.version})`);
      setConfirmReset(false);
      await queryClient.invalidateQueries({ queryKey: ["rule-templates"] });
    } catch (err) {
      if (!actionGuard.isValid(ticket)) return;
      notifyError(err);
    } finally {
      if (actionGuard.isValid(ticket)) {
        setMutating(false);
      }
    }
  };

  const handleRollback = async () => {
    if (rollbackVer === null) return;
    setFormError("");
    const targetVer = rollbackVer;
    const ticket = actionGuard.begin();
    setMutating(true);
    try {
      await rulesApi.rollback(targetVer);
      if (!actionGuard.isValid(ticket)) return;
      notifySuccess(`已回退到模板 v${targetVer}`);
      setRollbackVer(null);
      await queryClient.invalidateQueries({ queryKey: ["rule-templates"] });
    } catch (err) {
      if (!actionGuard.isValid(ticket)) return;
      notifyError(err);
    } finally {
      if (actionGuard.isValid(ticket)) {
        setMutating(false);
      }
    }
  };

  const handleSyncFormToFullJson = () => {
    setFormError("");
    try {
      const cfg = buildFormConfig();
      setFullJson(JSON.stringify(cfg, null, 2));
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setFormError(msg);
      notifyError(err);
    }
  };

  if (error && !data) {
    return <ErrorState error={error} onRetry={() => void refetch()} />;
  }

  const busy = previewing || mutating;
  const ver = data?.active_version || 0;
  const activeSummary = data
    ? `当前生效模板：v${ver} (${data.active_name || "builtin-default"})${data.active_updated_at ? " · 更新于 " + fmtDateTime(data.active_updated_at) : ""}`
    : "正在加载当前生效的分流与 DNS 模板...";

  const unsupEntries = Object.entries(previewReport?.unsupported_by_platform || {}).filter(
    ([, arr]) => Array.isArray(arr) && arr.length > 0
  );

  const sampleText =
    Array.isArray(sampleHead) && sampleHead.length > 0
      ? [
          sampleHead.slice(0, 12).join("\n"),
          ...(Array.isArray(sampleTail) && sampleTail.length > 0
            ? ["...", sampleTail.join("\n")]
            : []),
        ].join("\n")
      : "";

  return (
    <div className="space-y-4">
      <InfoBanner
        tone="info"
        action={
          <>
            <Button size="sm" variant="secondary" disabled={busy} onClick={() => void handlePreview()}>
              {previewing ? "校验中..." : "校验并预览规则"}
            </Button>
            <Button size="sm" disabled={busy} onClick={() => void handleSave()}>
              {mutating ? "处理中..." : "保存为新版本"}
            </Button>
            <Button
              size="sm"
              variant="destructive"
              disabled={busy}
              onClick={() => setConfirmReset(true)}
            >
              恢复内置默认
            </Button>
          </>
        }
      >
        <span>{activeSummary}</span>
      </InfoBanner>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader className="border-b border-border/60">
            <CardTitle>模板配置编辑</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3.5 pt-4">
            {formError && (
              <div
                role="alert"
                className="rounded-md border border-[var(--status-err-border)] bg-[var(--status-err-bg)] px-3 py-2 text-xs text-[var(--status-err)]"
              >
                {formError}
              </div>
            )}

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <Label htmlFor="ruleTplName">版本名称</Label>
                <Input
                  id="ruleTplName"
                  value={tplName}
                  onChange={(e) => setTplName(e.target.value)}
                  placeholder="例如：custom-v1"
                />
              </div>
              <div>
                <Label htmlFor="ruleTplNote">变更备注</Label>
                <Input
                  id="ruleTplNote"
                  value={tplNote}
                  onChange={(e) => setTplNote(e.target.value)}
                  placeholder="可选说明"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <Label htmlFor="ruleFinalAction">兜底动作 (final_action)</Label>
                <Select
                  id="ruleFinalAction"
                  value={finalAction}
                  onChange={(e) => setFinalAction(e.target.value)}
                >
                  <option value="PROXY">PROXY（默认代理）</option>
                  <option value="DIRECT">DIRECT（默认直连）</option>
                </Select>
              </div>
              <div className="flex flex-col justify-center gap-2 pt-3">
                <label className="inline-flex cursor-pointer items-center gap-2 text-[13px]">
                  <input
                    type="checkbox"
                    checked={includeProxyLite}
                    onChange={(e) => setIncludeProxyLite(e.target.checked)}
                    className="h-4 w-4 rounded border-border accent-foreground"
                  />
                  <span>包含内置 ProxyLite (900+ 规则)</span>
                </label>
                <label className="inline-flex cursor-pointer items-center gap-2 text-[13px]">
                  <input
                    type="checkbox"
                    checked={geoipCn}
                    onChange={(e) => setGeoipCn(e.target.checked)}
                    className="h-4 w-4 rounded border-border accent-foreground"
                  />
                  <span>GEOIP,CN 直连</span>
                </label>
              </div>
            </div>

            <div className="grid grid-cols-1 items-center gap-3 sm:grid-cols-2">
              <div className="flex flex-wrap gap-4 pt-2">
                <label className="inline-flex cursor-pointer items-center gap-2 text-[13px]">
                  <input
                    type="checkbox"
                    checked={dnsEnable}
                    onChange={(e) => setDnsEnable(e.target.checked)}
                    className="h-4 w-4 rounded border-border accent-foreground"
                  />
                  <span>启用 DNS</span>
                </label>
                <label className="inline-flex cursor-pointer items-center gap-2 text-[13px]">
                  <input
                    type="checkbox"
                    checked={dnsIpv6}
                    onChange={(e) => setDnsIpv6(e.target.checked)}
                    className="h-4 w-4 rounded border-border accent-foreground"
                  />
                  <span>启用 IPv6 DNS</span>
                </label>
              </div>
              <div>
                <Label htmlFor="ruleDnsMode">DNS 增强模式</Label>
                <Select
                  id="ruleDnsMode"
                  value={dnsMode}
                  onChange={(e) => setDnsMode(e.target.value)}
                >
                  <option value="fake-ip">fake-ip</option>
                  <option value="redir-host">redir-host</option>
                </Select>
              </div>
            </div>

            <div>
              <Label htmlFor="ruleCustomJson">
                自定义规则 JSON 数组（kind, value, action, no_resolve, position）
              </Label>
              <Textarea
                id="ruleCustomJson"
                rows={6}
                className="font-mono text-xs"
                value={customJson}
                onChange={(e) => setCustomJson(e.target.value)}
                placeholder='[{"kind":"DOMAIN-SUFFIX","value":"openai.com","action":"PROXY","no_resolve":false,"position":"before_direct"}]'
              />
            </div>

            <details className="pt-1">
              <summary className="flex cursor-pointer items-center gap-2 text-xs text-muted-foreground hover:text-foreground">
                <span>高级：查看/编辑完整 RoutingTemplateConfig JSON</span>
                {fullJsonModified && <Badge variant="warn">已修改（优先提交此 JSON）</Badge>}
              </summary>
              <div className="mt-2 space-y-2">
                <Textarea
                  rows={8}
                  className="font-mono text-xs"
                  value={fullJson}
                  onChange={(e) => setFullJson(e.target.value)}
                />
                <div className="flex flex-wrap gap-2">
                  <Button
                    type="button"
                    size="sm"
                    variant="secondary"
                    onClick={handleSyncFormToFullJson}
                  >
                    将上方表单同步到完整 JSON
                  </Button>
                  {fullJsonModified && (
                    <Button
                      type="button"
                      size="sm"
                      variant="secondary"
                      onClick={() => setFullJson(origFullJson)}
                    >
                      还原为生效 JSON（改用上方表单）
                    </Button>
                  )}
                </div>
              </div>
            </details>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="border-b border-border/60">
            <CardTitle>校验报告与跨平台兼容性</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3 pt-4 text-[13px]">
            {!previewReport ? (
              <p className="text-xs text-muted-foreground">
                点击“校验并预览规则”检查规则条数、校验和以及各客户端（Mihomo / Shadowrocket / Quantumult X）的不支持规则报告。
              </p>
            ) : (
              <>
                <div className="grid grid-cols-[110px_1fr] gap-2 text-xs">
                  <span className="text-muted-foreground">校验结果</span>
                  <div>
                    {previewReport.valid ? (
                      <Badge variant="ok">通过</Badge>
                    ) : (
                      <Badge variant="err">失败</Badge>
                    )}
                  </div>
                  <span className="text-muted-foreground">编译规则总数</span>
                  <span className="font-mono tabular-nums">{previewReport.rule_count} 条</span>
                  <span className="text-muted-foreground">模板 SHA-256</span>
                  <span className="font-mono">{String(previewReport.checksum || "").slice(0, 16)}</span>
                </div>

                {Array.isArray(previewReport.warnings) && previewReport.warnings.length > 0 && (
                  <div className="rounded-md border border-[var(--status-warn-border)] bg-[var(--status-warn-bg)] px-3 py-2 text-xs text-[var(--status-warn)]">
                    提示：{previewReport.warnings.join("；")}
                  </div>
                )}

                {unsupEntries.length > 0 ? (
                  <div className="space-y-2">
                    {unsupEntries.map(([plat, list]) => (
                      <div key={plat} className="space-y-1">
                        <Badge variant="warn">
                          {plat} 不支持 ({list.length})
                        </Badge>
                        <div className="break-all font-mono text-[11.5px] text-muted-foreground">
                          {list.slice(0, 8).join(" | ")}
                          {list.length > 8 ? " ..." : ""}
                        </div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div>
                    <Badge variant="ok">全平台兼容无不支持规则</Badge>
                  </div>
                )}

                {sampleText && (
                  <div className="space-y-1.5 pt-1">
                    <Label className="mb-0">编译后 Mihomo 规则样例（头部/尾部）</Label>
                    <pre className="max-h-[200px] overflow-auto rounded-md border border-border bg-[var(--terminal-bg)] p-3 font-mono text-[11.5px] text-[var(--terminal-fg)]">
                      {sampleText}
                    </pre>
                  </div>
                )}
              </>
            )}
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader className="border-b border-border/60">
          <CardTitle>模板版本历史</CardTitle>
          <Button size="sm" variant="secondary" disabled={busy} onClick={() => void refetch()}>
            <RefreshCw className="h-3.5 w-3.5" />
            刷新列表
          </Button>
        </CardHeader>
        <CardContent className="p-0">
          {isLoading ? (
            <div className="p-4">
              <TableLoadingSkeleton rows={3} />
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>版本</TableHead>
                  <TableHead>名称</TableHead>
                  <TableHead>状态</TableHead>
                  <TableHead>校验和</TableHead>
                  <TableHead>备注</TableHead>
                  <TableHead>创建者 / 时间</TableHead>
                  <TableHead className="text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {(data?.versions || []).length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={7} className="py-6 text-center text-xs text-muted-foreground">
                      当前使用内置默认模板（尚未保存自定义版本）
                    </TableCell>
                  </TableRow>
                ) : (
                  (data?.versions || []).map((v) => (
                    <TableRow key={v.version}>
                      <TableCell className="font-mono font-semibold">v{v.version}</TableCell>
                      <TableCell>{v.name}</TableCell>
                      <TableCell>
                        {v.status === "active" ? (
                          <Badge variant="ok">生效中</Badge>
                        ) : (
                          <Badge variant="neutral">历史版本</Badge>
                        )}
                      </TableCell>
                      <TableCell className="font-mono text-xs">{v.checksum}</TableCell>
                      <TableCell className="text-xs text-muted-foreground">{v.note || "-"}</TableCell>
                      <TableCell className="text-xs tabular-nums text-muted-foreground">
                        {v.created_by} · {fmtDateTime(v.created_at)}
                      </TableCell>
                      <TableCell className="text-right">
                        {v.status === "active" ? (
                          <span className="text-xs text-muted-foreground">当前</span>
                        ) : (
                          <Button
                            size="sm"
                            variant="secondary"
                            disabled={busy}
                            onClick={() => setRollbackVer(v.version)}
                          >
                            <RotateCcw className="h-3 w-3" />
                            回退到此版本
                          </Button>
                        )}
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      <ConfirmDialog
        open={confirmReset}
        title="恢复内置默认模板"
        description="确认恢复内置默认 931 条分流与 DNS 模板？"
        confirmLabel="确认恢复"
        destructive
        loading={mutating}
        onCancel={() => {
          if (!mutating) setConfirmReset(false);
        }}
        onConfirm={handleResetDefault}
      />

      <ConfirmDialog
        open={rollbackVer !== null}
        title="回退分流模板"
        description={`确认将分流与 DNS 模板回退到版本 v${rollbackVer ?? ""}？`}
        confirmLabel="确认回退"
        loading={mutating}
        onCancel={() => {
          if (!mutating) setRollbackVer(null);
        }}
        onConfirm={handleRollback}
      />
    </div>
  );
}
