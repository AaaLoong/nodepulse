import { useEffect, useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { BellRing, RefreshCw, Save, Send } from "lucide-react";
import { useAuthSession } from "@/hooks/useAuthSession";
import { useRequestGuard } from "@/hooks/useRequestGuard";
import { notifyError, notifySuccess } from "@/lib/clipboard";
import { fmtDateTime } from "@/lib/format";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Label, Select } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { EmptyState, ErrorState, TableLoadingSkeleton } from "@/components/shared/EmptyState";
import { InfoBanner } from "@/components/shared/InfoBanner";
import {
  auditFeatureApi,
  formatDeliveryStatus,
  normalizeWebhookSeverity,
  validateWebhookUrlInput,
  type WebhookSeverity,
} from "./audit-api";

export function WebhookConfigPanel() {
  const queryClient = useQueryClient();
  const { authenticated, sessionEpoch, getSessionEpoch } = useAuthSession();
  const saveGuard = useRequestGuard();
  const testGuard = useRequestGuard();

  const [whName, setWhName] = useState("default");
  const [whUrl, setWhUrl] = useState("");
  const [whSecret, setWhSecret] = useState("");
  const [whClearSecret, setWhClearSecret] = useState(false);
  const [whEnabled, setWhEnabled] = useState(false);
  const [whSeverity, setWhSeverity] = useState<WebhookSeverity>("warning");
  const [whRetries, setWhRetries] = useState(3);
  const [whDedup, setWhDedup] = useState(300);
  const [whTimeout, setWhTimeout] = useState(5);
  const [testMsg, setTestMsg] = useState("NodePulse 管理员手动触发 Webhook 连通性测试");
  const [formError, setFormError] = useState("");
  const [savingWh, setSavingWh] = useState(false);
  const [testingWh, setTestingWh] = useState(false);
  const [expandedDeliveryId, setExpandedDeliveryId] = useState<number | null>(null);

  const webhookQuery = useQuery({
    queryKey: ["webhook", sessionEpoch],
    enabled: authenticated,
    queryFn: auditFeatureApi.getWebhook,
  });

  // Reset sensitive ephemeral draft inputs when auth session rotates/ends
  useEffect(() => {
    setWhUrl("");
    setWhSecret("");
    setWhClearSecret(false);
    setFormError("");
    setSavingWh(false);
    setTestingWh(false);
    setExpandedDeliveryId(null);
  }, [authenticated, sessionEpoch]);

  useEffect(() => {
    const w = webhookQuery.data?.webhook;
    if (!w) return;
    setWhName(w.name || "default");
    setWhUrl("");
    setWhSecret("");
    setWhClearSecret(false);
    setWhEnabled(Boolean(w.enabled));
    setWhSeverity(normalizeWebhookSeverity(w.min_severity));
    setWhRetries(Math.min(5, Math.max(1, Number(w.max_retries) || 3)));
    setWhDedup(Math.min(86400, Math.max(0, Number(w.dedup_window_secs ?? 300))));
    setWhTimeout(Math.min(15, Math.max(1, Number(w.timeout_secs) || 5)));
  }, [webhookQuery.data?.webhook]);

  const wh = webhookQuery.data?.webhook;
  const deliveries = webhookQuery.data?.deliveries || [];

  const handleSaveWebhook = async (e: FormEvent) => {
    e.preventDefault();
    if (savingWh) return;
    setFormError("");

    const urlErr = validateWebhookUrlInput(whUrl, wh?.url_masked);
    if (urlErr) {
      setFormError(urlErr);
      notifyError(urlErr);
      return;
    }

    if (!Number.isInteger(whRetries) || whRetries < 1 || whRetries > 5) {
      const msg = "重试次数必须为 1 到 5 之间的整数";
      setFormError(msg);
      notifyError(msg);
      return;
    }
    if (!Number.isFinite(whDedup) || whDedup < 0 || whDedup > 86400) {
      const msg = "去重窗口必须为 0 到 86400 秒之间的整数";
      setFormError(msg);
      notifyError(msg);
      return;
    }
    if (!Number.isInteger(whTimeout) || whTimeout < 1 || whTimeout > 15) {
      const msg = "请求超时必须为 1 到 15 秒之间的整数";
      setFormError(msg);
      notifyError(msg);
      return;
    }
    if (!whClearSecret && whSecret.trim().length > 256) {
      const msg = "Webhook Secret 长度不能超过 256 个字符";
      setFormError(msg);
      notifyError(msg);
      return;
    }

    const startEpoch = getSessionEpoch();
    const ticket = saveGuard.begin();
    setSavingWh(true);

    try {
      const payload: Record<string, unknown> = {
        name: whName.trim() || "default",
        url: whUrl.trim(),
        enabled: whEnabled,
        min_severity: whSeverity,
        max_retries: whRetries,
        dedup_window_secs: Math.trunc(whDedup),
        timeout_secs: whTimeout,
        secret: whClearSecret ? "" : whSecret.trim().length > 0 ? whSecret.trim() : null,
      };

      await auditFeatureApi.saveWebhook(payload);
      if (!saveGuard.isValid(ticket) || getSessionEpoch() !== startEpoch) return;

      notifySuccess("Webhook 告警配置已保存");
      setWhUrl("");
      setWhSecret("");
      setWhClearSecret(false);
      setFormError("");
      void queryClient.invalidateQueries({ queryKey: ["webhook"] });
    } catch (err) {
      if (saveGuard.isValid(ticket) && getSessionEpoch() === startEpoch) {
        notifyError(err);
      }
    } finally {
      if (saveGuard.isValid(ticket) && getSessionEpoch() === startEpoch) {
        setSavingWh(false);
      }
    }
  };

  const handleTestWebhook = async () => {
    if (testingWh) return;
    const startEpoch = getSessionEpoch();
    const ticket = testGuard.begin();
    setTestingWh(true);
    try {
      const res = await auditFeatureApi.testWebhookRaw(
        testMsg.trim() || "NodePulse 管理员手动触发 Webhook 连通性测试"
      );
      if (!testGuard.isValid(ticket) || getSessionEpoch() !== startEpoch) return;

      const o = res.data?.outcome;
      if (o) {
        if (o.delivered) {
          notifySuccess(`测试告警发送成功 (HTTP ${o.http_status || 200})`);
        } else {
          notifyError(
            `测试推送未送达 (${o.status || "failed"}${o.error ? `：${o.error}` : ""})`
          );
        }
      } else if (!res.ok) {
        notifyError(res.data?.message || res.data?.error || `测试请求失败 (${res.status})`);
      } else {
        notifySuccess("测试告警请求已完成");
      }
      void queryClient.invalidateQueries({ queryKey: ["webhook"] });
    } catch (err) {
      if (testGuard.isValid(ticket) && getSessionEpoch() === startEpoch) {
        notifyError(err);
      }
    } finally {
      if (testGuard.isValid(ticket) && getSessionEpoch() === startEpoch) {
        setTestingWh(false);
      }
    }
  };

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="flex items-center gap-2">
                <BellRing className="h-4 w-4 text-muted-foreground" />
                <CardTitle>Webhook 告警推送配置</CardTitle>
              </div>
              <CardDescription>
                推送 URL 与 HMAC-SHA256 Secret 均经脱敏存储；空 Secret 保存将保留服务端原密钥，清空需显式勾选。
              </CardDescription>
            </div>
            <Button
              size="sm"
              variant="secondary"
              onClick={() => void webhookQuery.refetch()}
              disabled={webhookQuery.isFetching}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${webhookQuery.isFetching ? "animate-spin" : ""}`} />
              刷新
            </Button>
          </div>
        </CardHeader>

        <CardContent className="space-y-4">
          {webhookQuery.isLoading ? (
            <TableLoadingSkeleton rows={3} />
          ) : webhookQuery.error ? (
            <ErrorState error={webhookQuery.error} onRetry={() => void webhookQuery.refetch()} />
          ) : (
            <>
              <form onSubmit={handleSaveWebhook} className="space-y-4">
                {formError && <InfoBanner tone="err">{formError}</InfoBanner>}

                <div className="grid gap-3 md:grid-cols-2">
                  <div className="space-y-1.5">
                    <Label htmlFor="whUrlInput">Webhook URL（仅支持 http/https）</Label>
                    <Input
                      id="whUrlInput"
                      value={whUrl}
                      onChange={(e) => {
                        setWhUrl(e.target.value);
                        if (formError) setFormError("");
                      }}
                      placeholder={wh?.url_masked || "https://hooks.example.com/notify"}
                      className="font-mono"
                    />
                    <div className="text-[11px] text-muted-foreground">
                      {wh?.url_masked
                        ? `当前已保存脱敏 URL：${wh.url_masked}（不自动回填完整凭证地址；保存配置时需重新填写完整 URL，切勿提交脱敏占位）`
                        : "当前尚未配置 Webhook 推送地址。"}
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    <Label htmlFor="whSecretInput">HMAC-SHA256 Secret</Label>
                    <Input
                      id="whSecretInput"
                      type="password"
                      autoComplete="new-password"
                      disabled={whClearSecret}
                      value={whSecret}
                      onChange={(e) => setWhSecret(e.target.value)}
                      placeholder={
                        whClearSecret
                          ? "已勾选清空现有 Secret"
                          : "输入新 Secret 以更新（留空则保留原密钥）"
                      }
                      className="font-mono"
                    />
                    <div className="text-[11px] text-muted-foreground">
                      {wh?.has_secret
                        ? `已配置 Secret (${wh.secret_masked || "****"})；留空保存将保留原密钥，不会自动清除。`
                        : "当前未配置签名 Secret。"}
                    </div>
                  </div>
                </div>

                <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                  <div className="space-y-1.5">
                    <Label htmlFor="whSeverity">最低触发级别</Label>
                    <Select
                      id="whSeverity"
                      value={whSeverity}
                      onChange={(e) =>
                        setWhSeverity(normalizeWebhookSeverity(e.target.value))
                      }
                    >
                      <option value="info">通知 (info)</option>
                      <option value="warning">警告 (warning)</option>
                      <option value="critical">严重 (critical)</option>
                    </Select>
                  </div>

                  <div className="space-y-1.5">
                    <Label htmlFor="whRetries">重试次数 (1-5)</Label>
                    <Input
                      id="whRetries"
                      type="number"
                      min={1}
                      max={5}
                      step={1}
                      value={whRetries}
                      onChange={(e) => setWhRetries(Number(e.target.value))}
                    />
                  </div>

                  <div className="space-y-1.5">
                    <Label htmlFor="whDedup">去重窗口 (0-86400 秒)</Label>
                    <Input
                      id="whDedup"
                      type="number"
                      min={0}
                      max={86400}
                      step={1}
                      value={whDedup}
                      onChange={(e) => setWhDedup(Number(e.target.value))}
                    />
                  </div>

                  <div className="space-y-1.5">
                    <Label htmlFor="whTimeout">请求超时 (1-15 秒)</Label>
                    <Input
                      id="whTimeout"
                      type="number"
                      min={1}
                      max={15}
                      step={1}
                      value={whTimeout}
                      onChange={(e) => setWhTimeout(Number(e.target.value))}
                    />
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                  <div className="flex flex-wrap items-center gap-4">
                    <label className="flex cursor-pointer items-center gap-2 text-xs text-foreground">
                      <input
                        type="checkbox"
                        checked={whEnabled}
                        onChange={(e) => setWhEnabled(e.target.checked)}
                        className="h-3.5 w-3.5 rounded border-border accent-foreground"
                      />
                      <span>启用 Webhook 实时告警投递</span>
                    </label>

                    <label className="flex cursor-pointer items-center gap-2 text-xs text-foreground">
                      <input
                        type="checkbox"
                        checked={whClearSecret}
                        onChange={(e) => {
                          const checked = e.target.checked;
                          setWhClearSecret(checked);
                          if (checked) setWhSecret("");
                        }}
                        className="h-3.5 w-3.5 rounded border-border accent-foreground"
                      />
                      <span>清空已保存 Secret</span>
                    </label>
                  </div>

                  <Button type="submit" size="sm" disabled={savingWh}>
                    <Save className="h-3.5 w-3.5" />
                    {savingWh ? "保存中..." : "保存 Webhook 配置"}
                  </Button>
                </div>
              </form>

              <div className="flex flex-wrap items-center gap-2 border-t border-border pt-4">
                <Input
                  value={testMsg}
                  onChange={(e) => setTestMsg(e.target.value)}
                  placeholder="输入测试告警正文"
                  className="max-w-sm"
                />
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => void handleTestWebhook()}
                  disabled={testingWh}
                >
                  <Send className="h-3.5 w-3.5" />
                  {testingWh ? "发送中..." : "发送测试告警"}
                </Button>
              </div>
            </>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>近期 Webhook 投递记录</CardTitle>
          <CardDescription>展示最近 30 条告警投递或去重跳过状态与 HTTP 响应码。</CardDescription>
        </CardHeader>
        <CardContent>
          {webhookQuery.isLoading ? (
            <TableLoadingSkeleton rows={4} />
          ) : webhookQuery.error ? (
            <ErrorState error={webhookQuery.error} onRetry={() => void webhookQuery.refetch()} />
          ) : deliveries.length === 0 ? (
            <EmptyState title="暂无投递记录" />
          ) : (
            <>
              <div className="hidden overflow-x-auto md:block">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>时间</TableHead>
                      <TableHead>事件类型 / 去重键</TableHead>
                      <TableHead>级别</TableHead>
                      <TableHead>状态 / HTTP</TableHead>
                      <TableHead className="text-right">尝试次数</TableHead>
                      <TableHead>消息 / 错误详情</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {deliveries.map((d) => {
                      const st = formatDeliveryStatus(d.status);
                      const expanded = expandedDeliveryId === d.id;
                      const detail = d.error_message || d.message || "--";
                      return (
                        <TableRow
                          key={d.id}
                          onClick={() => setExpandedDeliveryId(expanded ? null : d.id)}
                          className="cursor-pointer"
                        >
                          <TableCell className="whitespace-nowrap text-xs tabular-nums text-muted-foreground">
                            {fmtDateTime(d.created_at)}
                          </TableCell>
                          <TableCell className="max-w-[220px]">
                            <div className="font-mono text-xs text-foreground">{d.event_type}</div>
                            {d.dedup_key && (
                              <div className="truncate font-mono text-[11px] text-muted-foreground" title={d.dedup_key}>
                                {d.dedup_key}
                              </div>
                            )}
                          </TableCell>
                          <TableCell>
                            <Badge
                              variant={
                                d.severity === "critical"
                                  ? "err"
                                  : d.severity === "info"
                                    ? "info"
                                    : "warn"
                              }
                            >
                              {d.severity}
                            </Badge>
                          </TableCell>
                          <TableCell className="whitespace-nowrap">
                            <Badge variant={st.variant}>
                              {st.label}
                              {d.http_status > 0 ? ` (${d.http_status})` : ""}
                            </Badge>
                          </TableCell>
                          <TableCell className="text-right font-mono text-xs tabular-nums">
                            {d.attempts}
                          </TableCell>
                          <TableCell className="max-w-[280px] text-xs text-muted-foreground">
                            <div className={expanded ? "whitespace-pre-wrap break-all" : "truncate"}>
                              {detail}
                            </div>
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </div>

              <div className="space-y-2.5 md:hidden">
                {deliveries.map((d) => {
                  const st = formatDeliveryStatus(d.status);
                  const detail = d.error_message || d.message || "--";
                  return (
                    <div
                      key={d.id}
                      className="space-y-1.5 rounded-lg border border-border bg-secondary/20 p-3 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-1.5">
                        <span className="font-mono font-medium text-foreground">
                          {d.event_type}
                        </span>
                        <div className="flex items-center gap-1.5">
                          <Badge
                            variant={
                              d.severity === "critical"
                                ? "err"
                                : d.severity === "info"
                                  ? "info"
                                  : "warn"
                            }
                          >
                            {d.severity}
                          </Badge>
                          <Badge variant={st.variant}>
                            {st.label}
                            {d.http_status > 0 ? ` (${d.http_status})` : ""}
                          </Badge>
                        </div>
                      </div>
                      <div className="flex items-center justify-between text-[11px] text-muted-foreground">
                        <span className="truncate font-mono">{d.dedup_key || "--"}</span>
                        <span className="shrink-0 tabular-nums">
                          #{d.attempts} · {fmtDateTime(d.created_at)}
                        </span>
                      </div>
                      <div className="break-all text-[11px] text-muted-foreground">{detail}</div>
                    </div>
                  );
                })}
              </div>
            </>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
