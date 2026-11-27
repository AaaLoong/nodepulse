import { useEffect, useMemo, useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  CheckCircle2,
  Download,
  KeyRound,
  LogOut,
  RefreshCw,
  Save,
  Shield,
  Trash2,
} from "lucide-react";
import { useAuthSession } from "@/hooks/useAuthSession";
import { useReauth } from "@/hooks/useReauth";
import { useRequestGuard } from "@/hooks/useRequestGuard";
import { notifyError, notifySuccess } from "@/lib/clipboard";
import { fmtDateTime } from "@/lib/format";
import { notificationText } from "@/lib/notifications";
import { downloadProtectedFile } from "@/services/api-client";
import { authApi, settingsApi } from "@/services/endpoints";
import type { AdminSessionItem, AuthStatusResponse } from "@/types/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Label } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { ConfirmDialog } from "@/components/shared/ConfirmDialog";
import { EmptyState, ErrorState, TableLoadingSkeleton } from "@/components/shared/EmptyState";
import { InfoBanner } from "@/components/shared/InfoBanner";

const MIN_PASSWORD_LENGTH = 10;
const MAX_REGION_LABEL_LENGTH = 80;

type ChangePasswordResult = AuthStatusResponse & {
  revoked_sessions?: number;
};

export function SettingsPage() {
  const queryClient = useQueryClient();
  const { authenticated, sessionEpoch, syncSessionDeadlines } = useAuthSession();
  const { requestReauthToken } = useReauth();

  const regionGuard = useRequestGuard(`settings-region:${sessionEpoch}`);
  const passwordGuard = useRequestGuard(`settings-password:${sessionEpoch}`);
  const exportGuard = useRequestGuard(`settings-export:${sessionEpoch}`);
  const sessionsGuard = useRequestGuard(`settings-sessions:${sessionEpoch}`);

  const [regionLabel, setRegionLabel] = useState("");
  const [savingRegion, setSavingRegion] = useState(false);
  const [exportingLegacy, setExportingLegacy] = useState(false);

  const [curPass, setCurPass] = useState("");
  const [newPass, setNewPass] = useState("");
  const [confirmPass, setConfirmPass] = useState("");
  const [passwordError, setPasswordError] = useState("");
  const [passwordNotice, setPasswordNotice] = useState("");
  const [savingPass, setSavingPass] = useState(false);

  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [revokingOthers, setRevokingOthers] = useState(false);
  const [pendingRevokeSession, setPendingRevokeSession] = useState<AdminSessionItem | null>(null);
  const [confirmRevokeOthers, setConfirmRevokeOthers] = useState(false);

  // Clear in-memory secret inputs and transient UI state whenever session ends or rotates
  useEffect(() => {
    setCurPass("");
    setNewPass("");
    setConfirmPass("");
    setPasswordError("");
    setPasswordNotice("");
    setPendingRevokeSession(null);
    setConfirmRevokeOthers(false);
    setSavingRegion(false);
    setSavingPass(false);
    setExportingLegacy(false);
    setRevokingId(null);
    setRevokingOthers(false);
  }, [authenticated, sessionEpoch]);

  const settingsQuery = useQuery({
    queryKey: ["settings", sessionEpoch],
    enabled: authenticated,
    queryFn: settingsApi.get,
  });

  const sessionsQuery = useQuery({
    queryKey: ["auth-sessions", sessionEpoch],
    enabled: authenticated,
    queryFn: authApi.listSessions,
  });

  useEffect(() => {
    if (settingsQuery.data) {
      setRegionLabel(settingsQuery.data.region_label || "");
    }
  }, [settingsQuery.data]);

  const handleSaveRegion = async (e: FormEvent) => {
    e.preventDefault();
    if (!authenticated || savingRegion) return;
    const trimmed = regionLabel.trim();
    if (!trimmed || Array.from(trimmed).length > MAX_REGION_LABEL_LENGTH) {
      notifyError("区域标签需为 1-80 个字符");
      return;
    }

    const ticket = regionGuard.begin();
    setSavingRegion(true);
    try {
      await settingsApi.saveRegionLabel(trimmed);
      if (!regionGuard.isValid(ticket)) return;
      setRegionLabel(trimmed);
      notifySuccess("地区展示名称已更新");
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["settings"] }),
        queryClient.invalidateQueries({ queryKey: ["overview"] }),
      ]);
    } catch (err) {
      if (regionGuard.isValid(ticket)) notifyError(err);
    } finally {
      if (regionGuard.isValid(ticket)) setSavingRegion(false);
    }
  };

  const handleChangePassword = async (e: FormEvent) => {
    e.preventDefault();
    if (!authenticated || savingPass) return;
    setPasswordError("");
    setPasswordNotice("");

    if (!curPass) {
      const msg = "请输入当前管理员密码";
      setPasswordError(msg);
      notifyError(msg);
      return;
    }
    if (newPass.length < MIN_PASSWORD_LENGTH) {
      const msg = `新密码长度至少 ${MIN_PASSWORD_LENGTH} 位`;
      setPasswordError(msg);
      notifyError(msg);
      return;
    }
    if (newPass !== confirmPass) {
      const msg = "两次输入的新密码不一致";
      setPasswordError(msg);
      notifyError(msg);
      return;
    }

    const ticket = passwordGuard.begin();
    setSavingPass(true);
    try {
      const res = (await authApi.changePassword(curPass, newPass)) as ChangePasswordResult;
      if (!passwordGuard.isValid(ticket)) return;

      if (res && res.server_time) {
        syncSessionDeadlines(res);
      }
      setCurPass("");
      setNewPass("");
      setConfirmPass("");
      setPasswordError("");
      setPasswordNotice(
        "管理员密码已更新，当前会话期限已自动同步；所有旧会话与未消费再认证令牌均已吊销。"
      );
      notifySuccess("管理员密码已更新，旧会话与未消费再认证令牌已吊销");
      await queryClient.invalidateQueries({ queryKey: ["auth-sessions"] });
    } catch (err) {
      if (!passwordGuard.isValid(ticket)) return;
      const msg = notificationText(err, "err");
      setPasswordError(msg);
      notifyError(err);
    } finally {
      if (passwordGuard.isValid(ticket)) setSavingPass(false);
    }
  };

  const handleLegacyExport = async () => {
    if (!authenticated || exportingLegacy) return;
    const ticket = exportGuard.begin();
    const tok = await requestReauthToken({
      title: "导出配置 JSON 备份",
      detail: "导出包含入站与用户配置快照的 JSON 备份需要当前管理员密码再认证。",
      action: "export_backup",
      objectId: "legacy-export",
      requestBody: {},
      idempotencyKey: "",
    });
    if (!tok || !exportGuard.isValid(ticket)) return;

    setExportingLegacy(true);
    try {
      await downloadProtectedFile("/backup/export", "nodepulse-backup.json", tok);
      if (exportGuard.isValid(ticket)) {
        notifySuccess("旧版 JSON 配置导出已开始");
      }
    } catch (err) {
      if (exportGuard.isValid(ticket)) notifyError(err);
    } finally {
      if (exportGuard.isValid(ticket)) setExportingLegacy(false);
    }
  };

  const handleConfirmRevokeSession = async () => {
    const target = pendingRevokeSession;
    if (!target || !authenticated || revokingId) return;
    const ticket = sessionsGuard.begin();
    setRevokingId(target.id);
    try {
      await authApi.revokeSession(target.id);
      if (!sessionsGuard.isValid(ticket)) return;
      setPendingRevokeSession(null);
      notifySuccess("目标管理员会话已撤销");
      await queryClient.invalidateQueries({ queryKey: ["auth-sessions"] });
    } catch (err) {
      if (!sessionsGuard.isValid(ticket)) return;
      setPendingRevokeSession(null);
      notifyError(err);
      void queryClient.invalidateQueries({ queryKey: ["auth-sessions"] });
    } finally {
      if (sessionsGuard.isValid(ticket)) setRevokingId(null);
    }
  };

  const handleConfirmRevokeOthers = async () => {
    if (!authenticated || revokingOthers) return;
    const ticket = sessionsGuard.begin();
    setRevokingOthers(true);
    try {
      const res = await authApi.revokeOtherSessions();
      if (!sessionsGuard.isValid(ticket)) return;
      setConfirmRevokeOthers(false);
      notifySuccess(`已撤销 ${res.revoked ?? 0} 个其他在线会话`);
      await queryClient.invalidateQueries({ queryKey: ["auth-sessions"] });
    } catch (err) {
      if (!sessionsGuard.isValid(ticket)) return;
      setConfirmRevokeOthers(false);
      notifyError(err);
    } finally {
      if (sessionsGuard.isValid(ticket)) setRevokingOthers(false);
    }
  };

  const cfg = settingsQuery.data;
  const sessions = useMemo(
    () => (Array.isArray(sessionsQuery.data?.sessions) ? sessionsQuery.data.sessions : []),
    [sessionsQuery.data?.sessions]
  );
  const otherSessionsCount = useMemo(
    () => sessions.filter((s) => !s.is_current).length,
    [sessions]
  );

  const newPassTooShort = newPass.length > 0 && newPass.length < MIN_PASSWORD_LENGTH;
  const confirmMismatch = confirmPass.length > 0 && newPass !== confirmPass;

  return (
    <div className="min-w-0 space-y-4">
      <div className="grid min-w-0 gap-4 lg:grid-cols-2">
        {/* Panel & node readonly metadata + region_label */}
        <Card className="min-w-0">
          <CardHeader>
            <div className="space-y-1">
              <CardTitle>面板与节点信息</CardTitle>
              <CardDescription>
                节点区域展示名称支持在线更新；网络端口、订阅前缀与构建参数由服务端配置锁定。
              </CardDescription>
            </div>
          </CardHeader>
          <CardContent className="min-w-0 space-y-4">
            {settingsQuery.isLoading ? (
              <TableLoadingSkeleton rows={5} />
            ) : settingsQuery.error ? (
              <ErrorState
                error={settingsQuery.error}
                onRetry={() => void settingsQuery.refetch()}
              />
            ) : cfg ? (
              <>
                <form onSubmit={(e) => void handleSaveRegion(e)} className="space-y-2.5">
                  <Label htmlFor="regionLabelInput">地区 / 节点展示名称</Label>
                  <div className="flex flex-wrap gap-2">
                    <Input
                      id="regionLabelInput"
                      value={regionLabel}
                      onChange={(e) => setRegionLabel(e.target.value)}
                      maxLength={MAX_REGION_LABEL_LENGTH}
                      required
                      placeholder="例如：东京 / 美国西海岸"
                      className="min-w-0 flex-1"
                    />
                    <Button type="submit" size="sm" disabled={savingRegion}>
                      <Save className="h-3.5 w-3.5" />
                      {savingRegion ? "保存中..." : "保存标签"}
                    </Button>
                  </div>
                </form>

                <div className="space-y-2 rounded-lg border border-border bg-secondary/20 p-3 text-xs">
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <span className="text-muted-foreground">公网域名</span>
                    <span className="font-mono break-all text-right">{cfg.public_host || "--"}</span>
                  </div>
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <span className="text-muted-foreground">订阅网关端口</span>
                    <span className="font-mono tabular-nums text-right">
                      {cfg.public_sub_port ?? "--"}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <span className="text-muted-foreground">通用订阅前缀</span>
                    <span className="font-mono break-all text-right">{cfg.raw_prefix || "--"}</span>
                  </div>
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <span className="text-muted-foreground">Clash 订阅前缀</span>
                    <span className="font-mono break-all text-right">
                      {cfg.clash_prefix || "--"}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <span className="text-muted-foreground">管理面板路径</span>
                    <span className="font-mono break-all text-right">
                      {cfg.admin_base_path || "/"}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <span className="text-muted-foreground">业务统计时区</span>
                    <span className="font-mono text-right">
                      {cfg.business_timezone || "Asia/Shanghai"}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <span className="text-muted-foreground">构建版本 / Schema</span>
                    <span className="font-mono break-all text-right">
                      v{cfg.build?.version || "--"} ·{" "}
                      {cfg.build?.git_sha ? cfg.build.git_sha.slice(0, 7) : "--"} · Schema v
                      {cfg.schema_version ?? 0}
                    </span>
                  </div>
                </div>
              </>
            ) : (
              <EmptyState title="暂无配置数据" />
            )}
          </CardContent>
        </Card>

        {/* Security: password rotation + legacy JSON export */}
        <Card className="min-w-0">
          <CardHeader>
            <div className="space-y-1">
              <CardTitle>
                <KeyRound className="h-4 w-4 text-muted-foreground" />
                <span>安全与配置导出</span>
              </CardTitle>
              <CardDescription>
                修改管理员密码后会同步刷新当前会话期限，并吊销其他已登录会话与未消费再认证令牌。
              </CardDescription>
            </div>
          </CardHeader>
          <CardContent className="min-w-0 space-y-4">
            <form onSubmit={(e) => void handleChangePassword(e)} className="space-y-3">
              {passwordError && (
                <div
                  role="alert"
                  className="rounded-md border border-[var(--status-err-border)] bg-[var(--status-err-bg)] px-3 py-2 text-xs text-[var(--status-err)]"
                >
                  {passwordError}
                </div>
              )}

              {passwordNotice && (
                <InfoBanner tone="ok">
                  <div className="flex items-start gap-2">
                    <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                    <span>{passwordNotice}</span>
                  </div>
                </InfoBanner>
              )}

              <div>
                <Label htmlFor="curPassInput">当前管理员密码</Label>
                <Input
                  id="curPassInput"
                  type="password"
                  autoComplete="current-password"
                  required
                  value={curPass}
                  onChange={(e) => {
                    setCurPass(e.target.value);
                    if (passwordError) setPasswordError("");
                  }}
                />
              </div>

              <div>
                <Label htmlFor="newPassInput">新密码（至少 10 位）</Label>
                <Input
                  id="newPassInput"
                  type="password"
                  autoComplete="new-password"
                  minLength={MIN_PASSWORD_LENGTH}
                  required
                  value={newPass}
                  onChange={(e) => {
                    setNewPass(e.target.value);
                    if (passwordError) setPasswordError("");
                  }}
                />
                {newPassTooShort && (
                  <p className="mt-1 text-[11px] text-[var(--status-warn)]">
                    还需至少 {MIN_PASSWORD_LENGTH - newPass.length} 位字符（至少 {MIN_PASSWORD_LENGTH} 位）
                  </p>
                )}
              </div>

              <div>
                <Label htmlFor="confirmPassInput">确认新密码</Label>
                <Input
                  id="confirmPassInput"
                  type="password"
                  autoComplete="new-password"
                  minLength={MIN_PASSWORD_LENGTH}
                  required
                  value={confirmPass}
                  onChange={(e) => {
                    setConfirmPass(e.target.value);
                    if (passwordError) setPasswordError("");
                  }}
                />
                {confirmMismatch && (
                  <p className="mt-1 text-[11px] text-[var(--status-err)]">
                    两次输入的新密码不一致
                  </p>
                )}
              </div>

              <div className="flex justify-end pt-1">
                <Button type="submit" size="sm" disabled={savingPass}>
                  {savingPass ? "更新中..." : "更新管理员密码（将撤销其他会话）"}
                </Button>
              </div>
            </form>

            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border pt-4">
              <div className="min-w-0 flex-1 space-y-0.5">
                <div className="text-[13px] font-medium text-foreground">导出旧版 JSON 配置</div>
                <p className="text-xs text-muted-foreground">
                  仅在手动点击时导出含入站私钥与客户端凭据的 JSON 快照（需密码再认证）。
                </p>
              </div>
              <Button
                type="button"
                size="sm"
                variant="secondary"
                disabled={exportingLegacy || !authenticated}
                onClick={() => void handleLegacyExport()}
              >
                <Download className="h-3.5 w-3.5" />
                {exportingLegacy ? "导出中..." : "导出 JSON（需再认证）"}
              </Button>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Active admin sessions */}
      <Card className="min-w-0">
        <CardHeader>
          <div className="flex items-center gap-2">
            <Shield className="h-4 w-4 text-muted-foreground" />
            <CardTitle>活跃管理会话</CardTitle>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              size="sm"
              variant="secondary"
              disabled={!authenticated || sessionsQuery.isFetching}
              onClick={() => void sessionsQuery.refetch()}
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${sessionsQuery.isFetching ? "animate-spin" : ""}`}
              />
              刷新
            </Button>
            <Button
              size="sm"
              variant="destructive"
              onClick={() => setConfirmRevokeOthers(true)}
              disabled={revokingOthers || sessionsQuery.isLoading || otherSessionsCount === 0}
            >
              <LogOut className="h-3.5 w-3.5" />
              {revokingOthers ? "撤销中..." : "撤销其他全部会话"}
            </Button>
          </div>
        </CardHeader>

        <CardContent className="min-w-0">
          {sessionsQuery.isLoading ? (
            <TableLoadingSkeleton rows={3} />
          ) : sessionsQuery.error ? (
            <ErrorState
              error={sessionsQuery.error}
              onRetry={() => void sessionsQuery.refetch()}
            />
          ) : sessions.length === 0 ? (
            <EmptyState title="暂无活跃会话记录" />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>会话 ID</TableHead>
                  <TableHead>来源 IP</TableHead>
                  <TableHead>登录时间</TableHead>
                  <TableHead>最近活动</TableHead>
                  <TableHead>状态</TableHead>
                  <TableHead className="text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {sessions.map((s) => (
                  <TableRow key={s.id}>
                    <TableCell className="whitespace-nowrap font-mono text-xs" title={s.id}>
                      {s.id.length > 16 ? `${s.id.slice(0, 12)}...` : s.id}
                    </TableCell>
                    <TableCell className="whitespace-nowrap font-mono text-xs">
                      {s.client_ip || "--"}
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-xs text-muted-foreground tabular-nums">
                      {fmtDateTime(s.created_at)}
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-xs text-muted-foreground tabular-nums">
                      {fmtDateTime(s.last_seen_at)}
                    </TableCell>
                    <TableCell className="whitespace-nowrap">
                      {s.is_current ? (
                        <Badge variant="ok">当前会话</Badge>
                      ) : (
                        <Badge variant="info">活跃</Badge>
                      )}
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-right">
                      {s.is_current ? (
                        <span className="text-xs text-muted-foreground">--</span>
                      ) : (
                        <Button
                          size="xs"
                          variant="ghost"
                          disabled={revokingId === s.id || revokingOthers}
                          onClick={() => setPendingRevokeSession(s)}
                          className="text-[var(--status-err)]"
                        >
                          <Trash2 className="h-3 w-3" />
                          {revokingId === s.id ? "撤销中..." : "撤销"}
                        </Button>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      <ConfirmDialog
        open={Boolean(pendingRevokeSession)}
        title="撤销指定管理会话"
        description={
          pendingRevokeSession
            ? `确定立即撤销会话 ${pendingRevokeSession.id}（来源 IP：${pendingRevokeSession.client_ip || "未知"}）吗？撤销后该端需重新登录。`
            : ""
        }
        confirmLabel="确认撤销"
        destructive
        loading={Boolean(pendingRevokeSession && revokingId === pendingRevokeSession.id)}
        onConfirm={handleConfirmRevokeSession}
        onCancel={() => {
          if (!revokingId) setPendingRevokeSession(null);
        }}
      />

      <ConfirmDialog
        open={confirmRevokeOthers}
        title="撤销其他全部会话"
        description={`将立即注销除当前浏览器外的所有其他在线管理会话（当前共 ${otherSessionsCount} 个其他会话）。此操作不影响当前会话继续使用。`}
        confirmLabel="确认撤销全部"
        destructive
        loading={revokingOthers}
        onConfirm={handleConfirmRevokeOthers}
        onCancel={() => {
          if (!revokingOthers) setConfirmRevokeOthers(false);
        }}
      />
    </div>
  );
}
