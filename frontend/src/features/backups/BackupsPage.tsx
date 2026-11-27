import { useEffect, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Copy,
  Download,
  Eye,
  FileCheck2,
  Plus,
  RefreshCw,
  RotateCcw,
  Trash2,
  Upload,
} from "lucide-react";
import { useAuthSession } from "@/hooks/useAuthSession";
import { useMemorySecrets } from "@/hooks/useMemorySecrets";
import { usePrimaryActionHandler } from "@/hooks/usePrimaryAction";
import { useReauth } from "@/hooks/useReauth";
import { useRequestGuard } from "@/hooks/useRequestGuard";
import { copyText, notifyError, notifySuccess } from "@/lib/clipboard";
import { fmtBytes, fmtDateTime } from "@/lib/format";
import { downloadProtectedFile } from "@/services/api-client";
import type { BackupRecord } from "@/types/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { ConfirmDialog } from "@/components/shared/ConfirmDialog";
import { EmptyState, ErrorState, TableLoadingSkeleton } from "@/components/shared/EmptyState";
import { BackupCreateDialog } from "./BackupCreateDialog";
import { BackupImportDialog } from "./BackupImportDialog";
import { BackupRestorePreviewDialog } from "./BackupRestorePreviewDialog";
import { BackupVerifyDialog } from "./BackupVerifyDialog";
import {
  backupFeatureApi,
  type BackupRestorePreviewFull,
  type BackupVerifyReportFull,
  type RestoreScope,
} from "./backup-api";

export function BackupsPage() {
  const queryClient = useQueryClient();
  const { authenticated, sessionEpoch, getSessionEpoch } = useAuthSession();
  const {
    backupPreviews,
    beginBackupPreview,
    isBackupPreviewValid,
    setBackupPreviewId,
    clearBackupPreviewId,
    getSecretsEpoch,
  } = useMemorySecrets();
  const { requestReauthToken } = useReauth();
  const guard = useRequestGuard();

  const [createOpen, setCreateOpen] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const [verifyResult, setVerifyResult] = useState<{
    filename: string;
    report: BackupVerifyReportFull;
  } | null>(null);
  const [restoreModal, setRestoreModal] = useState<{
    backup: BackupRecord;
    preview: BackupRestorePreviewFull | null;
    cachedPreviewId?: string;
  } | null>(null);
  const [cachedPreviews, setCachedPreviews] = useState<Record<string, BackupRestorePreviewFull>>({});
  const [deleteTarget, setDeleteTarget] = useState<BackupRecord | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [loadingPreview, setLoadingPreview] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const mountedRef = useRef(true);
  const busyTokenRef = useRef(0);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      busyTokenRef.current += 1;
    };
  }, []);

  // Reset all transient modals, cached diff payloads, and busy state when auth session changes
  useEffect(() => {
    busyTokenRef.current += 1;
    setCreateOpen(false);
    setImportOpen(false);
    setVerifyResult(null);
    setRestoreModal(null);
    setCachedPreviews({});
    setDeleteTarget(null);
    setBusyId(null);
    setLoadingPreview(false);
    setDeleting(false);
  }, [authenticated, sessionEpoch]);

  usePrimaryActionHandler("backups", () => {
    if (authenticated) setCreateOpen(true);
  });

  const query = useQuery({
    queryKey: ["backups", sessionEpoch],
    enabled: authenticated,
    queryFn: backupFeatureApi.list,
  });

  const beginRowBusy = (id: string) => {
    const token = ++busyTokenRef.current;
    setBusyId(id);
    return token;
  };

  const endRowBusy = (id: string, token: number, startEpoch: number) => {
    if (
      mountedRef.current &&
      busyTokenRef.current === token &&
      getSessionEpoch() === startEpoch
    ) {
      setBusyId((cur) => (cur === id ? null : cur));
    }
  };

  const handleVerify = async (b: BackupRecord) => {
    const startEpoch = getSessionEpoch();
    const guardTicket = guard.begin();
    const busyToken = beginRowBusy(b.id);
    try {
      const res = await backupFeatureApi.verifyRaw(b.id);
      if (!guard.isValid(guardTicket) || getSessionEpoch() !== startEpoch) return;
      if (!res.data?.report) {
        notifyError(res.data?.message || res.data?.error || "备份校验请求失败");
        return;
      }
      setVerifyResult({ filename: b.filename, report: res.data.report });
    } catch (err) {
      if (guard.isValid(guardTicket) && getSessionEpoch() === startEpoch) {
        notifyError(err);
      }
    } finally {
      endRowBusy(b.id, busyToken, startEpoch);
    }
  };

  const handleDownload = async (b: BackupRecord) => {
    const startEpoch = getSessionEpoch();
    const guardTicket = guard.begin();
    const reauthToken = await requestReauthToken({
      title: `下载备份包 — ${b.id}`,
      detail: `备份包「${b.filename}」包含节点私钥及所有用户凭据快照，请输入管理员密码确认下载。`,
      action: "download_backup",
      objectId: b.id,
      requestBody: {},
      idempotencyKey: "",
    });
    if (!reauthToken || !guard.isValid(guardTicket) || getSessionEpoch() !== startEpoch) return;

    const busyToken = beginRowBusy(b.id);
    try {
      await downloadProtectedFile(
        `/backups/${encodeURIComponent(b.id)}/download`,
        b.filename || `backup-${b.id}.npbak.json`,
        reauthToken
      );
      if (!guard.isValid(guardTicket) || getSessionEpoch() !== startEpoch) return;
      notifySuccess("备份文件下载已开始");
    } catch (err) {
      if (guard.isValid(guardTicket) && getSessionEpoch() === startEpoch) {
        notifyError(err);
      }
    } finally {
      endRowBusy(b.id, busyToken, startEpoch);
    }
  };

  const fetchAndOpenPreview = async (b: BackupRecord, scope: RestoreScope = "full") => {
    const startEpoch = getSessionEpoch();
    const startSecretsEpoch = getSecretsEpoch();
    const guardTicket = guard.begin();
    const ticket = beginBackupPreview(b.id);
    const busyToken = beginRowBusy(b.id);
    setLoadingPreview(true);
    try {
      const res = await backupFeatureApi.previewRestore(b.id, scope);
      if (
        !guard.isValid(guardTicket) ||
        getSessionEpoch() !== startEpoch ||
        getSecretsEpoch() !== startSecretsEpoch ||
        !isBackupPreviewValid(b.id, ticket)
      ) {
        return;
      }
      const preview = res.preview;
      const pid = res.preview_id || preview?.preview_id || "";
      if (!preview || !pid) {
        notifyError("未返回有效的恢复预览标识");
        return;
      }
      setBackupPreviewId(b.id, pid, ticket.secretsEpoch, ticket.generation);
      const fullPreview: BackupRestorePreviewFull = {
        ...preview,
        preview_id: pid,
        scope: preview.scope || res.scope || scope,
      };
      setCachedPreviews((prev) => ({ ...prev, [b.id]: fullPreview }));
      setRestoreModal({ backup: b, preview: fullPreview });
    } catch (err) {
      if (
        guard.isValid(guardTicket) &&
        getSessionEpoch() === startEpoch &&
        isBackupPreviewValid(b.id, ticket)
      ) {
        notifyError(err);
      }
    } finally {
      if (
        mountedRef.current &&
        busyTokenRef.current === busyToken &&
        getSessionEpoch() === startEpoch
      ) {
        setLoadingPreview(false);
      }
      endRowBusy(b.id, busyToken, startEpoch);
    }
  };

  const handleOpenAtomicRestore = (b: BackupRecord) => {
    const localPreview = cachedPreviews[b.id];
    if (localPreview) {
      setRestoreModal({ backup: b, preview: localPreview });
      return;
    }
    const memPid = backupPreviews[b.id];
    if (memPid) {
      setRestoreModal({ backup: b, preview: null, cachedPreviewId: memPid });
      return;
    }
    void fetchAndOpenPreview(b, "full");
  };

  const handleDelete = async () => {
    if (!deleteTarget || deleting) return;
    const target = deleteTarget;
    const startEpoch = getSessionEpoch();
    const guardTicket = guard.begin();
    setDeleting(true);
    try {
      await backupFeatureApi.remove(target.id);
      if (!guard.isValid(guardTicket) || getSessionEpoch() !== startEpoch) return;
      clearBackupPreviewId(target.id);
      setCachedPreviews((prev) => {
        if (!(target.id in prev)) return prev;
        const next = { ...prev };
        delete next[target.id];
        return next;
      });
      notifySuccess("备份包已删除");
      setDeleteTarget(null);
      void queryClient.invalidateQueries({ queryKey: ["backups"] });
    } catch (err) {
      if (guard.isValid(guardTicket) && getSessionEpoch() === startEpoch) {
        notifyError(err);
      }
    } finally {
      if (guard.isValid(guardTicket) && getSessionEpoch() === startEpoch) {
        setDeleting(false);
      }
    }
  };

  const handleCloseRestoreModal = () => {
    if (restoreModal?.backup) {
      // Invalidate any in-flight preview fetch for this backup when closing the modal
      guard.invalidate();
    }
    setRestoreModal(null);
    setLoadingPreview(false);
  };

  const backups = query.data?.backups || [];

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle>手动备份包管理与单事务原子恢复</CardTitle>
              <CardDescription>
                支持含统计/纯配置手动快照、&lt;=64 MiB 导入、SHA-256 + SQLite 校验、差异预览及原子恢复。
              </CardDescription>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button size="sm" variant="secondary" onClick={() => void query.refetch()}>
                <RefreshCw className={`h-3.5 w-3.5 ${query.isFetching ? "animate-spin" : ""}`} />
                刷新
              </Button>
              <Button size="sm" variant="secondary" onClick={() => setImportOpen(true)}>
                <Upload className="h-3.5 w-3.5" />
                导入备份
              </Button>
              <Button size="sm" onClick={() => setCreateOpen(true)}>
                <Plus className="h-3.5 w-3.5" />
                创建备份
              </Button>
            </div>
          </div>
        </CardHeader>

        <CardContent>
          {query.isLoading ? (
            <TableLoadingSkeleton rows={4} />
          ) : query.error ? (
            <ErrorState error={query.error} onRetry={() => void query.refetch()} />
          ) : backups.length === 0 ? (
            <EmptyState
              title="暂无本地备份包"
              description="系统不做自动业务备份，建议在调整核心配置、入站或分流规则前按需手动创建快照。"
            />
          ) : (
            <>
              <div className="hidden overflow-x-auto md:block">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>文件名 / ID / 备注</TableHead>
                      <TableHead>来源 / 格式与 Schema</TableHead>
                      <TableHead>统计标识</TableHead>
                      <TableHead className="text-right">大小 / SHA-256</TableHead>
                      <TableHead>创建时间 / 文件状态</TableHead>
                      <TableHead className="text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {backups.map((b) => {
                      const isBusy = busyId === b.id;
                      const missing = b.file_exists === false;
                      const hasCachedPreview = Boolean(backupPreviews[b.id]);
                      return (
                        <TableRow key={b.id}>
                          <TableCell className="max-w-[260px]">
                            <div className="truncate font-mono text-xs font-medium text-foreground" title={b.filename}>
                              {b.filename}
                            </div>
                            <div className="mt-0.5 truncate font-mono text-[11px] text-muted-foreground" title={b.id}>
                              {b.id}
                              {b.note ? ` · ${b.note}` : ""}
                            </div>
                          </TableCell>
                          <TableCell>
                            <div className="flex flex-wrap items-center gap-1.5">
                              <Badge variant={b.source === "manual" ? "info" : "neutral"}>
                                {b.source === "manual" ? "手动创建" : "外部导入"}
                              </Badge>
                              <span className="font-mono text-[11px] text-muted-foreground">
                                fmt v{b.format_version} / DB V{b.schema_version}
                              </span>
                            </div>
                          </TableCell>
                          <TableCell>
                            <Badge variant={b.include_stats ? "ok" : "neutral"}>
                              {b.include_stats ? "含历史统计" : "纯业务配置"}
                            </Badge>
                          </TableCell>
                          <TableCell className="whitespace-nowrap text-right">
                            <div className="font-mono text-xs tabular-nums text-foreground">
                              {fmtBytes(b.size_bytes)}
                            </div>
                            <div className="mt-0.5 inline-flex items-center gap-1 font-mono text-[11px] text-muted-foreground">
                              <span title={b.sha256}>
                                {b.sha256 ? `${b.sha256.slice(0, 14)}...` : "--"}
                              </span>
                              {b.sha256 && (
                                <button
                                  type="button"
                                  aria-label="复制完整 SHA-256"
                                  onClick={() => void copyText(b.sha256, "已复制备份 SHA-256")}
                                  className="cursor-pointer rounded p-0.5 text-muted-foreground hover:bg-accent hover:text-foreground"
                                >
                                  <Copy className="h-3 w-3" />
                                </button>
                              )}
                            </div>
                          </TableCell>
                          <TableCell className="whitespace-nowrap">
                            <div className="text-xs tabular-nums text-muted-foreground">
                              {fmtDateTime(b.created_at)}
                            </div>
                            <div className="mt-1 flex items-center gap-1.5">
                              <Badge variant={missing ? "err" : "ok"}>
                                {missing ? "磁盘文件缺失" : "文件正常"}
                              </Badge>
                              {hasCachedPreview && <Badge variant="info">已缓存预览</Badge>}
                            </div>
                          </TableCell>
                          <TableCell className="whitespace-nowrap text-right">
                            <div className="inline-flex items-center justify-end gap-1">
                              <Tooltip>
                                <TooltipTrigger asChild>
                                  <Button
                                    size="icon-sm"
                                    variant="ghost"
                                    disabled={isBusy}
                                    aria-label="完整性校验"
                                    onClick={() => void handleVerify(b)}
                                  >
                                    <FileCheck2 className="h-3.5 w-3.5" />
                                  </Button>
                                </TooltipTrigger>
                                <TooltipContent>完整性校验</TooltipContent>
                              </Tooltip>

                              <Tooltip>
                                <TooltipTrigger asChild>
                                  <Button
                                    size="icon-sm"
                                    variant="ghost"
                                    disabled={isBusy || missing}
                                    aria-label="受保护下载"
                                    onClick={() => void handleDownload(b)}
                                  >
                                    <Download className="h-3.5 w-3.5" />
                                  </Button>
                                </TooltipTrigger>
                                <TooltipContent>受保护下载（需验证密码）</TooltipContent>
                              </Tooltip>

                              <Button
                                size="xs"
                                variant="secondary"
                                disabled={isBusy || missing}
                                onClick={() => void fetchAndOpenPreview(b, "full")}
                              >
                                <Eye className="h-3 w-3" />
                                差异预览
                              </Button>

                              <Button
                                size="xs"
                                variant="default"
                                disabled={isBusy || missing}
                                onClick={() => handleOpenAtomicRestore(b)}
                              >
                                <RotateCcw className="h-3 w-3" />
                                原子恢复
                              </Button>

                              <Tooltip>
                                <TooltipTrigger asChild>
                                  <Button
                                    size="icon-sm"
                                    variant="ghost"
                                    disabled={isBusy}
                                    aria-label="删除备份"
                                    onClick={() => setDeleteTarget(b)}
                                    className="text-[var(--status-err)]"
                                  >
                                    <Trash2 className="h-3.5 w-3.5" />
                                  </Button>
                                </TooltipTrigger>
                                <TooltipContent>删除备份</TooltipContent>
                              </Tooltip>
                            </div>
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </div>

              <div className="space-y-3 md:hidden">
                {backups.map((b) => {
                  const isBusy = busyId === b.id;
                  const missing = b.file_exists === false;
                  const hasCachedPreview = Boolean(backupPreviews[b.id]);
                  return (
                    <div
                      key={b.id}
                      className="space-y-2.5 rounded-lg border border-border bg-secondary/20 p-3 text-xs"
                    >
                      <div className="space-y-0.5">
                        <div className="break-all font-mono font-medium text-foreground">
                          {b.filename}
                        </div>
                        <div className="break-all font-mono text-[11px] text-muted-foreground">
                          {b.id}
                          {b.note ? ` · ${b.note}` : ""}
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5">
                        <Badge variant={b.source === "manual" ? "info" : "neutral"}>
                          {b.source === "manual" ? "手动创建" : "外部导入"}
                        </Badge>
                        <Badge variant={b.include_stats ? "ok" : "neutral"}>
                          {b.include_stats ? "含历史统计" : "纯业务配置"}
                        </Badge>
                        <Badge variant={missing ? "err" : "ok"}>
                          {missing ? "磁盘文件缺失" : "文件正常"}
                        </Badge>
                        {hasCachedPreview && <Badge variant="info">已缓存预览</Badge>}
                      </div>

                      <div className="grid grid-cols-2 gap-1.5 text-[11px] text-muted-foreground">
                        <div>
                          格式/Schema：
                          <span className="font-mono text-foreground">
                            v{b.format_version} / V{b.schema_version}
                          </span>
                        </div>
                        <div className="text-right">
                          大小：
                          <span className="font-mono tabular-nums text-foreground">
                            {fmtBytes(b.size_bytes)}
                          </span>
                        </div>
                        <div className="truncate font-mono" title={b.sha256}>
                          SHA256: {b.sha256 ? `${b.sha256.slice(0, 12)}...` : "--"}
                        </div>
                        <div className="text-right tabular-nums">{fmtDateTime(b.created_at)}</div>
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5 pt-1">
                        <Button
                          size="xs"
                          variant="secondary"
                          disabled={isBusy}
                          onClick={() => void handleVerify(b)}
                        >
                          <FileCheck2 className="h-3 w-3" />
                          校验
                        </Button>
                        <Button
                          size="xs"
                          variant="secondary"
                          disabled={isBusy || missing}
                          onClick={() => void handleDownload(b)}
                        >
                          <Download className="h-3 w-3" />
                          下载
                        </Button>
                        <Button
                          size="xs"
                          variant="secondary"
                          disabled={isBusy || missing}
                          onClick={() => void fetchAndOpenPreview(b, "full")}
                        >
                          <Eye className="h-3 w-3" />
                          预览
                        </Button>
                        <Button
                          size="xs"
                          variant="default"
                          disabled={isBusy || missing}
                          onClick={() => handleOpenAtomicRestore(b)}
                        >
                          <RotateCcw className="h-3 w-3" />
                          恢复
                        </Button>
                        <Button
                          size="xs"
                          variant="destructive"
                          disabled={isBusy}
                          onClick={() => setDeleteTarget(b)}
                        >
                          <Trash2 className="h-3 w-3" />
                          删除
                        </Button>
                      </div>
                    </div>
                  );
                })}
              </div>
            </>
          )}
        </CardContent>
      </Card>

      <BackupCreateDialog open={createOpen} onClose={() => setCreateOpen(false)} />
      <BackupImportDialog open={importOpen} onClose={() => setImportOpen(false)} />
      <BackupVerifyDialog
        report={verifyResult?.report || null}
        filename={verifyResult?.filename || ""}
        onClose={() => setVerifyResult(null)}
      />
      <BackupRestorePreviewDialog
        backup={restoreModal?.backup || null}
        preview={restoreModal?.preview || null}
        cachedPreviewId={restoreModal?.cachedPreviewId}
        loadingPreview={loadingPreview}
        onSwitchScope={(scope) => {
          if (restoreModal?.backup) {
            void fetchAndOpenPreview(restoreModal.backup, scope);
          }
        }}
        onRefreshPreview={(scope) => {
          if (restoreModal?.backup) {
            void fetchAndOpenPreview(restoreModal.backup, scope);
          }
        }}
        onClose={handleCloseRestoreModal}
      />
      <ConfirmDialog
        open={!!deleteTarget}
        title="删除备份包"
        description={`确认永久删除备份「${deleteTarget?.filename || ""}」(${deleteTarget?.id || ""}) 吗？该操作不可撤销。`}
        confirmLabel="确认删除"
        destructive
        loading={deleting}
        onCancel={() => !deleting && setDeleteTarget(null)}
        onConfirm={handleDelete}
      />
    </div>
  );
}
