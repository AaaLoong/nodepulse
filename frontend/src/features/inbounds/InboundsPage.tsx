import { useMemo, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import {
  flexRender,
  getCoreRowModel,
  getFilteredRowModel,
  getSortedRowModel,
  useReactTable,
  type ColumnDef,
  type SortingState,
} from "@tanstack/react-table";
import { ArrowUpDown, Copy, MoreHorizontal, Pencil, QrCode, RefreshCw, Search, Trash2 } from "lucide-react";
import { useMemorySecrets } from "@/hooks/useMemorySecrets";
import { findRevealedNodeUri } from "@/hooks/useOverviewQuery";
import { copyText, notifyError, notifySuccess } from "@/lib/clipboard";
import { fmtBytes } from "@/lib/format";
import { inboundsApi } from "@/services/endpoints";
import type { InboundItem } from "@/types/api";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input, Select } from "@/components/ui/input";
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
import { ProtocolBadge } from "@/components/shared/ProtocolBadge";
import { InboundStatusBadge } from "@/components/shared/StatusBadge";

export function InboundsPage({
  inbounds,
  isLoading,
  error,
  onRetry,
  onApplyConfigs,
  applying,
  onEditInbound,
  onAddInbound,
  onShowQr,
}: {
  inbounds: InboundItem[];
  isLoading: boolean;
  error: unknown;
  onRetry: () => void;
  onApplyConfigs: () => void;
  applying: boolean;
  onEditInbound: (inbound: InboundItem) => void;
  onAddInbound: () => void;
  onShowQr: (title: string, uri: string) => void;
}) {
  const queryClient = useQueryClient();
  const { userSecrets, clientSecrets } = useMemorySecrets();

  const [search, setSearch] = useState("");
  const [protoFilter, setProtoFilter] = useState("all");
  const [sorting, setSorting] = useState<SortingState>([]);
  const [deleteTarget, setDeleteTarget] = useState<InboundItem | null>(null);
  const [deleting, setDeleting] = useState(false);

  const filteredData = useMemo(() => {
    const q = search.trim().toLowerCase();
    return inbounds.filter((ib) => {
      if (protoFilter !== "all" && ib.protocol !== protoFilter) return false;
      if (!q) return true;
      return (
        ib.remark.toLowerCase().includes(q) ||
        ib.tag.toLowerCase().includes(q) ||
        String(ib.port).includes(q) ||
        ib.listen.toLowerCase().includes(q)
      );
    });
  }, [inbounds, protoFilter, search]);

  const resolveUri = (ib: InboundItem): string | null => {
    const uri = findRevealedNodeUri(ib.protocol, userSecrets, clientSecrets, ib.id);
    if (!uri) {
      notifyError("当前暂无已揭示的启用用户链接，请先在「订阅管理」中再认证揭示");
      return null;
    }
    return uri;
  };

  const columns = useMemo<ColumnDef<InboundItem>[]>(
    () => [
      {
        accessorKey: "remark",
        header: "标签 / 备注",
        cell: ({ row }) => {
          const ib = row.original;
          return (
            <div>
              <div className="font-medium text-foreground">{ib.remark}</div>
              <div className="font-mono text-[11.5px] text-muted-foreground">{ib.tag}</div>
            </div>
          );
        },
      },
      {
        accessorKey: "protocol",
        header: "协议",
        cell: ({ row }) => <ProtocolBadge protocol={row.original.protocol} />,
      },
      {
        accessorKey: "port",
        header: "监听地址",
        cell: ({ row }) => (
          <span className="font-mono text-xs tabular-nums">
            {row.original.listen}:{row.original.port}
          </span>
        ),
      },
      {
        id: "used_bytes",
        accessorFn: (row) => (row.total_up || 0) + (row.total_down || 0),
        header: "已用流量",
        cell: ({ row }) => (
          <span className="font-medium tabular-nums">
            {fmtBytes((row.original.total_up || 0) + (row.original.total_down || 0))}
          </span>
        ),
      },
      {
        id: "status",
        accessorFn: (row) => row.runtime_status || (row.enabled ? "online" : "disabled"),
        header: "状态",
        cell: ({ row }) => (
          <InboundStatusBadge
            status={row.original.runtime_status}
            enabled={row.original.enabled}
          />
        ),
      },
      {
        id: "actions",
        enableSorting: false,
        header: () => <div className="text-right">操作</div>,
        cell: ({ row }) => {
          const ib = row.original;
          return (
            <div className="flex items-center justify-end gap-1">
              <Button
                variant="ghost"
                size="icon"
                title="二维码"
                aria-label={`查看 ${ib.remark} 二维码`}
                onClick={() => {
                  const uri = resolveUri(ib);
                  if (uri) onShowQr(`${ib.remark} 节点二维码`, uri);
                }}
              >
                <QrCode className="h-3.5 w-3.5" />
              </Button>
              <Button
                variant="ghost"
                size="icon"
                title="复制节点链接"
                aria-label={`复制 ${ib.remark} 节点链接`}
                onClick={() => {
                  const uri = resolveUri(ib);
                  if (uri) void copyText(uri, "节点链接已复制");
                }}
              >
                <Copy className="h-3.5 w-3.5" />
              </Button>
              <Button
                variant="ghost"
                size="icon"
                title="编辑入站"
                aria-label={`编辑 ${ib.remark}`}
                onClick={() => onEditInbound(ib)}
              >
                <Pencil className="h-3.5 w-3.5" />
              </Button>
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button variant="ghost" size="icon" aria-label={`更多操作 ${ib.remark}`}>
                    <MoreHorizontal className="h-3.5 w-3.5" />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent>
                  <DropdownMenuItem onSelect={() => onEditInbound(ib)}>
                    <Pencil className="h-3.5 w-3.5" />
                    编辑配置
                  </DropdownMenuItem>
                  <DropdownMenuItem
                    onSelect={() => {
                      const uri = resolveUri(ib);
                      if (uri) onShowQr(`${ib.remark} 节点二维码`, uri);
                    }}
                  >
                    <QrCode className="h-3.5 w-3.5" />
                    查看节点二维码
                  </DropdownMenuItem>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem destructive onSelect={() => setDeleteTarget(ib)}>
                    <Trash2 className="h-3.5 w-3.5" />
                    删除入站
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            </div>
          );
        },
      },
    ],
    [clientSecrets, onEditInbound, onShowQr, userSecrets]
  );

  const table = useReactTable({
    data: filteredData,
    columns,
    state: { sorting },
    onSortingChange: setSorting,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    getFilteredRowModel: getFilteredRowModel(),
  });

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      const res = await inboundsApi.remove(deleteTarget.id);
      notifySuccess(res.message || "入站已删除");
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["overview"] }),
        queryClient.invalidateQueries({ queryKey: ["users"] }),
      ]);
      setDeleteTarget(null);
    } catch (err) {
      notifyError(err);
    } finally {
      setDeleting(false);
    }
  };

  if (error && !inbounds.length) {
    return <ErrorState error={error} onRetry={onRetry} />;
  }

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="border-b border-border/60">
          <CardTitle>全部入站配置</CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative w-48">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-muted-foreground" />
              <Input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="搜索备注 / 标签 / 端口"
                className="pl-8"
              />
            </div>
            <Select
              aria-label="按协议筛选"
              value={protoFilter}
              onChange={(e) => setProtoFilter(e.target.value)}
              className="w-36"
            >
              <option value="all">全部协议</option>
              <option value="vless-reality">VLESS + Reality</option>
              <option value="hysteria2">Hysteria2</option>
            </Select>
            <Button variant="secondary" size="sm" onClick={onApplyConfigs} disabled={applying}>
              <RefreshCw className={`h-3.5 w-3.5 ${applying ? "animate-spin" : ""}`} />
              重新渲染并应用
            </Button>
          </div>
        </CardHeader>
        <CardContent className="p-0">
          {isLoading && !inbounds.length ? (
            <div className="p-4">
              <TableLoadingSkeleton />
            </div>
          ) : filteredData.length === 0 ? (
            <div className="p-4">
              <EmptyState
                title={inbounds.length ? "无匹配的入站配置" : "暂无入站配置"}
                description={inbounds.length ? "请调整筛选条件" : "点击下方按钮或右上角添加第一个入站"}
                action={
                  !inbounds.length ? (
                    <Button size="sm" onClick={onAddInbound}>
                      + 添加入站
                    </Button>
                  ) : undefined
                }
              />
            </div>
          ) : (
            <Table>
              <TableHeader>
                {table.getHeaderGroups().map((hg) => (
                  <TableRow key={hg.id}>
                    {hg.headers.map((header) => {
                      const canSort = header.column.getCanSort();
                      return (
                        <TableHead key={header.id}>
                          {header.isPlaceholder ? null : canSort ? (
                            <button
                              type="button"
                              onClick={header.column.getToggleSortingHandler()}
                              className="inline-flex items-center gap-1 text-left hover:text-foreground cursor-pointer"
                            >
                              {flexRender(header.column.columnDef.header, header.getContext())}
                              <ArrowUpDown className="h-3 w-3 text-muted-foreground" />
                            </button>
                          ) : (
                            flexRender(header.column.columnDef.header, header.getContext())
                          )}
                        </TableHead>
                      );
                    })}
                  </TableRow>
                ))}
              </TableHeader>
              <TableBody>
                {table.getRowModel().rows.map((row) => (
                  <TableRow key={row.id}>
                    {row.getVisibleCells().map((cell) => (
                      <TableCell key={cell.id}>
                        {flexRender(cell.column.columnDef.cell, cell.getContext())}
                      </TableCell>
                    ))}
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="确认删除入站"
        description={`确认删除入站「${deleteTarget?.remark || ""}」？删除后将立即重载对应内核配置。`}
        confirmLabel="删除入站"
        destructive
        loading={deleting}
        onCancel={() => setDeleteTarget(null)}
        onConfirm={handleConfirmDelete}
      />
    </div>
  );
}
