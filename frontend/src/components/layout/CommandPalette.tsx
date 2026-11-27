import { useEffect, useMemo, useRef, useState } from "react";
import { CornerDownLeft, Moon, Plus, RefreshCw, Search, Sun } from "lucide-react";
import { cn } from "@/lib/utils";
import { useTheme } from "@/hooks/useTheme";
import { Dialog, DialogContent, DialogTitle } from "@/components/ui/dialog";
import type { TabId } from "@/types/api";
import { ALL_NAV_ITEMS } from "./nav-config";

interface CommandEntry {
  id: string;
  label: string;
  group: string;
  keywords: string[];
  run: () => void;
  icon: typeof Search;
}

export function CommandPalette({
  open,
  onOpenChange,
  onNavigate,
  onOpenAddInbound,
  onOpenAddUser,
  onApplyConfigs,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onNavigate: (tab: TabId) => void;
  onOpenAddInbound: () => void;
  onOpenAddUser: () => void;
  onApplyConfigs: () => void;
}) {
  const { theme, toggleTheme } = useTheme();
  const [query, setQuery] = useState("");
  const [selectedIdx, setSelectedIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        onOpenChange(!open);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onOpenChange]);

  useEffect(() => {
    if (open) {
      setQuery("");
      setSelectedIdx(0);
      const t = window.setTimeout(() => inputRef.current?.focus(), 20);
      return () => window.clearTimeout(t);
    }
    return undefined;
  }, [open]);

  const commands = useMemo<CommandEntry[]>(() => {
    const navEntries: CommandEntry[] = ALL_NAV_ITEMS.map((item) => ({
      id: `nav:${item.id}`,
      label: `跳转到 ${item.pageTitle}`,
      group: item.group,
      keywords: [item.label, item.pageTitle, ...item.keywords],
      icon: item.icon,
      run: () => onNavigate(item.id),
    }));

    const quickEntries: CommandEntry[] = [
      {
        id: "act:add-inbound",
        label: "新建入站配置 (VLESS / Hysteria2)",
        group: "快捷操作",
        keywords: ["add inbound", "new inbound", "添加入站", "新建入站"],
        icon: Plus,
        run: onOpenAddInbound,
      },
      {
        id: "act:add-user",
        label: "新建订阅用户",
        group: "快捷操作",
        keywords: ["add user", "new user", "新建用户", "添加用户"],
        icon: Plus,
        run: onOpenAddUser,
      },
      {
        id: "act:apply-configs",
        label: "验证并重载双内核配置",
        group: "快捷操作",
        keywords: ["apply", "reload", "应用", "重载", "内核"],
        icon: RefreshCw,
        run: onApplyConfigs,
      },
      {
        id: "act:toggle-theme",
        label: theme === "dark" ? "切换为浅色主题" : "切换为深色主题",
        group: "快捷操作",
        keywords: ["theme", "dark", "light", "主题", "浅色", "深色"],
        icon: theme === "dark" ? Sun : Moon,
        run: toggleTheme,
      },
    ];

    return [...quickEntries, ...navEntries];
  }, [onApplyConfigs, onNavigate, onOpenAddInbound, onOpenAddUser, theme, toggleTheme]);

  const filtered = useMemo(() => {
    const kw = query.trim().toLowerCase();
    if (!kw) return commands;
    return commands.filter(
      (c) =>
        c.label.toLowerCase().includes(kw) ||
        c.group.toLowerCase().includes(kw) ||
        c.keywords.some((k) => k.toLowerCase().includes(kw))
    );
  }, [commands, query]);

  useEffect(() => {
    setSelectedIdx(0);
  }, [query]);

  const execute = (entry: CommandEntry | undefined) => {
    if (!entry) return;
    onOpenChange(false);
    entry.run();
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent size="sm" hideClose className="p-0 overflow-hidden">
        <DialogTitle className="sr-only">快捷命令面板</DialogTitle>
        <div className="flex items-center border-b border-border px-3.5">
          <Search className="h-4 w-4 shrink-0 text-muted-foreground" />
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setSelectedIdx((i) => (filtered.length ? (i + 1) % filtered.length : 0));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setSelectedIdx((i) =>
                  filtered.length ? (i - 1 + filtered.length) % filtered.length : 0
                );
              } else if (e.key === "Enter") {
                e.preventDefault();
                execute(filtered[selectedIdx]);
              }
            }}
            placeholder="搜索页面、入站、订阅、备份或快捷操作..."
            className="h-11 w-full bg-transparent px-2.5 text-[13px] text-foreground placeholder:text-muted-foreground focus:outline-none"
          />
          <kbd className="rounded border border-border bg-secondary px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
            ESC
          </kbd>
        </div>
        <div className="max-h-[340px] overflow-y-auto p-1.5">
          {filtered.length === 0 ? (
            <div className="py-8 text-center text-xs text-muted-foreground">
              未找到匹配的命令或页面
            </div>
          ) : (
            filtered.map((item, idx) => {
              const Icon = item.icon;
              const selected = idx === selectedIdx;
              return (
                <button
                  key={item.id}
                  type="button"
                  onMouseEnter={() => setSelectedIdx(idx)}
                  onClick={() => execute(item)}
                  className={cn(
                    "flex w-full items-center justify-between gap-2 rounded-md px-2.5 py-2 text-left text-[13px] cursor-pointer",
                    selected ? "bg-accent text-foreground" : "text-muted-foreground hover:bg-accent/50"
                  )}
                >
                  <span className="flex items-center gap-2.5 min-w-0">
                    <Icon className="h-4 w-4 shrink-0" />
                    <span className="truncate font-medium text-foreground">{item.label}</span>
                  </span>
                  <span className="flex shrink-0 items-center gap-2 text-[11px] text-muted-foreground">
                    <span>{item.group}</span>
                    {selected && <CornerDownLeft className="h-3 w-3" />}
                  </span>
                </button>
              );
            })
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
