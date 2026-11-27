import type { LucideIcon } from "lucide-react";
import {
  Activity,
  BarChart3,
  DownloadCloud,
  FileText,
  Home,
  Layers,
  Route,
  Settings,
  ShieldCheck,
  Terminal,
  Users,
} from "lucide-react";
import type { TabId } from "@/types/api";

export interface NavItemConfig {
  id: TabId;
  label: string;
  pageTitle: string;
  group: string;
  primaryLabel: string;
  keywords: string[];
  icon: LucideIcon;
}

export const NAV_GROUPS: Array<{ group: string; items: NavItemConfig[] }> = [
  {
    group: "节点与连接",
    items: [
      {
        id: "overview",
        label: "概览",
        pageTitle: "系统概览",
        group: "节点与连接",
        primaryLabel: "+ 添加入站",
        keywords: ["overview", "home", "kpi", "概览", "仪表盘", "带宽", "负载"],
        icon: Home,
      },
      {
        id: "inbounds",
        label: "入站列表",
        pageTitle: "入站列表",
        group: "节点与连接",
        primaryLabel: "+ 添加入站",
        keywords: ["inbounds", "vless", "reality", "hysteria2", "入站", "端口"],
        icon: Layers,
      },
      {
        id: "subscriptions",
        label: "订阅管理",
        pageTitle: "订阅管理",
        group: "节点与连接",
        primaryLabel: "+ 新建用户",
        keywords: ["users", "clients", "subscriptions", "用户", "订阅", "独立客户端", "token"],
        icon: Users,
      },
      {
        id: "rules",
        label: "分流与 DNS",
        pageTitle: "分流与 DNS 模板",
        group: "节点与连接",
        primaryLabel: "校验并预览",
        keywords: ["rules", "dns", "mihomo", "clash", "分流", "模板"],
        icon: Route,
      },
    ],
  },
  {
    group: "流量与分析",
    items: [
      {
        id: "traffic",
        label: "流量与统计",
        pageTitle: "流量与永久统计",
        group: "流量与分析",
        primaryLabel: "+ 新建用户",
        keywords: ["traffic", "quota", "aggregate", "配额", "聚合", "统计", "访问明细"],
        icon: BarChart3,
      },
      {
        id: "access",
        label: "接入流量",
        pageTitle: "接入流量",
        group: "流量与分析",
        primaryLabel: "刷新数据",
        keywords: ["access", "source", "ip", "apps", "接入", "来源地址", "应用"],
        icon: Activity,
      },
    ],
  },
  {
    group: "运维与安全",
    items: [
      {
        id: "cores",
        label: "内核与运维",
        pageTitle: "内核与运维中心",
        group: "运维与安全",
        primaryLabel: "校验并应用配置",
        keywords: ["cores", "xray", "hysteria", "cert", "tls", "内核", "升级", "回滚", "证书", "诊断"],
        icon: Terminal,
      },
      {
        id: "backups",
        label: "手动备份",
        pageTitle: "手动备份与恢复",
        group: "运维与安全",
        primaryLabel: "立即创建手动备份",
        keywords: ["backup", "restore", "备份", "恢复", "导入"],
        icon: DownloadCloud,
      },
      {
        id: "audit",
        label: "审计与告警",
        pageTitle: "审计日志与告警",
        group: "运维与安全",
        primaryLabel: "刷新审计与告警",
        keywords: ["audit", "webhook", "alerts", "审计", "告警", "推送"],
        icon: ShieldCheck,
      },
      {
        id: "logs",
        label: "日志",
        pageTitle: "运行日志",
        group: "运维与安全",
        primaryLabel: "刷新日志",
        keywords: ["logs", "journal", "nginx", "日志"],
        icon: FileText,
      },
    ],
  },
  {
    group: "系统",
    items: [
      {
        id: "settings",
        label: "设置",
        pageTitle: "系统设置",
        group: "系统",
        primaryLabel: "前往手动备份",
        keywords: ["settings", "password", "sessions", "设置", "密码", "会话"],
        icon: Settings,
      },
    ],
  },
];

export const ALL_NAV_ITEMS: NavItemConfig[] = NAV_GROUPS.flatMap((g) => g.items);

export function getNavItem(tab: TabId): NavItemConfig {
  return ALL_NAV_ITEMS.find((i) => i.id === tab) || ALL_NAV_ITEMS[0];
}
