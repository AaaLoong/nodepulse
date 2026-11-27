# NodePulse 部署与运维指南

## 1. 系统架构与端口规划

默认单机部署拓扑如下：

| 组件 | 监听地址 | 用途 | 备注 |
| --- | --- | --- | --- |
| `nginx` | `0.0.0.0:8443` (TLS) | 管理面板反代 | 仅隐藏路径 `/np-.../` 代理至面板，根路径 `/` 返回 `404` |
| `nginx` | `0.0.0.0:2096` (TLS) | 订阅网关反代 | 代理至 `127.0.0.1:3097` |
| `nginx` | `127.0.0.1:45153` (TLS/H2) | REALITY 回落与 HY2 伪装站 | 仅监听回环地址 |
| `nodepulse` | `127.0.0.1:18080` / `127.0.0.1:3097` | 管理 API 与订阅服务 | 由 Nginx TLS 终止后转发 |
| `nodepulse-access` | Unix Socket (`0600`) | 接入来源统计服务 | 位于 `/var/lib/nodepulse/access-analytics/analytics.sock` |
| `xray` | `0.0.0.0:443` (TCP), `127.0.0.1:10085` | VLESS + REALITY 入站与 gRPC 统计 | 环境变量 `XRAY_ACCESS_STATS_DIR` 指向分析 spool 目录 |
| `hysteria-server` | `0.0.0.0:443` (UDP), `127.0.0.1:9999` | Hysteria2 QUIC 入站与统计 API | **零有效客户端时保持停止状态** |

> 面板自带本地回环防穿透保护（SEC-01）：Xray 与 Hysteria2 服务端均默认拦截内网/元数据 CIDR 以及节点自身管理与统计端口（含 `8443`, `2096`, `3097`, `9999`, `10085`, `18080`, `45153` 等）。Xray 服务端规则已完整内置显式 IPv4/IPv6 CIDR 网段，不依赖外部 `geoip.dat` / `geosite.dat`。

---

## 2. 安全初始化 CLI (`nodepulse init`)

如需手动初始化或验证，可直接调用 `nodepulse init`：

```bash
nodepulse init \
  --config /etc/nodepulse/config.json \
  --domain node.example.com \
  --cert /etc/letsencrypt/live/node.example.com/fullchain.pem \
  --key /etc/letsencrypt/live/node.example.com/privkey.pem \
  --data-dir /var/lib/nodepulse \
  --password-file /root/admin.pw
```

主要参数说明：
- `--config <path>`：配置文件输出路径（默认 `/etc/nodepulse/config.json`）。
- `--domain <fqdn>`：必填公网域名，禁止 IP、空白及控制字符。
- `--cert <path>` / `--key <path>`：TLS 证书与私钥 PEM 路径，初始化时校验公钥匹配。
- `--data-dir <dir>`：私有数据目录（默认 `/var/lib/nodepulse`，权限 `0700`）。
- `--password-file <path>` 或 `--password-stdin`：从仅限属主可读的文件（`0600`/`0400`）或标准输入读取密码（至少 12 位）；若均未提供则随机生成 24 位密码并写入 `--credentials-file`（默认 `<data-dir>/admin-credentials.txt`，权限 `0600`）。**拒绝在命令行参数传递明文密码。**
- `--xray-bin <path>` / `--xray-config <path>`：用于生成 REALITY 密钥对并执行 `xray run -test` 验证初始配置。
- `--panel-port` / `--sub-port`：面板与订阅对外端口（默认 `8443` / `2096`）。

安全约束：
- 已存在配置文件、数据库、Xray/HY2 核心配置或凭据文件时直接拒绝覆写。
- 标准输出仅返回脱敏 JSON 摘要，不包含管理员密码、REALITY 私钥或 HY2 `stats_secret`。

---

## 3. Systemd 服务与文件权限

安装脚本写入以下 systemd 单元（均设置 `UMask=0077`）：
- `nodepulse-access.service`
- `xray.service`（设置 `XRAY_ACCESS_STATS_DIR=/var/lib/nodepulse/access-analytics/spool`）
- `nodepulse.service`
- `hysteria-server.service`（初始不启用，仅在存在至少一个启用的 Hysteria2 客户端时由 NodePulse 拉起）

Certbot 部署钩子位于 `/etc/letsencrypt/renewal-hooks/deploy/10-nodepulse-reload.sh`：
- 仅在 `nginx` 处于活动状态时执行 `reload`；
- 仅在 `hysteria-server` 处于活动状态时执行 `restart`，绝不会在零客户端场景下错误拉起已停止的 `hysteria-server`。

---

## 4. Hysteria2 Brutal 与 Xray 补丁注意事项

1. **Hysteria2 拥塞控制**：
   - `auto` 保持 Hysteria2 默认协商逻辑；
   - `brutal` 模式会设置 `ignoreClientBandwidth: false` 与服务端 `bandwidth` 上限，但客户端侧也必须配置上传/下载带宽，否则仍会回退至 BBR；该限制针对每条连接协商上限而非账号总带宽峰值。
2. **自定义 Xray 接入采集扩展**：
   - 本项目基于 `XTLS/Xray-core` 通过 `scripts/access-core/` 中的补丁扩展了 `XRAY_ACCESS_STATS_DIR` 分流字节采样。
   - 若手动或从 GitHub Releases 升级为上游原版 `Xray-core`，将缺失该连接级统计导出能力；在开启接入流量采集时，面板自带的升级校验会自动拦截不兼容内核以保护现有采集服务。

---

## 5. 开发与迁移工具

- `nodepulse init-dev`：仅用于本地开发环境，已移除固定开发密码，不会覆盖已有配置或数据库；生产环境 `init` 绝不调用测试数据填充逻辑。
- `nodepulse import-xui`：保留用于旧版迁移场景，必须显式提供目标域名配置（`upstream_host`），不再回退至任何历史私有域名。
