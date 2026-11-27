# NodePulse

自托管双核代理控制平面、流量配额账本与多客户端订阅网关（基于 Rust + Axum + SQLite + React，后端管理 Xray-core 与 Hysteria2）。

> **发布说明（v1.0.0）**
> - 当前版本仅针对 **全新 Ubuntu 24.04 x86_64（`systemd`）** 主机提供官方支持与安装脚本验证；暂未在其他发行版或 ARM64 架构上验证。
> - 仓库仅包含源码与安装脚本，不含任何预置业务数据、测试账号、生产证书或历史运行日志。
> - 安装脚本与文档中的公网域名自动签发流程（Let's Encrypt）**尚未在公网真实域名上实测**，当前仅在隔离容器与本地可信测试 CA 下通过 `--no-start` 冒烟验证。

---

## 核心特性

- **双核统一管理**：同步管理 `VLESS + REALITY (TCP/443)` 与 `Hysteria2 (UDP/443)` 入站配置；原子校验、切换与失败自动回滚。
- **独立客户端授权模型**：支持多用户与多独立客户端凭证，按入站精确授权、到期时间与月度流量配额统计；零有效客户端时 `hysteria-server` 自动保持停止状态，不浪费端口或遗留旧授权。
- **多端订阅网关**：自动生成 Mihomo (Clash Meta)、Shadowrocket、Quantumult X 与通用 Base64 订阅，带规则模板与本机自访隔离（SEC-01）。
- **接入流量分析（`nodepulse-access`）**：通过私有 Unix Socket + 独立 SQLite（`/var/lib/nodepulse/access-analytics/`）采集按来源 IP 与目标应用维度的连接统计。
- **安全加固**：
  - 管理员密码采用 Argon2id 哈希存储，后台会话与再认证（Reauth）隔离；
  - 管理面板挂载在安装时随机生成的隐藏路径（`/np-...`），根路径返回 `404`；
  - 订阅前缀随机生成；配置、数据库、Unix Socket 全部使用私有权限（`0600` / `0700`、`UMask=0077`）。
- **Hysteria2 拥塞控制与 Brutal 说明**：
  - 默认采用内核 `auto` 协商；若启用 **Brutal** 模式，**客户端也必须声明上传/下载带宽才能协商 Brutal**，否则会回退到 BBR；
  - 所设置的 Brutal 带宽为 **单连接协商上限**，并非账号全连接瞬时绝对峰值或总限速。
- **自定义 Xray 接入统计扩展**：
  - 发行包内置的 `xray` 二进制包含用于 `XRAY_ACCESS_STATS_DIR` 接入流量统计的补丁（`scripts/access-core/`）。
  - 若后续通过面板或手动替换为上游官方原版 `XTLS/Xray-core` 二进制且未启用兼容补丁，将失去按来源连接粒度的接入统计能力（当接入流量采集处于启用状态时，面板内置校验会阻止替换为无该扩展的内核）。

---

## 支持环境与前置条件

1. **操作系统与权限**：全新安装的 **Ubuntu 24.04 LTS x86_64**，具备 `root` 权限与正常运行中的 `systemd`。
2. **域名与 DNS**：准备一个指向当前服务器公网 IP 的域名（A / AAAA 记录已生效），例如 `node.example.com`。
3. **防火墙 / 安全组放行端口**：
   - `443/tcp`：VLESS + REALITY 入站
   - `443/udp`：Hysteria2 QUIC 入站
   - `8443/tcp`：Nginx 管理面板 HTTPS（可通过 `--panel-port` 调整）
   - `2096/tcp`：Nginx 订阅网关 HTTPS（可通过 `--sub-port` 调整）
   - `80/tcp`：仅在使用 `--email` 通过 Certbot `standalone` 模式签发/续期证书时需要开放且不被占用
4. **TLS 证书（二选一）**：
   - **方式 A（Certbot 自动签发）**：提供 `--domain` 与 `--email`，确保域名 DNS 已解析且 `80/tcp` 公网可达；
   - **方式 B（自带证书）**：提供 `--cert /path/to/fullchain.pem` 与 `--key /path/to/privkey.pem`（需匹配域名且能通过系统 CA 信任链校验）。

---

## 一键部署（v1.0.0）

下载并执行官方校验版安装脚本（或先下载审阅后执行）：

```bash
curl -fsSLO https://github.com/AaaLoong/nodepulse/releases/download/v1.0.0/install.sh
bash install.sh --domain node.example.com --email admin@example.com
```

也可一行执行（先换成自己的域名和邮箱，以 root 运行）：

```bash
curl -fsSL https://github.com/AaaLoong/nodepulse/releases/download/v1.0.0/install.sh -o /tmp/nodepulse-install.sh && bash /tmp/nodepulse-install.sh --domain node.example.com --email admin@example.com
```

如使用已有证书：

```bash
bash install.sh \
  --domain node.example.com \
  --cert /etc/ssl/node.example.com/fullchain.pem \
  --key /etc/ssl/node.example.com/privkey.pem
```

可选常用参数：
- `--password-file /root/admin.pw`：从仅 root 可读的私有文件（权限需为 `0600` 或 `0400`，密码长度 12–128 位）读取初始管理员密码；若省略则自动生成 24 位随机密码。**禁止在命令行直接传入明文密码。**
- `--panel-port <port>` / `--sub-port <port>`：自定义管理面板与订阅端口（默认 `8443` / `2096`，不可与 `80, 443, 3097, 9999, 10085, 18080, 45153` 冲突）。
- `--version <vX.Y.Z>`：指定下载的 Release 版本（默认 `v1.0.0`）。

> 重复执行 `install.sh` 若检测到已有 `/etc/nodepulse/config.json`、数据库、核心配置或服务文件，将**直接拒绝并退出**，不会覆盖既有数据或重新生成凭据。

---

## 本地离线压缩包安装（`--bundle`）

若已自行下载或构建发行包 `nodepulse-v1.0.0-linux-amd64.tar.gz` 及同目录 `SHA256SUMS`：

```bash
bash scripts/install.sh \
  --bundle /path/to/nodepulse-v1.0.0-linux-amd64.tar.gz \
  --domain node.example.com \
  --cert /path/to/fullchain.pem \
  --key /path/to/privkey.pem
```

在无 `systemd` 的一次性容器中进行完整文件初始化与配置校验（不启动服务）：

```bash
bash scripts/install.sh \
  --bundle /path/to/nodepulse-v1.0.0-linux-amd64.tar.gz \
  --domain node.example.com \
  --cert /path/to/fullchain.pem \
  --key /path/to/privkey.pem \
  --no-start
```

---

## 凭据文件与首次登录

- 安装完成后，面板访问地址与初始管理员账号密码仅写入 root 独占文件 **`/etc/nodepulse/install-info.txt`**（权限 `0600`），不会在终端日志或命令行参数中回显明文密码。
- 查看凭据：
  ```bash
  cat /etc/nodepulse/install-info.txt
  ```
- 使用浏览器访问其中的 `Panel URL`（`https://<domain>:8443/np-.../`）登录后，建议立即在**系统设置**中确认节点展示名称，并妥善保管或轮换管理员密码。

---

## 创建首个用户与客户端

全新初始化后的数据库**不包含任何示例用户、订阅或测试流量**：
1. 登录管理面板，确认**入站管理**中已自动生成 `in-443-tcp`（VLESS-REALITY）与 `in-443-udp`（Hysteria2）。
2. 打开**订阅管理**，点击新建用户并配置流量配额、有效期或自动重置策略。
3. 为该用户创建客户端凭证（例如 `VLESS` 或 `HY2`），勾选授权入站并保存应用配置：
   - 当首个启用的 Hysteria2 客户端应用生效后，NodePulse 会自动生成 `/etc/hysteria/config.yaml` 并启动 `hysteria-server`；
   - 若删除或禁用最后一个 Hysteria2 客户端，系统会自动停止 `hysteria-server` 并清理其配置。
4. 在**订阅管理**中执行再认证即可复制各客户端的节点链接、二维码或订阅地址。

---

## 更多文档

- [部署、手动初始化与运维指南](docs/DEPLOYMENT.md)
- [构建与验证范围](docs/BUILD.md)
- [第三方源码与许可证](THIRD_PARTY.md)
