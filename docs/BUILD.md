# 构建与验证

首个发行包面向 Ubuntu 24.04 / Linux amd64，使用 Rust 1.100.0、Node.js 26.3.1、Go 1.27.3、Python 3.12 与 C 编译器。依赖由 Cargo.lock、frontend/package-lock.json 和 access-analytics/go.sum 固定。

在已安装上述工具的 Ubuntu 24.04 上，从干净 Git 提交构建：

```bash
bash scripts/build-release.sh v1.0.0
```

产物在 dist/：主程序包、NodePulse 对应源码、定制 Xray 对应源码、独立安装脚本及 SHA256SUMS。构建过程中会拉取固定 Xray 提交、应用本仓库补丁，并校验 Hysteria 固定官方二进制摘要。GitHub Actions 提供手动构建工作流，不自动部署到服务器。

manifest.json 记录发布版本、Git 提交、工具链、每个文件的 SHA256；各组件上游版本单独记录。发行包不包含数据库、证书、私钥、用户信息或开发缓存。

v1.0.0 已完成的验证：

- 前端 TypeScript/Vite 构建。
- 初始化的 3 项定向 Rust 测试：非法域名与命令行密码拒绝、全新零用户数据、重复初始化保护和敏感内容不出现在报告中。
- 安装器参数、权限和安装前拒绝检查。
- 全新 Ubuntu 24.04 容器内校验发行包、初始化文件和 systemd 单元语法，使用本地可信测试 CA 安装证书。
- 手动启动真实 Nginx、NodePulse、Xray 和分析进程，通过 HTTPS 验证登录、Secure Cookie、匿名 API 拒绝、前端资源及分析 API；没有模拟这些服务响应。
- 再次安装和初始化被拒绝，已有配置、数据库和凭据未改变；没有有效客户端时 HY2 保持停止。

容器使用 --no-start，因而没有验证 systemd 开机启动流程；真实公网域名的 DNS、ACME 签发和云防火墙连通性取决于目标主机，未在本次发行验证中执行。不把本地测试 CA 结果表述为公网证书签发成功。

scripts/test-release.py 是容器内的一次性验收程序，要求 /release 挂载当前 dist/、/qa-results 可写。它只应在全新的可删除 Ubuntu 容器中运行，会生成测试 CA、软件配置和空数据库，不应在已有服务器直接运行。
