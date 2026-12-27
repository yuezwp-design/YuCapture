# YuCapture

[English](README.md) | 简体中文

Android HTTP/HTTPS 抓包工具，纯本地运行，Java 原生实现。参考主流抓包工具的布局与交互，独立实现。

作者：Yue · 官方群：565310763

## 截图

<p align="center"><b>调试 &nbsp;·&nbsp; 抽屉</b></p>
<p align="center"><img src="screenshots/01-home.png" alt="调试" width="45%"> <img src="screenshots/02-drawer.png" alt="抽屉" width="45%"></p>

<p align="center"><b>未命名 &nbsp;·&nbsp; 安装证书</b></p>
<p align="center"><img src="screenshots/03-unnamed.png" alt="未命名" width="45%"> <img src="screenshots/04-install-cert.png" alt="安装证书" width="45%"></p>

<p align="center"><b>证书管理 &nbsp;·&nbsp; 菜单</b></p>
<p align="center"><img src="screenshots/05-cert.png" alt="证书管理" width="45%"> <img src="screenshots/07-menu.jpg" alt="菜单" width="45%"></p>

<p align="center"><b>MCP 服务 &nbsp;·&nbsp; Root 证书</b></p>
<p align="center"><img src="screenshots/08-mcp.jpg" alt="MCP 服务" width="45%"> <img src="screenshots/09-cert-root.jpg" alt="Root 证书" width="45%"></p>

<p align="center"><b>重写规则</b></p>
<p align="center"><img src="screenshots/10-rewrite.jpg" alt="重写规则" width="45%"></p>

## 功能

- VpnService TUN 抓包：HTTP 明文、HTTPS SNI 解密、直通名单、QUIC 拦截回退 TCP
- 局域网 HTTP + SOCKS5 代理、二级代理、反向代理
- HTTP/2、WebSocket、SSE、gRPC 通用 wire 解码、MQTT 嗅探
- 请求/响应详情：总览、原始、参数、请求头、Cookies、响应体格式化（JSON/XML/CSS/JS/HTML/Raw/Hex）、生成代码多语言
- 改写规则：匹配、请求/响应分侧编辑、头/体替换、重定向、Map Remote/Local、屏蔽、弱网、脚本 DSL、断点
- API 集合：手动发送、环境、Postman/HAR 导入导出、cURL 导入
- MCP 本地服务：Streamable HTTP + legacy SSE，默认免令牌直连（令牌可选），后台保活+看门狗复活，供 AI 助手调用看记录、改规则、控制抓包
- 屏蔽管理：按域名与 CSS/JS/图片/字体/音视频类型屏蔽
- SSE 流式整理与 Chat 气泡视图
- 证书管理：本机 CA、用户证书安装、Root/Magisk 系统证书（共存模块）
- 收藏、历史、搜索筛选、域名分组、画中画悬浮窗、深浅双主题

## 能力上限（明示）

- 普通第三方 App 在 Android 7+ 默认不信任用户证书：无 Root 时只能看域名/IP 并自动直通；装系统证书后可解密。
- 证书锁定（pinning）的 App 即使 Root 也解不开，不做注入绕过。
- gRPC 只有通用 wire 解码，无 reflection 命名解码。
- QUIC/HTTP3 只拦截迫使回退 TCP，不解密。

## 系统证书模块风险

Magisk/KernelSU 模块把 CA 挂载到系统信任库。模块做了共存合并与失败静默回滚设计，但**不能保证在所有机型上不卡开机、不能保证不被检测**。刷入前请确认安全模式入口并备份，只刷共存版；卡 Logo 超过 10 分钟强制重启进安全模式禁用模块。不确定就不要刷，用户证书也能抓信任它的应用。

## 构建

需要 Android SDK build-tools 35.0.0、platform android-36、BouncyCastle jars（bcprov/bcpkix/bcutil 放 `libs/`）。`./build.sh <versionCode>` 构建客户端；签名用你自己的 keystore，通过环境变量 `KEYSTORE`/`KEY_ALIAS`/`STORE_PASS`/`KEY_PASS` 传入，仓库不含任何签名文件。

## 许可证

Apache-2.0，见 LICENSE。部分功能思路参考开源项目 ProxyPin（Apache-2.0），独立实现。
