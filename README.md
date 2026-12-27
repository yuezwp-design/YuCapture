# YuCapture

English | [简体中文](README.zh-CN.md)

An Android HTTP/HTTPS packet capture tool. Fully on-device, native Java implementation. Layout and interaction inspired by mainstream capture tools, independently implemented.

Author: Yue · Official QQ group: 565310763

## Screenshots

<p align="center"><b>Debug &nbsp;·&nbsp; Drawer</b></p>
<p align="center"><img src="screenshots/01-home.png" alt="Debug" width="45%"> <img src="screenshots/02-drawer.png" alt="Drawer" width="45%"></p>

<p align="center"><b>Unnamed &nbsp;·&nbsp; Install Certificate</b></p>
<p align="center"><img src="screenshots/03-unnamed.png" alt="Unnamed" width="45%"> <img src="screenshots/04-install-cert.png" alt="Install Certificate" width="45%"></p>

<p align="center"><b>Certificates &nbsp;·&nbsp; Menu</b></p>
<p align="center"><img src="screenshots/05-cert.png" alt="Certificates" width="45%"> <img src="screenshots/07-menu.jpg" alt="Menu" width="45%"></p>

<p align="center"><b>MCP Server &nbsp;·&nbsp; Root Certificate</b></p>
<p align="center"><img src="screenshots/08-mcp.jpg" alt="MCP Server" width="45%"> <img src="screenshots/09-cert-root.jpg" alt="Root Certificate" width="45%"></p>

<p align="center"><b>Rewrite Rules</b></p>
<p align="center"><img src="screenshots/10-rewrite.jpg" alt="Rewrite Rules" width="45%"></p>

## Features

- VpnService TUN capture: plain HTTP, HTTPS SNI decryption, bypass list, QUIC blocking with TCP fallback
- LAN HTTP + SOCKS5 proxy, upstream proxy, reverse proxy
- HTTP/2, WebSocket, SSE, generic gRPC wire decoding, MQTT sniffing
- Request/response details: overview, raw, parameters, headers, cookies, formatted bodies (JSON/XML/CSS/JS/HTML/Raw/Hex), code generation in multiple languages
- Rewrite rules: matching, per-side request/response editing, header/body replacement, redirects, Map Remote/Local, blocking, network throttling, script DSL, breakpoints
- API collections: manual sending, environments, Postman/HAR import/export, cURL import
- Local MCP server: Streamable HTTP + legacy SSE, no token by default (optional token), background keep-alive with watchdog revival, so AI assistants can inspect records, edit rules, and control capture
- Block management: block by domain and by CSS/JS/image/font/media type
- SSE stream digest and Chat bubble view
- Certificate management: on-device CA, user certificate install, Root/Magisk system certificate (coexistence module)
- Favorites, history, search & filters, domain grouping, picture-in-picture floating window, light/dark themes

## Limitations (stated plainly)

- On Android 7+, regular third-party apps do not trust user certificates by default: without root you only see domain/IP and traffic passes through; install a system certificate to decrypt.
- Apps with certificate pinning cannot be decrypted even with root; no injection bypass is provided.
- gRPC has generic wire decoding only, no reflection-based named decoding.
- QUIC/HTTP3 is only blocked to force TCP fallback, not decrypted.

## System certificate module risk

The Magisk/KernelSU module mounts the CA into the system trust store. It is designed for coexistence merging with silent rollback on failure, but **it cannot guarantee no boot hangs on every device, nor that it will not be detected**. Confirm your safe-mode entry and back up before flashing, flash only the coexistence build; if stuck on the logo for over 10 minutes, force-reboot into safe mode and disable the module. If unsure, do not flash — a user certificate still captures apps that trust it.

## Build

Requires Android SDK build-tools 35.0.0, platform android-36, and BouncyCastle jars (bcprov/bcpkix/bcutil in `libs/`). Run `./build.sh <versionCode>` to build the client; sign with your own keystore via the `KEYSTORE`/`KEY_ALIAS`/`STORE_PASS`/`KEY_PASS` environment variables. This repository contains no signing files.

## License

Apache-2.0, see LICENSE. Some feature ideas reference the open-source ProxyPin project (Apache-2.0); implementation is independent.
