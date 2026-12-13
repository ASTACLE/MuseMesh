# Changelog

语义化版本。版本号以根目录 `version.txt` 为唯一来源，构建时经
`-ldflags -X github.com/ASTACLE/MuseMesh/internal/musemesh.Version=...`
注入二进制。

## Unreleased

- GitHub 自动镜像恢复（纯运维，不升版本号）：PC 裸仓库
  post-receive 钩子只入队，交互会话 worker 每 5 分钟对账
  推送 main+tags；本条同时作自动同步实测提交。

## v0.1.0 — 2026-12-13

MuseMesh 从 MuseBridge 仓库拆为独立仓库、独立版本号管理
（小文 2026-12-13 定）。节点工具本体、设计文档、手册、接入说明
搬入本仓；MuseBridge 只留网关中枢与节点总控页。拆分来源：
MuseBridge 仓库提交 `86b38dd`（小工具代码源自 v0.4.79–v0.4.85
一线，历史未做 filter-repo 迁移，来源在此注明）。

能力（本地端到端实测，真机/副账号接入待验）：

- 节点骨架与加密身份、敲门对接 MB 邀请/批准、本地回环 API
- EasyTier no-tun 托管组网、哨兵真改动、心跳与叙事汇报
- 文件互传（经 MB 中继、SHA256 校验）、远程文件夹（默认只读）
- 任务下发、跨账号直连执行（逐节点默认关、批准/白名单/审计）
- 自恢复文件生成、自动更新验签与回滚、吊销清任务
