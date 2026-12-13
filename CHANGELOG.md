# Changelog

语义化版本。版本号以根目录 `version.txt` 为唯一来源，构建时经
`-ldflags -X github.com/ASTACLE/MuseMesh/internal/musemesh.Version=...`
注入二进制。

## v0.1.1 — 2026-12-13

- 自动更新全链路补齐并本地实测：发布清单格式定版
  （docs/release-signing.md，含签名工具 tools/sign-manifest.go
  与密钥保管方案，真密钥待作者定方案后生成）；下载后替换前
  跑新二进制 `version` 自检（错架构/损坏拒绝、旧版不动）；
  首启健康门加版本对账，不过回滚 `.old` 并冷却；清单/下载
  地址只许 https（回环 http 供本地测试）；`update-check`
  未配置时明说拒绝更新，不再报「无更新」。
- 429 退避：节点工具收到 429 等 `Retry-After`（封顶 120 秒，
  无头时 1/2/4 秒指数退避）原样重试至多 3 次，含文件上传/
  下载；敲门不重试（已有 408 语义）。协议 v1 兼容变化，
  docs/protocol.md 已注明。
- 接入准备：ONBOARDING 短提示词与 MB 网关实际生成文案逐字
  对齐，配置表补 `share_dir`/`update_*`，子命令清单补
  `install-service`/`update-check`。
- GitHub 自动镜像恢复（纯运维）：PC 裸仓库 post-receive
  钩子只入队，交互会话 worker 每 5 分钟对账推送 main+tags。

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
