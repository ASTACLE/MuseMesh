# MuseMesh

> **项目定位：只为作者本人个人服务。** 不面向公众、不做推广、
> 不承诺对他人可用或提供支持。仓库公开仅为了让作者自己的新
> Muse 账号能读取接入文档（ONBOARDING.md）。

MuseMesh 是多 Muse 矩阵互联的**节点工具**：每个 Muse 的云端
电脑装一个单文件 `musemesh`，托管 EasyTier no-tun 进 Link 内网、
哨兵盯项目真改动、心跳与叙事汇报、加密持有节点身份；
[MuseBridge](https://github.com/ASTACLE/MuseBridge) 做星型总控
中枢（邀请/批准/吊销、路由、审批、审计），账号页即节点总控页。

本仓库独立版本管理（从 v0.1.0 起），与 MuseBridge 版本号互不
跟随。2026-12-13 从 MuseBridge 仓库拆出，来源提交见 CHANGELOG。

## 为什么需要

没有节点工具，MuseBridge 看不见云端本地改码/测试/思考，只能按
静默猜、误报黄条；新账号接入也要人肉组网、填 IP、对配置。
节点工具是随仓库走的标准件：单文件、参数化、不写死任何一台
机器的路径/地址/账号，换一台云端电脑照 ONBOARDING 能重复接入。

## 怎么启动

新账号接入：MuseBridge 账号页点「添加账号 / 发邀请」生成短
提示词，粘贴给新 Muse，它读本仓 [ONBOARDING.md](ONBOARDING.md)
照做：一条命令 `echo <邀请码> | musemesh onboard`，节点本地
生成密钥对、经大阪 https 敲门，作者在 MB 点批准后组网配置
加密下发自动落盘组网。密钥不进提示词、不进聊天、不用人填。

从源码构建（Go 版本见 `go.mod`，只依赖标准库）：

```sh
go build -trimpath -ldflags "-s -w -X github.com/ASTACLE/MuseMesh/internal/musemesh.Version=$(cat version.txt)" -o musemesh ./cmd/musemesh
./musemesh version
./musemesh status
```

或用 Releases 发布的单文件（Linux/Windows amd64，附 SHA256SUMS）。

## 不用时降级

不用节点工具时：手动 EasyTier 组网、连接器汇报、哨兵脚本、
分片传文件（见 ONBOARDING 附录）。矩阵能力全无，MuseBridge
本体功能不缺。

## 与 MuseBridge 对接（协议）

节点工具与 MB 网关之间走 HTTP 接口，协议版本 **v2**（敲门
`/api/v2/pairing/exchange` 加密下发配置，其余接口沿用
`/api/v1/`），形状与同步规则见 [docs/protocol.md](docs/protocol.md)。
改协议必须两边同步：本仓改 `internal/musemesh/mbclient.go`，
MuseBridge 改 `internal/gateway/` 对应接口，并在两边文档注明
协议版本变化；不兼容变更升协议大版本。

## 文档

- [ONBOARDING.md](ONBOARDING.md)：新 Muse 接入说明（短提示词）
- [docs/musemesh.md](docs/musemesh.md)：节点工具使用手册
- [docs/cloud-agent-design.md](docs/cloud-agent-design.md)：设计定版
- [docs/musemesh-research.md](docs/musemesh-research.md)：社区查证
- [docs/protocol.md](docs/protocol.md)：与 MB 网关的协议 v2
- [docs/release-signing.md](docs/release-signing.md)：自动更新清单格式与签名密钥保管

## 安全

- 本地 API 强制回环；身份加密落盘，密钥不进仓库/日志/聊天。
- 跨账号执行逐节点默认关，每次作者批准或白名单，全审计。
- 远程文件夹默认只读，写/删单独授权。
- 文件数据面当前经 MB 中继转发，P2P 直连未承诺。

## 版本

语义化版本，记录见 [CHANGELOG.md](CHANGELOG.md)，版本号以
`version.txt` 为唯一来源。
