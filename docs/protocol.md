# MuseMesh ↔ MuseBridge 协议 v1

节点工具（本仓）与 MuseBridge 网关之间的 HTTP 接口。协议版本
**v1**，路径前缀 `/api/v1/`。本仓客户端实现：
`internal/musemesh/mbclient.go`；MB 侧实现：MuseBridge 仓库
`internal/gateway/`（mesh.go、nodes.go、pairing.go）。

## 同步规则

- 改协议必须两边同步提交，并在本文件与 MuseBridge 侧文档
  注明变化；不兼容变更升协议大版本（路径前缀随之变）。
- 新增可选字段算兼容；删字段、改语义、改鉴权算不兼容。
- 节点工具版本（本仓 version.txt）与 MB 版本互不跟随，
  兼容性只看协议版本。

## 接口清单（v1）

无鉴权（敲门阶段）：

- `GET /api/v1/health` → `{ok, version}`
- `POST /api/v1/pairing/exchange` `{code,name,avatar,device}`
  阻塞等作者在 MB 批准，返回批准结果（网关地址、组网开关），
  不含任何凭证。

Bearer 接入密钥鉴权（密钥只经安全对话框进入节点工具加密身份）：

- `GET /api/v1/whoami` 验密钥真伪（`onboarded` 以此为准）
- `POST /api/v1/report` 计划/叙事汇报（汇报闸门）
- `POST /api/v1/heartbeat` 心跳与哨兵真改动
- `POST /api/v1/node/status` 节点状态上报（总控页真数据）
- `POST /api/v1/node/jobs/claim` 领任务
- `POST /api/v1/node/jobs/{id}/result` 回任务结果
- `POST /api/v1/mesh/submit` 提交矩阵任务（文件/远程文件夹/
  任务描述/跨账号执行请求，MB 审批路由）
- `GET /api/v1/mesh/jobs/{id}` 查矩阵任务状态
- `POST /api/v1/mesh/send-file` 文件上传（MB 中继暂存）
- `GET /api/v1/mesh/files/{job_id}` 接收方下载

## 安全边界

- 控制与审计永远经 MB；节点之间无直连通道。
- 跨账号执行逐节点默认关，每次作者批准或白名单，全审计。
- 远程文件夹默认只读；文件落点限授权目录，防路径穿越。
