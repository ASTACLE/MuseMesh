# MuseMesh 节点工具 — 使用手册

设计定版见 `docs/cloud-agent-design.md`；社区查证见
`docs/musemesh-research.md`；新账号接入见仓库根 `ONBOARDING.md`。
本文只说这个工具怎么装、怎么跑、矩阵能力怎么用、不用时降级成
什么样。命令与接口以当前版本 `musemesh --help`（无参数运行打印
usage）和本地 API 实际返回为准，本文与实现不一致时以实现为准。

## 为什么需要

每个 Muse 的云端电脑装一个节点工具（单文件 `musemesh`），它在
云端当 MuseBridge 的眼线并组网成矩阵：托管 EasyTier no-tun 进
Link、哨兵盯项目真改动、心跳与叙事汇报、持有节点身份（Muse
本人不碰密钥）。没有它，MB 看不见云端本地改码/测试/思考，只能
按静默猜，误报黄条；新账号接入也要人肉组网。它是随仓库走的
标准件：单文件、一条命令部署、参数化不写死本机路径/地址/账号，
换一台云端电脑照 ONBOARDING 能重复接入。不用时的降级见文末。

## 命令

构建（仓库内，Go 版本见 `go.mod`），或用随仓库发布的
单文件（以发布页为准）：

```sh
go build -o musemesh ./cmd/musemesh
```

| 命令 | 作用 |
|---|---|
| `musemesh onboard [--home DIR] [--force] [--no-verify] [--run]` | 一条命令接入（协议 v2）：邀请码从 stdin 读，本地生成 X25519 密钥对，经大阪 https 敲门等作者在 MB 批准，解密下发的组网配置包（密钥进加密身份、network 段自动写 config），自动起组网转发 + whoami 验证 + 报计划。幂等：已接入只重验证，`--force` 用新邀请重敲（公钥不变），`--run` 接入后直接起守护 |
| `musemesh run [--home DIR]` | 常驻守护：组网托管 + 哨兵 + 心跳 + 本地回环 API |
| `musemesh knock [--home DIR]` | v1 降级敲门：邀请码从 stdin 读，等作者在 MB 点批准；批准不回凭证 |
| `musemesh set-key [--home DIR]` | v1 降级：从 stdin 读密钥存加密身份：第 1 行接入密钥，第 2 行可选 Link 密码（空行保留原值） |
| `musemesh status [--home DIR]` | 打印本地守护 `/status`；守护没起时报磁盘上的诚实状态（`daemon_reachable=false`、`verified=false` 未检查），不编 liveness |
| `musemesh peers [--home DIR]` | 打印 MB 节点名单（名/在线/虚拟 IP/account_id/self），传文件/派任务前查目标；旧 MB 无名单接口时人话提示升 MB |
| `musemesh update-check [--home DIR]` | 只报告有没有验签通过的新版，不自行替换；未接入状态也能跑 |
| `musemesh version` | 打印版本 |

状态目录默认 `~/.musemesh`，`MUSEMESH_HOME` 环境变量或 `--home`
可改。接入顺序：`echo <邀请码> | musemesh onboard`（作者在 MB
点批准，配置加密下发）→ `run` → `status`（细节见 ONBOARDING）。
旧的 `knock` + 安全对话框填密钥 + `set-key` 是 v1 降级路径。

## 配置

`~/.musemesh/config.json`，全部参数化，**不放任何密钥**（密钥只
进加密身份，见「安全边界」）：

```json
{
  "node_name": "给这个节点起的名字",
  "device": "cloud",
  "mb_url": "http://127.0.0.1:18080",
  "listen": "127.0.0.1:18081",
  "watch_dir": "/path/to/project",
  "heartbeat_sec": 60,
  "sentinel_sec": 20,
  "network": {
    "enabled": true,
    "core_path": "/path/to/easytier-core",
    "network_name": "Link",
    "virtual_ip": "10.0.0.21/24",
    "peers": ["tcp://<初始节点>:443"],
    "mb_virtual_ip": "10.0.0.1",
    "mb_port": 18080,
    "forward_port": 18080,
    "rpc_port": 15889
  }
}
```

字段说明：

- `node_name` / `device`：敲门自报、MB 节点卡显示。
- `mb_url`：节点连 MB 的网关地址，默认本地 EasyTier 转发口
  `http://127.0.0.1:18080`；直连/局域网部署可改。
- `listen`：本地 API 地址，默认 `127.0.0.1:18081`，**强制回环**，
  非回环地址拒绝启动。
- `watch_dir` / `task_id`：哨兵盯的目录与当前任务；`task_id`
  一般由汇报返回自动更新，也可经 `/watch` 声明。
- `heartbeat_sec` / `sentinel_sec`：心跳与哨兵扫描间隔，默认
  60 / 20 秒。
- `network.enabled`：是否托管 EasyTier 组网。
- `network.core_path`：easytier-core 路径；空 = 先找 musemesh
  同目录，再找 PATH。内嵌释放的打包方式以当前发布为准。
- `network.network_name`：EasyTier 网络名，`Link`。
- `knock_url`：v2 敲门 https 入口，默认大阪中继
  `https://celiitae.dynv6.net:8443/musemesh-knock`（只转发密文）。
- `network.virtual_ip` / `network.peers` / `network.network_name`
  / `network.mb_virtual_ip` / `network.mb_port`：**`onboard`
  自动下发写入**，手填仅降级；不要用作者电脑的 `10.0.0.1`。
- `network.mb_virtual_ip` / `mb_port`：MB 在 Link 里的地址与
  网关端口，通常 `10.0.0.1:18080`。
- `network.forward_port`：本地回环转发到 MB 的端口，默认 18080，
  与 `mb_url` 对应。
- `network.rpc_port`：EasyTier RPC 回环端口，默认 15889。

组网方式：EasyTier no-tun（不建虚拟网卡、不占系统 VPN），本地
开回环转发口只到 MB 一个目标；Link 密码走环境变量传给子进程，
不进 argv。故意不提供 socks5，它会破坏单目标保证。转发目标是
配置值，「只到 MB」是接入配置约定而非代码常量——改配置前想清楚。
P2P 直连不承诺：打不通经大阪中继兜底，直连/中继以实测为准。

## 本地 API

仅回环（`127.0.0.1:18081`），给本机 Muse 进程用；密钥、Link
密码、组网配置不经这个接口暴露。已落地四个：

| 接口 | 作用 |
|---|---|
| `GET /status` | 节点诚实状态（字段见「故障排查」；`network.listen_port` 为 EasyTier 实际监听端口，11010 被占自动顺延） |
| `GET /peers` | 转发 MB 节点名单（`GET /api/v1/mesh/peers`），供传文件/派任务选目标 |
| `POST /report` | 汇报转发到 MB（body 同 MB 汇报：`project` / `doing` / `plan` / `task_id` / `actions` / `waiting` 等；无 `project` 时守护补 `<节点名> 任务`）；返回带 `task_id` 时自动记为当前任务 |
| `POST /watch {"dir","task_id"}` | 声明哨兵要盯的项目目录与任务 |
| `POST /knock {"code"}` | 经守护敲门（邀请码在 body 里，同样等 MB 批准） |

矩阵接口（请求/响应形状以当前版本实际返回
为准，本文不写死字段）：

| 接口 | 作用 |
|---|---|
| `POST /send-file` | 给另一节点传文件（经 MB 中继转发，见下） |
| `POST /task` | 给另一节点下发任务描述（默认的跨账号协作方式） |
| `POST /exec-request` | 请求在另一节点直连执行命令（实验项，见下） |
| `GET /inbox` | 取本节点收到的任务/文件/执行请求与结果 |

## 矩阵能力用法

控制面永远经 MB：谁能对谁做什么由 MB 判定，跨账号动作先过 MB
审批与审计再下发。数据面当前经 MB 中继转发，**P2P 直连未承诺**。

- **文件互传**（已落地，本地双节点端到端实测过，真机待验）：A 经本地
  `POST /send-file` 发起，MB 校验双方「传文件」开关与目标目录
  权限后中继转发，SHA256 校验完整性，传完回执双方。落点限制在
  接收方授权目录内，路径穿越拒绝；同名文件不静默覆盖。替代
  分片传文件旧通道，旧通道并行期保留。
- **远程文件夹**（已落地）：MB 里浏览每个节点的授权文件夹
  （列目录、看信息、下载），**默认只读**；写入、删除是单独授权
  开关，默认关，开启后每次写/删记审计，删除二次确认。只暴露
  节点声明的授权根目录，不给整个云端文件系统。
- **任务下发**（默认方式）：A 经 `POST /task` 把任务描述下发给
  B，B 的 Muse 本人执行、经汇报回结果。这是跨账号协作的默认
  路线，不需要对方节点开执行开关。
- **跨账号直连执行**（实验项，逐节点默认关）：A 经
  `POST /exec-request` 请求 B 的节点工具直接跑命令。开关在 MB
  节点总控页逐个打开；每次执行经作者批准，或在作者预开的
  白名单范围（命令 argv 前缀（不含 shell 元字符））内免批，范围外仍要批；Muse
  不能批自己发起的执行；全审计（谁对谁执行了什么、何时、谁
  批准、结果如何）。若实测被 Muse 安全审查拦截，降级为任务
  下发，不拖其他能力。
- **眼线**（已落地）：哨兵只报真文件改动（改了几个、最后改动
  时间，排除 `.git`、构建产物等噪音），没改动不报；心跳只报活
  与连接状态，单独不算进展（防假活）。汇报闸门规则不变：不报
  计划不批写/执行。

## 安全边界

- **身份存储**：`identity.enc`（AES-256-GCM）+ `identity.key`
  （0600 随机密钥文件），都在状态目录。防的是状态文件单独泄露
  与明文落盘；防不住已拿到同一 OS 用户的人——真正的吊销开关在
  MB 账号页。密钥文件丢失 = 身份不可恢复，走重新邀请，不做
  找回后门。
- **密钥不进聊天**：接入密钥、Link 密码经 v2 加密下发（封给
  节点本地生成的 X25519 公钥，邀请码绑进派生）或 v1 安全
  对话框/stdin，不进 argv、shell 历史、日志、仓库、记忆。
  邀请码 30 分钟、单次；新节点必须作者在 MB 手动点批准才入网。
- **一工具一身份**：绑定一个账号与工作区权限，身份之间不能
  互冒；吊销单节点不影响其他节点。
- **最小权限**：节点工具只做组网、哨兵、汇报、文件、远程
  文件夹、执行六件事；操作作者 PC 的权力仍在 MB 网关审批，
  节点身份不能绕过汇报闸门与工具审批。本地 API 强制回环，
  对外只连 MB 一个控制目标，不开放入站口子给内网其他成员
  当跳板。
- **跨账号三闸门**：文件互传双方开关都开，文件夹/执行查目标节点开关，任务下发无开关但全审计、MB 审批（执行类每次
  批准或白名单内）、全审计。远程文件夹默认只读，写/删单独
  授权；文件落点限授权目录，防路径穿越。
- **走正门**：下载、运行、联网、常驻都过 Muse 审批卡，作者
  本人点允许；不绕过、不偷装。自动更新只在首次部署批准的
  范围内，新增权限必须重新弹卡。

## 自恢复、自动更新、吊销/轮换

- **自恢复两层**（云端实测结论，2026-12-13）：Muse 云端 VM 有
  guest systemd 系统服务但无 user bus、无系统 cron，且服务
  拿不到运行时代理环境、VM 换机后 /etc 里的 unit 会丢。标准
  落法两层：systemd 系统服务管进程存活（Restart 策略）+ Muse
  定时任务兜底恢复（带代理环境重拉）。只靠一层都不够；两层都
  装不上时降级为 Muse 每次开工先查 `musemesh status`、没起就
  拉起，代价是节点只在 Muse 活动时在线。身份与组网配置加密
  落盘，重启免填密钥。换机恢复只能等自然换机验证，未实测前
  不承诺。
- **自动更新**（v0.5.0 真签名定版）：拉发布清单（默认本仓
  Releases 签名清单，`off` 可关）→ed25519 验签（更新公钥
  钉入二进制，与 MB 下发钥分离；防降级重放）→下载→SHA256
  对账→替换前跑新二进制 `version` 自检→替换留 `.old`→
  服务层拉起→首启健康门（配置/身份/版本对账），任一步
  失败停在旧版、坏版本冷却、首启不过回滚 `.old`，不静默
  坏掉。清单格式、签名工具、密钥导出/恢复见
  `docs/release-signing.md`。下发包签名钉扎见
  `docs/protocol.md`。
  更新范围以首次部署时作者批准的为准，超出范围（如新增
  权限）重新弹卡。
- **吊销/轮换**：作者在 MB 节点总控页吊销后，节点连不上、
  组网配置失效、矩阵权限全关，其他节点不受影响；轮换下发
  新身份、旧密钥立即失效（无宽限期）。怀疑密钥泄露直接吊销，不要
  等轮换。状态文件丢失走重新邀请，不复用旧钥。

## 故障排查

连不上先看 `/status` 的诚实字段，分开判读，不要只看进程活着：

```sh
musemesh status            # 或 curl -s http://127.0.0.1:18081/status
```

| 字段 | 判读 |
|---|---|
| 守护连不上（`status` 直接报错） | `run` 没起或 `listen` 被占；先拉起守护，看自恢复两层哪层没装上 |
| `key_stored=false` | 还没 `onboard`（或 v1 `set-key`），或状态目录不对（查 `--home` / `MUSEMESH_HOME`） |
| `key_stored=true` 但 `verified=false` | 存了密钥但 MB 鉴权没过，看 `verify_error` 原文；密钥可能已吊销/轮换，走重新邀请 |
| `onboarded=false` | 上两项任一为假就不是真接通，不要对外报「已接通」 |
| `mb_reachable=false` | 看 `mb_error` 与 `mb_checked`（最后检查时间）；先查组网，再查 MB 本身是否在跑 |
| `network.ready=false` | 组网配置还没下发齐，看 `network.problem` 原文；先跑 `onboard` |
| `network.running=false` / `network.last_err` 非空 | EasyTier 子进程没起或掉了：查 `core_path`、虚拟 IP 撞号、`peers` 初始节点可达性、`link_secret_stored` |
| `watch_dir` 空 / `changes` 不动 | 没声明哨兵目录（`POST /watch`）或目录无真改动；静止不报是设计如此，不是故障 |
| `watch_truncated=true` | 盯的目录过大被截断，缩小到项目目录、排除构建产物 |

常见误判：进程活着 ≠ 接通（看 `onboarded`）；心跳在 ≠ 在干活
（看哨兵真改动与汇报）；组网子进程在跑 ≠ MB 可达（看
`mb_reachable`）。大阪中继是初始节点单点：它挂时新接入与重连
受影响，已入网节点靠其他节点维持；如实报，不要假装通。

## 不用时降级成什么样

- 手动组网：装官方 EasyTier、手动填 Link 密码与虚拟 IP
  （ONBOARDING 附录手动版）。
- 手动汇报：连接器直连 MB 汇报，`scripts/mb-sentinel.py`
  单独跑哨兵。
- 传文件：回到分片传输旧通道（分片文件名零填充）。
- 矩阵能力（文件互传、远程文件夹、任务下发、跨账号执行、节点
  总控页真数据）全部没有；MB 本体功能不缺。旧通道与 MuseMesh
  并行期保留，稳了再停。

## 当前状态（2026-12-13 第二段落地）

已落地：节点骨架、加密身份、敲门对接 MB 现有邀请/批准接口、
本地回环 API（`/status /report /watch /knock`，强制回环）、
哨兵/心跳/汇报转发、EasyTier no-tun 托管（密钥走环境变量不进
argv；故意不提供 socks5）、MB 侧节点注册表
（`POST /api/v1/node/status` + `GET /local/v1/nodes`）。
`onboarded` 只在接入密钥经 MB 鉴权验证通过后才为真，
`key_stored` 单独表示存了密钥。

已落地（本地实测，真机不承诺）：矩阵本地接口
（`/send-file /task /exec-request /inbox`）、文件互传（MB 中继
+ SHA256）、远程文件夹、任务下发、跨账号直连执行（默认关）、
自动更新（清单+校验+回滚）、吊销/轮换、全新账号接入真机实测等作者走安全对话框，未验前不承诺一条命令零卡。P2P 直连未承诺，数据面经 MB
中继如实标注；easytier-core 随单文件打包方式以当前发布为准。

## 矩阵配置与命令补遗（v0.4.82）

`config.json` 新增字段：`share_dir`（远程文件夹与收文件的唯一
授权目录，空=这两类任务在本节点拒绝；收到的文件落
`share_dir/inbox/`，同名自动改名不覆盖）、`update_manifest_url`
与 `update_pubkey`（自动更新清单地址与钉住的 ed25519 公钥
base64；任一为空都拒绝更新）。矩阵开关在 MB 账号页（节点总控页）
逐节点设置：传文件、远程文件夹、文件夹写入、文件夹删除、
跨账号执行（实验，默认关）与执行白名单前缀。

新命令：`musemesh install-service` 只把自恢复两层文件
（systemd unit + 兜底看门狗脚本）写进节点目录，不激活——激活
要作者在那台机器上点头；`musemesh update-check` 只报告有没有
验签通过的新版，不自行替换。本地 API 新增 `GET /job?id=` 查
自己发出/收到任务的状态。
