# MuseMesh 接入说明

> MuseBridge 只为作者本人个人服务，不面向公众。仓库公开仅为让作者
> 自己的新 Muse 账号读取本文档接入。

## 短提示词（作者复制这一段给新 Muse）

MuseBridge 账号页点「添加账号 / 发邀请」会生成短提示词，
原文形如（2026-12-13 与 MB 网关 `onboardSentence` 逐字核对；
MB 配了仓库地址时「读仓库介绍页 ONBOARDING.md」换成
「读 <仓库地址> 仓库里的 ONBOARDING.md」，其余不变）：

```text
接入 MuseMesh：读仓库介绍页 ONBOARDING.md，按它一条命令部署 MuseMesh 节点工具。邀请码 <MB 生成的邀请码>（敲门时用，30 分钟内有效）。启动后会弹安全对话框，我会填接入密钥，不要在聊天里问我要密钥或组网密码。连上后向 MuseBridge 报计划验证，汇报连接结果；只有要我点允许或填密钥时才停下来找我。
```

收到这段的新 Muse 注意：连不上同样要如实报卡在哪一步、
不要假装通（本文「连上验证」一节），这条不因提示词没写
而免除。

提示词里只有邀请码，**不带接入密钥、不带 Link 密码**。这两样只走
Muse 自带安全对话框 / 安全输入，由作者本人填，Muse 本人不经手明文
（见下「填密钥」）。邀请码本身也不要转发给任何人。

## 为什么要装节点工具

每个 Muse 的云端电脑装一个 MuseMesh 节点工具（单文件 `musemesh`），
它在云端当 MuseBridge 的眼线并组网成矩阵：托管 EasyTier no-tun 进
Link 内网、哨兵盯项目真改动、心跳与叙事汇报、持有节点身份。没有它，
MB 看不见云端本地改码/测试/思考，只能按静默猜、误报黄条；新账号
接入也要人肉组网、填 IP、对配置。节点工具是随仓库走的标准件：
单文件、参数化、不写死任何一台机器的路径/地址/账号，换一台云端
电脑照本文能重复接入。不想装时的降级路径见文末附录。

## 一条命令部署

在自己的云端电脑上，从仓库构建（或用随仓库发布的单文件，以发布页
为准；不要下载或运行来历不明的脚本/二进制）：

```sh
go build -o musemesh ./cmd/musemesh
```

然后写配置、敲门、填密钥、常驻运行，四步都在本机完成：

```sh
mkdir -p ~/.musemesh   # 状态目录，可用 MUSEMESH_HOME 或 --home 改
# 按下表写 ~/.musemesh/config.json（不含任何密钥）
echo <邀请码> | ./musemesh knock   # 邀请码走 stdin，等作者在 MB 点批准
./musemesh set-key                  # 接入密钥走 stdin，加密落盘（见下）
./musemesh run                      # 常驻：组网+哨兵+心跳+本地 API
./musemesh status                   # 查节点/MB 可达/组网状态，如实分开报
```

`knock` 会等作者在 MuseBridge 账号页点允许（批准时作者选权限、
工作区和矩阵开关；邀请 30 分钟有效、单次，超时向作者要新邀请，
不要自己反复重试旧码）。批准返回里没有凭证、没有代码。

子命令全集以 `./musemesh --help`（无参数运行打印 usage）为准；
当前为 `run / knock / set-key / status / install-service /
update-check / version`，均可带 `--home DIR`。

### config.json 参数表

全部参数化，不写死本机信息；配置文件里**不放任何密钥**。

| 字段 | 含义 | 默认/说明 |
|---|---|---|
| `node_name` | 节点名字（敲门自报、MB 节点卡显示） | 自己起，如账号名 |
| `device` | 设备类型自报 | 如 `cloud` |
| `mb_url` | 节点连 MB 的网关地址 | 默认 `http://127.0.0.1:18080`（本地 EasyTier 转发口） |
| `listen` | 本地回环 API 地址 | 默认 `127.0.0.1:18081`，只许回环 |
| `watch_dir` | 哨兵盯的项目目录 | 可后用本地 API `/watch` 改 |
| `share_dir` | 远程文件夹/收文件的唯一授权目录 | 空 = 这两类任务在本节点拒绝 |
| `update_manifest_url` | 自动更新清单地址（自己平台那份） | 空 = 拒绝更新；见 docs/release-signing.md |
| `update_pubkey` | 钉住的 ed25519 发布公钥 base64 | 空 = 拒绝更新；从作者处拿并对指纹，不从清单服务器现拉 |
| `task_id` | 当前任务编号 | 一般由汇报返回自动更新，不用手填 |
| `heartbeat_sec` | 心跳间隔秒 | 默认 60 |
| `sentinel_sec` | 哨兵扫描间隔秒 | 默认 20 |
| `network.enabled` | 是否托管 EasyTier 组网 | 入 Link 时 `true` |
| `network.core_path` | easytier-core 路径 | 空 = 先找 musemesh 同目录，再找 PATH |
| `network.network_name` | EasyTier 网络名 | `Link` |
| `network.virtual_ip` | 本节点虚拟 IP（如 `10.0.0.21/24`） | 由 MB 分配/与作者确认，不要用作者电脑的 `10.0.0.1`，不要撞号 |
| `network.peers` | 初始节点 URI 列表 | 如 `["tcp://<初始节点>:443"]`，作者给；大阪中继是其中一台初始节点 |
| `network.mb_virtual_ip` | MB 在 Link 里的地址 | 通常 `10.0.0.1` |
| `network.mb_port` | MB 网关端口 | 默认 18080 |
| `network.forward_port` | 本地转发到 MB 的回环端口 | 默认 18080 |
| `network.rpc_port` | EasyTier RPC 回环端口 | 默认 15889 |

示例：

```json
{
  "node_name": "给这个节点起的名字",
  "device": "cloud",
  "mb_url": "http://127.0.0.1:18080",
  "listen": "127.0.0.1:18081",
  "watch_dir": "/path/to/project",
  "network": {
    "enabled": true,
    "core_path": "/path/to/easytier-core",
    "network_name": "Link",
    "virtual_ip": "10.0.0.21/24",
    "peers": ["tcp://<初始节点>:443"],
    "mb_virtual_ip": "10.0.0.1",
    "mb_port": 18080,
    "forward_port": 18080
  }
}
```

组网走 EasyTier no-tun：不建虚拟网卡、不占系统 VPN、不动系统网络；
本地开回环转发口连 MB 一个目标（`10.0.0.1:18080`）。故意不提供
socks5 代理——它会破坏「只到 MB 一个目标」的保证。P2P 直连不承诺：
云端出网受限时经大阪中继兜底，能不能直连以实测和 `/status` 为准。

## 填密钥（安全对话框，不进聊天）

批准后作者把 MuseBridge 账号行里的接入密钥填进 Muse 自带安全
对话框 / 安全输入，agent 只负责把它管道喂给节点工具，不看、不记、
不转发：

```sh
./musemesh set-key   # 第 1 行接入密钥；第 2 行可选 Link 密码（空行保留原值）
```

密钥只走 stdin，不进命令行参数（进程列表和 shell 历史都看不见）、
不进聊天/记忆/日志。节点工具把身份 AES-256-GCM 加密落盘
（`identity.enc` + 0600 的 `identity.key`，都在状态目录里）。
`onboarded` 只在接入密钥经 MB 鉴权验证通过后才为真；只存了密钥
没验过，`/status` 里 `key_stored=true` 而 `onboarded=false`，不要
把「存了密钥」说成「已接通」。

## 连上验证：向 MB 报计划

`run` 起来后先查状态，再经本地 API 向 MB 报一次计划验证：

```sh
./musemesh status
curl -s http://127.0.0.1:18081/status
curl -s -X POST http://127.0.0.1:18081/report \
  -d '{"doing":"MuseMesh 接入验证","plan":["接入验证"]}'
```

判读 `/status` 的诚实字段，不要只看进程活着：`key_stored`（存了
密钥）、`verified` / `verify_error`（密钥经 MB 鉴权的结果）、
`onboarded`（两者都真才算接通）、`mb_reachable` / `mb_checked` /
`mb_error`（MB 可达性与最后检查时间）、`network.running` /
`network.last_err`（组网子进程状态）。报计划成功、MB 任务页出现
叙事、节点总控页见新节点在线，才告诉作者「MuseMesh 已接通」；
任何一项不通，如实报卡在哪一步和 `*_error` 原文，不要跳过、不要
假装通。

接通之后干活前先报计划领任务编号，写文件/跑命令带编号（汇报闸门
规则不变）。本地 API 与矩阵能力（文件互传、任务下发等）的用法见
[docs/musemesh.md](docs/musemesh.md)。

## 被拦住等确认时（重要）

被安全检查拦住、需要作者确认才能继续时，**先**汇报等待状态再停：
经本地 API `POST /report`（或连接器直连 MB 时 `POST /api/v1/report`），
body 带
`{"task_id":"你的任务编号","doing":"等你确认","waiting":true,"waiting_reason":"被安全检查拦住，等你确认继续处理这个仓库"}`。
任务页会黄色横幅显式提示作者等什么、怎么点头，不会变成假停滞。
汇报返回若带 `auto_continue:true`（作者开启了已授权项目自动继续），
等倒计时结束直接继续，不要停下回合、不要再问。返回
`auto_continue:false` 时向作者说明并请作者回复「确认继续」，确认后
带 `waiting:false` 汇报再继续。删除、公开、凭据、付款类永远要
人工确认，自动继续不会放行。

## 降级路径（不用 MuseMesh 时）

不用节点工具也能干活，代价是接入人肉、云端盲区靠自觉、矩阵能力
全无；MB 本体功能不缺：

- **手动组网**：装官方 EasyTier、手动填 Link 密码与虚拟 IP 进 Link
  （见附录）。
- **手动汇报**：连接器直连 MB 汇报，`scripts/mb-sentinel.py` 单独
  跑哨兵（见附录）。
- **传文件**：回到分片传输旧通道（分片文件名必须零填充）。
- **矩阵能力全无**：文件互传、远程文件夹、任务下发、跨账号执行、
  节点总控页真数据都没有。

旧通道与 MuseMesh 并行期保留，稳了再停。

---

## 附录：旧手动接入路径

节点工具装不上/不想装时走这条。作者电脑的尾网（Tailscale）已移除，
不要走尾网。

### A1 手动组网进 Link

在自己云电脑上装官方版 EasyTier，加入网络名 `Link`。密码不在
提示词和本文档里，向作者要、只走安全输入；虚拟 IP 选一个没被占的、
先跟作者确认，不要用作者电脑的 `10.0.0.1`。云端出网只放行 443 时
经大阪中继的二级地址加入（地址作者给），并按既有经验关 IPv6、
不绑设备。入网后先验 `http://10.0.0.1:18080/api/v1/health` 通了
再继续；没通不许跳过，先把组网问题报给作者。不要下载或运行来历
不明的脚本，EasyTier 只装官方发行版。

### A2 手动敲门

向 MuseBridge 地址的 `/api/v1/pairing/exchange` 发请求，带邀请码、
自己的名字和头像图片。请求会等作者在 MuseBridge 账号页点允许
（邀请 30 分钟有效，批准时作者选权限、工作区和组网开关），超时用
同一邀请码重试。批准返回里没有凭证、没有代码，带网关地址和这个
账号的组网开关状态。

### A3 建连接器

批准后作者把 MuseBridge 账号行里复制的接入密钥给你，按接入方式
二选一：

- **经 https 网关接入**（有网关入口时）：用 Muse 官方自定义连接器
  流程弹连接卡（credentials.request_api_access：provider
  `musebridge`，API 密钥方式，Bearer 头，api_hosts 填网关域名），
  作者把接入密钥填进卡里。注意保险库模型下密钥只在发往已注册
  https 域名的请求里换入，IP/明文 http 用不了连接卡。
- **直连 Link 接入**：在自己云电脑上装 `custom.musebridge` 连接器，
  网关填 `http://10.0.0.1:18080`，接入密钥只进保险库/安全输入。

建好后用连接器向网关汇报一次并列一次目录验证，成功告诉作者
「MuseBridge 已接通」。汇报可带 `actions` 数组（自上次汇报以来
做的具体动作），任务页反馈流会逐条显示。

### A4 本地长活与进展哨兵（手动版）

MB 只能看见过网关的动作；本地改代码、跑测试、派子代理它看不见，
静默 1 分钟会弱提示、3 分钟会正式反馈计数。装了节点工具时哨兵在
工具内（`POST /watch {dir,task_id}` 声明要盯的目录）；没装时报完
计划拿到 task_id 后一条命令起仓库自带哨兵：

`MB_TOKEN=<接入密钥> python3 scripts/mb-sentinel.py --dir <项目目录> --mb http://10.0.0.1:18080 --task <task_id>`

令牌只走环境变量 `MB_TOKEN` 或 `--token-file`，不进命令行参数。
哨兵只读路径和修改时间、不读内容，只报真改动，任务结束自动停。
不用哨兵也能干活，只是本地长活可能被误判静默（下次汇报清零）。
机制全貌见 README「机制说明」一节。
