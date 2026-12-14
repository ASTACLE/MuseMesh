# MuseMesh 接入说明

> MuseBridge 只为作者本人个人服务，不面向公众。仓库公开仅为让作者
> 自己的新 Muse 账号读取本文档接入。

## 短提示词（作者复制这一段给新 Muse）

MuseBridge 账号页点「添加账号 / 发邀请」会生成短提示词，与 MB
网关 `onboardSentence` 逐字一致（`<仓库>` 处是 MB 配的仓库地址，
`XXXX` 是邀请码）：

```text
接入 MuseMesh：读 <仓库> ONBOARDING.md，按它一条命令部署 MuseMesh 节点工具。邀请码 XXXX（30 分钟内有效）。部署后它会自动敲门，我会在 MuseBridge 点批准，组网配置会自动下发，不要在聊天里问我要任何密钥或密码。连上后向 MuseBridge 报计划验证；只有要我点允许时才停下来找我。
```

收到这段的新 Muse 注意：连不上同样要如实报卡在哪一步、
不要假装通（本文「连上验证」一节），这条不因提示词没写
而免除。

提示词里只有邀请码，**不带接入密钥、不带 Link 密码，也不要在
聊天里向作者要**。批准后组网配置（接入密钥、Link 密码、虚拟
IP、初始节点）由 MB 加密下发给节点工具（协议 v2，见
docs/protocol.md），作者只在 MuseBridge 点一次批准。邀请码
本身也不要转发给任何人。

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

然后一条命令接入（邀请码走 stdin，不进命令行参数/历史/日志）：

```sh
echo <邀请码> | ./musemesh onboard
```

`onboard` 内部完成全部接入，不需要人再填任何密钥或密码：

1. 本地生成 X25519 节点密钥对（私钥只进加密身份存储，不出本机）；
2. 经大阪 https 敲门入口（`knock_url`，默认
   `https://celiitae.dynv6.net:8443/musemesh-knock`）带邀请码 +
   节点公钥敲门，阻塞等作者在 MuseBridge 点批准（邀请 30 分钟
   有效；未批准/网络错误自动退避重试同一邀请码，超时向作者要
   新邀请，不要自己反复重试旧码）；
3. 批准后解密 MB 加密下发的组网配置包：接入密钥与 Link 密码进
   加密身份存储（不明文落盘/日志），虚拟 IP、初始节点、网络名、
   MB 地址自动写进 `config.json` 的 network 段——**作者和你都不
   用手给 peers/IP/密码**；
4. 自动起 EasyTier 组网转发，`whoami` 验证接入密钥，再向
   MuseBridge 报一次计划；验证结果分开如实报
   （`key_stored` / `verified` / `onboarded` / `network`）。

接入成功后常驻运行（或 `onboard --run` 接入完直接起守护）：

```sh
./musemesh run       # 常驻：组网+哨兵+心跳+本地 API
./musemesh status    # 查节点/MB 可达/组网状态，如实分开报
```

`onboard` 幂等：已接入的节点再跑不消耗新邀请，只重新验证；
`--force` 用新邀请重新敲门（轮换/重取配置包，节点公钥不变）；
`--no-verify` 跳过验证（不推荐，验证失败时配置已落盘，起守护
后看 `status` 排查）。

子命令全集以 `./musemesh --help`（无参数运行打印 usage）为准；
当前为 `onboard / run / knock / set-key / status / peers /
install-service / update-check / version`，均可带 `--home DIR`。
`knock` / `set-key` 是 v1 降级路径（手动填密钥），正常接入不用。

### config.json 参数表

全部参数化，不写死本机信息；配置文件里**不放任何密钥**。

| 字段 | 含义 | 默认/说明 |
|---|---|---|
| `node_name` | 节点名字（敲门自报、MB 节点卡显示） | 可留空：自动生成 `主机名-<随机4位hex>` 并持久化（裸主机名在云端之间会撞名）；自己填了永不改 |
| `device` | 设备类型自报 | 如 `cloud` |
| `knock_url` | v2 敲门 https 入口（大阪中继，只转发密文） | 默认 `https://celiitae.dynv6.net:8443/musemesh-knock` |
| `avatar` | 敲门自报头像（可选） | 空 |
| `mb_url` | 节点连 MB 的网关地址 | 默认 `http://127.0.0.1:18080`（本地 EasyTier 转发口） |
| `listen` | 本地回环 API 地址 | 默认 `127.0.0.1:18081`，只许回环 |
| `watch_dir` | 哨兵盯的项目目录 | 可后用本地 API `/watch` 改 |
| `share_dir` | 远程文件夹/收文件的唯一授权目录 | 空 = 这两类任务在本节点拒绝 |
| `update_manifest_url` | 自动更新清单地址（自己平台那份） | 空 = 拒绝更新；见 docs/release-signing.md |
| `update_pubkey` | 钉住的 ed25519 发布公钥 base64 | 空 = 拒绝更新；从作者处拿并对指纹，不从清单服务器现拉 |
| `task_id` | 当前任务编号 | 一般由汇报返回自动更新，不用手填 |
| `heartbeat_sec` | 心跳间隔秒 | 默认 60 |
| `sentinel_sec` | 哨兵扫描间隔秒 | 默认 20 |
| `network.enabled` | 是否托管 EasyTier 组网 | `onboard` 下发后自动 `true` |
| `network.core_path` | easytier-core 路径 | 空 = 先找 musemesh 同目录，再找 PATH |
| `network.network_name` | EasyTier 网络名 | **自动下发**（通常 `Link`），手填仅降级 |
| `network.virtual_ip` | 本节点虚拟 IP（如 `10.0.0.21/24`） | **自动下发**（MB 分配），手填仅降级；不要用作者电脑的 `10.0.0.1` |
| `network.peers` | 初始节点 URI 列表 | **自动下发**，手填仅降级；大阪中继是其中一台初始节点 |
| `network.mb_virtual_ip` | MB 在 Link 里的地址 | **自动下发**（通常 `10.0.0.1`），手填仅降级 |
| `network.mb_port` | MB 网关端口 | **自动下发**，默认 18080 |
| `network.forward_port` | 本地转发到 MB 的回环端口 | 默认 18080 |
| `network.rpc_port` | EasyTier RPC 回环端口 | 默认 15889 |

示例（接入前只需这几项；network 段由 `onboard` 自动下发写入，
不用手填 peers/virtual_ip）：

```json
{
  "node_name": "给这个节点起的名字",
  "device": "cloud",
  "watch_dir": "/path/to/project"
}
```

其余字段都有默认值（`knock_url`、`mb_url`、`listen`、network
端口等），需要改才写。配置文件里**不放任何密钥**。

组网走 EasyTier no-tun：不建虚拟网卡、不占系统 VPN、不动系统网络；
本地开回环转发口连 MB 一个目标（`10.0.0.1:18080`）。故意不提供
socks5 代理——它会破坏「只到 MB 一个目标」的保证。P2P 直连不承诺：
云端出网受限时经大阪中继兜底，能不能直连以实测和 `/status` 为准。

## 密钥怎么来（不用填）

接入密钥和 Link 密码不在提示词里、不在聊天里、不用作者填安全
对话框：`onboard` 敲门时只报邀请码和节点公钥，作者在
MuseBridge 点批准后，MB 把配置包加密封给节点公钥下发，只有
本机私钥能解（协议 v2，docs/protocol.md）。大阪敲门中继只转发
密文，读不到内容。节点工具把身份 AES-256-GCM 加密落盘
（`identity.enc` + 0600 的 `identity.key`，都在状态目录里；
节点私钥也在里面，重启复用同一公钥，重取配置包靠它）。

`onboarded` 只在接入密钥经 MB 鉴权验证（whoami）通过后才为真；
只存了密钥没验过，`/status` 里 `key_stored=true` 而
`onboarded=false`，不要把「存了密钥」说成「已接通」。

降级路径才需要手动填：`./musemesh set-key`（第 1 行接入密钥，
第 2 行可选 Link 密码，空行保留原值），密钥只走 stdin，不进
命令行参数/聊天/日志。

## 升级（自动更新现状与手动路径）

自动更新链路已实现且**不依赖接入状态**：未 onboarded（没密钥、
没组网配置）也能 `update-check`、守护也能跑更新循环。但真发布
签名密钥尚未定版（保管方案等作者定，docs/release-signing.md），
节点配置里 `update_manifest_url` / `update_pubkey` 为空时更新
一律拒绝并如实报告——**不要假装自动更新已启用**，装了旧版的
节点不会自己升上来。

手动升级（当前副账号升新版就走这条）：从仓库 Releases 重新
下载新版单文件（核对 SHA256SUMS），停守护，用新文件替换旧
`musemesh` 二进制，再 `./musemesh run`。状态目录
（`~/.musemesh`：config.json + 加密身份）不动，配置与身份
保留，升级后直接 `echo <新邀请码> | ./musemesh onboard` 接入。

副账号升 v0.3.2 专项：换新二进制起守护后先
`./musemesh status` 验三件事——`network.egress` 在出网受限
环境应为 `proxy`（v0.3.0 起出网代理进本体，不再靠手工
隧道）、`network.listen_port` 是实际监听端口（11010 被占
会自动顺延）、`./musemesh peers` 能列出名单。三件都对，
再删掉旧的手工 `start-node.sh` 与它的定时兜底（cron/
计划任务），只留守护一条常驻路径；有一件不对先留兜底、
如实报卡在哪，不要先删后验。

## 连上验证：向 MB 报计划

`run` 起来后先查状态，再经本地 API 向 MB 报一次计划验证：

```sh
./musemesh status
curl -s http://127.0.0.1:18081/status
curl -s -X POST http://127.0.0.1:18081/report \
  -d '{"project":"<节点名> 接入验证","doing":"MuseMesh 接入验证","plan":["接入验证"]}'
```

判读 `/status` 的诚实字段，不要只看进程活着：`key_stored`（存了
密钥）、`verified` / `verify_error`（密钥经 MB 鉴权的结果）、
`onboarded`（两者都真才算接通）、`mb_reachable` / `mb_checked` /
`mb_error`（MB 可达性与最后检查时间）、`network.running` / `network.ready` / `network.problem` /
`network.last_err`（组网子进程状态；`ready=false` 是配置还没
下发齐，看 `problem` 原文）。报计划成功、MB 任务页出现
叙事、节点总控页见新节点在线，才告诉作者「MuseMesh 已接通」；
任何一项不通，如实报卡在哪一步和 `*_error` 原文，不要跳过、不要
假装通。

接通之后干活前先报计划领任务编号，写文件/跑命令带编号（汇报闸门
规则不变）。本地 API 与矩阵能力（文件互传、任务下发等）的用法见
[docs/musemesh.md](docs/musemesh.md)。

## 查节点名单：peers（传文件/派任务前先查）

给别的节点传文件（`POST /send-file`）或派任务前，先查名单
确认目标，不要猜名字：

```sh
./musemesh peers        # 名 / 在线 / 虚拟IP / account_id / 本节点标记
curl -s http://127.0.0.1:18081/peers   # 本地守护转发 MB 名单接口
```

目标可填 `account_id`、账号名或节点名，MB 负责解析；
重名多义或查无此人会明确报错，这时改填名单里的
`account_id`（唯一无歧义）。若 `peers` 报「MuseBridge
版本太旧，没有节点名单接口」，说明 MB 还没升到支持
`GET /api/v1/mesh/peers` 的版本，先升 MB 再重试，升级前
传文件只能填 `account_id`。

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

## 出网代理环境（裸 TCP 被拦时）

有些云端电脑直连裸 TCP 出网会被拦截，只有经出网代理
（HTTP CONNECT / SOCKS5）才能出去。官方 easytier-core 没有
出网代理客户端参数（`--socks5` 是进虚拟网的服务端、
`--proxy-networks` 是导出子网；社区 fork 的 `--http-proxy`
不依赖），所以节点工具本体内置了转发层，**不需要手工写
隧道脚本**：

- 默认 `network.egress_mode: "auto"`：启动组网时先探直连
  初始节点，通就直连；全不通且有代理可用时，自动起本地
  回环转发，经代理 CONNECT 到初始节点。onboard 验证和守护
  自恢复重启都走同一条路，每次启动重新探测。
- 代理地址默认读标准环境变量 `HTTPS_PROXY` / `ALL_PROXY` /
  `HTTP_PROXY`（云端运行时通常已注入）；也可写
  `network.egress_proxy`（http/https/socks5 URL），但带凭据时
  优先用环境变量。代理凭据不进日志和 status（只报
  scheme://host）。
- 降级说明：UDP 初始节点不能走 CONNECT，保持直连；接入
  下发的初始节点是 TCP 的，不受影响。没有代理且直连被拦时
  如实报错，不假装通。`egress_mode: "direct"` 可强制直连，
  `"proxy"` 强制走代理（无代理配置时明确报错）。
- `musemesh status` 的 network 段报 `egress: direct|proxy`，
  一眼看出当前走的哪条路。
