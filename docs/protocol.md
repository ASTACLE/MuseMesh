# MuseMesh ↔ MuseBridge 协议 v2

节点工具（本仓）与 MuseBridge 网关之间的 HTTP 接口。协议版本
**v2**：敲门/接入走 `/api/v2/pairing/exchange`（经大阪 https
敲门中继转发），其余接口仍在 `/api/v1/`（形状未变）。本仓
客户端实现：`internal/musemesh/pairing.go`（v2 敲门/解密）+
`internal/musemesh/mbclient.go`（v1 接口）；MB 侧实现：
MuseBridge 仓库 `internal/gateway/`（mesh.go、nodes.go、
pairing.go）。

## 同步规则

- 改协议必须两边同步提交，并在本文件与 MuseBridge 侧文档
  注明变化；不兼容变更升协议大版本（路径前缀随之变）。
- 新增可选字段算兼容；删字段、改语义、改鉴权算不兼容。
- 节点工具版本（本仓 version.txt）与 MB 版本互不跟随，
  兼容性只看协议版本。

## 接入 v2（敲门 + 加密下发组网配置）

根治旧流程的两个卡点：新节点没有 Link 密码起不了组网、安全
对话框喂不了密钥。v2 让节点自己生成密钥对，批准后 MB 把全部
配置加密下发，作者只在 MB 点一次批准。

敲门（无鉴权，经大阪 https 中继 `knock_url` 转发，默认
`https://celiitae.dynv6.net:8443/musemesh-knock`，节点配置
`knock_url` 可改；中继只透传，读不到下发内容）：

- `POST {knock_url}/api/v2/pairing/exchange`
  请求 `{code, name, avatar, device, node_pubkey, protocol: 2}`：
  `code` 为规范化邀请码（转大写、去空格/连字符，与 MB
  `canonicalCode` 逐字节一致，节点发送前已规范化），
  `node_pubkey` 为节点本地生成的 X25519 公钥 base64（标准编码）。
  节点私钥只进本机加密身份存储，重启复用同一公钥（配置包
  重取靠它），永不出本机。
- 服务端阻塞等作者在 MB 批准（邀请 30 分钟有效）。未批准回
  `408`，节点同码同公钥退避重试；网络错误/`429`/`5xx` 同样
  退避重试，总时限覆盖 30 分钟邀请期。错码/过期/拒绝回
  `4xx`（非 408/429）为终态，节点停止重试且不落盘。
- 批准响应 `{approved, ephemeral_pubkey, nonce, ciphertext,
  key_id, issued_at, bundle_nonce, signature}`（密文字段与
  signature/bundle_nonce 为 base64 标准编码）。
  `approved=false` 时无密文，节点不落盘。

加密下发（sealed box 形状）：MB 每次下发新生成临时 X25519
密钥对，`ECDH(MB 临时私钥, node_pubkey)` 得共享秘密；
`HKDF-SHA256(ikm=共享秘密, salt=sha256(规范化邀请码字节),
info="musemesh-pairing-v2", 32 字节)` 派生 AES-256-GCM 密钥；
`AAD = sha256(规范化邀请码字节) || node_pubkey 字节`；nonce
12 字节随机。节点用私钥 `ECDH(节点私钥, ephemeral_pubkey)`
同法派生解密。篡改、错码、封给别的节点都解密失败，节点明确
报错且不落盘。

bundle 明文 `{access_key, account_id, account_name,
link_network_name, link_secret, virtual_ip, peers,
mb_virtual_ip, mb_port}`。`virtual_ip` 为 CIDR 形式
（如 `10.0.0.21/24`，MB 从 10.0.0.21 起分配），节点原样写
config 并传 EasyTier `--ipv4`。节点落盘口径：`access_key` 与
`link_secret` 只进加密身份存储（不明文落盘/日志/status）；
`virtual_ip` / `peers` / `link_network_name` / `mb_virtual_ip`
/ `mb_port` 写 `config.json` network 段并置 `enabled=true`。
随后节点自动起 EasyTier 转发、whoami 验证、报计划；`status`
分开报 `key_stored` / `verified` / `onboarded` / `network`，
存了密钥不等于接通。

### 签名钉扎（节点 v0.5.0 / MB 安全底子）

sealed box 只保证「只有节点能解」，不证明发送者是 MB（任何人
都能封给一个公钥）。v0.5.0 起下发包带 MB ed25519 签名，节点
**先验签、后解密**，验不过拒绝且不落盘：

- MB 本地生成两把下发签名钥（主钥 + 预埋备用钥），私钥
  AES-256-GCM 加密存 MB 数据目录（本机主钥文件 0600），永不进
  聊天/仓库/日志；公钥（主+备）钉入节点工具二进制
  （`internal/musemesh/pinned.go`），配置 `mb_sign_pubkeys`
  可覆盖（自建/他人 MB 用自己的钥）。无钉扎钥时节点拒绝
  敲门，不盲信。
- 签名字节（两边逐字节一致）：
  `musemesh-pairing-v2-bundle\nkey_id\nissued_at\nbundle_nonce\n
  ephemeral_pubkey\nnonce\nciphertext\nsha256(规范化邀请码)hex\n
  node_pubkey(base64)`。绑邀请码与节点公钥，包不能挪给别的
  邀请/节点；`issued_at` + 随机 `bundle_nonce` 防重放：节点
  只接受 15 分钟内签发（MB 包重取窗口 10 分钟 + 时钟偏差
  5 分钟），过期重放拒绝。
- 敲门前节点打印信任的 MB 签名钥指纹（`key_id` =
  sha256(公钥) 前 8 字节 hex），批准时作者可在 MB
  `/local/v1/signing-keys`（设置/签名密钥）比对；验签通过后
  节点再打印实际签名钥指纹。
- 轮换：MB 本地接口 `POST /local/v1/signing-keys
  {action:"rotate"}` 切到预埋备用钥签名并生成新备用钥；
  节点已钉备用钥，轮换不断链。新备用钥公钥随下一版节点
  工具发布钉入。旧主钥私钥保留但不再签名。
- 兼容：旧节点（v0.4.1 及以前）忽略新增签名字段，照常
  解密下发；新节点（v0.5.0+）强制验签，**必须先升级 MB
  再升级节点**，旧 MB 的无签名包会被新节点明确拒绝。
- 敲门限流按真实来源分桶：大阪中继转发时带
  `X-Forwarded-For: <真实客户端>` 与
  `X-MuseMesh-Knock-Relay: osaka`；MB 只在直连来源是大阪
  成员地址（10.0.0.10）时才信任 XFF 分桶，直连敲门的节点
  伪造该头无效。旧中继未带标识头时按来源地址分桶（兼容，
  但所有经中继的敲门共享一桶），中继升级后按真实来源分开。

安全边界补充：邀请码绑进 salt 与 AAD，拿到密文没有邀请码和
节点私钥解不开；中继被攻破只能看到邀请码与公钥（邀请码单次、
30 分钟、批准仍需作者在 MB 点），且伪造下发包过不了签名
钉扎。

社区依据（2026-12-14 查，来源类型注明）：临时 X25519 +
HKDF + AEAD 的 hybrid/sealed-box 构造是通行做法——libsodium
sealed boxes 与 IETF HPKE（RFC 9180）即此形状，公开密码学
指南亦以此为「加密给公钥」的标准配方（crypto 指南站，非
官方文档）；设备本地生成密钥对、私钥不出设备、注册时只报
公钥、服务端下发分配（IP/peers）是 Tailscale/WireGuard 节点
注册的通行模式（社区解析文与官方架构说明一致）。本协议的
差异点（邀请码进 salt/AAD）是为绑定单次邀请而加，已在上文
写明口径，两边实现必须逐字节一致。

### v1 兼容

v1 敲门 `POST /api/v1/pairing/exchange`（直连 MB、批准不回
凭证、密钥经安全对话框 `set-key` 手填、peers/IP 手填）保留
为降级路径，节点命令 `knock` / `set-key` 不删。v1 的其余
接口（whoami/report/heartbeat/node/mesh）v2 原样沿用，路径
与形状不变。旧节点（v0.1.2 及以前）没有 v2 敲门，靠手动
升级单文件（配置/身份保留）或将来自动更新升上来，见
ONBOARDING「升级」。

## 接口清单（v1，其余接口）


无鉴权（敲门阶段）：

- `GET /api/v1/health` → `{ok, version}`
- `POST /api/v1/pairing/exchange` `{code,name,avatar,device}`
  阻塞等作者在 MB 批准，返回批准结果（网关地址、组网开关），
  不含任何凭证。（v1 降级路径；v2 见上）

Bearer 接入密钥鉴权（密钥经 v2 加密下发或 v1 安全对话框进入节点工具加密身份）：

- `GET /api/v1/whoami` 验密钥真伪（`onboarded` 以此为准）
- `POST /api/v1/report` 计划/叙事汇报（汇报闸门）
- `POST /api/v1/heartbeat` 心跳与哨兵真改动
- `POST /api/v1/node/status` 节点状态上报（总控页真数据）
- `POST /api/v1/node/jobs/claim` 领任务
- `POST /api/v1/node/jobs/{id}/result` 回任务结果
- `GET /api/v1/mesh/peers` 节点名单（见下「目标解析与 peers」）
- `POST /api/v1/mesh/submit` 提交矩阵任务（文件/远程文件夹/
  任务描述/跨账号执行请求，MB 审批路由）
- `GET /api/v1/mesh/jobs/{id}` 查矩阵任务状态
- `POST /api/v1/mesh/send-file` 文件上传（MB 中继暂存）
- `GET /api/v1/mesh/files/{job_id}` 接收方下载

## 目标解析与 peers 名单（节点工具 v0.3.2）

真机教训：`send-file` 传目标名字被 MB 404——旧 MB 只认
`account_id`，发送方无从知道对方 id。根治分两半：MB 做目标
解析 + 名单接口，节点工具提供 `peers` 命令与本地转发。

- `GET /api/v1/mesh/peers`（Bearer 鉴权）→
  `{"peers":[{account_id, name, node_name, status, online,
  virtual_ip, network_up, version, self}]}`，`name` 为账号名，
  `node_name` 为节点名（节点经 `POST /api/v1/node/status` 的
  `name` 字段上报，MB 注册表以此为准；节点不上报时注册表
  节点名恒等于账号名，按节点名传文件会 404），`status` 为
  账号状态（`active` 为正常，非 `active` 即已停用，与离线
  不是一回事），`self=true` 为调用节点自己。
  节点工具：`musemesh peers` 打印名单（名/状态/虚拟 IP/
  account_id/self 标记；节点名与账号名不同时一并显示节点名，
  `status` 非 `active` 明示「已停用」不只显示离线），优先问
  本地守护 `GET /peers`（守护转发 MB），守护不在时用已存
  密钥直连 MB。旧 MB 无此接口回 404，节点工具人话报错提示
  先升级 MuseBridge，不把裸 404 甩给用户；升级前传文件
  只能填 `account_id`。
- 目标解析：`POST /api/v1/mesh/send-file` 的 `to` 与
  `POST /api/v1/mesh/submit` 的目标字段接受 `account_id`、
  账号名、节点名三者。MB 先按 `account_id` 精确匹配；未中
  再把账号名与节点名合并成同一命名空间判定（不分先后、
  不存在账号名优先）：字符串只对应一个账号/节点才算命中，
  若同时撞上不同账号的账号名与节点名（或多个同名），回
  409 多义报错，MB 不猜。无匹配同样明确报错。发送方先
  `musemesh peers` 查名单、改填 `account_id`（唯一无歧义）
  重试，不要猜。
- 默认节点名防重名：`config.node_name` 为空时，节点工具在
  onboard/守护启动/敲门前生成 `主机名-<随机 4 位 hex>`
  并立即持久化到 config（重启、重敲复用同名）。裸主机名
  在云端电脑之间会撞（两台都是同一主机名），不再使用；
  已配置的名字永不改。
- EasyTier 监听端口避让：节点工具启动组网前探测默认
  11010（TCP+UDP 都要能绑），被占（如本机已有另一个
  EasyTier）则顺延到下一个空闲端口（扫描 100 个），以
  `--listeners tcp://0.0.0.0:PORT --listeners
  udp://0.0.0.0:PORT` 显式传给 easytier-core（参数形状经
  core `--help` 与真 core 双绑实测）；只开 tcp+udp，不开
  官方默认的 ws/wg 监听。每次启动（含自恢复重启）重新
  探测；实际端口报在守护 `/status` 的
  `network.listen_port`（仅运行中）。
- 报计划带任务名：守护转发 `POST /report` 时，payload 无
  `project`（或为空串）则补 `<节点名> 任务`，MB 不再显示
  未命名任务；调用方给了 `project` 永不覆盖。onboard
  验证报计划带 `project: "<节点名> 接入验证"`。

以上为兼容变化（新增接口与可选行为，旧节点不受影响），
协议仍为 v2/v1 并行口径不变。

## 本地网关代理（节点工具 v0.3.3）

守护本地 API `POST /gateway {method, path, body}`：本机 Muse
经节点身份调 MB 网关 API（`/api/v1/roots|list|read|write|mkdir|
search|exec|report|watchdog/...`），接入密钥由守护从加密身份
附 `Authorization` 转发，密钥不离开守护、不回显、不记日志。
这是 agent 侧操作电脑的主通道，替代把原始令牌文件交给 helper。

- 仅回环调用（逐请求查来源地址，不只靠监听地址）。
- 路径白名单 `/api/v1/` 前缀；`/local/` 等管理面、绝对 URL、
  反斜杠、点段穿越（含 `%2e%2e`）一律拒绝且不达 MB。
- 方法只许 GET/POST；请求/响应体上限 16MiB。
- MB 状态码与 JSON 原样透传（含汇报闸门 403、审批拒绝），
  传输失败回 502 人话错误；不做 429 自动重发（通用写/exec
  不许节点擅自重发，由调用方决定）。
- 出网 auto 探针：拨通初始节点后先听 600ms，真 EasyTier
  对端沉默等客户端握手；主动发横幅/立刻断开的是云端出网
  拦截方，判定直连不可用、改走代理（旧探针只看拨通会误判，
  节点转发口死而守护靠旧转发假通）。


## 安全边界

- 控制与审计永远经 MB；节点之间无直连通道。
- 节点权限分档（替代五独立开关）：`report` 只汇报 /
  `file` 可传文件（+远程文件夹只读，写入/删除档内单独开）/
  `exec` 可执行（跨账号执行，每次作者批准或白名单）。
  账号 `mesh.role` 为档位，旧开关字段保留兼容：无 role 的
  旧记录按开关推导档位（不放大），MB 网关强制按「档位 +
  开关」双判定，降档一键关全部。节点工具不感知档位。
- MB 本地接口 `/local/` 只允许回环与大阪成员地址
  （10.0.0.10，`MUSEBRIDGE_LOCAL_RELAY_IP` 可改/关，
  `MUSEBRIDGE_LOCAL_ALLOW_IPS` 显式加单个 IP）；其余 Link
  节点即使拿到会话令牌也拒绝。带会话令牌的 index.html
  同样只发给这两类来源。手机经大阪节点看 MB 不受影响；
  安卓 App 直连成员地址（如 10.0.0.20）需把该地址加进
  `MUSEBRIDGE_LOCAL_ALLOW_IPS`，否则本地接口拒绝。
- 节点注册表落盘 MB 数据目录 `mesh-nodes.json`（原子写
  0600，30 天未见修剪，损坏隔离改名）；在线状态永远按
  last_seen 计算，重启恢复的条目显示离线不假在线。
- 跨账号执行逐节点默认关（report 档），每次作者批准或
  白名单，全审计。
- 远程文件夹默认只读；文件落点限授权目录，防路径穿越。

## 执行白名单（MB 侧行为，协议兼容）

白名单是逐节点的 argv 词串列表（如 `git status`），在 MB 节点
总控页编辑，经本地接口 `POST /local/v1/accounts/{id}/mesh` 整包
保存矩阵权限（与权限分档同一接口、同一审计 `mesh_perms`），节点
工具不参与、不感知。匹配口径不变：命令的开头词与条目逐词完全
一致才免批准（后面可再带参数），含 shell 元字符
（`; & | $ \` > < ( ) { } * ? ~ # ! % ^ " ' \ [ ]` 与换行，
含 cmd.exe/PowerShell 特殊符号）的命令永远要批准；因此条目不能
写带反斜杠的 Windows 路径，填程序名即可。放行只看开头词、后面
参数不再检查：能靠参数旗标执行别的程序的工具（如 `find -exec`、
`git -c`）只填程序名等于连旗标一起放行，条目应带上子命令
（如 `git status`），总控页已明示此风险。
保存时 MB 服务端校验并规范化条目：空白折叠为单空格、重复条目
去重；空条目、含 shell 元字符或控制字符、超过 32 条/单条 256
字符一律 400 拒绝且不改已存权限。旧数据里若有带尾随空格的
条目（如 `echo `），下次保存会被规范化为 `echo`，匹配语义
不变。无新增字段、无节点侧变化，属兼容变化，协议仍为 v1。

## 任务队列持久化与重启恢复（MB 侧行为，协议兼容）

矩阵任务队列落盘在 MB 数据目录 `mesh-jobs.json`（原子写、0600），
每次状态变化（创建/领取/结果/审批/吊销）都先落盘再回应；落盘
失败则回滚并回 500，节点可重试。MB 重启后：`pending` /
`pending_approval` 原样恢复；`running` 回到 `pending` 重新可领
（与原有「领取后 5 分钟未回报自动重排」同语义，任务可能执行
两次，节点侧处理须幂等）；文件任务的暂存文件一并保留可下载，
暂存丢失的文件任务标 `failed`；无任务记录引用的暂存文件
（孤儿，含未传完的临时文件）启动时删除；已完成任务保留 7 天。
任务文件损坏时隔离改名留查、队列空启动，不阻塞 MB。以上不新增
字段、不改状态语义，属兼容变化，协议仍为 v1。

文件下载语义（v0.4.91 MB / 节点工具无变化）：下载只对已领取
（`running`）的文件任务开放，`pending` 未领取回 409，终态
（`done`/`failed`/`rejected`）回 409 且暂存副本已删除；下载时
复查发送/接收双方文件传输开关与账号状态，关了回 403 并记
审计。节点流程不变：先 claim 再 download。

## 文件中继限流（MB 侧行为，协议兼容）

中继与汇报/心跳共用同一条 EasyTier 通道，MB 对文件传输分层
限流（字节、并发槽、速率分开预算，为上传端点的通行做法；
超并发按 RFC 6585/9110 回 429 并带 `Retry-After`）：

| 限制 | 默认值 | 环境变量 |
| --- | --- | --- |
| 单文件上限 | 256 MiB | `MUSEBRIDGE_MESH_MAX_FILE_BYTES` |
| 暂存总配额 | 1 GiB | `MUSEBRIDGE_MESH_SPOOL_QUOTA_BYTES` |
| 单节点并发传输 | 2（上传记发送方、下载记接收方） | `MUSEBRIDGE_MESH_MAX_TRANSFERS_PER_NODE` |
| 全局并发传输 | 4 | `MUSEBRIDGE_MESH_MAX_TRANSFERS_GLOBAL` |
| 单传输速率 | 16 MiB/s（0=不限速） | `MUSEBRIDGE_MESH_TRANSFER_RATE_BPS` |

超限明确拒绝并记审计：超单文件上限 413、暂存配额满 507、
并发超限 429 + `Retry-After: 10`（队列满的既有 429 也补上
该头）。拒绝发生在暂存写入之前（大小/配额/并发预检），速率
以分片节流实现，小文件有突发额度不受影响。无新增字段，
错误体仍为 `{error}`，属兼容变化。节点工具收到 429 应等
`Retry-After` 后重试，不要立即重发。上传配额按预留记账：
MB 在读 body 前按声明长度（未知长度按上限封顶）预留配额，
并发上传不能共同超额。上传请求带 `Expect: 100-continue`
（节点工具 v0.1.2 起，MB 侧所有拒绝都在读 body 前完成）：
被拒的大文件上传能干净拿到 403/413/429/507 状态码退避，
而不是传到一半连接重置、看不到拒绝原因。

## P2P 直连复核结论（不做，维持 MB 中继）

2026-12-13 复核 EasyTier 官方文档（easytier.cn「No TUN Mode」，
官方文档来源）：no-tun 节点可被虚拟 IP 访问（TCP/UDP/ICMP），
但不能主动发起访问其他节点，主动访问要靠 SOCKS5 服务或端口
转发。也就是说节点间直传在技术上并非不可能（接收方监听本地
端口、发送方经 SOCKS5/端口转发拨虚拟 IP），但当前节点工具
刻意只开一条到 MB 的端口转发、不开 SOCKS5（开了本机进程就能
摸到网内任意成员）。改直连要给每个对端开转发或开 SOCKS5，
等于拆掉「单目标转发、节点间无直连通道」的安全边界，且数据
面绕开 MB 后权限开关与审计都要另建一套票据机制；双对称 NAT
下 EasyTier 本身也多半走中继、并非真直连。结论：不硬上，
文件继续经 MB 中继暂存，靠上面的限流防打满通道；将来若要做，
前提是 MB 先签发短时票据并保留审计，再谈数据面直连。

节点工具侧已实现 429 退避（v0.1.1）：收到 429 等 `Retry-After`
（秒数或 HTTP 日期，上限封顶 120 秒；无此头时 1/2/4 秒指数
退避）后原样重试，最多重试 3 次，等待可被取消打断。依据是
429 表示请求在处理前被拒、未产生副作用，原样重发不会重复
执行；文件上传重试时重新打开文件从头传。唯一不重试的是
敲门（`pairing/exchange`，阻塞等批准、已有 408 重试语义），
其 429 直接上抛并带 `RetryAfter`。无字段变化。（v2 敲门 429 退避重试，见上）
