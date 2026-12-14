# Changelog

语义化版本。版本号以根目录 `version.txt` 为唯一来源，构建时经
`-ldflags -X github.com/ASTACLE/MuseMesh/internal/musemesh.Version=...`
注入二进制。

## v0.5.1 — 2026-12-14

- 修 Windows CI 既有红（v0.3.2 起）：端口探测只绑 0.0.0.0，
  Windows 上回环地址被占时通配绑定仍成功、误报空闲；
  改为通配+回环双探。无行为变化（Linux 本就如此判定）。

## v0.5.0 — 2026-12-14

- 安全底子 1 签名钉扎：下发包带 MB ed25519 签名（主钥+预埋
  备用钥钉入二进制，`pinned.go`；配置 `mb_sign_pubkeys` 可
  覆盖自建 MB），节点先验签后解密，伪造/无签名/未知钥/
  过期重放（issued_at 15 分钟窗口 + bundle_nonce）一律拒绝
  不落盘；敲门前打印信任钥指纹供批准时与 MB 比对。
  **升级顺序：先升 MuseBridge 再升节点**，旧节点忽略签名
  字段兼容，新节点对旧 MB 无签名包明确拒绝。
- 安全底子 3 自动更新签名定版：更新钥与下发钥分离（在线钥
  不能签代码），清单 v2（key_id+issued_at 进签名，旧清单
  兼容验签），多钥信任（钉扎+配置），防降级重放（持久化
  最高已验签版本），默认清单地址指向本仓 Releases 签名
  清单（`off` 可关），首启自检回滚接真签名链。签名工具
  新增 export/import 加密备份（与 MB 导出格式互通，口令
  不进 argv/聊天），保管/恢复流程见 docs/release-signing.md。
- 敲门中继带来源标识（X-Forwarded-For 真实客户端 +
  X-MuseMesh-Knock-Relay），MB 按真实来源分桶限流；
  协议文档同步节点权限分档、/local/ 收窄、注册表落盘
  （MB 侧实现）。

## v0.4.1 — 2026-12-14

- 节点日志失控根因修复（主号节点实测 daemon.log 31MB、约
  145MB/天增长）：代理出网（egress=proxy）的云端节点原始 UDP
  出不去，easytier-core 仍不停重试 UDP 打洞/STUN/DNS 并逐次
  WARN；现代理模式加 `--disable-udp-hole-punching true` 并以
  空 STUN 列表关掉 UDP/TCP STUN 探测（TCP 打洞与中继不受
  影响，直连模式保持原样）。任务领取轮询在 MB 离线时每 3 秒
  记一行失败、且每次失败让组网核心再记一行转发错误，现失败
  只记首次、重复计数每 5 分钟汇总一次、恢复记一行，轮询本身
  失败退避（3 秒翻倍、上限 30 秒）。新增守门测试
  log_spam_test.go。

## v0.4.0 — 2026-12-14

- 节点内嵌哨兵多源信号（核心机制第 1 条）：有效 diff 内容感知
  （注释/空白-only 改动、临时/日志/缓存 churn 不算进展）+
  子进程 CPU/IO 增量（Linux /proc 按工作目录归属）+ 网关工具
  调用增量，一并上报 MB 心跳；测不到的（单进程网络字节）不报
  不造假。独立哨兵脚本 mb_sentinel.py 退役，统一用节点内嵌哨兵。

## v0.3.3 — 2026-12-14

- 本地网关代理（主号通道迁移 MuseMesh）：守护本地 API 新增
  `POST /gateway {method,path,body}`，本机 Muse 经节点身份调
  MuseBridge 网关 API（roots/list/read/write/mkdir/search/exec/
  report/watchdog 等），接入密钥由守护从加密身份附上、永不
  离开守护、不回显不记日志；仅回环调用、路径白名单
  `/api/v1/` 前缀（拒 `/local/` 等管理面、绝对 URL、反斜杠、
  点段穿越含百分号编码）、方法只许 GET/POST；MB 状态码与
  JSON 原样透传（含汇报闸门 403），传输失败回 502。不再需要
  把原始令牌文件交给 agent 侧 helper。
- 出网 auto 探针根因修复：云端出网拦截方会接受 TCP 拨号再
  主动发横幅拒绝，旧探针只看拨通就误判直连可用，节点
  EasyTier 握手被拦截打死、转发口死、守护只能靠旧转发通
  MB（主号真机实证）。新探针拨通后先听 600ms：真 EasyTier
  对端等客户端先握手、保持沉默；主动发字节或立刻断开的
  判定为拦截方，auto 改走出网代理。

## v0.3.2 — 2026-12-14

- 文件互传目标根治（节点侧；MB 侧目标解析同步修）：新增
  `musemesh peers` 查 MB 节点名单（名/在线/虚拟 IP/
  account_id/self 标记，`GET /api/v1/mesh/peers`），守护
  本地 API 加 `GET /peers` 转发；旧 MB 无此接口回 404 时
  人话报错提示先升级 MuseBridge。传文件/派任务目标可填
  account_id/账号名/节点名由 MB 解析（docs/protocol.md）。
- 默认节点名防重名：`node_name` 为空时 onboard/守护/敲门
  前生成 `主机名-<随机 4 位 hex>` 并持久化到 config，
  重启复用；裸主机名在云端电脑之间撞名不再使用，已配置
  的名字不改。
- EasyTier 监听端口自动避让：启动前探测默认 11010
  （TCP+UDP），被占顺延空闲端口，以显式
  `--listeners tcp://0.0.0.0:PORT --listeners
  udp://0.0.0.0:PORT` 传 core（参数经 core --help 与真
  core 双绑实测；只开 tcp+udp，不再开官方默认 ws/wg
  监听）；`status` 报 `network.listen_port` 实际端口。
- 报计划带任务名：守护转发 `/report` 无 `project` 时补
  `<节点名> 任务`（给了不覆盖），onboard 验证报计划带
  `<节点名> 接入验证`，MB 不再显示未命名任务。
- 复验返工：节点状态上报带 `name=节点名`（此前不上报，
  MB 注册表节点名恒等于账号名，按节点名传文件真机 404）；
  peers 名单补 `node_name`/`status` 字段，`musemesh peers`
  在节点名与账号名不同时显示节点名、账号停用时明示
  「已停用」；protocol.md 目标解析口径与 MB 对齐（账号名
  与节点名合并判定、撞名 409 不猜，无账号名优先）。

## v0.3.1 — 2026-12-14

- 真机反馈修复：onboard/守护启动自动建默认共享目录
  `<home>/share` 并写入配置（已有配置不覆盖），远程文件夹
  不再报 share_dir not configured。
- 独立复验三条中危修复：纯 UDP peers + auto 不再硬失败
  （保持直连）；代理 scheme/端口在计划阶段校验、转发拨号
  失败限频打脱敏日志（不再静默 EOF）；forwarder 关闭时断
  已建立连接、重启不孤儿监听。真代理 smoke 改为验隧道
  真保持打开。

## v0.3.0 — 2026-12-14

- 出网代理进本体（真接入实测驱动）：云端裸 TCP 出网被拦时，
  节点工具自动经 HTTP CONNECT / SOCKS5 代理转发到初始节点，
  不再需要手工隧道脚本。官方 easytier-core 无出网代理客户端
  参数（查证见 docs/musemesh-research.md），转发层内嵌
  NetworkManager：`network.egress_mode` auto（默认，探直连
  失败回退代理）/ direct / proxy，代理读
  HTTPS_PROXY/ALL_PROXY/HTTP_PROXY 环境或
  `network.egress_proxy`，凭据全程脱敏；UDP peer 保持直连
  （降级明说）；status 报 egress 路径。onboard 与守护自恢复
  每次启动重新探测。副账号升本版后可删手工 start-node.sh
  与定时兜底。

## v0.2.1 — 2026-12-14

- 修 Windows CI 红：v0.2.0 新增测试在 Windows 上断言
  `identity.enc` 权限 0600，但 Windows 无 Unix 权限位
  （Stat 报 0666）；按既有测试口径只在非 Windows 断言。
  纯测试修复，节点行为不变。

## v0.2.0 — 2026-12-14

- 接入根治（pairing 协议 v2，与 v1 不兼容，升中间位）：新增
  `musemesh onboard` 一条命令接入——本地生成 X25519 节点
  密钥对（私钥只进加密身份存储），经大阪 https 敲门入口
  （`knock_url`，默认 `https://celiitae.dynv6.net:8443/musemesh-knock`，
  中继在 tools/knock-relay，只转发密文）带邀请码+公钥敲门
  等作者在 MuseBridge 批准，解密 MB 加密下发的组网配置包
  （ECDH+HKDF-SHA256+AES-256-GCM，salt/AAD 绑规范化邀请码
  与节点公钥）：接入密钥/Link 密码进加密身份存储，虚拟 IP
  （CIDR 形式）/初始节点/网络名/MB 地址自动写 config，
  随后自动起组网转发、whoami 验证、报计划。不再需要安全
  对话框填密钥，也不用手给 peers/IP/密码。未批准/网络错误
  同码同公钥退避重试，错码/拒绝终态不落盘；`onboard` 幂等，
  `--force` 重敲、`--no-verify` 跳验证、`--run` 接入后起守护。
- 邀请码规范化与 MB `canonicalCode` 逐字节对齐（大写、去
  空格/连字符）；16 位 hex 邀请码（MB v0.4.94 起）。
- `knock`/`set-key` 保留为 v1 降级路径。ONBOARDING 短提示词
  换 v2 版，与 MB 网关逐字一致。
- 本地端到端联调（真 MB 网关+真节点二进制）全通：敲门→
  批准→解密落盘→config 自动写入→whoami+报计划。

## v0.1.2 — 2026-12-13

- MuseMesh 第四段独立复验返工：自动更新冷却区分失败类别——
  坏版（验签/哈希/探针失败）冷却 7 天，瞬时失败（网络/服务端/
  本地文件系统）冷却 1 小时，冷却都带过期时间不再永久封版；
  旧版布尔冷却格式兼容读取（解码为 1 天冷却）。`update-state.json`
  改原子写（同目录临时文件+fsync+rename、0600），崩溃不截断。
- 更新下载/清单重定向不许 https 降级 http（回环除外，每跳都
  校验）；新二进制版本探针改全串精确匹配（`v0.1.20` 不再能
  冒充 `v0.1.2` 通过）。
- 文件上传带 `Expect: 100-continue`：MB 所有拒绝都在读 body
  前完成（MuseBridge v0.4.91），被拒的大文件上传干净拿到
  403/413/429/507 退避，不再连接重置看不到原因；协议 v1 兼容
  变化，docs/protocol.md 已注明（含下载只对 running 任务开放、
  白名单元字符扩全与旗标风险）。
- `Retry-After` 超大值封顶防溢出（此前可绕成负等待变立即重试）。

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
