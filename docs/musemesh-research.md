# MuseMesh 社区查证

查证日期：2026-12-13。来源类型标注：**官方文档**＝项目官网/官方仓库文档；
**社区实测**＝社区项目、博客、第三方文档的实际做法；**推断**＝基于上述证据
对 MuseMesh 的工程判断，不是社区原话。查不到的明确写「查不到」，不编。

## 结论先行（四项）

1. **EasyTier 内嵌**：推荐「`go:embed` 内嵌官方 `easytier-core` 二进制、
   运行时释放到自有数据目录执行」。官方有 FFI/JNI 库层，但不随发行包
   单独分发、需自己用 Rust 工具链构建，且 Go 侧要走 cgo，破坏单文件
   纯 Go 分发；安装时下载则多一次联网依赖与版本漂移。内嵌二进制释放
   执行是社区成熟套路，坑在释放目录的可执行权限（noexec）和杀软误报，
   都有标准规避法。
2. **Go 自更新**：用 `creativeprojects/go-selfupdate`（GitHub Releases 源
   + SHA256/ECDSA 校验 + 失败回滚）或 `minio/selfupdate`（minisign
   验签）二选一；但库自带的回滚只覆盖「替换文件失败」，新版起不来
   的回滚必须自己做健康检查 + 保留上一版。
3. **凭据存储**：无口令无人值守时，本地随机密钥文件（0600）+ AES-GCM
   加密状态文件是社区共识的降级做法；它防的是「只拿到状态文件」的
   泄露，防不了同机同用户/root。OS keyring 在无桌面 Linux 云端基本
   不可用（依赖 D-Bus Secret Service），只能作有则用、无则降级的
   可选项，不能当主路线。
4. **常驻自启**：有 systemd 就用 systemd user service + linger；
   没有 systemd 时降级顺序为 cron `@reboot` + 周期看门狗 →
   supervisor/s6（需自己带）→ Muse 开工时自查拉起。容器/VM 无
   systemd 时没有「标准自启」，只有进程监督的共识降级。

---

## 1. EasyTier 内嵌方式

### 1.1 官方有没有库/FFI 可嵌入

**结论：有，但不是开箱即用的发行物。** 官方仓库内有
`easytier-contrib/easytier-ffi`（C ABI 共享库，cdylib）和
`easytier-contrib/easytier-android-jni`（JNI，建在 FFI 之上），核心
本身是 Rust crate（`easytier` 库 + `easytier-core`/`easytier-cli`
两个二进制）。FFI 层面向 C/C++/Go/C# 等非 Rust 宿主，Go 侧经 cgo
调用。但该共享库**不单独分发**，要自己 `cargo build --release
--package easytier-ffi` 构建；官方发行包给的是命令行程序包
（`easytier-core` 等四个可执行文件）。

- 来源：[DeepWiki 对官方仓库 easytier-ffi 的源码梳理](https://deepwiki.com/EasyTier/EasyTier/10.1-c-ffi-layer-(easytier-ffi))（社区实测/第三方源码梳理，非官方文档；其引用的源码路径在官方仓库内）
- 来源：[EasyTier 官方下载页](https://www.easytier.cn/en/guide/download.html)（官方文档：CLI 包含四个可执行文件，`easytier-core` 为核心程序；未提 FFI 库分发）
- 来源：[EasyTier 官方仓库](https://github.com/EasyTier/EasyTier)（官方文档：LGPL-3.0 许可；`cargo install` 方式）
- 安卓侧已有实证：本项目安卓 App 内嵌 EasyTier JNI 核心连通 PC
  GUI（见设计文档与项目记录），证明 JNI 路线在安卓成立；但桌面/
  Linux Go 宿主走 cgo 是另一套构建链，社区现成 Go 封装**查不到**
  成熟公开项目（本次检索未发现可直接依赖的 Go binding 仓库）。

**许可提示（推断）**：EasyTier 为 LGPL-3.0。静态链接库进单文件与
「释放独立二进制子进程执行」在 LGPL 下的义务不同；MuseMesh 只为
个人使用、公开仓库仅供自己接入，风险低，但若日后分发需单独核
许可。本文不下法律结论。

### 1.2 easytier-core 体积

**结论：官方未公布单文件体积，查不到官方数字。** 社区数据：
Linux x86_64 官方构建经 UPX 压缩后约 5–6 MB（未压缩约 15 MB 量级）；
Arch 官方仓库 `easytier-core` 2.6.4 包下载 7.0 MB、安装后 25.6 MB
（含 cli 等同包文件，非单文件）。

- 来源：[DeepWiki 构建流程梳理](https://deepwiki.com/cn1095/vnt-cf2/4.1-core-build-process)（社区实测：UPX 后 5–6 MB、压缩率 60–70% 的估算）
- 来源：[Arch Linux easytier-core 包页](https://archlinux.org/packages/extra/x86_64/easytier-core/)（社区实测/发行版官方包数据：7.0 MB / 25.6 MB）

对 MuseMesh 的含义（推断）：内嵌一个架构的 core，节点工具单文件
增大约 6–15 MB（取决于用官方 UPX 版还是自构建未压缩版），可接受；
多架构要么分架构发包，要么单包塞多份（体积翻倍），推荐按
GOOS/GOARCH 分发对应单文件，与自更新的命名规则天然契合（见第 2 节）。

### 1.3 no-tun 模式官方说法

**结论：官方明确支持，且正是为无 root 环境设计。** 要点：

- `--no-tun`：不建 TUN 设备，无需 root；节点可被虚拟 IP 访问
  （TCP/UDP/ICMP 均可）、可作子网代理，但**不能主动发起**访问
  其他节点。
- 主动访问靠两个官方功能：`--socks5 <port>`（SOCKS5 客户端经它
  访问虚拟网）或 `--port-forward <proto>://<本地地址>/<虚拟网地址>`
  （本地端口转发到虚拟网目标，tcp/udp 均可，可多条，可经管理 RPC
  动态增删）。MuseMesh 连 MB 一个固定目标，port-forward 写死
  `127.0.0.1:<本地口> -> 10.0.0.1:18080` 正是官方推荐用法。
- `--bind-device`：把连接 socket 绑到物理网卡避免路由问题。社区
  实测指出 no-tun 时应设 `bind_device=false`，否则可能因绑定未
  生效的虚拟 IP 失败（Windows 上报 WSAEADDRNOTAVAIL）；本项目
  既有经验（VM 经大阪加入需 `--bind-device false --disable-ipv6
  true`）与此一致。

- 来源：[EasyTier 官方 No TUN 文档](https://easytier.cn/en/guide/network/no-root.html)（官方文档）
- 来源：[EasyTier 官方完整配置项](https://easytier.cn/en/guide/network/configurations.html)（官方文档：`--no-tun`/`--socks5`/`--bind-device`/`--port-forward` 定义）
- 来源：[EasyTier 官方 Port Forward 文档](https://easytier.cn/en/guide/network/port-forward.html)（官方文档：格式、限制、动态修改）
- 来源：[EasyTier-PyO3 社区文档](https://docs.euora.cn/en/tutorials/easytier-pyo3/fundamentals/configuration/)（社区实测：`no_tun=true` 必须配 `bind_device=false`）

### 1.4 go:embed 释放执行：社区做法与坑

**结论：成熟套路，有现成先例。** Go 1.16 起 `//go:embed` 把二进制
编进程序，运行时写到临时/数据目录、chmod 0755 后 `exec`；社区有
完整示例，也有生产项目（如 getlantern/sysproxy 用 go:embed 内嵌
平台辅助二进制 + byteexec 释放执行）。好处是版本锁定、单文件分发、
被测版本即运行版本。

- 来源：[社区示例：Embedding Executables in Go](https://dathan.github.io/blog/posts/embed-executables-inside-go-programs/)（社区实测）
- 来源：[getlantern/sysproxy 二进制内嵌梳理](https://deepwiki.com/getlantern/sysproxy/5.2-binary-embedding)（社区实测/生产项目）

坑与规避（社区共识）：

1. **释放目录 noexec**：加固过的系统常把 `/tmp` 挂 `noexec`，
   释放到 `/tmp` 执行会 Permission denied。规避：释放到自有数据
   目录（如 `~/.local/share/<工具>/bin/`），不要默认用系统临时
   目录；或尊重 `TMPDIR` 指向可执行目录。
   - 来源：[社区：/tmp noexec 加固与踩坑](https://itsyndicate.org/blog/securing-tmp-on-a-linux-server/)（社区实测）
   - 来源：[社区：noexec 挂载选项与 breakage](https://www.systemshardening.com/articles/linux/filesystem-mount-options/)（社区实测）
2. **杀软/EDR 误报**：未签名静态 Go 二进制 + 内嵌载荷 + 运行时
   落盘执行，形似 dropper，启发式误报是已知现象；UPX 压缩进一
   步显著提高误报率（官方 easytier-core Linux 版恰是 UPX 压缩）。
   节点工具跑在 Linux 云端，Windows 杀软不在链路内，影响有限；
   但若日后出 Windows 版，需代码签名并避免再套一层 UPX。
   - 来源：[社区项目误报记录](https://github.com/letuhao/lore-weave/blob/HEAD/docs/SECURITY-FALSEPOSITIVE.md)（社区实测：未签名静态 Go 二进制启发式误报）
   - 来源：[Microsoft Q&A：UPX 与 Defender 误报](https://learn.microsoft.com/en-us/answers/questions/5916419/is-there-risk-to-using-binary-compression)（社区实测/厂商论坛）
3. **权限与完整性**（推断，社区通用做法）：释放文件 0755、目录
   0700；释放前校验内嵌字节的 SHA256 与编译期常量一致（防单
   文件被篡改后释放恶意 core）；子进程与父进程同用户运行，
   no-tun 不需提权；父进程负责子进程生命周期（退出时杀子进程、
   崩溃重启退避），避免孤儿 core 占虚拟 IP。
4. **签名**：Linux 无强制代码签名，靠自更新验签（第 2 节）保
   完整性；内嵌 core 的来源应在构建时锁定官方 release 并记录
   校验和，写进仓库。

### 1.5 三条路对比与推荐

| 路线 | 优点 | 缺点 |
|---|---|---|
| 内嵌二进制释放执行 | 单文件、版本锁定、离线可用、纯 Go 构建 | 体积 +6–15 MB；释放目录/noexec/误报坑（可规避） |
| 安装时下载 easytier-core | 单文件小；core 可独立升级 | 多一次联网与失败面；版本漂移；下载源可用性/校验要自己兜；云端出网受限时可能下不了 |
| 链接 FFI 库（cgo） | 无子进程、API 级控制 | 官方不分发库、要 Rust 工具链自构建；cgo 破坏纯 Go 交叉编译与单文件静态分发；LGPL 静态链接义务更重；社区无成熟 Go 封装 |

**推荐：内嵌二进制释放执行。** 与「通用单文件、一条命令部署、不
写死本机信息」的可复用原则最合；释放到自有数据目录、校验哈希、
父进程托管子进程。下载路线作降级（内嵌架构不匹配时按官方
release 下载并校验）；FFI 路线当前不值得，等官方正式分发库或
出现成熟 Go binding 再评估。

---

## 2. Go 单文件分发与自动更新

### 2.1 成熟做法

**结论：两条成熟路线，按校验方式选。**

- **`creativeprojects/go-selfupdate`**：面向 GitHub/Gitea/GitLab
  Releases，自动检测新版、按 OS/ARCH 选资产、下载替换自身，
  支持 SHA256 与 ECDSA 签名校验、单校验文件（checksums 汇总）、
  替换失败回滚；资产命名规则 `{cmd}_{goos}_{goarch}{.ext}`，
  与 goreleaser 产物天然契合。
  - 来源：[go-selfupdate 文档（pkg.go.dev）](https://pkg.go.dev/github.com/creativeprojects/go-selfupdate@v1.4.0)（官方文档/库作者文档）
  - 来源：[go-selfupdate update 子包文档](https://pkg.go.dev/github.com/creativeprojects/go-selfupdate@v1.3.0/update)（官方文档：Apply 的校验→写新文件→改名替换→失败改回流程）
- **`minio/selfupdate`**：更底层，只做「把给定字节流安全替换当前
  可执行文件」，支持校验和 + minisign 验签（`Verifier`），不负责
  查新版/下载。minisign 本身有成熟 Go 实现（`aead.dev/minisign`，
  Ed25519，公钥短、验签 API 简单）。
  - 来源：[minio/selfupdate 文档（pkg.go.dev）](https://pkg.go.dev/github.com/minio/selfupdate@v0.4.0)（官方文档/库作者文档）
  - 来源：[aead/minisign 仓库](https://github.com/aead/minisign)（官方文档/库作者文档）

**校验共识**：只验 SHA256 不够——校验文件与二进制同源下载时，
源被攻破则两者一起被换；必须叠加签名校验（公钥内嵌在程序里，
私钥离线保管），校验和只防传输损坏。

- 来源：[go-selfupdate update 子包文档](https://pkg.go.dev/github.com/creativeprojects/go-selfupdate@v1.3.0/update)（官方文档：明确写 checksum 应与 signature 组合）

**对 MuseMesh 的推荐（推断）**：仓库已在 GitHub，用
`creativeprojects/go-selfupdate` + ECDSA 签名校验（或自写
Validator 接 minisign）；发布走 GitHub Releases，资产按
`musemesh_linux_amd64` 式命名，附 checksums 文件且对 checksums
签名。更新源与首次部署同源，符合「随仓库走的标准件」。

### 2.2 更新失败回滚

**结论：分两层，库只管第一层。**

1. **替换层回滚（库自带）**：Apply 先校验、写 `.new`、旧文件改
   名 `.old`、新文件就位，任一步失败把 `.old` 改回；
   `RollbackError(err)` 可判定回滚本身是否失败（失败则需人工
   介入并如实汇报）。
   - 来源：[go-selfupdate update 子包文档](https://pkg.go.dev/github.com/creativeprojects/go-selfupdate@v1.3.0/update)（官方文档）
2. **运行层回滚（必须自己做）**：新版能替换成功但起不来/连不上
   MB，库无能为力。社区共识做法：更新前保留上一版二进制；
   新版启动后自检（身份可读、组网连通、向 MB 报到成功）；
   自检超时/失败则自动换回上一版并重启，且对该坏版本做冷却
   （一段时间内不再重试同一版本，防更新-回滚死循环），全程
   向 MB 汇报。
   - 来源：[社区产品自更新设计：健康检查失败自动回滚 + 冷却](https://docs.b3iq.org/operators/updates)（社区实测）
   - 来源：[社区 A/B 更新与健康检查回滚综述](http://robotlens.dev/learn/rollback-b-update-strategies/)（社区实测）

状态文件兼容（推断）：新版若迁移状态格式，旧版回滚后可能读不了；
状态格式只做向后兼容的增量变更，或更新前快照状态文件、回滚时
一并恢复。

---

## 3. Sidecar 身份持有与本地加密存凭据

### 3.1 社区共识

**结论：无口令无人值守时，「本地随机密钥文件 + AES-GCM 加密
状态文件」是标准降级做法，多家产品同构。** 典型形态：

- 首次生成 32 字节随机密钥存独立文件（0600，目录 0700）；
- 状态/凭据用 AES-256-GCM 加密落盘（随机 nonce 随密文存）；
- 原子写（临时文件 + rename），防中断损坏；
- 密钥文件权限过宽时拒绝启动；密钥与密文分开存放/备份。

- 来源：[社区项目 Godwit 无钥匙串降级设计](https://github.com/godwit-email/godwit)（社区实测：AES-256-GCM + 独立密钥文件 0600、权限过宽拒启、两文件同失才泄露）
- 来源：[Wayland 无头服务器凭据存储文档](https://docs.getwayland.com/how-to/manage-credentials/)（社区实测：32 字节随机密钥文件 0600 + HKDF + AES-256-GCM，明说弱于 OS 钥匙串）
- 来源：[Meta Project Aria 令牌存储文档](https://facebookresearch.github.io/projectaria_tools/gen2/ark/projectaria-login/token-storage)（官方文档：无 Secret Service 时 AES-256-GCM 加密文件降级、0600 原子写、威胁模型明示）

### 3.2 局限（必须如实写进设计）

- 密钥与密文同机同用户：拿到整个数据目录（备份、快照、同用户
  进程、root）即可解密。加密防的是「只泄露状态文件」和「明文
  误入日志/仓库/备份同步」，不是防本机失陷。
- 因此真正的防线在服务端：长期身份可吊销/轮换、窄作用域、
  异常告警——与设计文档既有边界一致。本地加密是卫生措施，
  不是安全边界本身。
- 密钥文件丢失 = 状态不可恢复，走重新邀请（设计文档已定），
  不要做密钥找回后门。

### 3.3 OS keyring 在无桌面 Linux 云端的可用性

**结论：基本不可用，不能当主路线。** Linux keyring 走 freedesktop
Secret Service（D-Bus），提供方是 GNOME Keyring/KWallet，依赖
桌面会话与解锁；无头服务器/容器/CI 通常无 D-Bus session、无
Secret Service 提供方，调用直接报错。Go 生态主流库
`zalando/go-keyring` 在 Linux 同样依赖 Secret Service D-Bus。

- 来源：[社区 keyring 选型实测（无头环境）](https://git.cheshirecube.cloud/sixfold-space/madtea/src/commit/1653f45fc87b28fd7827a2bb15a8f2da0252a68bad1f1c033df5ac6d0033c414/docs/research/keychain-evaluation.md)（社区实测：无头 Linux 无 session bus/无 Secret Service 的实际报错）
- 来源：[Project Aria 令牌存储文档](https://facebookresearch.github.io/projectaria_tools/gen2/ark/projectaria-login/token-storage)（官方文档：headless Linux 无 Secret Service 时降级加密文件）

**推荐（推断）**：主路线就是密钥文件 + AES-GCM（0600/0700、
原子写、权限过宽拒启）；可选探测 OS keyring，有则把本地密钥
存进去、无则静默降级，但不要为它增加部署依赖。systemd
`LoadCredential`/TPM 等更强方案依赖特定环境，违背通用单文件
原则，不作默认；查不到适用于任意云端 VM 的更强标准做法。

---

## 4. 常驻程序自启的通用标准方式

### 4.1 有 systemd：user service + linger（首选）

**结论：标准答案。** unit 放 `~/.config/systemd/user/`，
`Restart=on-failure`（或 always）+ `WantedBy=default.target`，
`systemctl --user enable --now`；关键一步是
`loginctl enable-linger <user>`——否则 user manager 随最后会话
退出而停、开机不自启；开 linger 后开机即起、无人登录也常驻。
为自己开 linger 在默认策略下不需 sudo。

- 来源：[社区：loginctl linger 详解](https://oriolrius.blog/en/2026/11/21/loginctl-systemd-lingering/)（社区实测）
- 来源：[社区：agent user service + linger 指南](https://everpod.ai/guides/systemd-user-service-linger-ai-agent)（社区实测：含为自己开 linger 无需 sudo、unit 示例）

适用条件：云端是完整 Linux VM 且 systemd 为 PID 1、当前用户可
用 `systemctl --user`。部署脚本应先探测（`systemctl --user
show-environment` 或查 `/run/systemd/system`），探测不到走降级。

### 4.2 cron @reboot：能起、不能守

**结论：只解决开机拉起，不解决崩溃重启/状态/日志。** `@reboot`
在 cron 守护进程启动后执行一次；无重启、无健康检查、日志靠
自己重定向、启动时序靠 sleep 猜。社区共识：常驻程序用 systemd，
`@reboot` 是简单场景的兜底。

- 来源：[社区：systemd vs cron @reboot 对比](https://www.kernelhost.com/en/blog/autostart-applications-on-linux)（社区实测）
- 来源：[Baeldung：崩溃/重启后保活方法综述](https://www.baeldung.com/linux/process-continuous-running-after-crash-reboot)（社区实测：shell 循环、@reboot、systemd、supervisord 四法对比）

降级增强（推断，社区常见组合）：`@reboot` 拉起 + 每分钟 cron
看门狗（查进程/健康口，不在则拉起，带单实例锁防重复）。这同时
覆盖崩溃重启，代价是分钟级恢复延迟。

### 4.3 supervisor / s6：容器内监督，非自启

**结论：supervisord、s6-overlay 是进程监督器，解决「容器内多
进程保活/信号/僵尸回收」，前提是它们自己被设为入口（PID 1 或
被自启机制拉起）；它们不解决「机器重启后谁拉起它们」。**

- 来源：[社区：容器多服务与进程管理器](https://www.howtogeek.com/devops/how-to-run-multiple-services-in-one-docker-container/)（社区实测：supervisord/s6-overlay 作 ENTRYPOINT 的用法与边界）
- 来源：[社区：tini/s6/supervisord 分工](https://sumguy.com/tini-vs-dumb-init-vs-docker-init/)（社区实测：tini 只转发信号收僵尸、不是监督器；多进程用 s6-overlay）

对 MuseMesh（推断）：节点工具是单个常驻程序且自带子进程托管
（easytier-core），不需要引入 supervisor/s6 增加配套；只有当
云端环境明确是「容器入口可控」时才考虑把节点工具本身设为
入口进程。

### 4.4 无 systemd 的降级共识

**结论：没有标准自启，只有分层降级，且必须如实说明降级到哪层。**

1. 有 cron：`@reboot` + 分钟看门狗（4.2）。
2. 无 cron/systemd、但容器/VM 入口可控：节点工具作入口进程，
   靠平台重启策略保活。
3. 什么都没有：Muse 每次开工自查节点工具、没起就拉起（设计
   文档风险节已预留此降级）；离线期间 MB 侧以心跳超时如实
   显示离线，不假装在线。

部署脚本应按 4.1 → 4.2 → 4.4.3 顺序探测并把实际采用的层级
写进状态汇报，避免「以为自启了其实没有」。

---

## 查不到 / 未核实清单

- EasyTier 官方公布的 `easytier-core` 单文件体积：查不到官方
  数字，本文用社区估算（1.2）。
- 成熟的 EasyTier Go binding（cgo 封装）公开项目：本次检索未
  发现（1.1）。
- Muse 云端电脑重启后实际可用的自启机制（systemd user 是否
  可用、linger 能否开、cron 是否存在）：属本机实测事项，社区
  查证替代不了，须在目标环境实测后回填本文与 ONBOARDING。
- LGPL-3.0 对内嵌分发的具体义务：未做法律核查，仅提示（1.1）。

## 出网代理（2026-12-14 真接入实测后查证）

- 官方 easytier-core 无出网代理客户端参数：`--socks5` 是让
  本机程序进虚拟网的服务端，`--proxy-networks` 导出子网
  （官方文档 easytier.cn 配置页 + 本地 core --help 实测）。
- 社区 fork EasyTier-HTTP 加了 `--http-proxy`（env
  ET_HTTP_PROXY）给企业内网用；不依赖 fork，避免锁死非官方
  构建。
- 落法：节点工具本体内置 CONNECT/SOCKS5 转发层，auto 探测
  直连失败自动回退，见 ONBOARDING「出网代理环境」。
