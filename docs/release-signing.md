# 自动更新发布清单与签名密钥

节点工具自动更新的发布侧规范：清单格式、签名方式、公钥钉扎与
轮换、发布签名密钥的生成/保管/导出/恢复（2026-12-14 定版）。

**与 MB 下发签名钥分离**（不共用）：下发钥在 MB 上常在线签名，
更新钥能签代码——共用等于 MB 被攻破即可给所有节点推恶意
更新。两把钥独立生成、独立钉扎（节点 `pinned.go`）、签名
字节带不同域前缀（`musemesh-pairing-v2-bundle` vs
`musemesh-update-manifest-v2`），互不能冒充。

## 发布清单格式（manifest）

一个 JSON 文件，按平台各一份（清单只指向一个二进制）：

```json
{
  "version": "v0.5.0",
  "url": "https://github.com/ASTACLE/MuseMesh/releases/download/v0.5.0/musemesh-v0.5.0-linux-amd64",
  "sha256": "<二进制文件 SHA256，小写 hex，64 字符>",
  "key_id": "<签名公钥指纹 sha256 前 8 字节 hex>",
  "issued_at": 1765684800,
  "signature": "<base64 ed25519 签名，见下>"
}
```

| 字段 | 含义 |
|---|---|
| `version` | 目标版本，与发布时 `version.txt` 一致（带 `v` 前缀）；节点只接受比当前版本新的，降级/重放拒绝 |
| `url` | 二进制下载地址；必须 https（http 只许回环，供本地测试） |
| `sha256` | 二进制 SHA256 小写 hex；下载后逐字节校验，不符丢弃 |
| `key_id` | 签名公钥指纹；节点只认钉扎/配置里有的 key_id |
| `issued_at` | 签发时间 unix 秒，进签名覆盖 |
| `signature` | ed25519 签名 base64，v2 签名字节 = `musemesh-update-manifest-v2\nversion\nsha256小写\nurl\nkey_id\nissued_at`（UTF-8，无尾随换行）。旧清单（无 key_id/issued_at，签 `version\nsha256\nurl`）节点仍兼容验签，新发布一律签 v2 |

未知字段节点忽略且不信任；要加字段先改签名覆盖范围再发，
不能靠未签名元数据做决定。清单文件随仓库发布在 `docs/manifests/`，命名 `manifest-<os>-<arch>.json`（如
`manifest-linux-amd64.json`、`manifest-windows-amd64.json`），
节点配置指向自己平台那份。将来若要一份清单多平台，再扩
assets 结构并同步改验签。

## 节点侧校验链（已实现，本地全链路实测过）

`updateLoop` 每 6 小时（启动时先查一次）走全链，任一步失败
都停在旧版并记日志，失败版本冷却（`update-state.json` 的
`cooled`）防升级/回滚死循环：

1. 拉清单（`update_manifest_url`，https 或回环 http）；
2. 用钉扎/配置的公钥验 ed25519 签名（key_id 必须在信任集
   内），版本须比当前新、未被冷却、未已应用，且不低于本机
   见过的最高已验签版本（`update-state.json`
   `highest_seen_version`，防旧签名清单重放降级）；
3. 下载二进制（上限 512 MiB），SHA256 与清单对账；
4. **替换前自检**：直接运行下载的二进制 `version`，必须能
   启动且自报版本与清单一致（错架构/损坏在此被拒，旧版
   原地不动）；
5. 替换：旧二进制改名 `<exe>.old` 留档，新二进制就位，
   进程退出由服务层（systemd/看门狗）拉起；
6. **首启自检**：新版守护启动先过健康门——配置合法、加密
   身份可读、运行版本与已应用版本一致；不过则回滚 `.old`、
   冷却坏版本、退出等服务层拉起旧版。过门才清待检标记。

注意第 5 步依赖服务层重启：没装自恢复两层时更新后进程
退出不会自己回来（见 docs/musemesh.md 自恢复一节）。

本地实测证据（2026-12-13，一次性测试密钥对，私钥用后销毁、
未进仓库/聊天/记录）：旧版 v0.1.0 真二进制经本地清单服务
升级到 v0.1.1（`update-check` 报签名更新可用→守护自动替换
退出→`.old` 为 v0.1.0→新版首启自检通过清标记）；篡改清单
版本后验签拒绝；签名合法但二进制损坏的 v0.1.2 被替换前
自检拒绝且冷却、旧版不动；首启健康门版本对账失败时回滚
到 `.old` 并冷却。单测覆盖验签/探针拒绝/URL 校验/版本
对账（`internal/musemesh/retry_update_test.go`）。

## 公钥钉扎与轮换

- 更新公钥钉入节点二进制（`internal/musemesh/pinned.go`
  `PinnedUpdatePubKey`），清单地址默认
  `https://raw.githubusercontent.com/ASTACLE/MuseMesh/main/docs/manifests/manifest-<os>-<arch>.json`（清单随仓库走，签名后提交 `docs/manifests/` 即可发布，不需要发布页上传凭据；二进制仍从清单里写的 GitHub Release 地址下载）
  （`update_manifest_url` 可改，填 `off` 关自动更新）。
  配置 `update_pubkey` 与钉扎钥并行信任（轮换重叠期两把都
  认）。公钥不是秘密，但必须从可信渠道对指纹，不能从清单
  服务器现拉——那等于没钉。
- 指纹：公钥 SHA256 前 8 字节 hex（即 `key_id`），MB
  `/local/v1/signing-keys` 与签名工具都打印，发布/配置时对账。
- 轮换：生成新钥对 → 新公钥随一版节点工具发布钉入（或先
  写进各节点配置 `update_pubkey`）→ 确认节点都认新钥后用
  新私钥签清单 → 旧私钥退役销毁。顺序反了节点验签失败
  拒绝更新（安全但停更）。

## 真密钥生成、保管、导出与恢复（定版）

生成：MB 首次启动自动生成更新钥对（与下发主/备钥一起），
私钥 AES-256-GCM 加密存 MB 数据目录（本机主钥 0600），公钥
经 `/local/v1/signing-keys` 查看并钉入节点发布。私钥明文
永不进聊天/仓库/日志，汇报只报公钥指纹。

保管与离线化（作者照此做一次）：

1. 在 MB 本地接口导出加密备份：
   `POST /local/v1/signing-keys {"action":"export","which":"update","passphrase":"<至少12字口令>"}`
   返回 `musemesh-key-export-v1` JSON（PBKDF2-HMAC-SHA256
   60 万轮 + AES-256-GCM，口令不随文件走）。把文件存进密码
   管理器（口令另存或用密码管理器生成）。下发主钥同理
   `which:"bundle"` 建议一并导出备份。
2. 导出确认后可把更新私钥移出 MB：
   `{"action":"remove-update-private"}` 只删私钥、保留公钥；
   此后 MB 不能再签清单，发布签名走离线工具（见下）。
   没导出就删 = 无法再签更新（节点停更不影响运行），
   接口与本文都明说，不假装可恢复。
3. 发布签名（离线）：先恢复私钥文件再签：
   ```sh
   go run tools/sign-manifest.go import -in musemesh-update-key.json -out /path/to/release.key
   go run tools/sign-manifest.go sign -key /path/to/release.key \
       -version vX.Y.Z -url <下载地址> -file <二进制> > manifest-<os>-<arch>.json
   ```
   口令经 stdin 或 `MUSEMESH_KEY_PASSPHRASE` 输入，不进 argv。
   签完清单提交到仓库 `docs/manifests/`（默认更新地址即指向此处）；私钥文件用后删除或回
   密码管理器。MB 内私钥还在时也可用
   `{"action":"sign-manifest","version":...,"url":...,"sha256":...}`
   本地签名（仅 /local/ 回环+大阪成员+会话令牌可达）。
4. 恢复到 MB：`{"action":"import","export":{...导出文件内容...},"passphrase":"..."}`
   ；更新钥导入必须与已钉公钥同 key_id，MB 拒绝静默换信任根。
   下发钥导入即成为当前签名主钥（灾难恢复路径）。
5. 工具侧同格式：`sign-manifest.go export/import` 与 MB 导出
   互通，MB 导出可在离线机恢复，反之亦然。

丢失：导出文件和 MB 内私钥都丢 = 无法再签新清单，节点停更；
按轮换流程生成新钥、钉入新版节点后恢复。泄露：立即停发
清单、按轮换换钥，检查各节点版本/`.old` 有无异常升级；
泄露期间签出的清单不可信，可疑版本手动回滚 `.old` 并
吊销该节点身份重接入。

## 真启用清单

1. MB 升级后首次启动生成钥，查 `/local/v1/signing-keys`
   记下下发主/备与更新钥指纹；
2. 公钥钉入节点工具发布（`pinned.go`），发布说明报指纹；
3. 本地签两份平台清单随 Release 发布；
4. 先在一台节点 `musemesh update-check` 验签通过，观察一次
   真实升级 + 首启自检（日志），确认无误再让其余节点跟；
5. 作者导出加密备份进密码管理器，决定是否把更新私钥移出 MB。
   更新范围以首次部署批准为准，新版若新增权限必须重新弹卡，
   不靠自动更新偷渡。
