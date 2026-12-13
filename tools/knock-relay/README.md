# MuseMesh knock relay（大阪敲门转发端点）

## 为什么需要

新 Muse（云端电脑）还没加入 EasyTier 的 Link 内网，连不到小文电脑上的
MuseBridge（MB，`10.0.0.1:18080`），没法敲门配对。这个小服务跑在一台
**已经在 Link 里、且有公网 HTTPS 入口**的机器上（当前是大阪服务器），
只转发一种请求：

```
POST https://<公网域名>:8443/musemesh-knock/api/v2/pairing/exchange
  -> 本机 Caddy 反代 -> knock_relay.py（127.0.0.1:18082）
  -> 经本机 SOCKS5 127.0.0.1:11081（no-tun EasyTier 成员）拨号
  -> POST http://10.0.0.1:18080/api/v2/pairing/exchange（MB）
```

新 Muse 先经这个端点敲门（邀请码 + 配对密文），MB 那边小文批准后
发组网配置，之后就走内网直连，不再需要这个端点。

## 安全边界

- 只接受 `POST /musemesh-knock/api/v2/pairing/exchange`，其余路径/方法
  一律空体 404，不暴露内部信息；没有健康检查等额外公开路径。
- 转发目标（`10.0.0.1:18080`）与 SOCKS5 地址写死在源码常量里，
  运行时不可配置，不能被当成开放代理/SSRF 跳板。
- 本服务不持有任何秘密：邀请码与配对密文原样透传；日志只记
  时间/状态码/耗时，不记请求体、响应体、邀请码、客户端 IP。
- 请求体上限 64 KiB（超限 413）；响应体上限 256 KiB。
- 限流：单 IP 突发 8 次、持续 6 次/分钟；全局突发 30 次、
  持续 30 次/分钟；单 IP 并发 2、全局并发 16（敲门请求会阻塞等
  小文批准，必须限并发防堵死）；超限 429 + `Retry-After: 10`。
- 上游超时 120 秒，盖过 MB 的阻塞窗口：MB 先回 408，客户端按
  408 重试语义再敲；状态码与响应体原样透传。上游连不上回空体
  502、超时回空体 504，不泄露细节。
- 只听回环 `127.0.0.1:18082`，HTTPS 由前面的 Caddy 终止；
  systemd 单元用 `DynamicUser` + 一组沙箱选项运行。

## 怎么部署（换一台机器照此跑）

前置：目标机已用 no-tun 方式加入 Link 并在本机开 SOCKS5
（默认 `127.0.0.1:11081`，且能经它访问 `10.0.0.1:18080`）；
已有 Caddy（或等价 HTTPS 反代）在公网端口终止 TLS。

1. 装文件（Python 3 标准库即可，无第三方依赖）：

   ```bash
   sudo install -d /opt/musemesh-knock-relay
   sudo install -m 644 knock_relay.py /opt/musemesh-knock-relay/
   sudo install -m 644 musemesh-knock-relay.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now musemesh-knock-relay
   ```

   若 SOCKS5 端口或 MB 的 Link 地址不同，改 `knock_relay.py` 顶部
   常量后重新部署（故意不做运行时配置）。

2. Caddy 加一条路由（放在站点块内、兜底路由之前；先备份原配置）：

   ```caddyfile
   handle /musemesh-knock/* {
       reverse_proxy 127.0.0.1:18082
   }
   ```

   然后 `caddy validate` + reload（不要重启同机其他服务）。

3. 验证：

   ```bash
   curl -i https://<域名>:8443/musemesh-knock/            # 期望 404 空体
   curl -i -X POST https://<域名>:8443/musemesh-knock/api/v2/pairing/exchange \
       -H 'Content-Type: application/json' -d '{}'          # 期望 MB 的统一拒绝
   python3 test_knock_relay.py                              # 本地假上游全测
   ```

## 不用时降级成什么样

- 停掉本服务或删掉 Caddy 的 `/musemesh-knock/*` 路由，公网敲门入口
  即消失；已入网的 Muse 走 Link 内网直连 MB，不受任何影响。
- 没有这个端点时，新 Muse 只能走手动兜底（小文手动给组网配置入网
  后再配对），功能降级但不丢数据——本服务无状态、不存任何东西。

## 回滚

1. 从 Caddy 配置删掉 `/musemesh-knock/*` 路由块（或恢复部署前备份），
   validate 后 reload。
2. `sudo systemctl disable --now musemesh-knock-relay`。
3. 可选：删 `/opt/musemesh-knock-relay/` 与 unit 文件。
   同机其他服务（节点、文件分享等）全程不受影响。
