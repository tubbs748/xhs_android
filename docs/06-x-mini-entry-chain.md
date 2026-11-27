# 06 · x-mini 参数入口链（Frida 实测确认）

日期：2026-11-26 · 环境：Pixel 4 / XHS 9.54.0 (9540805) / frida-server 16.6.5 @127.0.0.1:47291
harness：`harness/xmini_entry.js` + `harness/xmini_entry.py`（attach 模式，send() 批量通道）
数据：`harness/logs/xmini_entry_20261126_103544.jsonl`（40s，46 次签名 / 43 次业务请求）

## 1. 结论：业务请求 x-mini 四件套的唯一生成入口

```
业务 OkHttp 请求 (edith/rec/fe/live-room/as …)
  │
  ▼
had.p  ← classes13.dex，日志 tag "TinyInterceptor"， implements jec.i
  intercept(chain)
    ├─ predicate 检查（f236660d，可跳过）
    ├─ cacheSignMap = TinyTokenHelper.getCacheSignMap()   ← 实测恒 null，无缓存签名路径
    └─ a(chain, request, cacheSignMap)                     [had/p.java:60]
        ├─ 先注入 x-legacy-did / x-legacy-fid / x-legacy-sid
        ├─ Buffer 读 request body
        ├─ rjc.f.i(method, url, body[])                    [had/p.java:81]
        │   └─ URL 解析 → host/path/query（空 path 补 "/"，异或混淆）
        │       k3.b(98859282, method, host, path, query, body)
        │         └─ com.xingin.tiny.internal.t.a(int, Object...)  ← native (libtiny.so)
        │             命令 0x5E47912 → wasm 模块计算
        │   ← HashMap{ x-mini-gid, x-mini-s1, x-mini-sig, x-mini-mua }
        └─ builder.header(k, v) 逐个覆盖注入               [had/p.java:83-85]
  │
  ▼
XhsHttpInterceptor (classes10.dex, token="main")
  └─ Native.intercept(chain, cPtr)  ← libxyass.so，只加 shield / xy-common-params /
     xy-platform-info 等，不碰 x-mini（JNI_OnLoad 动态注册，静态无 intercept 导出）
```

## 2. 运行时证据（103544.jsonl）

| 断言 | 证据 |
|---|---|
| had.p 是 x-mini 注入点 | `had_p_in` 38/38 **无** x-mini 头；`xhi_in`（libxyass 入口）41/43 **已有**四件套 |
| 实时签名非缓存 | `had_p_a` cacheSignMap 全部 null |
| rjc.f.i 调用方 | Java 栈：`rjc.f.i → had.p.a → had.p.intercept → RealInterceptorChain.proceed` |
| 0x5E47912 参数 | t.a args 实测 `[method, host, path, query, body[]]`（如 `[POST, edith.xiaohongshu.com, /api/sns/v1/note/detailfeed/preload, "", byte[1770]]`） |
| 全 host 覆盖 | 本窗口签名 host：edith×35 / as×8 / rec×2 / fe×1；GET body=0、POST body 全量进签名 |
| 双 XhsHttpInterceptor 实例 | `nat_initialize(token="main")` 出现 2 次（两个 client 各一） |

## 3. 签名输出结构实测（算法还原的对拍基准）

- **x-mini-gid**：本窗口为 56-hex、跨请求不变（`7f4ebbd0356e…c7`）。已确认来自 register 响应 `data.g`，以 `x8[包名]` 缓存并在签名时复制；不能据此断言进程内永不更新或每次启动必然变化。来源、MMKV 后端和原生离线验证见 [x-mini-gid 来源分析](x-mini-gid-source.md)。
- **x-mini-mua**：`Base64URL(元数据JSON).Base64URL(AES-CBC(PKCS#7(zlib(采集JSON)))).`，两段均去 padding、保留末尾点号。`k` 是 X25519 客户端公钥，`s` 是初始化时生成的 64 字节随机值，`u` 来自 profile 的 `data.u` 与 `uniform_id` 缓存。完整算法及实现见 [mua 分层还原](x-mini-mua-layers.md)。
  - `c`：跨 host 单调递增（实测 25→70，70 次签名无跳变/重置）
  - `k`：两次运行窗口不同（run3=afcaaf84…、run5=6bc80f8a…）；初始化重新抽取私钥、计算 X25519 公钥及共享值。共享值前后各 16 字节用作 AES key/IV，不是每条请求重新生成。
- **x-mini-s1**：标准 Base64 编码的 62 字节包，外层 `00 + uint32LE(counter)` 共 5 字节；内层 `01 + AES-128-CBC 密文48字节 + 明文CRC32大端4字节 + 内层CRC32大端4字节` 共 57 字节。counter 与 mua.c 同源。完整输入、SHA-256、四种摘要变换及封包已还原，见 [x-mini-s1 分层分析](x-mini-s1-layers.md)。
- **x-mini-sig**：64-hex（SHA-256 族），同 URL 不同时刻不同 → 输入含时间/计数器

## 4. 附带确认

- **0xA2321F58 native→Java HTTP 执行器**：`y1.a(z92, z100, url, contentType, body[], extraHdrs)` 实测发起
  as.xiaohongshu.com `/api/v1/{dvf/gch, register, profile, prb}/android`（732B/1835B/27.5KB/9.5KB），
  其内部 client 为 `new OkHttpClient.Builder().dns(d8).build()`；`d8` 是 DNS 实现，**不是拦截器**。
  `y1.a` 直接调用 `rjc.f.i` 添加签名，并不因此进入上面的业务 `XhsHttpInterceptor → libxyass` 链。
  register 的专用客户端与动态证据见 [gid 请求与 shield](x-mini-gid-layers.md#register-是否使用-libxyass-的-shield)
- **docs/02 §7.4-6 头号候选命中**：`GET cgljdhvyzxm.xhscdn.com/c/aa9175f5….enc` 经 y1.a(z2=true) 下载，
  同一签名链路覆盖。后续原始响应/解密/加载捕获已确认该 `.enc` 为 281 B Lua 默认探针，非 WASM；详见 docs/03 §6.6
- libxyass.so 仅导出 `JNI_OnLoad`，`intercept/initialize*` 为 RegisterNatives 动态注册
  （进程内基址 0x6e4ad40000，后续 native 断点需先 hook JNI_OnLoad 抓注册表）
- 业务 x-mini 与 libxyass 无关（§2 表第一行），docs/01 §118 "libxyass=x-mini 实现库" 归类修正：
  libxyass 管 shield 头，x-mini 归 libtiny

## 5. 操作坑（本次实测）

- 主进程在 frida 里叫应用标签 `小红书`，`get_process("com.xingin.xhs")` 查不到 → 用 `adb shell pidof`
- frida-server 经多轮 attach/detach 后 attach 超时 "sync up with agent"（app 无 msaoaidsec，
  maps 零命中仍超时）→ **重启 frida-server 即恢复**，已两次复现
- Frida 对 `byte[]` 参数：顶层参数可下标循环读；`Object[]`（varargs）内层 byte[] 句柄必须走
  `Array.getLength + System.arraycopy → Java.array('byte', filledArray)`（稀疏 `new Array(n)` 会
  "missing argument"）
- Map 接口类型返回值 `.toString()` 出 "[object Object]" → 用 `String.valueOf(obj)`
