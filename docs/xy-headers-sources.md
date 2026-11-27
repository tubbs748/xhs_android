# xy-* 请求头与 SSK 生命周期：Java 侧生成点全图

更新：2026-11-27。样本：小红书 9.54.0（artifacts/jadx_out），对照捕获 `artifacts/emu_out/api_probe/20261127_140249/homefeed-request.json`。除注明 native 外，全部为 Java 层静态证据（file:line 可查）。

## 总览

| 头 | 生成层 | 组装点 | shield 输入 |
|---|---|---|---|
| xy-common-params | Java | mud/e.java → jfc/a.java:37 | 是 |
| xy-business-params | Java | mud/l.java:152 | 是 |
| xy-scene | Java | mud/x.java:57 | 是 |
| xy-direction | **native (libxyass)** | 未知（加密串表） | 是 |
| xy-live-net-bandwidth | Java | mud/h.java:68 | 是 |
| xy-live-net-networktype | Java | mud/h.java:68 | 是 |
| xy-platform-info | **native**（值已知） | Shield 请求管线 | 是 |
| xy-last-request-err-code | Java | mud/l.java:108,156 | 否（不在 7 头集） |

七头进 shield 摘要的规则见 docs/shield-algorithm.md（字典序拼接，无分隔符）。

## 1. xy-common-params

- 拼装器 `jfc/a.java:37 b()`：`k=URLEncoder.encode(v)` 用 `&` 连接，去尾 `&`。值是 `Function0` 供给，**构造时求值**。
- 字段与供给源：`mud/e.java`（ApiArgumentsProviderImpl，类常量 = 字段名），集合构建在 `mud/e.java:1589`，共 **35 键**：
  `platform, versionName, channel, origin_channel, lang, deviceId, fid, project_id, app_id, build, sid, t, uis, identifier_flag, x_trace_page_current, tz, launch_id, teenager, cpu_name, device_model, gid, overseas_channel, folder_type, dlang, did, holder_ctry, active_ctry, data_ctry, auto_trans, mlanguage, SUE, device_level, cpu_abi, nqe_score, id_token`
  - 与捕获样本 35 字段逐一吻合（含奇怪的 `SUE`，为真实 wire 字段名）。
  - 容器是 `HashMap.hashMapOf`（mud/e.java:1589）→ wire 顺序是 HashMap 迭代序，非源码插入序；Python 侧按捕获序重放即可。
  - 隐私模式（`vl6.e.c.c() && iab.a…`，mud/e.java:178）会把大部分值置空串。
  - `t` = 秒级时间戳（offset 处理见 docs/api-homefeed-search-recon.md 时钟节）；`did`=设备 id；`SUE` 供给走 `spc.r.e()`/`o1.f286978a.e()` 等 lambda（mud/e.java 192-305 switch 表）。

## 2. xy-business-params

- `mud/l.java`（拦截器）：map 由 `mud/a0.java` 构建——当翻译偏好 feature 开启（`uc2.b…c() && TranslationPreferenceManager.preferredContentLanguageParameter() != null`）时含 `{preferred_content_language: <参数>}`；joinToString("&")（mud/l.java:64-99,152）。
- 空 map → **头被移除**（mud/l.java:101-102）。捕获值 `preferred_content_language=zh_cn` 即此路径。
- 附带逻辑：`xy-last-request-err-code`（按 path 记录的上次错误码，ConcurrentHashMap f311638f）+ `X-B3-TraceId`（无则自造：currentTimeMillis 与 nextLong 交织 nibble，p0b/a）+ `x-xray-traceid`（p0b/b 编码）。

## 3. xy-scene

- `mud/x.java:57`：`HashMap{point: <pointId>, fs: <mud/w 供给>}` → `k=URLEncode(v)&…` 去尾。
- `pointId = iwd.c.f260839e`（请求场景枚举；homefeed 样本 `point=601`，`fs=0`）。
- 已有该头则不覆盖（mud/x.java:33）；同时 `hwd.m` tracker 记录 setPointId（仅打点用）。

## 4. xy-direction（未完全还原）

- Java 全源 `grep "xy-direction"` 零命中；全部 `*.so` `strings` 亦无明文 → 头名与值都在 **libxyass 加密串表**里，于 `Native.intercept` 内添加。
- 已观察值：homefeed 两个会话样本均 `14`（shield-algorithm.md 字段表 2947 偏移）。
- 待办：a) Frida 在 Native.intercept 前后对比 + 跨页面（search/note/user）采集 direction 取值分布；b) 或 libxyass IDA 解串表（13339 实例）。**当前 Python 重放对 homefeed 固定 "14" 已验证可行**；换接口前必须先确认其取值是否随场景变化。

## 5. xy-live-net-bandwidth / xy-live-net-networktype

- `mud/h.java:68`：数据源 `RedNQEUtils.getUnlockNQEResult()`（com/xingin/rednqe/RedNQEUtils.java）。
  - bandwidth：double，NaN/∞ → `"0"`，否则 `BigDecimal.toPlainString()`（样本 `4625092.0` ≈ 4.6 MB/s 实测带宽）。
  - networktype：NQE 分级字符串（样本 `MiddleSpeed-LowLatency-LowLoss-HighStable`；另一捕获 `LowSpeed-MiddleLatency-LowLoss-MiddleStable`）。
- 只对**服务端下发的 path 集合**（`com/xingin/xhs/net/entities.b` 配置，`a().c()`）生效；前缀可配置默认 `"xy-live-net-"`（mud/h.java:66）。

## 6. xy-platform-info

- 调用 `Native.intercept` 后出现的头（native 加），值结构简单且与设备绑定：
  `platform=android&build=<buildcode>&deviceId=<did>`（样本 build=9540805）。

## 7. Java Account SSK 路径与当前 main_hmac 的区别

以下是本地 JADX 构建的 Java Account SSK 调用链，不能视为当前设备 `s.xml/main_hmac` 的来源。当前 libxyass 的写入者已确认为 `Native.intercept → 0x73d74`：HTTP 406 携带 `xy-ter-str` 时，将响应头原样写入 `s/main_hmac` 并 commit，详见 [写入路径及验证](shield-initialization.md#main_hmac-的写入者与网络来源)。

Java 静态路径：

```text
登录/注册请求
  └─ AccountSskManager (fs/d.java:171) → AccountSskClient.createRequest(ctx,"main")
       └─ 临时 X25519 密钥对（clamp 后 32B 私钥），client_public_key_base64 附进登录参数 (fs/d.java:135)
登录响应 LoginResponse
  └─ B = sid，f59466z = ssk（加密；wire 注解 @q(name="ssk")，LoginResponse.java:329）
       └─ fs/i.java doOnNext → fs/d.g(pub,ssk,sid,scene) → AccountSskClient.acceptResponseAndStore
            └─ X25519KeyExchange.decryptSsk：
                 shared = X25519(临时私钥, SERVER_PUBLIC_KEY)      ← 硬编码！X25519KeyExchange.java:13
                 SERVER_PUBLIC_KEY = 2abd22ca0b02bb78a760935708be24e09bb369843669f235c5bc1cec11fab26f
                 zdc/b.a：AES-256-GCM，nonce = enc[0:12]，tag 128，key = shared 原始 32B（无 KDF）
                 明文 = 32B SSK
            └─ Shield.j(token,"main",sid,ssk)：
                 prefs 键 "{token}_sid_ssk_v3"（与当前 s.xml/main_hmac 不同）
                 + Native.updateCachedSsk(sid, ssk) 喂给 libxyass (Shield.java:276-280)
失败/登出：fs/d.c → deleteStoredSsk("main") 清缓存（fs/d.java:85）
```

要点：
1. **SSK 不是独立端点协商的**——搭 login/register 请求顺风车（`vr/b0.java` 5 处 login、`vr/h.java:154` register；scene 标 "login"/"register"）。
2. **解密完全可离线复现**：只要有（临时私钥 + 响应里的 ssk 字段），任何一方都能解出 SSK——服务端静态公钥是客户端硬编码常量。
3. 这条 Java Account SSK 路径绑定 sid；不能据此推断当前 `s.xml/main_hmac` 依赖登录或随登录轮换。
4. 该静态链不足以宣称当前 shield 的初始化生命周期已完整复现。已验证的 `main_hmac` 写回由 406 响应头触发；首次初始化回退和服务端选择记录 mode 的规则仍待确认。
5. 存储模式：DEFAULT=SharedPreferences(zdc.a)；CUSTOM=zdc.c provider（Shield.a）。遗留旧格式 `{token}_ssk`（Shield.b，v3 之前的单值）会迁移/清除。

## 8. 未决

1. xy-direction 取值分布与语义（native，见 §4 待办）。
2. `SUE` 字段的语义（有值样本即可对照；供给函数 spc.r.e/o1.f286978a.e 未展开）。
3. NQE tier 字符串的生成规则（bandwidth/networktype 何时重算）。
4. login 接口本身的完整参数（方向 1 匿名注册若走通，顺带覆盖游客/匿名登录是否有 ssk 下发）。
