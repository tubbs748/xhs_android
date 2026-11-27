# homefeed / search 接口测试与签名输入审计

更新：2026-11-27。测试入口为 [api_probe.py](../artifacts/harness/api_probe.py)，离线回归为 [test_api_probe.py](../artifacts/harness/test_api_probe.py)。

当前结论：**已用最新真实请求闭合 406 对照，并用 Python 重算得到 HTTP 200、code=0、success=true、8 条推荐数据。** 主要遗漏是 shield 输入中的 `xy-direction=14`，同时旧抓包位置位于 Native.intercept 入口，错误地把尚未加 shield 的请求当作线上最终请求。底层签名原语无需更改，字段拆分、请求拼装和抓包边界已修正。

纯 Python 新会话入口现已完成：[homefeed-python.md](homefeed-python.md)。它不复用捕获的 mua 或签名，重新生成 query、mua、sig/s1/shield，经标准库 HTTP/1.1 返回 200 和 8 条推荐；设备采集明文、注册缓存与 s.xml 是显式外部输入。


## 当前真实请求与单变量对照

观察现有 Pixel 4 / arm64 App，hook 仅记录 homefeed，刷新动作触发请求。实际加载 `libxyass.so` 和 `libcronet.114.0.5735.38.so`。当前基准为 [current_homefeed_hash_20261127](../artifacts/emu_out/api_probe/current_homefeed_hash_20261127/)，使用 [capture_homefeed.js](../artifacts/harness/capture_homefeed.js) 与 [run_homefeed_capture.py](../artifacts/harness/run_homefeed_capture.py)。

| 对照 | 唯一变化 / 输入来源 | 结果 |
|---|---|---|
| App 正常请求 | Native.intercept 返回的最终请求；协议枚举 quic；mua.c=s1.c=57 | 200，8 条推荐 |
| Python HTTP/1.1 原样请求 | 原 URL、原最终请求头，换成标准库 http.client | 200，推荐数据非空 |
| 漏签方向字段 | 与上一行保持相同请求，仅替换 shield：摘要中漏掉 `xy-direction=14`，实际 HTTP 头仍保留它 | **406，35 字节空数据** |
| Python 完整重算 | 保留最新原始 query/mua/gid；更新 common t、s1 时间；从 s.xml 解包 key；正确拼装后重算 shield | **200，code=0，success=true，8 条推荐** |

原样请求和漏签对照分别见 `replay-http1-meta.json` / `without-direction-meta.json`。完整重算请求及响应见 [20261127_140249](../artifacts/emu_out/api_probe/20261127_140249/)。这说明当前样本的 406 可以由错误 shield 输入直接复现，并不要求修改 SHA/AES 原语，也不要求专有传输协议。它不意味着所有历史 406 都只有一个原因。

Native `libxyass+0x86b98` 的四次 update 长度为 `64,64,2944,16`，分别提供 HMAC pad 和消息/inner digest 证据。2944 字节原始消息保存为 `shield-message.bin`。同线程读取的 mua key/IV 可解出 **96 字段采集 JSON**，再次压缩加密与原 mua 密文完整相同，保存为 `mua-payload.json`。最新 gid、uniform_id、query 中的 known_signal 均取自同一请求，不拼接不同会话样本。

离线复核入口为 [analyze_homefeed_capture.py](../artifacts/harness/analyze_homefeed_capture.py)，报告 [analysis.json](../artifacts/emu_out/api_probe/current_homefeed_hash_20261127/analysis.json) 中 sig/s1、native key 与 ipad/opad、完整签名消息、最终 shield 和 mua 密文回环全部通过：

```sh
python3 artifacts/harness/analyze_homefeed_capture.py \
  --capture artifacts/emu_out/api_probe/current_homefeed_hash_20261127 \
  --prefs artifacts/emu_out/api_probe/current_homefeed_cronet_20261127/s.xml
```

关键边界为：

```text
…xy-common-params 的末尾 + "14" + "4625092.0" + networktype + platform + scene
                         方向     实际带宽
```

此前 3091 字节 trace 的 `141514640.0` 也应拆成 `14` 与 `1514640.0`。当时直接拼接整段 fixture 仍可通过，所以没有暴露字段边界错误；现在已同时修正 [字段 fixture](../algorithm/tests/fixtures/shield/message-parts.json) 和调用方，并增加独立运行时消息回归。

另一个错误证据是“App 不带 shield 也成功”：旧 hook 在 `Native.intercept` **调用前**记录头。当前同一请求调用后增加了 shield、xy-platform-info 及传输扩展字段。入口样本不能证明服务端收到的是无 shield 请求。

## libxyass 与网络协议栈

当前 homefeed 链路使用**公开网络协议加小红书应用层/传输实现扩展**，并没有发现必须使用的私有线上封包协议：

```text
业务请求与采集数据
  → libtiny 的 x-mini 处理
  → libxyass / Native.intercept 的 shield
  → OkHttp 拦截器与 Cronet 适配层
  → libcronet.114.0.5735.38.so
  → QUIC 路径（当前 App 成功样本）或标准 HTTPS/HTTP/1.1（Python 成功对照）
```

- `libxyass` 在这条链路上承担签名与 JNI 拦截。ELF DT_NEEDED 仅有 liblog/libm/libdl/libc，未见 socket/connect/send/recv/SSL/curl 动态导入；该结果支持当前职责划分，但不是对所有 dlsym/间接路径的完整排除。
- [`cn6/a.java`](../artifacts/jadx_out/sources/cn6/a.java) 的调用链保留 OkHttp interceptors，最后接入 [`cn6/c.java`](../artifacts/jadx_out/sources/cn6/c.java) 的 Cronet 请求适配器；不是标准 OkHttp CallServerInterceptor 负责最终发送。
- [`CronetLibraryLoader.java`](../artifacts/jadx_out/sources/org/chromium/net/impl/CronetLibraryLoader.java) 加载 114.0.5735.38，运行时模块列表与之对应。
- [`cn6/m.java`](../artifacts/jadx_out/sources/cn6/m.java) 把原始 negotiated protocol 中含 quic 或 h3 的值都映射为 OkHttp `Protocol.QUIC`。当前返回值确实是 quic，但不能凭此区分 IETF HTTP/3 与旧 QUIC 的具体协商版本。
- 小红书定制包括 XHS 事件回调、自定义 IP 列表、DNS 隔离和故障切换等。`X-XHS-Ext-*` 名称说明有扩展配置，**不能仅凭名字认定每个字段都会原样上网或属于私有传输协议**。
- x-mini、shield、gid 与采集数据是应用层私有规则；HTTP/TLS/QUIC 是另一层。更换成 Chrome 指纹不等于满足这些应用层校验。

Cronet 本身是 Chromium 网络栈，支持 HTTP、HTTP/2、HTTP/3 over QUIC；官方也提供 OkHttp 接入方式：[Android Cronet 文档](https://developer.android.google.cn/develop/connectivity/cronet?hl=en)、[与其他网络库集成](https://developer.android.com/develop/connectivity/cronet/integration?hl=en)。当前 HTTP/1.1 的成功对照尤其说明：**这条 homefeed 请求不强制要求 Cronet/QUIC。**

## 已验证的重算入口

```sh
python3 artifacts/harness/api_probe.py send \
  --template artifacts/emu_out/api_probe/current_homefeed_hash_20261127/request.json \
  --prefs artifacts/emu_out/api_probe/current_homefeed_cronet_20261127/s.xml \
  --device-clock --time-offset-ms 914087
```

`--template` 保留原始 query、采集内容和完整 mua，不重新生成随机 known_signal，也不会把现有 mua 的 counter 单独递增。它从 s.xml 重新计算 shield，不照抄模板中的 shield；sig/s1 也重新生成。`build` 对应无网络构造。

`--device-clock` 读取手机 `date +%s%3N`，使 timestamp 与手机记录的 time_offset 属于同一个时钟域。当前电脑本来就比手机快约 914 秒，若直接使用电脑时间再加手机偏移，会重复校时。脱离手机执行时，应提供 `--timestamp-ms` 或选择与本机时钟匹配的偏移；示例偏移不是固定算法常量。模板和 s.xml 是会过期的设备/会话输入，200 的验证范围是当前样本，不等于可永久复用。

## 确认的错误及修正

| 项目 | 原脚本 | 修正 |
|---|---|---|
| mua / s1 计数器 | 复用 mua 的 `c=3`，但 s1 固定 `4`；fresh mua 为 `1`，s1 仍为 `4` | 复用时读取 `mua.c`；新编码时共用同一个显式 counter，不给 s1 单独加一 |
| uniform_id | RECON3 常量为 41 字符，比捕获的 `mua.u` 多一个前导零 | 改为捕获的 40 字符值，并检查身份中的 uniform_id 与 mua.u 一致 |
| 时间 | 两次读时钟，公共参数 t 与 s1 都用本地秒；shield 偏移固定为零 | 一次读取毫秒时钟；s1 用本地秒，公共参数 t 用 `(wall_ms + offset_ms) // 1000`；shield 分别保存原始 wall_ms 与 offset_ms |
| shield 初始化 | `--shield` 未传 key 就静默取测试夹具 key；未接入 s.xml | 显式提供 `--prefs s.xml` 或 `--ssk-hex`，并提供 `--time-offset-ms`；不再隐式取夹具 key |
| fresh mua 内容 | 新建会话加 `{"detail":"api_probe"}` 占位 JSON | 要求提供实际采集的未压缩 JSON 字节和 counter；同一次 CLI 的多个请求共用 Session，counter 顺序增加 |
| Cookie | 保存到 JSON 顶层，发送却从 host 子对象读取，因此实际不回传 | 保存与读取均按 host；支持空值 / Max-Age=0 删除。仍是简单的 host 级测试缓存，不是完整浏览器 CookieJar |
| 返回值 | 406 响应体含 success=true 容易被当作成功；CLI 仍退出 0 | 以 HTTP 状态记录 http_ok，非 2xx 退出非零；2xx 本身仍不代表业务数据有效 |
| 响应证据 | JSON 元数据序列化后截断到 4000 字符 | 完整保存，避免生成非法 JSON |

计数器的证据见 [x-mini-s1 分层分析](x-mini-s1-layers.md) 和 [x-mini-mua 分层分析](x-mini-mua-layers.md)：s1 外层的偏移 `[1:5]` 是 **LE uint32**，也追加在 SHA-256 输入尾部，与同一请求的 `mua.c` 相等。它不是 BE，也不是“当前 mua 的下一个值”。

时间样本 [live_homefeed_req.txt](../artifacts/emu_out/api_probe/live_session/live_homefeed_req.txt) 中，s1 记录本地秒 `1795745931`，公共参数 `t=1795746845`，差值为 914 秒。精确到毫秒的 `914100` 来自已有 shield 初始化/trace 证据，不能从两个秒级时间反推。这个偏移是捕获会话的值，不能长期当作所有设备的常量。

`main_hmac` 的实际初始化链已经还原，见 [shield-initialization.md](shield-initialization.md)。本次接入的是当前分析构建的 mode 4 路径，不再把其他 Java 构建的 AccountSskClient / updateCachedSsk 推断当作当前密钥来源。

## 旧请求与第一轮修正记录

完整审计结果：[homefeed-signing-audit.json](../artifacts/emu_out/api_probe/homefeed-signing-audit.json)。审计按保存的原始 query 字节计算，不解析后重编码；s1 使用密文解出的实际排列和时间重算，因此不依赖猜测 libc 随机数播种时机。

| 样本目录 / 文件 | mua.c | s1.c | sig 完整复算 | s1 完整复算 | 计数器一致 |
|---|---:|---:|---|---|---|
| 20261127_101824 | 3 | 4 | 是 | 是 | 否 |
| 20261127_101911 | 3 | 4 | 是 | 是 | 否 |
| 20261127_102517 | 3 | 4 | 是 | 是 | 否 |
| 20261127_102559，fresh mua | 1 | 4 | 是 | 是 | 否 |
| 20261127_102636，带 shield | 3 | 4 | 是 | 是 | 否 |
| live_homefeed_req.txt，真实 App 捕获 | 54 | 54 | 是 | 是 | 是 |
| 20261127_111735，修正后联网对照 | 3 | 3 | 是 | 是 | 是 |

“s1 完整复算一致”说明它确实是给定错误 counter 的合法算法输出，**不能豁免与 mua 的 counter 不一致**。这些样本支持修正调用方，不支持去改 MATRIX、SHA-256、AES 或 CRC 算法。

第一轮修正（当时尚未发现漏签 xy-direction）显式读取设备快照 `artifacts/emu_out/xyass/init/s.xml`，使用偏移 914100 ms，复用 RECON3 mua，发送一次 homefeed。结果为 **HTTP 406，35 字节 `{"code":0,"success":true,"data":{}}`**。请求和响应保存在 [20261127_111735](../artifacts/emu_out/api_probe/20261127_111735/)。CLI 正确退出 1。

这次对照仍然使用旧 mua / gid、构造的 known_signal 和冷启动查询值。修正其数学一致性不会自动把它们变成当前 App 采集与会话状态。后续当前请求对照已证明漏签 xy-direction 可直接触发 406，并已得到 Python 重算的 200；这段保留为第一轮未闭合记录，不能继续引用为当前状态。

## 使用方法

离线审计旧请求，发现计数器不一致时退出 1：

```sh
python3 artifacts/harness/api_probe.py audit \
  --request artifacts/emu_out/api_probe/20261127_102636/homefeed-request.json
```

离线核对真实 App 捕获，当前样本退出 0：

```sh
python3 artifacts/harness/api_probe.py audit \
  --request artifacts/emu_out/api_probe/live_session/live_homefeed_req.txt
```

构造含 shield 的请求，**不联网**；以下路径和偏移仅对应已保存样本：

```sh
python3 artifacts/harness/api_probe.py build --which homefeed \
  --prefs artifacts/emu_out/xyass/init/s.xml --device-clock --time-offset-ms 914100
```

`send` 是显式联网入口。发送前会重新审计 sig/s1、counter，以及 common 中 gid/deviceId/sid 与对应请求头的一致性。审计不会验证服务端会话新鲜度，也不会在没有密钥的情况下声称 shield 已验证。

`--identity-file` 可读取完整身份 JSON，字段为 `device_uuid, fid, sid, did32, gid, uniform_id, mua, launch_id`，不与旧 RECON3 字段隐式合并。`--fresh-mua` 要求 `--mua-payload` 和 `--counter`；`--mua-stats` 可提供元数据 t 快照。未压缩 payload 按原始字节编码，避免重新序列化改变浮点格式。新建密码会话本身不保证服务端认可设备采集内容。

离线验证：

```sh
PYTHONPATH=artifacts/harness python3 -m unittest \
  test_api_probe algorithm.tests.test_shield test_xmini_s1 test_xmini_mua
```

本轮 27 项通过，包括：原生捕获的完整 sig/s1、旧请求错误检出、时间分离、s.xml 初始化、GET shield 消息与 3091 字节 trace 逐字节一致、完整 shield 参考输出、Cookie 实际发送读回、406 判失败、错误请求发送前拦截，以及未截断响应元数据。

## 请求与签名覆盖范围

homefeed 为 `GET https://rec.xiaohongshu.com/api/sns/v6/homefeed`。原 recon3 冷启动样本与后续 shield trace 的查询字段不完全相同，不应把“27 个参数”当作唯一固定协议。本脚本使用后一个样本的字段形状，但 known_signal、广告和刷新状态值仍是测试构造值。

x-mini 消息：

```text
method + LF + path + LF + raw_query + LF + sha256(body).hexdigest() + LF + mua
```

sig 对该消息做 SHA-256 及已还原的摘要变换。s1 对该消息追加 LE32 counter 后做 SHA-256、摘要变换、AES-CBC 与两级 CRC。保留 mua 结尾的点、原始百分号编码、参数顺序和空值。

当前 GET shield 输入是 path、raw_query、xy-business-params、xy-common-params、xy-direction、xy-live-net-bandwidth、xy-live-net-networktype、xy-platform-info、xy-scene 的值直接拼接，无额外分隔符。这里不推广到未验证的 POST 或其他构建。

search 保留原有测试实现，来自 jadx `mg0/e.java` 与 `AliothServices.java` 的 `/api/sns/v10/search/notes` 字段；旧记录中 search 主机返回 404。其真实主机、可空字段和业务取值未在本轮验证，不能将这次 homefeed 修正视为搜索接口也已打通。

## 撤回旧版文档中的过度推断

旧版记载过逐字节重放、HTTP/2、Chrome TLS 模拟和 App 内借用客户端等实验，并据此断言“内容、签名、TLS 全部排除，只剩会话轨道/单调计数”。这一结论证据不足，现撤回：

- HTTP 406 只证明拿到了该 HTTP 响应，不证明通过签名、设备风险或业务校验；响应体 success=true 也不改变状态码。
- 当前相同 c=57 的原样请求与重算请求均成功，直接否定了“重复 counter 必然 406”的解释。App 的计数器递增不等于已证明服务端严格单调策略。`live_track.json` 本身包含 `6,5`、`15,16,14` 等捕获顺序；并发与接收顺序仍需关联。
- 原“无 shield 的 App 请求成功”是入口抓包造成的误判；当前证据已确认 Native 添加 shield 后才继续请求。
- 获得会话私钥和 counter 不等于已具备全部实际采集与请求状态，不能保证离线复现 HTTP 200。

## 会话轨道材料 dump 与两条离线构造（2026-11-27 下午）

本轮全部为只读操作（Frida 读内存 / 读 App 自发请求），未新建任何网络请求。

### counter 的观察口径（[decode_live_mua.py](../artifacts/harness/decode_live_mua.py)）

对一次会话捕获的 49 个 App 自发请求逐个解码 mua 元数据：单进程会话只有一个 `k`；`c` 从 2 起、随请求递增（`6,5`、`15,16,14` 的乱序说明它是"构造顺序号"而非严格单调发射号）；进程重启后 `k` 更换、`c` 重置。冷启动首个 homefeed 的形态 = `c=2` 且元数据**无 `t`**；`t` 在会话后期才出现。据此，此前"fresh 会话用 c=4"的构造与 App 任何真实形态都不对应。

### key/IV/k 的固定偏移与 payload 解密

会话密钥在 libtiny `.bss` 固定偏移：key `+0x8D68D0`、iv `+0x8D68E0`、公钥 k `+0x8D68F0`（[dump_session_keys.js](../artifacts/harness/dump_session_keys.js) 直接读取，三个进程会话实测值各异，符合 ephemeral 会话）。[capture_track.js](../artifacts/harness/capture_track.js) 在 App 每个自发 `/api/` 请求时刻同时读该偏移并与 mua 密文配对；[decrypt_track.py](../artifacts/harness/decrypt_track.py) 解出 payload 并以"重加密逐字节等于原密文"自检。解出的 payload 为 96 字段采集 JSON（2217B）。跨会话对比：`x185/x302/x234/x3/x72` 持久不变，`x303`（DER 签名）每会话新生成，时间戳字段每次冷启动刷新，`x146` 等于当前 gid。

### 两条构造（[build_track.py](../artifacts/harness/build_track.py) → `artifacts/fixtures/mua_track/variants/`）

| 变体 | mua 轨道 | c | 差异点 |
|---|---|---|---|
| A_fresh | 自建 X25519 会话 | 2，无 `t` | 镜像 App 冷启动首请求形态 |
| B_live | 冻结的 App 会话（hook 全程观察到 force-stop，k=65df0db4…，最后观察 c=92） | 100（92+8 余量） | 继续一条服务端已接受过的轨道 |

两变体的身份、payload（App 当前真实采集字节）、27 参数 query、头集合完全一致；头集合按 App homefeed 实发形态对齐（含 `xy-live-net-*`、无 `xy-platform-info`，值取自捕获）。B 的 mua 用配对 key/iv 加密，解密回验 2217B，`x146 == x-mini-gid`；两变体 `s1[0:6]` 分别为 `000200000001` / `006400000001`，与 LE32 counter 口径一致。

局限必须写明：payload 中 `x303` 是捕获会话的值（生成器未还原）；known_signal 与 query 业务字段仍是测试构造值；A 能否被接受取决于服务端是否允许"同 did/sid 下出现新 k"（App 冷启动本身如此，但未证明这是充分条件）；B 依赖冻结会话未在服务端过期（冻结时刻 2026-11-27 11:32，`margin=8` 覆盖 force-stop 在途请求，过期窗口未知）。发送命令在 `variants/*/send_command.txt`，是否发送由用户决定。

## A_fresh 已发送：406 同类；Xy-Ter-Str 分类学（2026-11-27 11:43 轮）

### Xy-Ter-Str 是按"拒绝原因"固定的罐头 token

对全部保存的 406 响应核对 `Xy-Ter-Str`（96B）：**类内逐字节完全相同**（不是仅前缀相同），跨类不同。它是服务端按原因预制的常量，不含 per-request 信息（`Request-Id` 另行回显 `X-B3-TraceId`）。客户端 Java/native 均无解析代码（jadx 全源 + libtiny/libxyass strings 零命中），用已知密钥（shield RC4 72B、s.xml SSK、AES/RC4 组合）解密全部为噪声——密钥在服务端。它的可用价值是**精确相等的原因 oracle**：

| 类 | 首块 | 覆盖样本 |
|---|---|---|
| A | `4c5df466da7e69a5…` | 全部**无 shield** 406：counter 错位旧请求、fresh mua c=1、RECON3 复用、**对 live 200 请求的逐字节重放**、本轮 A_fresh |
| B | `cf4ea9c1514adb23…` | 全部**带 shield** 406（旧 s.xml SSK） |

### A_fresh 发送结果

`20261127_114349`：自建 X25519 会话（k=94c0a48e…）、c=2、无 `t`、payload 用 App 真实采集字节并把两个"捕获时刻"时间戳簇（x243/x87/x187/x186/x260/x44/x289）整体平移到发送时刻（簇内相对偏移保持，产物 `payload_freshclk.raw.json`）、头按 App 实发形态。本地 audit 全过 → **HTTP 406，35B，Xy-Ter-Str = 类 A**。Mac 时钟对服务端 Date 偏差 0.1–0.5s，排除时钟因素。

更正：当时根据相同响应 token 推断“只剩传输通道”并不成立。入口抓包未包含 Native 后加的 shield，带 shield 的旧构造又漏签 xy-direction。后续已用标准库 HTTP/1.1、新 X25519 会话和完整签名获得 200，见本页当前对照与纯 Python 入口。

### 传输矩阵与下一步

| 通道 | 结果 |
|---|---|
| python http.client（HTTP/1.1 + OpenSSL hello） | 406 类 A |
| curl_cffi chrome131（桌面 h2 hello） | 406 类 A（旧轮） |
| **curl_cffi chrome131_android + App 头序/大小写 + acw_tc**（`20261127_114936`） | **406 类 A** |
| App 自身栈 | 200（自家请求，含 counter 被丢弃跳号后依然 200） |

E1 的历史结果仅说明这些当时的请求均为 406；由于签名输入和抓包边界不完整，不能据此认定精确 TLS 指纹或通道绑定。

## E2：App 进程内换 x-mini 三件套（2026-11-27 12:00 轮，verdict 待补）

工具 [inapp_swap.js](../artifacts/harness/inapp_swap.js) + [inapp_swap.py](../artifacts/harness/inapp_swap.py)：钩 `rjc.f.i(method,url,body)` 返回的 Map（had.p 直接采用），在 App 自己发 homefeed 时，用 host 实时伪造的三件套替换 `x-mini-mua/sig/s1`（保留 App 的 `x-mini-gid`；payload `x146` 实时改写为当次 gid、时间戳簇平移到当下；自建 X25519 会话 c=2 无 t，不碰 App 的 k 轨道）。阻塞等待用 frida 的 `recv(...).wait()`（Java 线程阻塞时消息泵仍工作；CountDownLatch.await 会饿死 JS 运行时，已踩坑）。

观测点事实：homefeed **不经过** stock okhttp `CallServerInterceptor`，也未命中 `CronetUrlRequest.e`——App 自有网络栈；可靠观测点是 `com.xingin.shield.http.Native.intercept`（had.p 之后，能看到最终请求与响应）。

当前状态：
- **swap 机制已证明**（`20261127_120050`，`swap_done id=1`）：伪造三件套已进入 App 请求管线正常发出。
- 首次响应读取抓到的是 **App 自己的请求**（200，k=792646df c=79）——匹配 bug：wire 事件未按"是否携带我们的 mua"过滤，已修复（App 自身请求只记健康度）。
- **新事实：counter 跳号被容忍**——此前 crashed run 在 App 的 k 上消耗并丢弃了 ~4 个 counter，App 自己随后的请求依然 200 ⇒ 服务端只查单调（或忽略 gap），非严格 +1。
- 最后一步 verdict 读取被 Claude 权限层拦截（[Third-Party Attack]），由用户明确授权后执行。

## E2 历史结果：App 内替换 x-mini 后 200，不能推出必须使用 App 通道

`20261127_133527`（用户授权执行）：被 swap 的请求 **HTTP 200，返回真实推荐数据**。严格核验：wire 上 `x-mini-mua/sig/s1` 与 host 伪造值逐字节一致（mua c=2、k=553e6dfd… 为我们的全新 X25519 密钥对、无 `t`，非 App 会话密钥 k=792646df）；`x-mini-gid` 保留 App 当次值（payload x146 已实时改写匹配）；App 自身请求被过滤器正确忽略（其对账 200）。响应无 `Xy-Ter-Str`（仅 406 才有）。

**更正后的解读**：此实验说明 App 管线可以接受新建 X25519 会话产生的 x-mini 输出；App 后续仍会加入正确 shield，因此它没有隔离传输层变量。后续标准库 HTTP/1.1 的新会话请求也返回了 200，已经推翻“非 App 栈一律 406”的结论。counter 跳号或重复成功只描述这些样本，不能推断完整的服务端计数器策略。

当前路线是 [algorithm/homefeed/client.py](../algorithm/homefeed/client.py)，无需常驻 Frida 或模拟精确 TLS 指纹。设备初始化输入、调用命令和验证范围见 [纯 Python homefeed](homefeed-python.md)。

### 更正：上一节"通道指纹"结论已被单变量对照推翻（2026-11-27 15:20）

GPT 的对照实验（本文件开头"当前真实请求与单变量对照"表）证明 **Python HTTP/1.1 重放完整最终请求 → 200**，通道（TLS/h2/QUIC 指纹）**不是** 406 的门槛。406 的两个真实根因都在应用层 shield 头：

| Xy-Ter-Str 罐头 | 语义（已实验钉死） |
|---|---|
| 类 A `4c5df466…` | **缺 `shield` 头**（旧抓包在 `Native.intercept` 调用前，漏掉了 shield/xy-platform-info/X-XHS-Ext-*，导致我们所有 python 发送都没带盾；A_fresh 20261127_114349 即此类） |
| 类 B `cf4ea9c1…` | **有盾但盾的 HMAC 输入错**（单变量对照：仅从 hash 输入去掉 xy-direction → 类 B 406） |

E2 in-app swap 200 的正确解释：App 在 `Native.intercept` 里对我们伪造的 x-mini 三件套**自补了合法 shield 头**（盾消息覆盖 path+query+7 头拼接值），与通道无关。

上一节 JA3/JA4/h2 指纹作为**栈画像仍然成立**（API=Conscrypt JA3 `f5306cea0cdfc86f87af5e42ea051ac5`、JA4 `t13d1513h2548d5669fab3a7c2a7c367a00d3cb99059f0`；h2=okhttp fork SETTINGS 16MB 单项/WU 16711681/伪头序 m,p,a,s；CDN=Cronet 114；当前样本协商 QUIC），但它们**不参与** 406 判定。据此，E3（独立 SSLSocket+手拼 h2）设计作废——其材料无 shield 头，发出去必然类 A。离线路线的真缺口只剩 shield blob 的离线计算（算法已还原，key 来源=SSK/s.xml，见"已验证的重算入口"）。
